//! CloudFront viewer-certificate passthrough for an explicitly trusted origin.
//!
//! CloudFront's passthrough mode terminates viewer TLS and forwards the viewer
//! certificate as RFC 9440 structured-field headers.  This middleware is an
//! opt-in boundary: [`tunnel_transport::VerifiedOrigin`] must already have
//! been inserted by the trusted origin transport, and the certificate chain
//! is verified afresh for every request against the relay's configured device
//! CA.  The headers do not prove possession of the private key themselves.

use std::{sync::Arc, time::SystemTime};

use axum::{
    Router,
    extract::Request,
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use rustls::pki_types::CertificateDer;
use tunnel_transport::{KeyProofVerifier, TlsIdentity};

use super::VerifiedViewerBinding;
use crate::{ProtectedProxyOptions, ViewerCertificateFormat};

const CLIENT_CERT: &str = "client-cert";
const CLIENT_CERT_CHAIN: &str = "client-cert-chain";

/// The CloudFront passthrough limit is four certificates including the leaf.
const MAX_CHAIN_CERTIFICATES: usize = tunnel_transport::MAX_KEY_PROOF_CHAIN;

/// Bound all raw certificate-header bytes before decoding any value.  This is
/// deliberately below the listener header-list limits and keeps one request's
/// temporary DER and base64 buffers bounded even when a proxy is misconfigured.
const MAX_ENCODED_CERTIFICATE_BYTES: usize = 32 * 1024;
/// Match the device key-proof verifier's aggregate DER limit independently of
/// the header format or its encoded size.
const MAX_DECODED_CERTIFICATE_BYTES: usize = 16 * 1024;

impl crate::EmbeddedIngress {
    /// Decode the CloudFront variant of viewer certificate fields using
    /// the same bounded parser as the built-in origin listener. Unlike
    /// [`Self::parse_rfc9440_viewer_certificate_chain`], this allows the
    /// proxy's percent escapes within the base64 payload only.
    ///
    /// Authenticate the origin hop before calling this method. Parsing
    /// does not verify the certificate chain or authorize the device.
    pub fn parse_cloudfront_viewer_certificate_chain(
        headers: &HeaderMap,
    ) -> Result<Vec<CertificateDer<'static>>, crate::actor::EmbeddedViewerCertificateError> {
        use crate::actor::EmbeddedViewerCertificateError as Error;
        match headers.get_all(CLIENT_CERT).iter().count() {
            0 => Err(Error::MissingLeaf),
            1 => certificate_chain(headers, ViewerCertificateFormat::CloudFront)
                .map_err(|()| Error::MalformedField),
            _ => Err(Error::DuplicateLeaf),
        }
    }
}

/// Parse RFC 9440's standard structured-field certificate headers without
/// applying any provider-specific escaping or trust assumptions.
pub(crate) fn parse_rfc9440_certificate_chain(
    headers: &HeaderMap,
) -> Result<Vec<CertificateDer<'static>>, crate::actor::EmbeddedViewerCertificateError> {
    use crate::actor::EmbeddedViewerCertificateError as Error;

    let mut leaves = headers.get_all(CLIENT_CERT).iter();
    let leaf = leaves.next().ok_or(Error::MissingLeaf)?;
    if leaves.next().is_some() {
        return Err(Error::DuplicateLeaf);
    }

    let mut encoded_total = 0usize;
    let mut decoded_total = 0usize;
    add_rfc9440_encoded_bytes(&mut encoded_total, leaf.as_bytes())?;
    let leaf_der = decode_rfc9440_byte_sequence(trim_ows(leaf.as_bytes()))?;
    add_rfc9440_decoded_bytes(&mut decoded_total, leaf_der.len())?;

    let mut chain = Vec::with_capacity(MAX_CHAIN_CERTIFICATES);
    chain.push(CertificateDer::from(leaf_der));
    for value in headers.get_all(CLIENT_CERT_CHAIN).iter() {
        add_rfc9440_encoded_bytes(&mut encoded_total, value.as_bytes())?;
        for_each_rfc9440_chain_item(value.as_bytes(), |item| {
            if chain.len() == MAX_CHAIN_CERTIFICATES {
                return Err(Error::TooManyCertificates);
            }
            let der = decode_rfc9440_byte_sequence(item)?;
            add_rfc9440_decoded_bytes(&mut decoded_total, der.len())?;
            chain.push(CertificateDer::from(der));
            Ok(())
        })?;
    }
    Ok(chain)
}

fn add_rfc9440_encoded_bytes(
    total: &mut usize,
    bytes: &[u8],
) -> Result<(), crate::actor::EmbeddedViewerCertificateError> {
    use crate::actor::EmbeddedViewerCertificateError as Error;

    *total = total.checked_add(bytes.len()).ok_or(Error::TooLarge)?;
    if *total > MAX_ENCODED_CERTIFICATE_BYTES {
        Err(Error::TooLarge)
    } else {
        Ok(())
    }
}

fn add_rfc9440_decoded_bytes(
    total: &mut usize,
    bytes: usize,
) -> Result<(), crate::actor::EmbeddedViewerCertificateError> {
    use crate::actor::EmbeddedViewerCertificateError as Error;

    *total = total.checked_add(bytes).ok_or(Error::TooLarge)?;
    if *total > MAX_DECODED_CERTIFICATE_BYTES {
        Err(Error::TooLarge)
    } else {
        Ok(())
    }
}

fn for_each_rfc9440_chain_item(
    value: &[u8],
    mut visit: impl FnMut(&[u8]) -> Result<(), crate::actor::EmbeddedViewerCertificateError>,
) -> Result<(), crate::actor::EmbeddedViewerCertificateError> {
    use crate::actor::EmbeddedViewerCertificateError as Error;

    if trim_ows(value).is_empty() {
        // RFC 8941 permits an empty structured list. That represents an
        // absent intermediate chain and leaves the leaf in Client-Cert.
        return Ok(());
    }
    let mut start = 0usize;
    loop {
        let end = start
            + value[start..]
                .iter()
                .position(|byte| *byte == b',')
                .unwrap_or(value.len() - start);
        let item = trim_ows(&value[start..end]);
        if item.is_empty() {
            return Err(Error::MalformedField);
        }
        visit(item)?;
        if end == value.len() {
            return Ok(());
        }
        start = end + 1;
        if start == value.len() {
            return Err(Error::MalformedField);
        }
    }
}

fn decode_rfc9440_byte_sequence(
    value: &[u8],
) -> Result<Vec<u8>, crate::actor::EmbeddedViewerCertificateError> {
    use crate::actor::EmbeddedViewerCertificateError as Error;

    if value.len() < 3 || value[0] != b':' || value[value.len() - 1] != b':' {
        return Err(Error::MalformedField);
    }
    let encoded = &value[1..value.len() - 1];
    if encoded.is_empty() {
        return Err(Error::MalformedField);
    }
    // RFC 8941 byte sequences use standard padded base64. In particular,
    // this path does not URL-decode or accept provider-specific escapes.
    STANDARD.decode(encoded).map_err(|_| Error::MalformedField)
}

/// Add the viewer-certificate middleware to a router.
///
/// The caller must arrange for the private [`tunnel_transport::VerifiedOrigin`]
/// marker to be inserted only after authenticating the CloudFront-to-origin
/// transport.  Requests without that marker, requests carrying an existing
/// [`TlsIdentity`], malformed certificate headers, and certificates that do
/// not verify all receive the same static `403` response.
pub(crate) fn with_cloudfront_viewer(router: Router, verifier: Arc<KeyProofVerifier>) -> Router {
    with_viewer_certificate(router, verifier, ViewerCertificateFormat::CloudFront)
}

/// Add RFC 9440 or CloudFront viewer-certificate validation to the protected
/// final-hop proxy profile.
pub(crate) fn with_protected_proxy_viewer(
    router: Router,
    options: ProtectedProxyOptions,
) -> Router {
    with_viewer_certificate(router, options.viewer, options.certificate_format)
}

fn with_viewer_certificate(
    router: Router,
    verifier: Arc<KeyProofVerifier>,
    format: ViewerCertificateFormat,
) -> Router {
    router.layer(middleware::from_fn(move |request: Request, next: Next| {
        let verifier = Arc::clone(&verifier);
        async move { verify_viewer(request, next, verifier, format).await }
    }))
}

async fn verify_viewer(
    mut request: Request,
    next: Next,
    verifier: Arc<KeyProofVerifier>,
    format: ViewerCertificateFormat,
) -> Response {
    let Some(origin) = request
        .extensions()
        .get::<tunnel_transport::VerifiedOrigin>()
        .copied()
    else {
        return forbidden();
    };
    let now = SystemTime::now();
    if !origin.is_current_at(now) || request.extensions().get::<TlsIdentity>().is_some() {
        return forbidden();
    }

    let chain = match certificate_chain(request.headers(), format) {
        Ok(chain) => chain,
        Err(()) => return forbidden(),
    };
    let identity = match verifier.verify_forwarded_device_chain(&chain, now) {
        Ok(identity) => identity,
        Err(_) => return forbidden(),
    };

    request.headers_mut().remove(CLIENT_CERT);
    request.headers_mut().remove(CLIENT_CERT_CHAIN);
    request.extensions_mut().insert(VerifiedViewerBinding {
        origin_spki_sha256: origin.peer_spki_sha256(),
        viewer_spki_sha256: identity.spki_sha256(),
    });
    request.extensions_mut().insert(identity);
    next.run(request).await
}

fn forbidden() -> Response {
    StatusCode::FORBIDDEN.into_response()
}

fn certificate_chain(
    headers: &HeaderMap,
    format: ViewerCertificateFormat,
) -> Result<Vec<CertificateDer<'static>>, ()> {
    let mut values = headers.get_all(CLIENT_CERT).iter();
    let leaf = values.next().ok_or(())?;
    if values.next().is_some() {
        return Err(());
    }

    let mut encoded_total = 0usize;
    let mut decoded_total = 0usize;
    add_encoded_bytes(&mut encoded_total, leaf.as_bytes())?;
    let leaf = trim_ows(leaf.as_bytes());
    if leaf.is_empty() {
        return Err(());
    }
    let mut chain = Vec::with_capacity(MAX_CHAIN_CERTIFICATES);
    let decoded_leaf = decode_certificate(leaf, format)?;
    add_decoded_bytes(&mut decoded_total, decoded_leaf.len())?;
    chain.push(CertificateDer::from(decoded_leaf));

    for value in headers.get_all(CLIENT_CERT_CHAIN).iter() {
        add_encoded_bytes(&mut encoded_total, value.as_bytes())?;
        for_each_chain_item(value.as_bytes(), |item| {
            if chain.len() == MAX_CHAIN_CERTIFICATES {
                return Err(());
            }
            let decoded = decode_certificate(item, format)?;
            add_decoded_bytes(&mut decoded_total, decoded.len())?;
            if chain
                .iter()
                .any(|certificate| certificate.as_ref() == decoded.as_slice())
            {
                return Err(());
            }
            chain.push(CertificateDer::from(decoded));
            Ok(())
        })?;
    }
    Ok(chain)
}

fn add_decoded_bytes(total: &mut usize, count: usize) -> Result<(), ()> {
    *total = total.checked_add(count).ok_or(())?;
    if *total > MAX_DECODED_CERTIFICATE_BYTES {
        Err(())
    } else {
        Ok(())
    }
}

fn add_encoded_bytes(total: &mut usize, bytes: &[u8]) -> Result<(), ()> {
    *total = total.checked_add(bytes.len()).ok_or(())?;
    if *total > MAX_ENCODED_CERTIFICATE_BYTES {
        Err(())
    } else {
        Ok(())
    }
}

fn for_each_chain_item(
    value: &[u8],
    mut visit: impl FnMut(&[u8]) -> Result<(), ()>,
) -> Result<(), ()> {
    if value.is_empty() {
        return Err(());
    }
    let mut start = 0usize;
    loop {
        let relative_end = value[start..]
            .iter()
            .position(|byte| *byte == b',')
            .unwrap_or(value.len() - start);
        let end = start + relative_end;
        let item = trim_ows(&value[start..end]);
        if item.is_empty() {
            return Err(());
        }
        visit(item)?;
        if end == value.len() {
            return Ok(());
        }
        start = end + 1;
        if start == value.len() {
            return Err(());
        }
    }
}

fn trim_ows(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |index| index + 1);
    &value[start..end]
}

fn decode_certificate(value: &[u8], format: ViewerCertificateFormat) -> Result<Vec<u8>, ()> {
    if value.len() < 2 || value[0] != b':' || value[value.len() - 1] != b':' {
        return Err(());
    }
    let field = &value[1..value.len() - 1];
    if field.is_empty() {
        return Err(());
    }
    // CloudFront escapes non-alphanumeric base64 characters inside each
    // byte sequence. Keep framing and the size budget on the wire bytes.
    // A generic URL decoder could change '+' or accept nested delimiters.
    let mut normalized = Vec::new();
    let encoded = if format == ViewerCertificateFormat::CloudFront && field.contains(&b'%') {
        normalized.reserve_exact(field.len());
        let mut bytes = field.iter().copied();
        while let Some(byte) = bytes.next() {
            normalized.push(if byte == b'%' {
                match (bytes.next(), bytes.next()) {
                    (Some(b'2'), Some(b'B' | b'b')) => b'+',
                    (Some(b'2'), Some(b'F' | b'f')) => b'/',
                    (Some(b'3'), Some(b'D' | b'd')) => b'=',
                    _ => return Err(()),
                }
            } else {
                byte
            });
        }
        normalized.as_slice()
    } else {
        field
    };
    let der = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .map_err(|_| ())?;
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, header};

    fn wrapped(der: &[u8], padded: bool) -> String {
        let encoded = if padded {
            STANDARD.encode(der)
        } else {
            STANDARD_NO_PAD.encode(der)
        };
        format!(":{encoded}:")
    }

    #[test]
    fn accepts_padded_and_unpadded_rfc_byte_sequences() {
        let der = [0x30, 0x00];
        assert_eq!(
            decode_certificate(
                wrapped(&der, true).as_bytes(),
                ViewerCertificateFormat::Rfc9440,
            )
            .unwrap(),
            der
        );
        assert_eq!(
            decode_certificate(
                wrapped(&der, false).as_bytes(),
                ViewerCertificateFormat::Rfc9440,
            )
            .unwrap(),
            der
        );
    }

    #[test]
    fn an_embedded_host_explicitly_selects_the_proxy_wire_format() {
        use crate::{EmbeddedIngress, EmbeddedViewerCertificateError as Error};
        let parse = EmbeddedIngress::parse_cloudfront_viewer_certificate_chain;
        let mut headers = HeaderMap::new();
        assert_eq!(parse(&headers), Err(Error::MissingLeaf));
        headers.insert(CLIENT_CERT, HeaderValue::from_static(":%2B%2F8%3D:"));
        assert!(EmbeddedIngress::parse_rfc9440_viewer_certificate_chain(&headers).is_err());
        assert_eq!(parse(&headers).unwrap()[0].as_ref(), &[0xfb, 0xff]);
        headers.append(CLIENT_CERT, HeaderValue::from_static(":MAA=:"));
        assert_eq!(parse(&headers), Err(Error::DuplicateLeaf));
        headers.insert(CLIENT_CERT, HeaderValue::from_static(":MAA%253D:"));
        assert_eq!(parse(&headers), Err(Error::MalformedField));
    }

    #[test]
    fn cloudfront_escapes_base64_in_leaf_and_chain_without_changing_framing() {
        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_CERT, HeaderValue::from_static(":%2B%2F8%3D:"));
        headers.append(
            CLIENT_CERT_CHAIN,
            HeaderValue::from_static(":MAA%3D:, :MAE%3D:"),
        );
        headers.append(CLIENT_CERT_CHAIN, HeaderValue::from_static(":MAI%3D:"));
        let certs = certificate_chain(&headers, ViewerCertificateFormat::CloudFront).unwrap();
        assert_eq!(certs.len(), 4);
        assert_eq!(certs[0].as_ref(), &[0xfb, 0xff]);
        assert_eq!(certs[1].as_ref(), &[0x30, 0]);
        assert_eq!(certs[2].as_ref(), &[0x30, 1]);
        assert_eq!(certs[3].as_ref(), &[0x30, 2]);
        headers.append(CLIENT_CERT_CHAIN, HeaderValue::from_static(":MAI%3D:"));
        assert!(certificate_chain(&headers, ViewerCertificateFormat::CloudFront).is_err());
    }

    #[test]
    fn rejects_escaped_framing_alphabet_controls_and_double_encoding() {
        for input in [
            "%3AMAA%3D%3A",
            ":MAA%3D%3A%2C%20%3AMAA%3D:",
            ":MAA%253D:",
            ":%4DAA%3D:",
            ":MAA%0A:",
            ":MAA%00:",
            ":MAA%:",
            ":MAA%3:",
            ":MAA%XX:",
            ":MAA%3D%3D:",
            ":MAA%3D;param:",
        ] {
            assert!(
                decode_certificate(input.as_bytes(), ViewerCertificateFormat::CloudFront).is_err(),
                "{input}"
            );
        }
        assert!(decode_certificate(b":%2B%2F8%3D:", ViewerCertificateFormat::Rfc9440).is_err());
    }

    #[test]
    fn rejects_parameters_junk_and_non_der() {
        assert!(decode_certificate(b":MAA=;foo:", ViewerCertificateFormat::Rfc9440).is_err());
        assert!(decode_certificate(b":MAA=\0:", ViewerCertificateFormat::Rfc9440).is_err());
        assert!(decode_certificate(b"MAA=:", ViewerCertificateFormat::Rfc9440).is_err());
        assert!(decode_certificate(b":MAA=:", ViewerCertificateFormat::Rfc9440).is_ok());
    }

    #[test]
    fn preserves_chain_list_order_and_rejects_duplicate_leaf() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HeaderName::from_static(CLIENT_CERT),
            HeaderValue::from_static(":MAA=:"),
        );
        headers.append(
            header::HeaderName::from_static(CLIENT_CERT_CHAIN),
            HeaderValue::from_static(":MAE=:, :MAI=:"),
        );
        let chain = certificate_chain(&headers, ViewerCertificateFormat::Rfc9440).unwrap();
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].as_ref(), &[0x30, 0]);
        assert_eq!(chain[1].as_ref(), &[0x30, 1]);
        assert_eq!(chain[2].as_ref(), &[0x30, 2]);

        assert!(certificate_chain(&headers, ViewerCertificateFormat::CloudFront).is_ok());

        headers.append(
            header::HeaderName::from_static(CLIENT_CERT),
            HeaderValue::from_static(":MAA=:"),
        );
        assert!(certificate_chain(&headers, ViewerCertificateFormat::Rfc9440).is_err());
    }

    #[test]
    fn rejects_duplicate_certificate_in_ordered_chain() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HeaderName::from_static(CLIENT_CERT),
            HeaderValue::from_static(":MAA=:"),
        );
        headers.append(
            header::HeaderName::from_static(CLIENT_CERT_CHAIN),
            HeaderValue::from_static(":MAA=:"),
        );
        assert!(certificate_chain(&headers, ViewerCertificateFormat::Rfc9440).is_err());
    }

    #[test]
    fn bounds_encoded_headers_before_decoding() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HeaderName::from_static(CLIENT_CERT),
            HeaderValue::from_static(":MAA=:"),
        );
        let oversized = ":".to_owned() + &"A".repeat(MAX_ENCODED_CERTIFICATE_BYTES) + ":";
        headers.insert(
            header::HeaderName::from_static(CLIENT_CERT_CHAIN),
            HeaderValue::try_from(oversized).unwrap(),
        );
        assert!(certificate_chain(&headers, ViewerCertificateFormat::Rfc9440).is_err());
    }

    #[test]
    fn decoded_der_limit_is_aggregate() {
        let mut total = MAX_DECODED_CERTIFICATE_BYTES - 1;
        assert!(add_decoded_bytes(&mut total, 1).is_ok());
        assert!(add_decoded_bytes(&mut total, 1).is_err());
    }

    #[test]
    fn generic_rfc9440_parser_accepts_split_chain_fields_in_order() {
        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_CERT, HeaderValue::from_static(":MAA=:"));
        headers.append(CLIENT_CERT_CHAIN, HeaderValue::from_static(":T0s=:"));
        headers.append(CLIENT_CERT_CHAIN, HeaderValue::from_static(" :Q0E=:"));

        let chain = parse_rfc9440_certificate_chain(&headers).unwrap();
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].as_ref(), &[0x30, 0]);
        assert_eq!(chain[1].as_ref(), b"OK");
        assert_eq!(chain[2].as_ref(), b"CA");
    }

    #[test]
    fn generic_rfc9440_parser_accepts_an_empty_optional_chain_list() {
        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_CERT, HeaderValue::from_static(":MAA=:"));
        headers.insert(CLIENT_CERT_CHAIN, HeaderValue::from_static(""));

        let chain = parse_rfc9440_certificate_chain(&headers).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].as_ref(), &[0x30, 0]);
    }

    #[test]
    fn generic_rfc9440_parser_fails_closed_on_malformed_or_ambiguous_fields() {
        use crate::actor::EmbeddedViewerCertificateError as Error;

        let mut headers = HeaderMap::new();
        assert!(matches!(
            parse_rfc9440_certificate_chain(&headers),
            Err(Error::MissingLeaf)
        ));

        headers.insert(CLIENT_CERT, HeaderValue::from_static(":MAA=:"));
        headers.append(CLIENT_CERT, HeaderValue::from_static(":MAA=:"));
        assert!(matches!(
            parse_rfc9440_certificate_chain(&headers),
            Err(Error::DuplicateLeaf)
        ));

        for invalid in [":MAA:", ":MAA=;foo:", ":MAA%3D:", "::", ":MAA=:,"] {
            let mut headers = HeaderMap::new();
            headers.insert(CLIENT_CERT, HeaderValue::from_static(":MAA=:"));
            headers.insert(CLIENT_CERT_CHAIN, HeaderValue::try_from(invalid).unwrap());
            assert!(
                parse_rfc9440_certificate_chain(&headers).is_err(),
                "{invalid}"
            );
        }

        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_CERT, HeaderValue::from_static(":MAA=:"));
        headers.insert(
            CLIENT_CERT_CHAIN,
            HeaderValue::from_static(":MAA=:, :MAA=:, :MAA=:, :MAA=:"),
        );
        assert!(matches!(
            parse_rfc9440_certificate_chain(&headers),
            Err(Error::TooManyCertificates)
        ));
    }

    #[test]
    fn generic_rfc9440_parser_bounds_encoded_and_decoded_chain_bytes() {
        use crate::actor::EmbeddedViewerCertificateError as Error;

        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_CERT, HeaderValue::from_static(":MAA=:"));
        let oversized = ":".to_owned() + &"A".repeat(MAX_ENCODED_CERTIFICATE_BYTES) + ":";
        headers.insert(CLIENT_CERT_CHAIN, HeaderValue::try_from(oversized).unwrap());
        assert!(matches!(
            parse_rfc9440_certificate_chain(&headers),
            Err(Error::TooLarge)
        ));

        let oversized_der = vec![b'a'; MAX_DECODED_CERTIFICATE_BYTES + 1];
        let encoded = STANDARD.encode(oversized_der);
        headers.insert(
            CLIENT_CERT,
            HeaderValue::try_from(format!(":{encoded}:")).unwrap(),
        );
        headers.remove(CLIENT_CERT_CHAIN);
        assert!(matches!(
            parse_rfc9440_certificate_chain(&headers),
            Err(Error::TooLarge)
        ));
    }
}
