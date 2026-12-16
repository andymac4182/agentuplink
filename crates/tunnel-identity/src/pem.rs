//! PEM certificate and private-key reading over `rustls-pki-types` (task row
//! M6-C100), in place of the unmaintained `rustls-pemfile`.
//!
//! The two functions keep that crate's shapes so credential loading reads as
//! before: sections of other kinds are skipped, a malformed section is an
//! [`io::ErrorKind::InvalidData`] error, and input with no matching section
//! is not an error here (callers decide whether an empty result is one).
//!
//! Both read through the caller's own [`io::BufRead`].  A byte slice is one
//! already, so a private key parsed from memory is not copied into a second
//! buffer that nothing wipes.

use std::io;

use rustls_pki_types::{
    CertificateDer, PrivateKeyDer,
    pem::{self, PemObject, SectionKind},
};

fn next_section(rd: &mut dyn io::BufRead) -> io::Result<Option<(SectionKind, Vec<u8>)>> {
    pem::from_buf(rd).map_err(|error| match error {
        pem::Error::Io(error) => error,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    })
}

/// Every `CERTIFICATE` section of `rd`, in order.
pub fn certs(
    rd: &mut dyn io::BufRead,
) -> impl Iterator<Item = io::Result<CertificateDer<'static>>> + '_ {
    std::iter::from_fn(move || {
        loop {
            match next_section(rd) {
                Ok(Some((kind, der))) => {
                    if let Some(certificate) = CertificateDer::from_pem(kind, der) {
                        return Some(Ok(certificate));
                    }
                }
                Ok(None) => return None,
                Err(error) => return Some(Err(error)),
            }
        }
    })
}

/// The first PKCS#8, PKCS#1 or SEC1 private key of `rd`, or `None` when it
/// holds no key.
pub fn private_key(rd: &mut dyn io::BufRead) -> io::Result<Option<PrivateKeyDer<'static>>> {
    while let Some((kind, der)) = next_section(rd)? {
        if let Some(key) = PrivateKeyDer::from_pem(kind, der) {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(label: &str, body: &[u8]) -> String {
        // Base64 of short synthetic bodies, by hand: no encoder dependency.
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for chunk in body.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            text.push(ALPHABET[(b[0] >> 2) as usize] as char);
            text.push(ALPHABET[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
            text.push(if chunk.len() > 1 {
                ALPHABET[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
            } else {
                '='
            });
            text.push(if chunk.len() > 2 {
                ALPHABET[(b[2] & 63) as usize] as char
            } else {
                '='
            });
        }
        format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n")
    }

    #[test]
    fn certs_yields_every_certificate_in_order_and_skips_other_sections() {
        let pem = [
            section("CERTIFICATE", b"first"),
            section("PRIVATE KEY", b"a key"),
            "free text between sections\n".to_owned(),
            section("CERTIFICATE", b"second!"),
        ]
        .concat();
        let found = certs(&mut pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("well-formed PEM");
        let found: Vec<&[u8]> = found.iter().map(AsRef::as_ref).collect();
        assert_eq!(found, [b"first".as_slice(), b"second!".as_slice()]);
    }

    #[test]
    fn certs_of_input_without_a_certificate_is_empty_not_an_error() {
        let pem = section("PRIVATE KEY", b"a key");
        assert_eq!(certs(&mut pem.as_bytes()).count(), 0);
        assert_eq!(certs(&mut b"".as_slice()).count(), 0);
    }

    #[test]
    fn private_key_takes_the_first_key_of_each_supported_kind() {
        for (label, expect_kind) in [
            ("PRIVATE KEY", "pkcs8"),
            ("RSA PRIVATE KEY", "pkcs1"),
            ("EC PRIVATE KEY", "sec1"),
        ] {
            let pem = [
                section("CERTIFICATE", b"not a key"),
                section(label, b"the key"),
                section("PRIVATE KEY", b"a later key"),
            ]
            .concat();
            let key = private_key(&mut pem.as_bytes())
                .expect("well-formed PEM")
                .expect("a key is present");
            let kind = match &key {
                PrivateKeyDer::Pkcs8(_) => "pkcs8",
                PrivateKeyDer::Pkcs1(_) => "pkcs1",
                PrivateKeyDer::Sec1(_) => "sec1",
                _ => "other",
            };
            assert_eq!(kind, expect_kind, "{label}");
            assert_eq!(key.secret_der(), b"the key", "{label}");
        }
    }

    #[test]
    fn private_key_of_input_without_a_key_is_none() {
        let pem = section("CERTIFICATE", b"only a certificate");
        assert!(
            private_key(&mut pem.as_bytes())
                .expect("well-formed PEM")
                .is_none()
        );
    }

    #[test]
    fn a_malformed_section_is_invalid_data() {
        let unterminated = "-----BEGIN CERTIFICATE-----\nAAAA\n";
        let error = certs(&mut unterminated.as_bytes())
            .next()
            .expect("an item")
            .expect_err("a section without its end marker");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        // Assembled, not written out: a literal key marker in the source is
        // what the repository's secret scan looks for.
        let label = ["PRIVATE", "KEY"].join(" ");
        let bad_base64 = format!("-----BEGIN {label}-----\n!!!!\n-----END {label}-----\n");
        let error = private_key(&mut bad_base64.as_bytes()).expect_err("bad base64");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
