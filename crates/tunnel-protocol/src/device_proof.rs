//! Key proof in protocol: the device-socket authentication exchange used when
//! TLS is terminated before the relay, so no client certificate reaches it.
//!
//! The relay accepts the WebSocket upgrade without a TLS identity, sends one
//! [`DeviceProofChallenge`] carrying a single-use nonce, and the device
//! answers with one [`DeviceProof`]: its certificate chain and a signature
//! over the [`DeviceProofTranscript`].  The relay answers a proof it accepts
//! with one [`DeviceProofAccepted`] and a proof it refuses with the typed
//! close, so the device learns the outcome on the socket it concerns rather
//! than by a later timeout.  The exchange runs once per socket,
//! before the socket's ordinary phase (HELLO on control, binary frames on
//! data), as bounded UTF-8 JSON text messages.  It replaces only the place
//! the device key is proved; every catalog, ticket and ownership check that
//! follows is the mTLS profile's.
//!
//! This module holds the wire shapes and the signed bytes.  It verifies
//! nothing: chain, validity, role and signature are checked by the transport
//! crate's verifier, and the nonce's single use by the socket that issued it.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Validate an optional private field name for the data WebSocket ticket.
/// Both ends must select the same field. Use a dedicated name that the
/// gateway preserves, redacts from logs and never interprets as identity.
#[must_use]
pub fn valid_attachment_ticket_header(name: &str) -> bool {
    if name.len() > 128 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return false;
    }
    let header = name.to_ascii_lowercase();
    let Some(suffix) = header.strip_prefix("x-") else {
        return false;
    };
    if suffix.is_empty() || suffix.starts_with('-') || suffix.ends_with('-') {
        return false;
    }
    ![
        "forwarded",
        "original",
        "proxy",
        "remote",
        "real",
        "client",
        "auth",
        "authorization",
        "api-key",
        "exit-node",
        "service-id",
        "destination",
        "http-method",
        "request-id",
        "trace",
        "ssl",
        "user",
    ]
    .iter()
    .any(|key| suffix == *key || suffix.strip_prefix(key).is_some_and(|s| s.starts_with('-')))
}

/// WebSocket subprotocol a device offers to run the key proof on a control
/// socket.
pub const CONTROL_KEY_PROOF_SUBPROTOCOL: &str = "agent-tunnel.control.v1+keyproof";
/// WebSocket subprotocol a device offers to run the key proof on a data
/// socket.
pub const DATA_KEY_PROOF_SUBPROTOCOL: &str = "agent-tunnel.data.v1+keyproof";

/// Bytes of entropy in a challenge nonce.
pub const DEVICE_PROOF_NONCE_BYTES: usize = 32;
/// Largest encoded challenge or proof message.
pub const MAX_DEVICE_PROOF_MESSAGE_BYTES: usize = 28 * 1024;
/// Largest certificate chain a proof may carry: leaf plus three intermediates.
pub const MAX_DEVICE_PROOF_CHAIN: usize = 4;
/// Largest total DER size of a proof's certificate chain.
pub const MAX_DEVICE_PROOF_CHAIN_BYTES: usize = 16 * 1024;
/// Largest signature a proof may carry (an ML-DSA-65 signature is 3,309 bytes).
pub const MAX_DEVICE_PROOF_SIGNATURE_BYTES: usize = 3_309;
/// Largest relay hostname (the DNS limit).
pub const MAX_DEVICE_PROOF_HOSTNAME_BYTES: usize = 253;
/// How long each side waits for the other's half of the exchange.
pub const DEVICE_PROOF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// WebSocket close code for a refused key proof.
pub const DEVICE_PROOF_REJECTED_CLOSE_CODE: u16 = 1008;
/// WebSocket close reason for a `DEVICE_PROOF` the relay received, decoded
/// and refused on its merits.  **Terminal**: no retry with the same
/// credentials and relay URL can succeed.  It is the only terminal close of
/// the exchange; a device treats every other close during the key proof as a
/// retryable transport failure.
pub const DEVICE_PROOF_REJECTED_CLOSE_REASON: &str = "DEVICE_PROOF_REJECTED";

/// WebSocket close code for a key proof exchange that did not complete.
pub const DEVICE_PROOF_INCOMPLETE_CLOSE_CODE: u16 = 1008;
/// WebSocket close reason when the relay judged no proof: none arrived
/// inside [`DEVICE_PROOF_TIMEOUT`], the socket failed or was closed, or the
/// frame that arrived was not a `DEVICE_PROOF` message.  **Not terminal**:
/// it says nothing about the device's credentials (a link stall longer than
/// the deadline produces it), so the device retries with backoff.
pub const DEVICE_PROOF_INCOMPLETE_CLOSE_REASON: &str = "DEVICE_PROOF_INCOMPLETE";

/// WebSocket close code for a key proof whose certificate is outside its
/// validity window.
pub const DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE: u16 = 1008;
/// WebSocket close reason when the proof's certificate chain is expired or
/// not yet valid **on the relay's clock**, and for no other chain failure.
/// It is the key-proof profile's form of the TLS `certificate_expired` alert
/// the mTLS listener sends for the same condition, and says no more than
/// that alert does.  **Not terminal** by itself: the device applies the rule
/// it applies to the alert, retrying unless the certificate is expired on
/// its own clock too.
pub const DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON: &str =
    "DEVICE_CERTIFICATE_NOT_CURRENT";

/// WebSocket close code (`Try Again Later`) for a proven device the relay
/// has no socket capacity for.
pub const DEVICE_PROOF_SOCKET_LIMIT_CLOSE_CODE: u16 = 1013;
/// WebSocket close reason when the proof verified but every device socket
/// permit is in use.  It is sent in place of `DEVICE_PROOF_ACCEPTED` and is
/// the post-upgrade form of the `429 SOCKET_LIMIT` an mTLS socket is
/// refused with before its upgrade.  **Not terminal**: capacity returns.
pub const DEVICE_PROOF_SOCKET_LIMIT_CLOSE_REASON: &str = "SOCKET_LIMIT";

const TRANSCRIPT_DOMAIN: &[u8] = b"agent-tunnel device key proof v1\0";
const MAX_ID_BYTES: usize = 256;

/// Which device socket a proof is for.  It is part of the signed bytes, so a
/// proof made for one socket role cannot be presented on the other.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceProofRole {
    /// The control socket.
    Control,
    /// A data socket (initial, rotation candidate or recovery).
    Data,
}

impl DeviceProofRole {
    const fn transcript_byte(self) -> u8 {
        match self {
            Self::Control => 1,
            Self::Data => 2,
        }
    }
}

/// Relay to device: prove possession of your device key over this nonce.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProofChallenge {
    pub message_id: String,
    /// [`DEVICE_PROOF_NONCE_BYTES`] random bytes as lower-case hexadecimal.
    pub nonce: String,
}

impl DeviceProofChallenge {
    /// Build a challenge from raw nonce bytes.
    #[must_use]
    pub fn new(message_id: impl Into<String>, nonce: &[u8; DEVICE_PROOF_NONCE_BYTES]) -> Self {
        Self {
            message_id: message_id.into(),
            nonce: crate::encode_hex_32(nonce),
        }
    }

    /// The nonce bytes.
    pub fn nonce_bytes(&self) -> Result<[u8; DEVICE_PROOF_NONCE_BYTES], DeviceProofError> {
        decode_nonce(&self.nonce)
    }
}

/// Device to relay: the certificate chain and the signature over the
/// transcript for the challenge named by `reply_to`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProof {
    pub message_id: String,
    /// The challenge's `message_id`.
    pub reply_to: String,
    /// The device identifier the device claims; it must be the certificate's.
    pub connector_id: String,
    /// The relay hostname the device dialled, lower-case, without a port.
    pub relay_hostname: String,
    pub role: DeviceProofRole,
    pub protocol_major: u16,
    /// DER certificates, leaf first, each standard base64.
    pub certificate_chain: Vec<String>,
    /// TLS `SignatureScheme` code point of `signature`.
    pub signature_scheme: u16,
    /// Standard base64 of the signature over the transcript bytes.
    pub signature: String,
}

impl fmt::Debug for DeviceProof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Certificates are public, but a diagnostic line has no use for
        // kilobytes of base64; the signature is omitted with them.
        formatter
            .debug_struct("DeviceProof")
            .field("message_id", &self.message_id)
            .field("reply_to", &self.reply_to)
            .field("connector_id", &self.connector_id)
            .field("relay_hostname", &self.relay_hostname)
            .field("role", &self.role)
            .field("protocol_major", &self.protocol_major)
            .field("certificates", &self.certificate_chain.len())
            .field("signature_scheme", &self.signature_scheme)
            .finish_non_exhaustive()
    }
}

impl DeviceProof {
    /// Encode DER certificates and a raw signature into a proof.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        message_id: impl Into<String>,
        reply_to: impl Into<String>,
        connector_id: impl Into<String>,
        relay_hostname: impl Into<String>,
        role: DeviceProofRole,
        protocol_major: u16,
        chain_der: &[impl AsRef<[u8]>],
        signature_scheme: u16,
        signature: &[u8],
    ) -> Self {
        Self {
            message_id: message_id.into(),
            reply_to: reply_to.into(),
            connector_id: connector_id.into(),
            relay_hostname: relay_hostname.into(),
            role,
            protocol_major,
            certificate_chain: chain_der
                .iter()
                .map(|certificate| STANDARD.encode(certificate.as_ref()))
                .collect(),
            signature_scheme,
            signature: STANDARD.encode(signature),
        }
    }

    /// Decode the certificate chain to DER, leaf first, within the bounds.
    pub fn chain_der(&self) -> Result<Vec<Vec<u8>>, DeviceProofError> {
        if self.certificate_chain.is_empty()
            || self.certificate_chain.len() > MAX_DEVICE_PROOF_CHAIN
        {
            return Err(DeviceProofError::Chain);
        }
        let mut total = 0_usize;
        let mut chain = Vec::with_capacity(self.certificate_chain.len());
        for certificate in &self.certificate_chain {
            // Bound the encoded form before decoding it.
            if certificate.len() > MAX_DEVICE_PROOF_CHAIN_BYTES.div_ceil(3) * 4 {
                return Err(DeviceProofError::Chain);
            }
            let der = STANDARD
                .decode(certificate)
                .map_err(|_| DeviceProofError::Chain)?;
            total = total.saturating_add(der.len());
            if der.is_empty() || total > MAX_DEVICE_PROOF_CHAIN_BYTES {
                return Err(DeviceProofError::Chain);
            }
            chain.push(der);
        }
        Ok(chain)
    }

    /// Decode the signature bytes within the bound.
    pub fn signature_bytes(&self) -> Result<Vec<u8>, DeviceProofError> {
        if self.signature.len() > MAX_DEVICE_PROOF_SIGNATURE_BYTES.div_ceil(3) * 4 {
            return Err(DeviceProofError::Signature);
        }
        let signature = STANDARD
            .decode(&self.signature)
            .map_err(|_| DeviceProofError::Signature)?;
        if signature.is_empty() || signature.len() > MAX_DEVICE_PROOF_SIGNATURE_BYTES {
            return Err(DeviceProofError::Signature);
        }
        Ok(signature)
    }
}

/// The relay's answer to a proof it accepted.
///
/// It says only that the key proof verified: the certificate chains to the
/// device authority and its key signed this socket's transcript.  The catalog
/// checks that follow (an active device and credential, the attachment
/// ticket, ownership) are the ordinary phase's, and can still refuse.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProofAccepted {
    pub message_id: String,
    /// The `message_id` of the proof this answers.
    pub reply_to: String,
}

/// The three messages of the exchange.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeviceProofMessage {
    DeviceProofChallenge(DeviceProofChallenge),
    DeviceProof(DeviceProof),
    DeviceProofAccepted(DeviceProofAccepted),
}

impl DeviceProofMessage {
    /// Validate identifiers and bounds.
    pub fn validate(&self) -> Result<(), DeviceProofError> {
        match self {
            Self::DeviceProofChallenge(message) => {
                validate_id("message_id", &message.message_id)?;
                message.nonce_bytes().map(|_| ())
            }
            Self::DeviceProof(message) => {
                validate_id("message_id", &message.message_id)?;
                validate_id("reply_to", &message.reply_to)?;
                validate_id("connector_id", &message.connector_id)?;
                if normalize_relay_hostname(&message.relay_hostname).as_deref()
                    != Some(message.relay_hostname.as_str())
                {
                    return Err(DeviceProofError::Hostname);
                }
                message.chain_der()?;
                message.signature_bytes().map(|_| ())
            }
            Self::DeviceProofAccepted(message) => {
                validate_id("message_id", &message.message_id)?;
                validate_id("reply_to", &message.reply_to)
            }
        }
    }
}

/// Encode one validated exchange message within its byte bound.
pub fn encode_device_proof_message(
    message: &DeviceProofMessage,
) -> Result<Vec<u8>, DeviceProofError> {
    message.validate()?;
    let encoded = serde_json::to_vec(message).map_err(|_| DeviceProofError::Json)?;
    if encoded.len() > MAX_DEVICE_PROOF_MESSAGE_BYTES {
        return Err(DeviceProofError::TooLarge);
    }
    Ok(encoded)
}

/// Decode one exchange message, rejecting unknown fields and excess size.
pub fn decode_device_proof_message(encoded: &[u8]) -> Result<DeviceProofMessage, DeviceProofError> {
    if encoded.len() > MAX_DEVICE_PROOF_MESSAGE_BYTES {
        return Err(DeviceProofError::TooLarge);
    }
    let message = serde_json::from_slice::<DeviceProofMessage>(encoded)
        .map_err(|_| DeviceProofError::Json)?;
    message.validate()?;
    Ok(message)
}

/// The fields a device signs and a relay verifies.
///
/// Every field is fixed by the relay's own view when it verifies: the nonce
/// it issued on this socket, the device identifier in the certificate, a
/// hostname from its own configuration, the role of the route that was
/// upgraded, its protocol major, and, on a data socket, the attachment ticket
/// the upgrade carried.  A proof therefore cannot be replayed on another
/// socket (the nonce), at another relay deployment (the hostname), on the
/// other socket role, or with another ticket.
#[derive(Clone, Copy, Debug)]
pub struct DeviceProofTranscript<'a> {
    pub nonce: &'a [u8; DEVICE_PROOF_NONCE_BYTES],
    pub connector_id: &'a str,
    /// Normalized by [`normalize_relay_hostname`].
    pub relay_hostname: &'a str,
    pub role: DeviceProofRole,
    pub protocol_major: u16,
    /// The data socket's attachment ticket; `None` on a control socket.
    pub attachment_ticket: Option<&'a str>,
}

impl DeviceProofTranscript<'_> {
    /// The exact bytes to sign: a domain tag, then each field length-prefixed
    /// (unsigned 32-bit big-endian), so no two field assignments share an
    /// encoding.  The ticket enters as its SHA-256 digest.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            TRANSCRIPT_DOMAIN.len()
                + DEVICE_PROOF_NONCE_BYTES
                + self.connector_id.len()
                + self.relay_hostname.len()
                + 64,
        );
        bytes.extend_from_slice(TRANSCRIPT_DOMAIN);
        push_field(&mut bytes, self.nonce);
        push_field(&mut bytes, self.connector_id.as_bytes());
        push_field(&mut bytes, self.relay_hostname.as_bytes());
        push_field(&mut bytes, &[self.role.transcript_byte()]);
        push_field(&mut bytes, &self.protocol_major.to_be_bytes());
        match self.attachment_ticket {
            Some(ticket) => push_field(&mut bytes, &Sha256::digest(ticket.as_bytes())),
            None => push_field(&mut bytes, &[]),
        }
        bytes
    }
}

fn push_field(bytes: &mut Vec<u8>, field: &[u8]) {
    // Every field is bounded far below `u32::MAX` by this module's limits.
    let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(field);
}

/// Normalize a relay hostname for the transcript: ASCII lower-case, one
/// trailing dot removed.  `None` when it is empty, too long, carries a port
/// or is not a plain DNS name or IP literal.
#[must_use]
pub fn normalize_relay_hostname(hostname: &str) -> Option<String> {
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    if hostname.is_empty() || hostname.len() > MAX_DEVICE_PROOF_HOSTNAME_BYTES {
        return None;
    }
    // Letters, digits, hyphen and dot for DNS names and IPv4; colon and
    // brackets only as a whole bracketed IPv6 literal.
    let bracketed = hostname.starts_with('[') && hostname.ends_with(']');
    let body = if bracketed {
        &hostname[1..hostname.len() - 1]
    } else {
        hostname
    };
    let allowed = |byte: u8| {
        byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' || (bracketed && byte == b':')
    };
    if body.is_empty() || !body.bytes().all(allowed) {
        return None;
    }
    Some(hostname.to_ascii_lowercase())
}

fn decode_nonce(value: &str) -> Result<[u8; DEVICE_PROOF_NONCE_BYTES], DeviceProofError> {
    let bytes = value.as_bytes();
    if bytes.len() != DEVICE_PROOF_NONCE_BYTES * 2 {
        return Err(DeviceProofError::Nonce);
    }
    let mut nonce = [0_u8; DEVICE_PROOF_NONCE_BYTES];
    for (slot, pair) in nonce.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let high = hex_value(pair[0]).ok_or(DeviceProofError::Nonce)?;
        let low = hex_value(pair[1]).ok_or(DeviceProofError::Nonce)?;
        *slot = (high << 4) | low;
    }
    Ok(nonce)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn validate_id(field: &'static str, value: &str) -> Result<(), DeviceProofError> {
    if value.is_empty() || value.len() > MAX_ID_BYTES || value.chars().any(char::is_control) {
        return Err(DeviceProofError::Identifier(field));
    }
    Ok(())
}

/// Why an exchange message was refused by the codec.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceProofError {
    /// Not valid JSON for either message, or it carried an unknown field.
    Json,
    /// Larger than [`MAX_DEVICE_PROOF_MESSAGE_BYTES`].
    TooLarge,
    /// An identifier was empty, too long or carried a control character.
    Identifier(&'static str),
    /// The nonce is not exactly the expected lower-case hexadecimal.
    Nonce,
    /// The hostname is not in normalized form.
    Hostname,
    /// The certificate chain is empty, too long, too large or not base64.
    Chain,
    /// The signature is empty, too large or not base64.
    Signature,
}

impl fmt::Display for DeviceProofError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json => formatter.write_str("device proof message is not valid"),
            Self::TooLarge => formatter.write_str("device proof message is too large"),
            Self::Identifier(field) => write!(formatter, "device proof {field} is invalid"),
            Self::Nonce => formatter.write_str("device proof nonce is invalid"),
            Self::Hostname => formatter.write_str("device proof relay hostname is invalid"),
            Self::Chain => formatter.write_str("device proof certificate chain is invalid"),
            Self::Signature => formatter.write_str("device proof signature is invalid"),
        }
    }
}

impl std::error::Error for DeviceProofError {}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; DEVICE_PROOF_NONCE_BYTES] = [0x5a; DEVICE_PROOF_NONCE_BYTES];

    fn transcript<'a>() -> DeviceProofTranscript<'a> {
        DeviceProofTranscript {
            nonce: &NONCE,
            connector_id: "device-1",
            relay_hostname: "relay.example.test",
            role: DeviceProofRole::Control,
            protocol_major: 1,
            attachment_ticket: None,
        }
    }

    fn proof() -> DeviceProof {
        DeviceProof::new(
            "proof-1",
            "challenge-1",
            "device-1",
            "relay.example.test",
            DeviceProofRole::Data,
            1,
            &[vec![0x30_u8; 600], vec![0x31_u8; 500]],
            0x0403,
            &[7_u8; 64],
        )
    }

    #[test]
    fn transcript_layout_is_fixed() {
        let bytes = transcript().to_bytes();
        let mut expected = b"agent-tunnel device key proof v1\0".to_vec();
        expected.extend_from_slice(&32_u32.to_be_bytes());
        expected.extend_from_slice(&NONCE);
        expected.extend_from_slice(&8_u32.to_be_bytes());
        expected.extend_from_slice(b"device-1");
        expected.extend_from_slice(&18_u32.to_be_bytes());
        expected.extend_from_slice(b"relay.example.test");
        expected.extend_from_slice(&1_u32.to_be_bytes());
        expected.push(1);
        expected.extend_from_slice(&2_u32.to_be_bytes());
        expected.extend_from_slice(&[0, 1]);
        expected.extend_from_slice(&0_u32.to_be_bytes());
        assert_eq!(bytes, expected);
    }

    /// Changing any one signed field changes the bytes, so a signature made
    /// for one context does not verify for another.
    #[test]
    fn every_signed_field_changes_the_transcript() {
        let base = transcript().to_bytes();
        let other_nonce = [0x5b; DEVICE_PROOF_NONCE_BYTES];
        let variants = [
            DeviceProofTranscript {
                nonce: &other_nonce,
                ..transcript()
            },
            DeviceProofTranscript {
                connector_id: "device-2",
                ..transcript()
            },
            DeviceProofTranscript {
                relay_hostname: "relay.other.test",
                ..transcript()
            },
            DeviceProofTranscript {
                role: DeviceProofRole::Data,
                ..transcript()
            },
            DeviceProofTranscript {
                protocol_major: 2,
                ..transcript()
            },
            DeviceProofTranscript {
                attachment_ticket: Some("ticket-a"),
                ..transcript()
            },
        ];
        for variant in variants {
            assert_ne!(variant.to_bytes(), base, "{variant:?}");
        }
        let ticket_a = DeviceProofTranscript {
            attachment_ticket: Some("ticket-a"),
            ..transcript()
        };
        let ticket_b = DeviceProofTranscript {
            attachment_ticket: Some("ticket-b"),
            ..transcript()
        };
        assert_ne!(ticket_a.to_bytes(), ticket_b.to_bytes());
    }

    /// Length prefixes keep adjacent fields from sharing an encoding.
    #[test]
    fn field_boundaries_are_unambiguous() {
        let left = DeviceProofTranscript {
            connector_id: "ab",
            relay_hostname: "c.test",
            ..transcript()
        };
        let right = DeviceProofTranscript {
            connector_id: "a",
            relay_hostname: "bc.test",
            ..transcript()
        };
        assert_ne!(left.to_bytes(), right.to_bytes());
    }

    #[test]
    fn messages_round_trip_with_their_wire_names() {
        let challenge = DeviceProofMessage::DeviceProofChallenge(DeviceProofChallenge::new(
            "challenge-1",
            &NONCE,
        ));
        let encoded = encode_device_proof_message(&challenge).expect("encode challenge");
        let text = std::str::from_utf8(&encoded).expect("utf-8");
        assert!(
            text.contains(r#""type":"DEVICE_PROOF_CHALLENGE""#),
            "{text}"
        );
        assert_eq!(decode_device_proof_message(&encoded), Ok(challenge.clone()));
        let DeviceProofMessage::DeviceProofChallenge(decoded) = challenge else {
            unreachable!()
        };
        assert_eq!(decoded.nonce_bytes(), Ok(NONCE));

        let message = DeviceProofMessage::DeviceProof(proof());
        let encoded = encode_device_proof_message(&message).expect("encode proof");
        let text = std::str::from_utf8(&encoded).expect("utf-8");
        assert!(text.contains(r#""type":"DEVICE_PROOF""#), "{text}");
        assert!(text.contains(r#""role":"data""#), "{text}");
        assert_eq!(decode_device_proof_message(&encoded), Ok(message));
        assert_eq!(
            proof().chain_der().expect("chain"),
            vec![vec![0x30_u8; 600], vec![0x31_u8; 500]]
        );
        assert_eq!(
            proof().signature_bytes().expect("signature"),
            vec![7_u8; 64]
        );

        let accepted = DeviceProofMessage::DeviceProofAccepted(DeviceProofAccepted {
            message_id: "accepted-1".to_owned(),
            reply_to: "proof-1".to_owned(),
        });
        let encoded = encode_device_proof_message(&accepted).expect("encode acceptance");
        assert_eq!(
            std::str::from_utf8(&encoded).expect("utf-8"),
            r#"{"type":"DEVICE_PROOF_ACCEPTED","message_id":"accepted-1","reply_to":"proof-1"}"#
        );
        assert_eq!(decode_device_proof_message(&encoded), Ok(accepted));
        assert!(
            decode_device_proof_message(
                br#"{"type":"DEVICE_PROOF_ACCEPTED","message_id":"a","reply_to":"p","device":"x"}"#
            )
            .is_err(),
            "unknown fields are refused"
        );
        assert!(
            decode_device_proof_message(
                br#"{"type":"DEVICE_PROOF_ACCEPTED","message_id":"","reply_to":"p"}"#
            )
            .is_err(),
            "identifiers are bounded"
        );
    }

    #[test]
    fn ml_dsa_65_proof_fits_with_a_full_chain_but_larger_signatures_fail() {
        let mut proof = DeviceProof::new(
            "p",
            "c",
            "device-1",
            "relay.example.test",
            DeviceProofRole::Control,
            1,
            &vec![vec![0x30; MAX_DEVICE_PROOF_CHAIN_BYTES / 2]; 2],
            0x0905,
            &[7; 3_309],
        );
        let message = DeviceProofMessage::DeviceProof(proof.clone());
        let encoded = encode_device_proof_message(&message).expect("encode ML-DSA-65 proof");
        assert_eq!(decode_device_proof_message(&encoded), Ok(message));
        proof.signature = STANDARD.encode([7; 3_310]);
        assert_eq!(proof.signature_bytes(), Err(DeviceProofError::Signature));
        assert_eq!(
            encode_device_proof_message(&DeviceProofMessage::DeviceProof(proof)),
            Err(DeviceProofError::Signature)
        );
    }

    #[test]
    fn malformed_and_oversized_messages_are_refused() {
        let unknown =
            br#"{"type":"DEVICE_PROOF_CHALLENGE","message_id":"c","nonce":"00","extra":1}"#;
        assert_eq!(
            decode_device_proof_message(unknown),
            Err(DeviceProofError::Json)
        );

        let short_nonce = br#"{"type":"DEVICE_PROOF_CHALLENGE","message_id":"c","nonce":"00"}"#;
        assert_eq!(
            decode_device_proof_message(short_nonce),
            Err(DeviceProofError::Nonce)
        );

        let upper = format!(
            r#"{{"type":"DEVICE_PROOF_CHALLENGE","message_id":"c","nonce":"{}"}}"#,
            "AB".repeat(DEVICE_PROOF_NONCE_BYTES)
        );
        assert_eq!(
            decode_device_proof_message(upper.as_bytes()),
            Err(DeviceProofError::Nonce)
        );

        let oversized = vec![b' '; MAX_DEVICE_PROOF_MESSAGE_BYTES + 1];
        assert_eq!(
            decode_device_proof_message(&oversized),
            Err(DeviceProofError::TooLarge)
        );

        let mut empty_chain = proof();
        empty_chain.certificate_chain.clear();
        assert_eq!(empty_chain.chain_der(), Err(DeviceProofError::Chain));

        let mut long_chain = proof();
        long_chain.certificate_chain = vec![STANDARD.encode([1_u8]); MAX_DEVICE_PROOF_CHAIN + 1];
        assert_eq!(long_chain.chain_der(), Err(DeviceProofError::Chain));

        let large_chain = DeviceProof::new(
            "p",
            "c",
            "device-1",
            "relay.example.test",
            DeviceProofRole::Control,
            1,
            &vec![vec![0_u8; MAX_DEVICE_PROOF_CHAIN_BYTES / 2 + 1]; 2],
            0x0403,
            &[7_u8; 64],
        );
        assert_eq!(large_chain.chain_der(), Err(DeviceProofError::Chain));

        let mut bad_signature = proof();
        bad_signature.signature = "not base64!".to_owned();
        assert_eq!(
            bad_signature.signature_bytes(),
            Err(DeviceProofError::Signature)
        );

        let mut bad_host = proof();
        bad_host.relay_hostname = "Relay.Example.Test".to_owned();
        assert_eq!(
            DeviceProofMessage::DeviceProof(bad_host).validate(),
            Err(DeviceProofError::Hostname)
        );
    }

    #[test]
    fn hostnames_normalize_to_one_form() {
        assert_eq!(
            normalize_relay_hostname("Relay.Example.Test."),
            Some("relay.example.test".to_owned())
        );
        assert_eq!(
            normalize_relay_hostname("127.0.0.1"),
            Some("127.0.0.1".to_owned())
        );
        assert_eq!(normalize_relay_hostname("[::1]"), Some("[::1]".to_owned()));
        for refused in [
            "",
            "relay.test:443",
            "relay test",
            "::1",
            "relay/test",
            "[]",
        ] {
            assert_eq!(normalize_relay_hostname(refused), None, "{refused}");
        }
        assert_eq!(normalize_relay_hostname(&"a".repeat(254)), None);
    }

    #[test]
    fn debug_output_omits_certificates_and_signature() {
        let rendered = format!("{:?}", proof());
        assert!(!rendered.contains(&proof().signature), "{rendered}");
        assert!(
            !rendered.contains(&proof().certificate_chain[0]),
            "{rendered}"
        );
    }
}
