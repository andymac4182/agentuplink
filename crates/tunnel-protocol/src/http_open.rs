//! Negotiated single-use HTTP opening challenges.
//!
//! Only the authenticated owner and exit see these values. An offer permits
//! a bounded, *untrusted* first flight. It neither grants authority nor
//! replaces the fresh catalog read or the local dispatch checks.

use crate::{Open, encode_hex_32};
use sha2::{Digest, Sha256};

/// An owner can only use reservations after both peers select this feature.
pub const FEATURE: &str = "http-open-v1";
/// Opt-in owner-local HTTP profile with a 256-stream admission ceiling.  This
/// is separate from `FEATURE`: old exits may understand reservations while
/// retaining the standard 64-stream profile, and must never be enlarged by a
/// relay-only setting.
pub const PROFILE_256_FEATURE: &str = "http-open-256-v1";
/// The exit can report HTTP journal slots freed after carrier barriers.
pub const RECLAIM_FEATURE: &str = "http-open-reclaim-v1";
/// The owner can duplicate the final HTTP response ACK on its authenticated
/// `STREAM_FORGET`. This is a sub-capability of the exact small-256 plus
/// reclaim profile; it must never be selected on an ordinary HTTP session.
pub const TERMINAL_ACK_FEATURE: &str = "http-terminal-ack-v1";
/// The owner can start a larger declared POST in the opening flight. Its
/// body streams to the service after the same confirmation and dispatch
/// checks. This is a sub-capability of the exact small-256 profile.
pub const UPLOAD_FEATURE: &str = "http-open-upload-v1";
/// The exit can keep one offer fresh for a while after a call, so that the
/// next one does not have to ask for a challenge first.
pub const RENEW_FEATURE: &str = "http-open-renew-v1";
/// OPEN metadata by which the owner asks for that. The owner asks only the
/// exits that it has room to follow.
pub const RENEW_KEY: &str = "http_open_renew";
pub const RENEW: &str = "v1";
/// How long after such an OPEN the exit goes on, and how often it offers.
pub const RENEW_FOR: std::time::Duration = std::time::Duration::from_secs(30);
pub const RENEW_EVERY: std::time::Duration = std::time::Duration::from_secs(1);
/// Maximum stream IDs carried by one post-barrier reclamation advisory.
pub const MAX_RECLAIM_IDS: usize = 32;
/// Maximum number of post-barrier IDs an owner may keep unconfirmed for
/// resource accounting. The advisory does not remove journal entries or
/// alter replay, terminal proof, or stream-retirement state.
pub const MAX_RECLAIM_PENDING: usize = 512;

/// Return true only for an unambiguous, exactly-once capability advertisement.
/// A repeated opt-in is treated as malformed rather than silently selecting a
/// profile whose two endpoints could have counted differently.
#[must_use]
pub fn advertised_once(features: &[String], name: &str) -> bool {
    features
        .iter()
        .filter(|feature| feature.as_str() == name)
        .count()
        == 1
}
/// Explicit hint on owner-local, fully received GET and HEAD requests. The
/// exit verifies the actual HTTP head and end of input before dispatch.
/// The legacy body_length field measures the inline OPEN body, which is
/// empty even when a later DATA record carries a POST.
pub const BODYLESS_READ_KEY: &str = "http_read";
pub const BODYLESS_READ: &str = "bodyless-v1";
/// On the separately negotiated 256-stream profile the owner may specify
/// one fixed-size POST. The wire head and all bytes are checked again by
/// the exit before a handler can observe them.
pub const POST_BYTES_KEY: &str = "http_post_bytes";
pub const MAX_POST_BODY: usize = 64 * 1024;
/// Head, body, END and record headers. Also the 256-slot credit floor.
pub const POST_EARLY_BYTES: usize = 84 * 1024;
/// Several HTTP/2 reads can supply one body. Allow ten data fragments and
/// leave room for FIN and RESET without enlarging the read-only profile.
pub const POST_EARLY_FRAMES: usize = 12;
/// Canonical length of a declared POST above [`MAX_POST_BODY`].
pub const UPLOAD_BYTES_KEY: &str = "http_upload_bytes";
/// Early frames for an upload, including FIN and RESET. This matches the
/// replay table, so the opening flight never exceeds ordinary retention.
pub const UPLOAD_EARLY_FRAMES: usize = crate::sequence::MAX_REPLAY_FRAMES;
/// OPEN metadata naming an earlier OPENED on this same session and generation.
pub const RESERVATION: &str = "http_open_reservation";
/// An offer covers strictly later, never-reused stream IDs in this range.
pub const SLOTS: u64 = 512;
/// Upper bound from issuing OPENED until the exit confirms the new stream.
/// This includes queues and both carrier flights, even when a grant is fresh.
pub const MAX_LIFETIME: std::time::Duration = std::time::Duration::from_secs(2);
/// Maximum bytes an owner may send before receiving the matching OPENED.
pub const EARLY_BYTES: usize = 16 * 1024;
/// Includes terminal records, not just the request head.
pub const EARLY_FRAMES: usize = 8;

/// Explicit request shape for the authorized first flight. An unrecognized,
/// ambiguous or out-of-profile marker cannot consume an offer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialRequest {
    BodylessRead,
    FixedPost(usize),
    /// Only the head and the already granted credit can precede OPENED.
    Upload {
        bytes: u64,
        early: usize,
    },
}

/// The opening shapes that both peers selected for this session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Profile {
    #[default]
    Standard,
    Small256,
    Small256Uploads,
}

impl Profile {
    #[must_use]
    pub const fn small_256(self) -> bool {
        matches!(self, Self::Small256 | Self::Small256Uploads)
    }
}

impl From<bool> for Profile {
    fn from(small_256: bool) -> Self {
        if small_256 {
            Self::Small256
        } else {
            Self::Standard
        }
    }
}

impl InitialRequest {
    #[must_use]
    pub fn from_open(open: &Open, profile: impl Into<Profile>) -> Option<Self> {
        let profile = profile.into();
        if open.metadata.get("body_length")?.as_str() != "0" {
            return None;
        }
        if let Some(text) = open.metadata.get(UPLOAD_BYTES_KEY) {
            let bytes = text.parse::<u64>().ok()?;
            let early = usize::try_from(open.initial_receive_window)
                .ok()?
                .min(crate::HttpWindow::FRAMED_MIB1_BYTES);
            return (profile == Profile::Small256Uploads
                && !open.metadata.contains_key(BODYLESS_READ_KEY)
                && !open.metadata.contains_key(POST_BYTES_KEY)
                && early >= POST_EARLY_BYTES
                && bytes > MAX_POST_BODY as u64
                && bytes.to_string() == *text)
                .then_some(Self::Upload { bytes, early });
        }
        match (
            open.metadata.get(BODYLESS_READ_KEY),
            open.metadata.get(POST_BYTES_KEY),
        ) {
            (Some(read), None) if read == BODYLESS_READ => Some(Self::BodylessRead),
            (None, Some(text))
                if profile.small_256()
                    && open.initial_receive_window >= POST_EARLY_BYTES as u64 =>
            {
                let bytes = text.parse::<usize>().ok()?;
                ((1..=MAX_POST_BODY).contains(&bytes) && bytes.to_string() == *text)
                    .then_some(Self::FixedPost(bytes))
            }
            _ => None,
        }
    }

    #[must_use]
    pub const fn limits(self) -> (usize, usize) {
        match self {
            Self::BodylessRead => (EARLY_BYTES, EARLY_FRAMES),
            Self::FixedPost(_) => (POST_EARLY_BYTES, POST_EARLY_FRAMES),
            Self::Upload { early, .. } => (early, UPLOAD_EARLY_FRAMES),
        }
    }
}

/// Produce the nonce that both peers expect in AUTHORIZATION_CONFIRMED.
/// The unpredictable anchor is in OPEN metadata. The monotonically allocated
/// stream ID makes each reservation single-use, including across overlapping
/// offers. The owner digest covers the whole fenced owner token. The pool
/// scope binds the tenant, principal, device, service and grant revision.
/// No HTTP payload or caller credential is part of this transcript.
#[must_use]
pub fn nonce(open: &Open, owner_id: &str, generation: u64) -> String {
    fn field(digest: &mut Sha256, value: &str) {
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value.as_bytes());
    }
    let mut digest = Sha256::new();
    digest.update(b"agent-uplink/http-open/v1\0");
    field(&mut digest, owner_id);
    digest.update(generation.to_be_bytes());
    field(&mut digest, &open.message_id);
    field(&mut digest, &open.session_id);
    digest.update(open.epoch.to_be_bytes());
    digest.update(open.stream_id.to_be_bytes());
    field(&mut digest, &open.operation_id);
    field(&mut digest, &open.service_id);
    field(&mut digest, &open.operation);
    digest.update(open.initial_send_window.to_be_bytes());
    digest.update(open.initial_receive_window.to_be_bytes());
    // BTreeMap's sorted key order is part of the transcript.
    for (name, value) in &open.metadata {
        field(&mut digest, name);
        field(&mut digest, value);
    }
    encode_hex_32(digest.finalize().as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ControlMessage, Opened, decode_control, encode_control};

    #[test]
    fn profile_capabilities_must_be_advertised_exactly_once() {
        let features = vec![FEATURE.to_owned(), PROFILE_256_FEATURE.to_owned()];
        assert!(advertised_once(&features, FEATURE));
        assert!(advertised_once(&features, PROFILE_256_FEATURE));
        assert!(!advertised_once(&features, "missing"));

        let duplicate = vec![
            PROFILE_256_FEATURE.to_owned(),
            PROFILE_256_FEATURE.to_owned(),
        ];
        assert!(!advertised_once(&duplicate, PROFILE_256_FEATURE));
    }

    #[test]
    fn legacy_opened_stays_unchanged_and_a_reservation_needs_a_generation() {
        let mut reply = Opened::new("offer", "request", "session", 2, 3, "op", 512, 512);
        let legacy = encode_control(&ControlMessage::Opened(reply.clone())).unwrap();
        assert!(!std::str::from_utf8(&legacy).unwrap().contains("http_open"));
        assert_eq!(
            decode_control(&legacy).unwrap(),
            ControlMessage::Opened(reply.clone())
        );
        reply.http_open_generation = Some(u64::MAX);
        let message = ControlMessage::Opened(reply.clone());
        let encoded = encode_control(&message).unwrap();
        assert_eq!(decode_control(&encoded).unwrap(), message);
        reply.http_open_generation = Some(0);
        assert!(encode_control(&ControlMessage::Opened(reply)).is_err());
    }

    #[test]
    fn only_the_matched_profile_allows_a_canonical_bounded_post() {
        let mut open = Open::new(
            "id",
            "s",
            1,
            2,
            "op",
            "svc",
            "http_forward",
            POST_EARLY_BYTES as u64,
            POST_EARLY_BYTES as u64,
        );
        open.metadata.insert("body_length".into(), "0".into());
        for text in [
            "",
            "0",
            "01",
            "-1",
            "+1",
            "1 ",
            "65537",
            "18446744073709551616",
        ] {
            open.metadata.insert(POST_BYTES_KEY.into(), text.into());
            assert_eq!(InitialRequest::from_open(&open, true), None);
        }
        for n in [1, MAX_POST_BODY] {
            open.metadata.insert(POST_BYTES_KEY.into(), n.to_string());
            assert_eq!(InitialRequest::from_open(&open, false), None);
            assert_eq!(
                InitialRequest::from_open(&open, true),
                Some(InitialRequest::FixedPost(n))
            );
        }
        open.metadata
            .insert(BODYLESS_READ_KEY.into(), BODYLESS_READ.into());
        assert_eq!(InitialRequest::from_open(&open, true), None);
        open.metadata.remove(BODYLESS_READ_KEY);
        open.initial_receive_window -= 1;
        assert_eq!(InitialRequest::from_open(&open, true), None);
    }

    #[test]
    fn only_the_upload_profile_allows_one_canonical_larger_post() {
        let window = 512 * 1024;
        let mut open = Open::new("id", "s", 1, 2, "op", "svc", "http_forward", window, window);
        open.metadata.insert("body_length".into(), "0".into());
        for text in ["", "0", "65536", "065537", "+65537", "18446744073709551616"] {
            open.metadata.insert(UPLOAD_BYTES_KEY.into(), text.into());
            assert_eq!(
                InitialRequest::from_open(&open, Profile::Small256Uploads),
                None
            );
        }
        for bytes in [65_537, u64::MAX] {
            open.metadata
                .insert(UPLOAD_BYTES_KEY.into(), bytes.to_string());
            for profile in [Profile::Standard, Profile::Small256] {
                assert_eq!(InitialRequest::from_open(&open, profile), None);
            }
            let shape = InitialRequest::from_open(&open, Profile::Small256Uploads).unwrap();
            // Credit bounds the early flight, never the declared length.
            assert_eq!(shape.limits(), (window as usize, 128));
        }
        for (key, value) in [(BODYLESS_READ_KEY, BODYLESS_READ), (POST_BYTES_KEY, "1")] {
            open.metadata.insert(key.into(), value.into());
            assert_eq!(
                InitialRequest::from_open(&open, Profile::Small256Uploads),
                None
            );
            open.metadata.remove(key);
        }
        open.initial_receive_window = POST_EARLY_BYTES as u64 - 1;
        assert_eq!(
            InitialRequest::from_open(&open, Profile::Small256Uploads),
            None
        );
    }

    #[test]
    fn opening_nonce_binds_the_exact_open_and_fence() {
        let mut open = Open::new(
            "id",
            "session",
            7,
            42,
            "op",
            "service",
            "http_forward",
            4096,
            8192,
        );
        for (key, value) in [
            (RESERVATION, "fresh-offer"),
            ("http_pool_scope", "principal"),
            ("grant_revision", "1"),
            ("permission_digest", "grant"),
        ] {
            open.metadata.insert(key.into(), value.into());
        }
        let expected = nonce(&open, "owner", 1);
        assert_ne!(expected, nonce(&open, "another-owner", 1));
        assert_ne!(expected, nonce(&open, "owner", 2));
        let edits: &[fn(&mut Open)] = &[
            |o| o.message_id.push('x'),
            |o| o.session_id.push('x'),
            |o| o.epoch += 1,
            |o| o.stream_id += 1,
            |o| o.operation_id.push('x'),
            |o| o.service_id.push('x'),
            |o| o.operation.push('x'),
            |o| o.initial_send_window += 1,
            |o| o.initial_receive_window += 1,
        ];
        for edit in edits {
            let mut changed = open.clone();
            edit(&mut changed);
            assert_ne!(expected, nonce(&changed, "owner", 1));
        }
        for key in open.metadata.keys() {
            let mut changed = open.clone();
            changed.metadata.get_mut(key).unwrap().push('x');
            assert_ne!(expected, nonce(&changed, "owner", 1));
        }
    }
}
