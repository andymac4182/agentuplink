//! Relay adapters for the canonical typed tunnel-protocol wire contracts.

use std::{fmt, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use tunnel_catalog::OwnerToken;
use tunnel_protocol::{
    AuthorizationConfirmed, AuthorizationInvalidated, ControlError, ControlMessage, DataReady,
    Frame, FrameError, Open, OwnerFence, Rejected, Welcome, decode_control,
    decode_control_with_roster_limit, encode_control, encode_control_with_roster_limit,
};

/// Maximum consumer/device payload in the M1 echo profile.
pub const MAX_BODY_BYTES: usize = tunnel_protocol::MAX_PAYLOAD_LEN;
/// Maximum canary prefix included in an authenticated echo response.
///
/// M1 request bodies remain capped at `MAX_BODY_BYTES`, while the connector's
/// response also carries this bounded device canary.  The negotiated echo
/// window must cover both portions so an exactly maximum request cannot make
/// the connector close its control channel while emitting the second frame.
pub const MAX_ECHO_CANARY_BYTES: usize = 256;
pub const MAX_ECHO_WINDOW_BYTES: usize = MAX_BODY_BYTES + MAX_ECHO_CANARY_BYTES;
/// Initial per-direction credit for a long-lived M2 stream.
///
/// This is deliberately bounded and leaves room for the record prefix and
/// the maximum device canary while avoiding an 8 MiB per-stream allowance.
pub const M2_INITIAL_WINDOW_BYTES: usize = 128 * 1024;
/// Maximum control WebSocket message in the M1 profile.
pub const MAX_CONTROL_BYTES: usize = tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES;
/// Maximum attachment-ticket lifetime.  A ticket is supplemental to mTLS.
pub const TICKET_TTL: Duration =
    Duration::from_millis(tunnel_protocol::rotation::ATTACHMENT_TICKET_TTL_MS);
/// The negotiated M2 profile.  It is deliberately additive so an M1 client
/// can continue to receive the finite profile without rotation fields.
pub const ORDERED_ROTATION_FEATURE: &str = "ordered-rotation-v1";
pub const M1_PROFILE_FEATURE: &str = "m1-control-data";
/// Negotiated cluster owner fencing.  A session advertising this feature
/// remains closed to data admission until the exact OWNER_FENCED reply has
/// been observed by the owner.
pub use tunnel_protocol::OWNER_FENCING_FEATURE;
/// M3-16: the connector understands `PRINCIPAL_SESSIONS_END`.
pub const PRINCIPAL_SESSIONS_END_FEATURE: &str = "principal-sessions-end-v1";

/// Bytes of system randomness in one [`random_token`].
pub const RANDOM_TOKEN_BYTES: usize = 32;

/// The relay's TLS crypto provider's random source, which is the operating
/// system's generator.  Resolved once: building a provider allocates its
/// cipher-suite tables, and tokens are minted per message.
static SYSTEM_RANDOM: std::sync::LazyLock<&'static dyn rustls::crypto::SecureRandom> =
    std::sync::LazyLock::new(|| rustls::crypto::aws_lc_rs::default_provider().secure_random);

/// A fresh opaque token: [`RANDOM_TOKEN_BYTES`] bytes from the operating
/// system's generator, as 43 characters of unpadded URL-safe base64.
///
/// Attachment tickets are bearer secrets and are minted here, so every byte
/// is random (task row E1-24).  The token used to be two version-4 UUIDs,
/// which fix six bits in every sixteen bytes: 244 random bits in the same 43
/// characters.  The length, alphabet and wire form are unchanged.
///
/// # Panics
/// When the operating system's generator fails.  `Uuid::new_v4`, which this
/// replaces, panicked on the same failure; a relay that cannot draw
/// randomness cannot mint a ticket or an identifier that is safe to use.
#[must_use]
pub fn random_token() -> String {
    let mut bytes = [0_u8; RANDOM_TOKEN_BYTES];
    SYSTEM_RANDOM
        .fill(&mut bytes)
        .expect("the operating system's random generator failed");
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn parse_control(bytes: &[u8]) -> Result<ControlMessage, ControlError> {
    decode_control(bytes)
}

/// Decode a device control record under the session's authenticated rotation
/// roster profile. HELLO always uses the legacy bound; only an already
/// negotiated small-256 session may pass the 256-entry limit here.
pub fn parse_control_with_roster_limit(
    bytes: &[u8],
    maximum: usize,
) -> Result<ControlMessage, ControlError> {
    decode_control_with_roster_limit(bytes, maximum)
}

pub fn encode_control_message(message: &ControlMessage) -> Result<String, ControlError> {
    let bytes = encode_control(message)?;
    String::from_utf8(bytes).map_err(|_| {
        ControlError::Json(serde_json::Error::io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control message was not UTF-8",
        )))
    })
}

/// Encode a device control record under the session's negotiated roster
/// limit. Ordinary callers should keep using [`encode_control_message`],
/// which intentionally remains at the historical 128-entry profile.
pub fn encode_control_message_with_roster_limit(
    message: &ControlMessage,
    maximum: usize,
) -> Result<String, ControlError> {
    let bytes = encode_control_with_roster_limit(message, maximum)?;
    String::from_utf8(bytes).map_err(|_| {
        ControlError::Json(serde_json::Error::io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control message was not UTF-8",
        )))
    })
}

#[allow(clippy::too_many_arguments)]
pub fn welcome(
    message_id: &str,
    reply_to: &str,
    session_id: &str,
    epoch: u64,
    generation: u64,
    connection_id: &str,
    ticket: &str,
    owner_fencing: bool,
) -> ControlMessage {
    let mut welcome = Welcome::new_m1(
        message_id,
        reply_to,
        session_id,
        epoch,
        generation,
        connection_id,
        ticket,
    );
    // M1 negotiates only the fixed echo/control-data profile.  Rotation and
    // reconnect credentials remain absent until their state machines exist.
    welcome.supported_features = vec![
        "m1-control-data".to_owned(),
        "authorization-challenge".to_owned(),
        "echo".to_owned(),
    ];
    if owner_fencing {
        welcome
            .supported_features
            .push(OWNER_FENCING_FEATURE.to_owned());
    }
    ControlMessage::Welcome(welcome)
}

/// Build the negotiated M2 WELCOME.  The owner identity is a digest of the
/// complete fencing token; no token fields or secret credentials are placed
/// on the wire.  Rotation timing is supplied in milliseconds because that is
/// the protocol representation, while deployment configuration remains in
/// whole seconds.
pub(crate) struct WelcomeM2Params<'a> {
    pub message_id: &'a str,
    pub reply_to: &'a str,
    pub session_id: &'a str,
    pub epoch: u64,
    pub generation: u64,
    pub connection_id: &'a str,
    pub ticket: &'a str,
    pub owner: &'a OwnerToken,
    pub rotation_interval_ms: u64,
    pub handshake_timeout_ms: u64,
    pub overlap_timeout_ms: u64,
    pub owner_fencing: bool,
    /// The connector's HELLO named `rotate-candidate-failed-v1`.  The
    /// feature is listed back only then, so a connector that does not know
    /// it gets the WELCOME it always got.
    pub candidate_failure_reports: bool,
    /// The connector's HELLO named `rotate-warm-candidate-v1`; listed back
    /// only then.
    pub warm_candidate: bool,
    pub http_open_reservations: bool,
    /// The exit can send offers of its own for a while after a call.
    pub http_open_renew: bool,
    /// The explicit owner-local 256-stream HTTP profile was selected. This
    /// capability is listed only with the base reservation capability so an
    /// older exit cannot accidentally enlarge its session.
    pub http_open_256: bool,
    /// Larger declared POSTs can use an opening, inside small-256 only.
    pub http_open_uploads: bool,
    /// The exit can signal post-FORGET capacity on a busy HTTP session.
    pub http_open_reclaim: bool,
    /// The exit can carry an authenticated HTTP terminal ACK in the nested
    /// owner FORGET envelope. This is a subfeature of reclaim and is listed
    /// only when both sides selected that exact capability.
    pub http_terminal_ack: bool,
    /// The selected opt-in extended HTTP window, if M2 negotiation found a
    /// compatible capability on both sides. Standard and M1 leave it absent.
    pub http_window_feature: Option<&'a str>,
    /// The separately negotiated aggregate pool capability. It is listed
    /// only alongside an extended per-stream ceiling.
    pub http_window_large_pool: bool,
    /// Framing room on the 1 MiB grant, inside the small-256 profile only.
    pub http_window_framing: bool,
    /// One large reply can grow inside the same pool, in small-256 only.
    pub http_response_growth: bool,
    /// BODY_ZSTD records, off unless this relay enables them.
    pub http_body_zstd: bool,
    /// Idle-parked data sockets, listed only when both peers selected it.
    pub idle_data_park: bool,
    /// Lazy-from-start park, listed only with [`Self::idle_data_park`].
    pub idle_data_park_lazy: bool,
}

pub fn welcome_m2(params: WelcomeM2Params<'_>) -> ControlMessage {
    let mut welcome = Welcome::new(
        params.message_id,
        params.reply_to,
        params.session_id,
        params.epoch,
        params.generation,
        params.connection_id,
        params.ticket,
        "",
    );
    welcome.supported_features = vec![
        M1_PROFILE_FEATURE.to_owned(),
        "authorization-challenge".to_owned(),
        "echo".to_owned(),
        ORDERED_ROTATION_FEATURE.to_owned(),
    ];
    if params.owner_fencing {
        welcome
            .supported_features
            .push(OWNER_FENCING_FEATURE.to_owned());
    }
    if params.http_open_reservations {
        welcome
            .supported_features
            .push(tunnel_protocol::http_open::FEATURE.to_owned());
        if params.http_open_renew {
            welcome
                .supported_features
                .push(tunnel_protocol::http_open::RENEW_FEATURE.to_owned());
        }
        if params.http_open_256 {
            welcome
                .supported_features
                .push(tunnel_protocol::http_open::PROFILE_256_FEATURE.to_owned());
            welcome
                .supported_features
                .push(tunnel_protocol::ROTATION_ROSTER_256_FEATURE.to_owned());
            if params.http_open_uploads {
                welcome
                    .supported_features
                    .push(tunnel_protocol::http_open::UPLOAD_FEATURE.to_owned());
            }
            if params.http_response_growth {
                welcome
                    .supported_features
                    .push(tunnel_protocol::HTTP_RESPONSE_GROWTH_FEATURE.to_owned());
            }
            if params.http_open_reclaim {
                welcome
                    .supported_features
                    .push(tunnel_protocol::http_open::RECLAIM_FEATURE.to_owned());
                if params.http_terminal_ack {
                    welcome
                        .supported_features
                        .push(tunnel_protocol::http_open::TERMINAL_ACK_FEATURE.to_owned());
                }
            }
        }
    }
    if params.candidate_failure_reports {
        welcome
            .supported_features
            .push(tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE.to_owned());
    }
    if params.warm_candidate {
        welcome
            .supported_features
            .push(tunnel_protocol::ROTATE_WARM_CANDIDATE_FEATURE.to_owned());
    }
    if params.http_body_zstd {
        welcome
            .supported_features
            .push(tunnel_protocol::HTTP_BODY_ZSTD_FEATURE.to_owned());
    }
    if params.idle_data_park {
        welcome
            .supported_features
            .push(tunnel_protocol::IDLE_DATA_PARK_FEATURE.to_owned());
        if params.idle_data_park_lazy {
            welcome
                .supported_features
                .push(tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE.to_owned());
        }
    }
    if let Some(feature) = params.http_window_feature {
        welcome
            .supported_features
            .push(tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned());
        welcome.supported_features.push(feature.to_owned());
        if params.http_window_large_pool {
            welcome
                .supported_features
                .push(tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE.to_owned());
            if params.http_window_framing {
                welcome
                    .supported_features
                    .push(tunnel_protocol::HTTP_WINDOW_FRAMING_FEATURE.to_owned());
            }
        }
    }
    welcome.owner_id = Some(owner_id(params.owner));
    welcome.rotation_interval_ms = Some(params.rotation_interval_ms);
    welcome.rotation_handshake_timeout_ms = Some(params.handshake_timeout_ms);
    welcome.rotation_overlap_timeout_ms = Some(params.overlap_timeout_ms);
    // Recovery is one immutable 30-second episode shared by all physical
    // attempts.  It is deliberately independent of an accelerated overlap
    // policy used by the handover harness.
    welcome.rotation_recovery_timeout_ms = Some(30_000);
    ControlMessage::Welcome(welcome)
}

/// Build the owner-side fence sent immediately after WELCOME.  The nonce and
/// message ID are fresh for this authenticated session; the full owner token
/// remains local and only its canonical digest is carried on the wire.
pub(crate) fn owner_fence(
    session_id: &str,
    epoch: u64,
    owner_id: &str,
    remaining_ms: u64,
) -> ControlMessage {
    ControlMessage::OwnerFence(OwnerFence::new(
        random_token(),
        session_id,
        epoch,
        owner_id,
        random_token(),
        remaining_ms,
    ))
}

/// Canonical owner identity used by every rotation message.  `OwnerToken` is
/// serialized from a fixed-order struct, making this digest stable while
/// avoiding exposure of the full tenant/device/node fencing context.
pub fn owner_id(owner: &OwnerToken) -> String {
    use sha2::{Digest, Sha256};
    let canonical = serde_json::to_vec(owner).expect("OwnerToken is serializable");
    tunnel_protocol::encode_hex_32(Sha256::digest(canonical).as_ref())
}

pub fn data_ready(
    reply_to: &str,
    session_id: &str,
    epoch: u64,
    generation: u64,
    connection_id: &str,
) -> ControlMessage {
    ControlMessage::DataReady(DataReady::new(
        random_token(),
        reply_to,
        session_id,
        epoch,
        generation,
        connection_id,
    ))
}

pub(crate) struct OpenRequest<'a> {
    pub(crate) session_id: &'a str,
    pub(crate) epoch: u64,
    pub(crate) stream_id: u64,
    pub(crate) operation_id: &'a str,
    pub(crate) service_id: &'a str,
    pub(crate) body_len: usize,
    pub(crate) grant_revision: u64,
    pub(crate) digest: &'a str,
    pub(crate) operation: &'a str,
    /// The comma-separated capability names a filesystem session carries.
    ///
    /// Bounded, and neither a path nor a credential: the four names are
    /// `read`, `write`, `list` and `delete`. The device needs them because its
    /// provider enforces primitives, and the grant's own permission set lives
    /// in the catalog, which the device never reads.
    pub(crate) fs_capabilities: Option<&'a str>,
    /// The authenticated HTTP forwarding origin-pool identity. This is
    /// deliberately absent for echo and filesystem OPENs.
    pub(crate) http_pool_scope: Option<&'a str>,
}

pub(crate) fn open(request: OpenRequest<'_>) -> Open {
    let (initial_send_window, initial_receive_window) = match request.operation {
        "echo_stream"
        | crate::actor::HTTP_FORWARD_STREAM_OPERATION
        | crate::actor::FS_STREAM_OPERATION => (
            M2_INITIAL_WINDOW_BYTES as u64,
            M2_INITIAL_WINDOW_BYTES as u64,
        ),
        "echo" => (MAX_ECHO_WINDOW_BYTES as u64, MAX_ECHO_WINDOW_BYTES as u64),
        _ => (MAX_BODY_BYTES as u64, MAX_BODY_BYTES as u64),
    };
    let mut open = Open::new(
        random_token(),
        request.session_id,
        request.epoch,
        request.stream_id,
        request.operation_id,
        request.service_id,
        request.operation,
        initial_send_window,
        initial_receive_window,
    );
    open.metadata
        .insert("body_length".into(), request.body_len.to_string());
    open.metadata
        .insert("grant_revision".into(), request.grant_revision.to_string());
    open.metadata
        .insert("permission_digest".into(), request.digest.to_owned());
    if let Some(capabilities) = request.fs_capabilities {
        open.metadata
            .insert("fs_capabilities".into(), capabilities.to_owned());
    }
    if request.operation == crate::actor::HTTP_FORWARD_STREAM_OPERATION
        && let Some(scope) = request.http_pool_scope
    {
        open.metadata
            .insert("http_pool_scope".into(), scope.to_owned());
    }
    open
}

/// The identifiers already owned by the OPEN can be transferred to the
/// admitted stream after encoding, without retaining the rest of its metadata.
pub(crate) struct EncodedOpen {
    pub(crate) text: String,
    pub(crate) message_id: String,
    pub(crate) operation_id: String,
}

pub(crate) fn encode_open(open: Open) -> Result<EncodedOpen, ControlError> {
    let message = ControlMessage::Open(open);
    let text = encode_control_message(&message)?;
    let ControlMessage::Open(open) = message else {
        unreachable!("constructed an OPEN")
    };
    Ok(EncodedOpen {
        text,
        message_id: open.message_id,
        operation_id: open.operation_id,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_BODY_BYTES, MAX_ECHO_CANARY_BYTES, MAX_ECHO_WINDOW_BYTES, OpenRequest, http_pool_scope,
        open,
    };
    use chrono::Utc;
    use tunnel_catalog::{GrantSnapshot, PermissionSet};
    use tunnel_protocol::{
        Frame,
        sequence::{Direction, StreamState},
    };
    use uuid::Uuid;

    /// Task row E1-24.  The token keeps its wire form -- 43 characters of
    /// unpadded URL-safe base64 -- and is filled from the system generator.
    #[test]
    fn a_random_token_keeps_its_wire_form_and_two_are_never_equal() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let first = super::random_token();
        let second = super::random_token();
        assert_ne!(first, second, "two tokens differ");
        for token in [&first, &second] {
            assert_eq!(token.len(), 43, "32 bytes are 43 unpadded characters");
            assert!(
                token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
                "unpadded URL-safe base64 only: {token}"
            );
            let bytes = URL_SAFE_NO_PAD.decode(token).expect("the token decodes");
            assert_eq!(bytes.len(), super::RANDOM_TOKEN_BYTES);
        }
    }

    /// Every bit is drawn, including the six a version-4 UUID fixes in each
    /// sixteen bytes.  Sixty-four tokens that all carry the version nibble
    /// and the variant bits in both halves would be a 2^-768 coincidence, so
    /// this fails for a token assembled from UUIDs and for nothing else.
    #[test]
    fn a_random_token_has_no_fixed_uuid_bits() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let uuid_shaped = |half: &[u8; 16]| half[6] >> 4 == 4 && half[8] >> 6 == 0b10;
        let all_uuid_shaped = (0..64).all(|_| {
            let bytes = URL_SAFE_NO_PAD
                .decode(super::random_token())
                .expect("the token decodes");
            bytes.as_chunks::<16>().0.iter().all(uuid_shaped)
        });
        assert!(
            !all_uuid_shaped,
            "every token carried version-4 UUID bits in both halves"
        );
    }

    fn open_with_scope(operation: &str, pool_scope: Option<&str>) -> tunnel_protocol::Open {
        open(OpenRequest {
            session_id: "session",
            epoch: 1,
            stream_id: 1,
            operation_id: "operation",
            service_id: "service",
            body_len: 0,
            grant_revision: 1,
            digest: "digest",
            operation,
            fs_capabilities: None,
            http_pool_scope: pool_scope,
        })
    }

    fn open_for(operation: &'static str) -> tunnel_protocol::Open {
        open_with_scope(operation, None)
    }

    fn pool_grant() -> GrantSnapshot {
        GrantSnapshot {
            tenant_id: Uuid::from_u128(1),
            principal_id: Uuid::from_u128(2),
            device_id: Uuid::from_u128(3),
            service_id: Uuid::from_u128(4),
            revision: 5,
            permissions: PermissionSet::default(),
            constraints: serde_json::Value::Null,
            valid_until: Utc::now(),
            read_started_at: Utc::now(),
        }
    }

    #[test]
    fn permission_and_pool_digests_preserve_the_wire_encoding() {
        let grant = pool_grant();
        assert_eq!(
            super::permission_digest(&grant, "service"),
            "3746dabbff071bdc00125bad3e189d325a29402737814de5f6f61c433cebc8e5"
        );
        assert_eq!(
            http_pool_scope(&grant, "session", 7),
            "88a56e0695e0cf0f58493758ec82a3835ff222a0bc4bcceb7ad1720ffa6f1cf6"
        );
    }

    #[test]
    fn http_pool_scope_is_64_lowercase_hex_and_isolated_by_every_input() {
        let grant = pool_grant();
        let scope = http_pool_scope(&grant, "session", 7);
        assert_eq!(scope.len(), 64);
        assert!(
            scope
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
            "scope must be canonical lower-case hex"
        );

        let mut changed = grant.clone();
        changed.tenant_id = Uuid::from_u128(10);
        assert_ne!(scope, http_pool_scope(&changed, "session", 7));
        changed = grant.clone();
        changed.principal_id = Uuid::from_u128(11);
        assert_ne!(scope, http_pool_scope(&changed, "session", 7));
        changed = grant.clone();
        changed.device_id = Uuid::from_u128(12);
        assert_ne!(scope, http_pool_scope(&changed, "session", 7));
        changed = grant.clone();
        changed.service_id = Uuid::from_u128(13);
        assert_ne!(scope, http_pool_scope(&changed, "session", 7));
        changed = grant.clone();
        changed.revision = 14;
        assert_ne!(scope, http_pool_scope(&changed, "session", 7));
        assert_ne!(scope, http_pool_scope(&grant, "other-session", 7));
        assert_ne!(scope, http_pool_scope(&grant, "session", 8));
    }

    #[test]
    fn http_pool_scope_metadata_is_limited_to_http_forward() {
        let scope = "a".repeat(64);
        assert_eq!(
            open_with_scope(crate::actor::HTTP_FORWARD_STREAM_OPERATION, Some(&scope))
                .metadata
                .get("http_pool_scope")
                .map(String::as_str),
            Some(scope.as_str())
        );
        assert!(
            !open_with_scope(crate::actor::FS_STREAM_OPERATION, Some(&scope))
                .metadata
                .contains_key("http_pool_scope")
        );
        assert!(
            !open_with_scope("echo_stream", Some(&scope))
                .metadata
                .contains_key("http_pool_scope")
        );
    }

    #[test]
    fn echo_window_covers_maximum_body_and_canary() {
        let open = open_for("echo");
        assert_eq!(
            MAX_ECHO_WINDOW_BYTES,
            MAX_BODY_BYTES + MAX_ECHO_CANARY_BYTES
        );
        assert_eq!(open.initial_send_window as usize, MAX_ECHO_WINDOW_BYTES);
        assert_eq!(open.initial_receive_window as usize, MAX_ECHO_WINDOW_BYTES);
    }

    #[test]
    fn echo_window_accepts_maximum_canary_prefixed_response() {
        let open = open_for("echo");
        let mut state =
            StreamState::with_credits(1, open.initial_send_window, open.initial_receive_window)
                .expect("maximum echo window is a valid sequence credit");
        let body = Frame::data(1, 1, 1, 1, 0, vec![0x5a; MAX_BODY_BYTES]);
        let canary = Frame::data(1, 1, 1, 2, 0, vec![0x63; MAX_ECHO_CANARY_BYTES]);
        state
            .send_frame(Direction::ConnectorToRelay, &body)
            .expect("maximum body fits the negotiated credit");
        state
            .send_frame(Direction::ConnectorToRelay, &canary)
            .expect("canary suffix fits the remaining negotiated credit");
    }

    #[test]
    fn unknown_operation_keeps_body_bound_until_admitted() {
        let open = open_for("unsupported");
        assert_eq!(open.initial_send_window as usize, MAX_BODY_BYTES);
        assert_eq!(open.initial_receive_window as usize, MAX_BODY_BYTES);
    }
}

pub(crate) fn data_wake(
    session_id: &str,
    epoch: u64,
    generation: u64,
    connection_id: &str,
    ticket: &str,
    remaining_ms: u64,
) -> ControlMessage {
    ControlMessage::DataWake(tunnel_protocol::DataWake {
        message_id: random_token(),
        session_id: session_id.to_owned(),
        epoch,
        generation,
        connection_id: connection_id.to_owned(),
        attachment_ticket: ticket.to_owned(),
        remaining_ms,
    })
}

pub(crate) fn data_park(
    session_id: &str,
    epoch: u64,
    generation: u64,
    connection_id: &str,
) -> ControlMessage {
    ControlMessage::DataPark(tunnel_protocol::DataPark {
        message_id: random_token(),
        session_id: session_id.to_owned(),
        epoch,
        generation,
        connection_id: connection_id.to_owned(),
    })
}

pub(crate) fn rotate_prepare(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    attachment_purpose: tunnel_protocol::rotation_control::DataAttachmentPurpose,
    attachment_ticket: &str,
    remaining_ms: u64,
) -> ControlMessage {
    ControlMessage::RotatePrepare(tunnel_protocol::rotation_control::RotatePrepare {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        attachment_purpose,
        attachment_ticket: attachment_ticket.to_owned(),
        reconnect_credential: None,
        remaining_ms,
    })
}

pub(crate) fn recovery_begin(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    episode_id: &str,
    attempt_no: u64,
    roster: tunnel_protocol::rotation_control::StreamRoster,
    remaining_ms: u64,
) -> tunnel_protocol::rotation_control::RecoveryBegin {
    tunnel_protocol::rotation_control::RecoveryBegin {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        episode_id: episode_id.to_owned(),
        attempt_no,
        roster,
        remaining_ms,
    }
}

pub(crate) struct EncodedRecoveryStart {
    pub(crate) begin: String,
    pub(crate) closed: String,
    pub(crate) roster: tunnel_protocol::rotation_control::StreamRoster,
    pub(crate) local_closed: tunnel_protocol::rotation_control::RecoveryClosed,
}

/// Retain the very same local closure that went on the wire, including its
/// message ID. The begin record can give up its roster and attempt as soon
/// as it has been encoded. Neither message is queued until both validate.
pub(crate) fn encode_recovery_start(
    begin: tunnel_protocol::rotation_control::RecoveryBegin,
    closed_connection_ids: Vec<String>,
    maximum: usize,
) -> Result<EncodedRecoveryStart, ControlError> {
    use tunnel_protocol::rotation_control::{RecoveryClosed, RecoverySide};

    let envelope = ControlMessage::RecoveryBegin(begin);
    let begin = encode_control_message_with_roster_limit(&envelope, maximum)?;
    let ControlMessage::RecoveryBegin(start) = envelope else {
        unreachable!("constructed RECOVERY_BEGIN")
    };
    let mut local = RecoveryClosed {
        message_id: random_token(),
        reply_to: start.message_id,
        attempt: start.attempt,
        episode_id: start.episode_id,
        attempt_no: start.attempt_no,
        closed_connection_ids,
        closure_digest: String::new(),
    };
    local.closure_digest = local.closure_digest_for(RecoverySide::Relay)?;
    let envelope = ControlMessage::RecoveryClosed(local);
    let closed = encode_control_message_with_roster_limit(&envelope, maximum)?;
    let ControlMessage::RecoveryClosed(local_closed) = envelope else {
        unreachable!("constructed RECOVERY_CLOSED")
    };
    Ok(EncodedRecoveryStart {
        begin,
        closed,
        roster: start.roster,
        local_closed,
    })
}

pub(crate) fn resume(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    snapshot_id: &str,
    stage: tunnel_protocol::rotation_control::ResumeStage,
    direction: tunnel_protocol::Direction,
    entries: Vec<tunnel_protocol::rotation_control::ResumeDirectionState>,
    remaining_ms: u64,
) -> ControlMessage {
    ControlMessage::Resume(tunnel_protocol::rotation_control::Resume {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        snapshot_id: snapshot_id.to_owned(),
        stage,
        direction,
        reconnect_credential: None,
        entries,
        remaining_ms,
    })
}

pub(crate) fn rotate_quiesce(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    roster: tunnel_protocol::rotation_control::StreamRoster,
    remaining_ms: u64,
) -> ControlMessage {
    ControlMessage::RotateQuiesce(tunnel_protocol::rotation_control::RotateQuiesce {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        roster,
        remaining_ms,
    })
}

pub(crate) fn rotate_frozen(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    snapshot: tunnel_protocol::rotation_control::FenceSnapshot,
) -> ControlMessage {
    ControlMessage::RotateFrozen(tunnel_protocol::rotation_control::RotateFrozen {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        snapshot,
    })
}

pub(crate) fn rotate_drained(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    proof: tunnel_protocol::rotation_control::DrainProof,
) -> ControlMessage {
    ControlMessage::RotateDrained(tunnel_protocol::rotation_control::RotateDrained {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        proof,
    })
}

pub(crate) fn rotate_commit(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    snapshot_id: &str,
    drain_proofs: Vec<tunnel_protocol::rotation_control::DrainProofRef>,
) -> ControlMessage {
    ControlMessage::RotateCommit(tunnel_protocol::rotation_control::RotateCommit {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        snapshot_id: snapshot_id.to_owned(),
        drain_proofs,
    })
}

pub(crate) fn rotate_retire(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    snapshot_id: &str,
) -> ControlMessage {
    ControlMessage::RotateRetire(tunnel_protocol::rotation_control::RotateRetire {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        snapshot_id: snapshot_id.to_owned(),
    })
}

pub(crate) fn rotate_complete(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    snapshot_id: &str,
    forced: bool,
    reason: Option<String>,
) -> ControlMessage {
    ControlMessage::RotateComplete(tunnel_protocol::rotation_control::RotateComplete {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        snapshot_id: snapshot_id.to_owned(),
        forced,
        reason,
    })
}

pub(crate) fn rotate_abort(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    reason: &str,
    remaining_ms: u64,
) -> ControlMessage {
    ControlMessage::RotateAbort(tunnel_protocol::rotation_control::RotateAbort {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        attempt,
        reason: reason.to_owned(),
        remaining_ms,
    })
}

/// Let the connector send filler on the candidate that has just attached.
pub(crate) fn rotate_warm(
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    bytes_per_second: u64,
) -> ControlMessage {
    ControlMessage::RotateWarm(tunnel_protocol::rotation_control::RotateWarm {
        message_id: random_token(),
        attempt,
        bytes_per_second,
    })
}

pub(crate) fn rotate_aborted(
    reply_to: &str,
    attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity,
    reason: &str,
) -> ControlMessage {
    ControlMessage::RotateAborted(tunnel_protocol::rotation_control::RotateAborted {
        message_id: random_token(),
        reply_to: reply_to.to_owned(),
        closed_connection_id: attempt.new_connection_id.clone(),
        attempt,
        reason: reason.to_owned(),
    })
}

pub fn cancel(session_id: &str, epoch: u64, stream_id: u64, operation_id: &str) -> ControlMessage {
    ControlMessage::Cancel(tunnel_protocol::Cancel::new(
        random_token(),
        session_id,
        epoch,
        stream_id,
        operation_id,
    ))
}

pub(crate) struct AuthorizationConfirmation<'a> {
    pub(crate) reply_to: String,
    pub(crate) session_id: &'a str,
    pub(crate) epoch: u64,
    pub(crate) stream_id: u64,
    pub(crate) challenge_id: &'a str,
    pub(crate) nonce: String,
    pub(crate) permission_digest: String,
    pub(crate) grant_revision: u64,
    pub(crate) remaining_ms: u64,
}

pub(crate) fn authorization_confirmed(request: AuthorizationConfirmation<'_>) -> ControlMessage {
    ControlMessage::AuthorizationConfirmed(AuthorizationConfirmed::new(
        random_token(),
        request.reply_to,
        request.session_id,
        request.epoch,
        request.stream_id,
        request.challenge_id,
        request.nonce,
        request.permission_digest,
        request.grant_revision,
        request.remaining_ms,
    ))
}

pub fn authorization_invalidated(
    session_id: &str,
    epoch: u64,
    stream_id: u64,
    challenge_id: &str,
    grant_revision: u64,
    reason: &str,
) -> ControlMessage {
    ControlMessage::AuthorizationInvalidated(AuthorizationInvalidated::new(
        random_token(),
        session_id,
        epoch,
        stream_id,
        challenge_id,
        grant_revision,
        reason,
    ))
}

/// Task row M3-16: tell the device to end one consumer's protocol sessions.
pub fn principal_sessions_end(
    session_id: &str,
    epoch: u64,
    service_id: &str,
    principal_binding: &str,
    reason: &str,
) -> ControlMessage {
    ControlMessage::PrincipalSessionsEnd(tunnel_protocol::PrincipalSessionsEnd {
        message_id: random_token(),
        session_id: session_id.to_owned(),
        epoch,
        service_id: service_id.to_owned(),
        principal_binding: principal_binding.to_owned(),
        reason: reason.to_owned(),
    })
}

pub fn rejected(
    reply_to: &str,
    session_id: &str,
    epoch: u64,
    stream_id: u64,
    operation_id: &str,
    code: &str,
    reason: &str,
) -> ControlMessage {
    ControlMessage::Rejected(Rejected::new(
        random_token(),
        reply_to,
        session_id,
        epoch,
        stream_id,
        operation_id,
        code,
        reason,
    ))
}

pub fn data_frame(
    epoch: u64,
    generation: u64,
    stream_id: u64,
    sequence: u64,
    body: &[u8],
) -> Result<Vec<u8>, FrameError> {
    Frame::encode_data(epoch, generation, stream_id, sequence, 0, body)
}

pub(crate) fn fin_frame(
    epoch: u64,
    generation: u64,
    stream_id: u64,
    sequence: u64,
) -> Result<Vec<u8>, FrameError> {
    Frame::fin(epoch, generation, stream_id, sequence, 0).encode()
}

pub fn permission_digest(grant: &tunnel_catalog::GrantSnapshot, service_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(service_id.as_bytes());
    digest.update([0]);
    digest.update(grant.revision.to_be_bytes());
    for operation in &grant.permissions.operations {
        digest.update(operation.as_bytes());
        digest.update([0]);
    }
    tunnel_protocol::encode_hex_32(digest.finalize().as_ref())
}

/// Build the opaque identity an exit may use for HTTP origin connection
/// reuse. The fixed UUID byte order and the explicit session length make the
/// input unambiguous; the domain tag prevents this digest from being reused as
/// an authorization or permission digest.
pub(crate) fn http_pool_scope(
    grant: &tunnel_catalog::GrantSnapshot,
    session_id: &str,
    epoch: u64,
) -> String {
    use sha2::{Digest, Sha256};

    const DOMAIN: &[u8] = b"agent-uplink/http-pool-scope/v1";
    let mut digest = Sha256::new();
    digest.update(DOMAIN);
    digest.update([0]);
    digest.update(grant.tenant_id.as_bytes());
    digest.update(grant.principal_id.as_bytes());
    digest.update(grant.device_id.as_bytes());
    digest.update(grant.service_id.as_bytes());
    digest.update(grant.revision.to_be_bytes());
    digest.update((session_id.len() as u64).to_be_bytes());
    digest.update(session_id.as_bytes());
    digest.update(epoch.to_be_bytes());
    tunnel_protocol::encode_hex_32(digest.finalize().as_ref())
}

#[derive(Debug)]
pub enum WireError {
    Control(ControlError),
    InvalidUtf8,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Control(error) => write!(formatter, "control message rejected: {error}"),
            Self::InvalidUtf8 => formatter.write_str("control message was not UTF-8"),
        }
    }
}

impl std::error::Error for WireError {}
