//! Opt-in, same-user Unix-socket status for the `tunnel-relay` process.
//!
//! The wire response is an explicit projection of the engine and membership
//! snapshots. It never serializes either internal snapshot directly.

use std::{fmt, io, path::Path, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tunnel_relay::{
    MembershipSnapshot, RelayStatusSessionSnapshot, RelayStatusSnapshot,
    RelayStatusStreamCursorSnapshot, RunningRelay, startup::ClusterRelay,
};

const SCHEMA_VERSION: u8 = 1;
const REQUEST: &[u8; 9] = b"status/1\n";
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(1);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_SOCKET_PATH_BYTES: usize = 100;
const MAX_SESSIONS: usize = tunnel_relay::MAX_RELAY_STATUS_SESSIONS;
const MAX_STREAM_CURSORS_PER_SESSION: usize =
    tunnel_relay::MAX_RELAY_STATUS_STREAM_CURSORS_PER_SESSION;
const MAX_MEMBERSHIPS: usize = 32;

/// The serving relay's existing typed snapshots. The status request has no
/// tenant or device selector, so one Unix UID sees one redacted relay view.
pub enum SnapshotSource<'a> {
    Single(&'a RunningRelay),
    Cluster(&'a ClusterRelay),
}

impl SnapshotSource<'_> {
    async fn read(self) -> Result<(RelayStatusSnapshot, Option<MembershipSnapshot>), ()> {
        match self {
            Self::Single(relay) => relay
                .relay_status_snapshot()
                .await
                .map(|snapshot| (snapshot, None))
                .map_err(|_| ()),
            Self::Cluster(relay) => {
                let snapshot = relay
                    .running
                    .relay_status_snapshot()
                    .await
                    .map_err(|_| ())?;
                Ok((snapshot, Some(relay.membership_snapshot())))
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RelayLocalStatus {
    pub schema_version: u8,
    pub sessions_total: usize,
    pub sessions_truncated: bool,
    pub sessions: Vec<SessionStatus>,
    pub membership: Option<MembershipStatus>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub epoch: u64,
    pub phase: String,
    pub owner_lease_status: OwnerLeaseStatus,
    pub owner_lease_remaining_ms: Option<u64>,
    pub owner_write_unknown: Option<String>,
    pub queue_bytes: usize,
    pub queue_messages: usize,
    pub queue_bytes_limit: usize,
    pub control_queue_depth: usize,
    pub control_queue_capacity: usize,
    pub data_queue_depth: Option<usize>,
    pub data_queue_capacity: Option<usize>,
    pub stream_cursors_total: usize,
    pub stream_cursors_truncated: bool,
    pub stream_cursors: Vec<StreamCursorStatus>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerLeaseStatus {
    Known,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamCursorStatus {
    pub stream_id: u64,
    pub relay_to_connector_emitted: u64,
    pub relay_to_connector_acked: u64,
    pub connector_to_relay_received: u64,
    pub connector_to_relay_delivered: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MembershipStatus {
    pub readiness: String,
    pub generation: u64,
    pub checkpoint_version: Option<u64>,
    pub checkpoint_expires_at: Option<DateTime<Utc>>,
    pub trust_expires_at: Option<DateTime<Utc>>,
    pub active_peer_count: usize,
    pub memberships_total: usize,
    pub memberships_truncated: bool,
    pub memberships: Vec<MembershipRecordStatus>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MembershipRecordStatus {
    pub node_id: String,
    pub record_version: u64,
    pub expires_at: DateTime<Utc>,
}

/// Explicitly project a payload-free engine snapshot into the small operator
/// status schema. All vectors have fixed response caps; free-form phase and
/// owner-write strings are mapped to closed labels.
fn project(
    relay: &RelayStatusSnapshot,
    membership: Option<&MembershipSnapshot>,
) -> RelayLocalStatus {
    let sessions = relay
        .sessions
        .iter()
        .take(MAX_SESSIONS)
        .map(|session| project_session(session, relay.monotonic_now_ms))
        .collect();
    let membership = membership.map(project_membership);
    RelayLocalStatus {
        schema_version: SCHEMA_VERSION,
        sessions_total: relay.sessions_total,
        sessions_truncated: relay.sessions_total > relay.sessions.len().min(MAX_SESSIONS),
        sessions,
        membership,
    }
}

fn project_session(
    session: &RelayStatusSessionSnapshot,
    monotonic_now_ms: u64,
) -> SessionStatus {
    let owner_write_unknown = session
        .owner_write_unknown
        .and_then(known_owner_write_cause);
    let owner_lease_remaining_ms = if owner_write_unknown.is_some() {
        None
    } else {
        session
            .owner_lease_deadline_ms
            .map(|deadline| deadline.saturating_sub(monotonic_now_ms))
    };
    let streams = session
        .stream_cursors
        .iter()
        .take(MAX_STREAM_CURSORS_PER_SESSION)
        .map(project_cursor)
        .collect();
    SessionStatus {
        tenant_id: session.tenant_id.clone(),
        device_id: session.device_id.clone(),
        session_id: session.session_id.clone(),
        epoch: session.epoch,
        phase: known_phase(session.phase).to_owned(),
        owner_lease_status: if owner_lease_remaining_ms.is_some() {
            OwnerLeaseStatus::Known
        } else {
            OwnerLeaseStatus::Unknown
        },
        owner_lease_remaining_ms,
        owner_write_unknown: owner_write_unknown.map(str::to_owned),
        queue_bytes: session.queue_bytes,
        queue_messages: session.queue_messages,
        queue_bytes_limit: session.queue_bytes_limit,
        control_queue_depth: session.control_queue_depth,
        control_queue_capacity: session.control_queue_capacity,
        data_queue_depth: session.data_queue_depth,
        data_queue_capacity: session.data_queue_capacity,
        stream_cursors_total: session.streams_total,
        stream_cursors_truncated: session.streams_total
            > session.stream_cursors.len().min(MAX_STREAM_CURSORS_PER_SESSION),
        stream_cursors: streams,
    }
}

fn project_cursor(stream: &RelayStatusStreamCursorSnapshot) -> StreamCursorStatus {
    StreamCursorStatus {
        stream_id: stream.stream_id,
        relay_to_connector_emitted: stream.relay_to_connector_emitted,
        relay_to_connector_acked: stream.relay_to_connector_acked,
        connector_to_relay_received: stream.connector_to_relay_received,
        connector_to_relay_delivered: stream.connector_to_relay_delivered,
    }
}

fn project_membership(snapshot: &MembershipSnapshot) -> MembershipStatus {
    MembershipStatus {
        readiness: snapshot.readiness.code().to_owned(),
        generation: snapshot.generation,
        checkpoint_version: snapshot.checkpoint_version,
        checkpoint_expires_at: snapshot.checkpoint_expires_at,
        trust_expires_at: snapshot.trust_expires_at,
        active_peer_count: snapshot.active_peer_count,
        memberships_total: snapshot.memberships.len(),
        memberships_truncated: snapshot.memberships.len() > MAX_MEMBERSHIPS,
        memberships: snapshot
            .memberships
            .iter()
            .take(MAX_MEMBERSHIPS)
            .map(|membership| MembershipRecordStatus {
                node_id: membership.node_id.clone(),
                record_version: membership.record_version,
                expires_at: membership.valid_until,
            })
            .collect(),
    }
}

fn known_phase(phase: &str) -> &'static str {
    match phase {
        "active" => "active",
        "preparing" => "preparing",
        "quiescing" => "quiescing",
        "draining" => "draining",
        "committing" => "committing",
        "retiring" => "retiring",
        "aborting" => "aborting",
        "recovering" => "recovering",
        "closed" => "closed",
        _ => "unknown",
    }
}

fn known_owner_write_cause(cause: &'static str) -> Option<&'static str> {
    match cause {
        "reply_timeout" | "connection_lost" | "invalid_reply" | "unknown" => Some(cause),
        _ => Some("unknown"),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StatusErrorCode {
    RateLimited,
    SnapshotUnavailable,
    ResponseTooLarge,
    InvalidRequest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct WireResponse {
    schema_version: u8,
    result: Result<RelayLocalStatus, StatusErrorCode>,
}

#[derive(Debug)]
pub enum StatusClientError {
    Absent,
    Unauthorized,
    Timeout,
    Malformed,
    RateLimited,
    SnapshotUnavailable,
    ResponseTooLarge,
    #[cfg(not(unix))]
    Unsupported,
    Io,
}

impl fmt::Display for StatusClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Absent => "relay status socket is absent or not accepting requests",
            Self::Unauthorized => "relay status socket belongs to or is served by another user",
            Self::Timeout => "relay status request timed out",
            Self::Malformed => "relay status socket returned an invalid response",
            Self::RateLimited => "relay status requests are limited to one per second",
            Self::SnapshotUnavailable => "relay could not provide a status snapshot",
            Self::ResponseTooLarge => "relay status response exceeded its size limit",
            #[cfg(not(unix))]
            Self::Unsupported => "relay-local status is supported only on Unix",
            Self::Io => "relay status socket I/O failed",
        })
    }
}

impl std::error::Error for StatusClientError {}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::{
        os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
        os::unix::ffi::OsStrExt,
        path::PathBuf,
        time::Instant,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
    };

    /// One owner-only listener. It accepts and handles one request at a time;
    /// the caller keeps it in the serve supervisor's select loop, so shutdown
    /// drops and joins the operation with no detached status task.
    pub struct StatusIpc {
        listener: UnixListener,
        path: PathBuf,
        identity: (u64, u64),
        uid: u32,
        last_snapshot: Option<Instant>,
    }

    impl StatusIpc {
        pub fn bind(path: &Path) -> io::Result<Self> {
            check_path_length(path)?;
            let uid = effective_uid();
            check_directory(path, uid)?;
            match std::fs::symlink_metadata(path) {
                Ok(_) => return Err(io::Error::other("relay status socket path already exists")),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(io::Error::other("relay status socket path is unreadable")),
            }
            let listener = UnixListener::bind(path)
                .map_err(|_| io::Error::other("relay status socket could not be bound"))?;
            if std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).is_err() {
                drop(listener);
                let _ = std::fs::remove_file(path);
                return Err(io::Error::other("relay status socket mode could not be set"));
            }
            let metadata = std::fs::symlink_metadata(path)
                .map_err(|_| io::Error::other("relay status socket vanished after bind"))?;
            if !metadata.file_type().is_socket()
                || metadata.uid() != uid
                || metadata.permissions().mode() & 0o077 != 0
            {
                drop(listener);
                let _ = std::fs::remove_file(path);
                return Err(io::Error::other("relay status socket permissions are unsafe"));
            }
            Ok(Self {
                listener,
                path: path.to_owned(),
                identity: (metadata.dev(), metadata.ino()),
                uid,
                last_snapshot: None,
            })
        }

        pub async fn serve_next(&mut self, source: SnapshotSource<'_>) {
            let (stream, _) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    return;
                }
            };
            let authorized = stream
                .peer_cred()
                .is_ok_and(|credentials| peer_is_authorized(credentials.uid(), self.uid));
            if !authorized {
                return;
            }
            let last_snapshot = &mut self.last_snapshot;
            let _ = tokio::time::timeout(IO_TIMEOUT, async move {
                answer(stream, source, last_snapshot).await
            })
            .await;
        }
    }

    impl Drop for StatusIpc {
        fn drop(&mut self) {
            if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
                && (metadata.dev(), metadata.ino()) == self.identity
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    async fn answer(
        mut stream: UnixStream,
        source: SnapshotSource<'_>,
        last_snapshot: &mut Option<Instant>,
    ) -> io::Result<()> {
        let mut request = [0_u8; REQUEST.len()];
        if stream.read_exact(&mut request).await.is_err() {
            return Ok(());
        }
        if &request != REQUEST {
            return write_response(&mut stream, Err(StatusErrorCode::InvalidRequest)).await;
        }
        let now = Instant::now();
        if last_snapshot
            .is_some_and(|last| now.saturating_duration_since(last) < MIN_SNAPSHOT_INTERVAL)
        {
            return write_response(&mut stream, Err(StatusErrorCode::RateLimited)).await;
        }
        *last_snapshot = Some(now);
        match source.read().await {
            Ok((relay, membership)) => {
                let status = project(&relay, membership.as_ref());
                write_response(&mut stream, Ok(status)).await
            }
            Err(()) => write_response(&mut stream, Err(StatusErrorCode::SnapshotUnavailable)).await,
        }
    }

    fn encode_response(
        result: Result<RelayLocalStatus, StatusErrorCode>,
    ) -> io::Result<Vec<u8>> {
        let mut response = WireResponse {
            schema_version: SCHEMA_VERSION,
            result,
        };
        let mut bytes = match serde_json::to_vec(&response) {
            Ok(bytes) => bytes,
            Err(_) => {
                response.result = Err(StatusErrorCode::SnapshotUnavailable);
                serde_json::to_vec(&response)
                    .map_err(|_| io::Error::other("relay status response could not be encoded"))?
            }
        };
        if bytes.len() > MAX_RESPONSE_BYTES {
            response.result = Err(StatusErrorCode::ResponseTooLarge);
            bytes = serde_json::to_vec(&response)
                .map_err(|_| io::Error::other("relay status error could not be encoded"))?;
        }
        Ok(bytes)
    }

    async fn write_response(
        stream: &mut UnixStream,
        result: Result<RelayLocalStatus, StatusErrorCode>,
    ) -> io::Result<()> {
        let bytes = encode_response(result)?;
        stream.write_all(&bytes).await?;
        stream.shutdown().await
    }

    pub async fn query(path: &Path) -> Result<RelayLocalStatus, StatusClientError> {
        query_for_uid(path, effective_uid(), IO_TIMEOUT).await
    }

    async fn query_for_uid(
        path: &Path,
        expected_server_uid: u32,
        timeout: Duration,
    ) -> Result<RelayLocalStatus, StatusClientError> {
        check_path_length(path).map_err(|_| StatusClientError::Unauthorized)?;
        check_socket_file(path, effective_uid())?;
        tokio::time::timeout(timeout, async {
            let mut stream = UnixStream::connect(path).await.map_err(|error| {
                match error.kind() {
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                        StatusClientError::Absent
                    }
                    io::ErrorKind::PermissionDenied => StatusClientError::Unauthorized,
                    _ => StatusClientError::Io,
                }
            })?;
            let peer = stream.peer_cred().map_err(|_| StatusClientError::Io)?;
            if !peer_is_authorized(peer.uid(), expected_server_uid) {
                return Err(StatusClientError::Unauthorized);
            }
            stream
                .write_all(REQUEST)
                .await
                .map_err(|_| StatusClientError::Io)?;
            let mut response = Vec::new();
            let mut limited = (&mut stream).take(MAX_RESPONSE_BYTES as u64 + 1);
            limited
                .read_to_end(&mut response)
                .await
                .map_err(|_| StatusClientError::Io)?;
            if response.len() > MAX_RESPONSE_BYTES {
                return Err(StatusClientError::Malformed);
            }
            if response.is_empty() {
                return Err(StatusClientError::Unauthorized);
            }
            let response: WireResponse =
                serde_json::from_slice(&response).map_err(|_| StatusClientError::Malformed)?;
            if response.schema_version != SCHEMA_VERSION {
                return Err(StatusClientError::Malformed);
            }
            response.result.map_err(map_status_error)
        })
        .await
        .map_err(|_| StatusClientError::Timeout)?
    }

    fn map_status_error(error: StatusErrorCode) -> StatusClientError {
        match error {
            StatusErrorCode::RateLimited => StatusClientError::RateLimited,
            StatusErrorCode::SnapshotUnavailable => StatusClientError::SnapshotUnavailable,
            StatusErrorCode::ResponseTooLarge => StatusClientError::ResponseTooLarge,
            StatusErrorCode::InvalidRequest => StatusClientError::Malformed,
        }
    }

    fn effective_uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn peer_is_authorized(peer_uid: u32, expected_uid: u32) -> bool {
        peer_uid == expected_uid
    }

    fn check_path_length(path: &Path) -> io::Result<()> {
        if path.as_os_str().as_bytes().len() > MAX_SOCKET_PATH_BYTES {
            return Err(io::Error::other("relay status socket path is too long"));
        }
        Ok(())
    }

    fn check_directory(path: &Path, uid: u32) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let metadata = std::fs::metadata(parent)
            .map_err(|_| io::Error::other("relay status socket directory is unavailable"))?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(io::Error::other(
                "relay status socket directory permissions are unsafe",
            ));
        }
        Ok(())
    }

    fn check_socket_file(path: &Path, uid: u32) -> Result<(), StatusClientError> {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => StatusClientError::Absent,
            _ => StatusClientError::Io,
        })?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != uid
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(StatusClientError::Unauthorized);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            sync::atomic::{AtomicU64, Ordering},
        };
        use tokio::net::UnixListener;

        static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

        struct TempDir(PathBuf);

        impl TempDir {
            fn new() -> Self {
                let suffix = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "tunnel-relay-status-{}-{suffix}",
                    std::process::id()
                ));
                fs::create_dir(&path).expect("create status test directory");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    .expect("protect status test directory");
                Self(path)
            }

            fn socket(&self, name: &str) -> PathBuf {
                self.0.join(name)
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn projected_status_keeps_only_redacted_bounded_operator_fields() {
            let relay = RelayStatusSnapshot {
                monotonic_now_ms: 100,
                sessions_total: 1,
                sessions: vec![RelayStatusSessionSnapshot {
                    tenant_id: "tenant-visible".into(),
                    device_id: "device-visible".into(),
                    session_id: "session-visible".into(),
                    epoch: 9,
                    phase: "draining",
                    owner_lease_deadline_ms: Some(180),
                    owner_write_unknown: None,
                    queue_bytes: 42,
                    queue_messages: 3,
                    queue_bytes_limit: 256,
                    control_queue_depth: 1,
                    control_queue_capacity: 16,
                    data_queue_depth: Some(2),
                    data_queue_capacity: Some(64),
                    streams_total: 1,
                    stream_cursors: vec![RelayStatusStreamCursorSnapshot {
                        stream_id: 17,
                        relay_to_connector_emitted: 30,
                        relay_to_connector_acked: 28,
                        connector_to_relay_received: 41,
                        connector_to_relay_delivered: 39,
                    }],
                }],
            };
            let membership = MembershipSnapshot {
                readiness: tunnel_relay::MembershipReadiness::Ready,
                generation: 4,
                checkpoint_version: Some(8),
                checkpoint_expires_at: None,
                trust_expires_at: None,
                trust_deadline_ms: None,
                last_verified_at: None,
                membership_count: 1,
                active_peer_count: 1,
                memberships: vec![tunnel_relay::membership_runtime::RedactedMembershipSnapshot {
                    node_id: "node-visible".into(),
                    record_version: 12,
                    publisher_key_id: "SYNTHETIC_PUBLISHER_SECRET".into(),
                    key_ids: vec!["SYNTHETIC_KEY_ID_SECRET".into()],
                    spki_sha256: vec!["SYNTHETIC_DIGEST_SECRET".into()],
                    valid_until: Utc::now(),
                }],
            };
            let projected = project(&relay, Some(&membership));
            let json = serde_json::to_string(&projected).expect("encode projection");

            assert!(json.contains("tenant-visible"));
            assert!(json.contains("device-visible"));
            assert!(json.contains("session-visible"));
            assert!(json.contains("node-visible"));
            assert!(json.contains("\"phase\":\"draining\""));
            assert!(json.contains("\"owner_lease_remaining_ms\":80"));
            assert!(json.contains("\"relay_to_connector_emitted\":30"));
            assert!(json.contains("\"queue_bytes\":42"));
            assert!(!json.contains("owner_id"));
            assert!(!json.contains("connection_id"));
            assert!(!json.contains("operation_id"));
            assert!(!json.contains("SYNTHETIC_PUBLISHER_SECRET"));
            assert!(!json.contains("SYNTHETIC_KEY_ID_SECRET"));
            assert!(!json.contains("SYNTHETIC_DIGEST_SECRET"));
        }

        #[test]
        fn uncertain_owner_write_reports_unknown_expiry() {
            let relay = RelayStatusSnapshot {
                monotonic_now_ms: 500,
                sessions_total: 1,
                sessions: vec![RelayStatusSessionSnapshot {
                    owner_lease_deadline_ms: None,
                    owner_write_unknown: Some("reply_timeout"),
                    ..RelayStatusSessionSnapshot::default()
                }],
            };
            let projected = project(&relay, None);
            let session = &projected.sessions[0];
            assert_eq!(session.owner_lease_status, OwnerLeaseStatus::Unknown);
            assert_eq!(session.owner_lease_remaining_ms, None);
            assert_eq!(session.owner_write_unknown.as_deref(), Some("reply_timeout"));
        }

        #[test]
        fn projection_caps_sessions_and_cursor_rows() {
            let sessions = (0..=MAX_SESSIONS)
                .map(|index| RelayStatusSessionSnapshot {
                    device_id: format!("device-{index}"),
                    streams_total: MAX_STREAM_CURSORS_PER_SESSION + 1,
                    stream_cursors: (0..=MAX_STREAM_CURSORS_PER_SESSION)
                        .map(|stream_id| RelayStatusStreamCursorSnapshot {
                            stream_id: stream_id as u64,
                            ..RelayStatusStreamCursorSnapshot::default()
                        })
                        .collect(),
                    ..RelayStatusSessionSnapshot::default()
                })
                .collect();
            let relay = RelayStatusSnapshot {
                sessions_total: MAX_SESSIONS + 1,
                sessions,
                ..RelayStatusSnapshot::default()
            };
            let projected = project(&relay, None);
            assert_eq!(projected.sessions.len(), MAX_SESSIONS);
            assert!(projected.sessions_truncated);
            assert_eq!(
                projected.sessions[0].stream_cursors.len(),
                MAX_STREAM_CURSORS_PER_SESSION
            );
            assert!(projected.sessions[0].stream_cursors_truncated);
        }

        #[test]
        fn response_encoding_refuses_an_oversized_projection() {
            let status = RelayLocalStatus {
                schema_version: SCHEMA_VERSION,
                sessions_total: 1,
                sessions_truncated: false,
                sessions: vec![SessionStatus {
                    tenant_id: "x".repeat(MAX_RESPONSE_BYTES),
                    device_id: String::new(),
                    session_id: String::new(),
                    epoch: 1,
                    phase: "active".into(),
                    owner_lease_status: OwnerLeaseStatus::Unknown,
                    owner_lease_remaining_ms: None,
                    owner_write_unknown: None,
                    queue_bytes: 0,
                    queue_messages: 0,
                    queue_bytes_limit: 0,
                    control_queue_depth: 0,
                    control_queue_capacity: 0,
                    data_queue_depth: None,
                    data_queue_capacity: None,
                    stream_cursors_total: 0,
                    stream_cursors_truncated: false,
                    stream_cursors: Vec::new(),
                }],
                membership: None,
            };
            let bytes = encode_response(Ok(status)).expect("encode bounded error response");
            let response: WireResponse =
                serde_json::from_slice(&bytes).expect("decode bounded error response");
            assert!(bytes.len() < MAX_RESPONSE_BYTES);
            assert_eq!(response.result, Err(StatusErrorCode::ResponseTooLarge));
        }

        #[test]
        fn peer_uid_check_refuses_another_user() {
            let uid = effective_uid();
            assert!(peer_is_authorized(uid, uid));
            assert!(!peer_is_authorized(uid.wrapping_add(1), uid));
        }

        #[tokio::test]
        async fn client_refuses_a_status_socket_served_by_another_uid() {
            let directory = TempDir::new();
            let path = directory.socket("status.sock");
            let listener = UnixListener::bind(&path).expect("bind fake status socket");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod socket");
            let expected_uid = effective_uid().wrapping_add(1);
            let error = query_for_uid(&path, expected_uid, Duration::from_millis(100))
                .await
                .expect_err("server uid must be checked");
            assert!(matches!(error, StatusClientError::Unauthorized));
            drop(listener);
        }

        #[tokio::test]
        async fn client_refuses_a_status_socket_accessible_to_other_users() {
            let directory = TempDir::new();
            let path = directory.socket("public.sock");
            let listener = UnixListener::bind(&path).expect("bind fake status socket");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o666))
                .expect("make socket permissions unsafe");
            let error = query_for_uid(&path, effective_uid(), Duration::from_millis(100))
                .await
                .expect_err("world-accessible socket must be refused");
            assert!(matches!(error, StatusClientError::Unauthorized));
            drop(listener);
        }

        #[tokio::test]
        async fn status_client_times_out_when_server_does_not_answer() {
            let directory = TempDir::new();
            let path = directory.socket("silent.sock");
            let listener = UnixListener::bind(&path).expect("bind silent socket");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod socket");
            let peer = tokio::spawn(async move {
                let (_stream, _) = listener.accept().await.expect("accept status client");
                tokio::time::sleep(Duration::from_millis(200)).await;
            });
            let error = query_for_uid(&path, effective_uid(), Duration::from_millis(25))
                .await
                .expect_err("silent status server must time out");
            assert!(matches!(error, StatusClientError::Timeout));
            peer.abort();
            let _ = peer.await;
        }

        #[test]
        fn binding_requires_private_owned_directory_and_removes_only_its_socket() {
            let directory = TempDir::new();
            let path = directory.socket("status.sock");
            let status = StatusIpc::bind(&path).expect("bind status socket");
            let metadata = fs::symlink_metadata(&path).expect("status socket metadata");
            assert!(metadata.file_type().is_socket());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            drop(status);
            assert!(!path.exists());
        }

        #[test]
        fn binding_refuses_a_group_writable_directory() {
            let directory = TempDir::new();
            fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o770))
                .expect("make directory group writable");
            assert!(matches!(
                StatusIpc::bind(&directory.socket("status.sock")),
                Err(error) if error.kind() == io::ErrorKind::Other
            ));
        }
    }
}

#[cfg(not(unix))]
mod platform {
    use super::*;

    pub struct StatusIpc;

    impl StatusIpc {
        pub fn bind(_: &Path) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "relay-local status is supported only on Unix",
            ))
        }

        pub async fn serve_next(&mut self, _: SnapshotSource<'_>) {}
    }

    pub async fn query(_: &Path) -> Result<RelayLocalStatus, StatusClientError> {
        Err(StatusClientError::Unsupported)
    }
}

pub use platform::StatusIpc;

pub async fn query(path: &Path) -> Result<RelayLocalStatus, StatusClientError> {
    platform::query(path).await
}
