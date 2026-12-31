use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(any(unix, test))]
use tunnel_relay::{
    MembershipSnapshot, RelayStatusSessionSnapshot, RelayStatusSnapshot,
    RelayStatusStreamCursorSnapshot,
};

#[cfg(unix)]
use super::MAX_RESPONSE_BYTES;

#[cfg(any(unix, test))]
pub(super) const SCHEMA_VERSION: u8 = 1;
#[cfg(any(unix, test))]
const MAX_SESSIONS: usize = tunnel_relay::MAX_RELAY_STATUS_SESSIONS;
#[cfg(any(unix, test))]
const MAX_STREAM_CURSORS_PER_SESSION: usize =
    tunnel_relay::MAX_RELAY_STATUS_STREAM_CURSORS_PER_SESSION;
#[cfg(any(unix, test))]
const MAX_MEMBERSHIPS: usize = 32;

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
    pub session_budget_bytes_in_use: usize,
    pub retained_streams: usize,
    pub session_budget_bytes_limit: usize,
    pub control_queue_in_use: usize,
    pub control_queue_capacity: usize,
    pub active_data_queue_in_use: Option<usize>,
    pub active_data_queue_capacity: Option<usize>,
    pub candidate_data_queue_in_use: Option<usize>,
    pub candidate_data_queue_capacity: Option<usize>,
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

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum StatusErrorCode {
    RateLimited,
    SnapshotUnavailable,
    ResponseTooLarge,
    InvalidRequest,
}

#[cfg(unix)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct WireResponse {
    pub schema_version: u8,
    pub result: Result<RelayLocalStatus, StatusErrorCode>,
}

#[cfg(unix)]
#[derive(Debug)]
pub enum StatusClientError {
    Absent,
    Unauthorized,
    InvalidPath,
    Timeout,
    Malformed,
    RateLimited,
    SnapshotUnavailable,
    ResponseTooLarge,
    #[cfg(not(unix))]
    Unsupported,
    Io,
}

#[cfg(unix)]
impl std::fmt::Display for StatusClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Absent => "relay status socket is absent or not accepting requests",
            Self::Unauthorized => "relay status socket belongs to or is served by another user",
            Self::InvalidPath => "relay status socket path is too long",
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

#[cfg(not(unix))]
#[derive(Debug)]
pub struct StatusClientError;

#[cfg(not(unix))]
impl std::fmt::Display for StatusClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("relay-local status is supported only on Unix")
    }
}

impl std::error::Error for StatusClientError {}

/// Project the actor-owned snapshot into the explicit, redacted wire schema.
/// Source rows and cursor rows are sorted before taking their bounded prefixes.
#[cfg(any(unix, test))]
pub(super) fn project(
    relay: &RelayStatusSnapshot,
    membership: Option<&MembershipSnapshot>,
) -> RelayLocalStatus {
    let mut selected_sessions: Vec<_> = relay.sessions.iter().collect();
    selected_sessions.sort_by(|left, right| {
        left.device_id
            .cmp(&right.device_id)
            .then_with(|| left.tenant_id.cmp(&right.tenant_id))
            .then_with(|| left.session_id.cmp(&right.session_id))
            .then_with(|| left.epoch.cmp(&right.epoch))
    });
    let sessions: Vec<_> = selected_sessions
        .into_iter()
        .take(MAX_SESSIONS)
        .map(|session| project_session(session, relay.monotonic_now_ms))
        .collect();
    let sessions_truncated =
        relay.sessions_total > sessions.len() || relay.sessions.len() > sessions.len();
    RelayLocalStatus {
        schema_version: SCHEMA_VERSION,
        sessions_total: relay.sessions_total,
        sessions_truncated,
        sessions,
        membership: membership.map(project_membership),
    }
}

#[cfg(any(unix, test))]
fn project_session(session: &RelayStatusSessionSnapshot, monotonic_now_ms: u64) -> SessionStatus {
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
    let mut cursors: Vec<_> = session.stream_cursors.iter().collect();
    cursors.sort_by_key(|cursor| cursor.stream_id);
    let stream_cursors: Vec<_> = cursors
        .into_iter()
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
        session_budget_bytes_in_use: session.session_budget_bytes_in_use,
        retained_streams: session.retained_streams,
        session_budget_bytes_limit: session.session_budget_bytes_limit,
        control_queue_in_use: session.control_queue_in_use,
        control_queue_capacity: session.control_queue_capacity,
        active_data_queue_in_use: session.active_data_queue_in_use,
        active_data_queue_capacity: session.active_data_queue_capacity,
        candidate_data_queue_in_use: session.candidate_data_queue_in_use,
        candidate_data_queue_capacity: session.candidate_data_queue_capacity,
        stream_cursors_total: session.streams_total,
        stream_cursors_truncated: session.streams_total > stream_cursors.len()
            || session.stream_cursors.len() > stream_cursors.len(),
        stream_cursors,
    }
}

#[cfg(any(unix, test))]
fn project_cursor(stream: &RelayStatusStreamCursorSnapshot) -> StreamCursorStatus {
    StreamCursorStatus {
        stream_id: stream.stream_id,
        relay_to_connector_emitted: stream.relay_to_connector_emitted,
        relay_to_connector_acked: stream.relay_to_connector_acked,
        connector_to_relay_received: stream.connector_to_relay_received,
        connector_to_relay_delivered: stream.connector_to_relay_delivered,
    }
}

#[cfg(any(unix, test))]
fn project_membership(snapshot: &MembershipSnapshot) -> MembershipStatus {
    let mut memberships: Vec<_> = snapshot.memberships.iter().collect();
    memberships.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    let memberships: Vec<_> = memberships
        .into_iter()
        .take(MAX_MEMBERSHIPS)
        .map(|membership| MembershipRecordStatus {
            node_id: membership.node_id.clone(),
            record_version: membership.record_version,
            expires_at: membership.valid_until,
        })
        .collect();
    MembershipStatus {
        readiness: snapshot.readiness.code().to_owned(),
        generation: snapshot.generation,
        checkpoint_version: snapshot.checkpoint_version,
        checkpoint_expires_at: snapshot.checkpoint_expires_at,
        trust_expires_at: snapshot.trust_expires_at,
        active_peer_count: snapshot.active_peer_count,
        memberships_total: snapshot.membership_count,
        memberships_truncated: snapshot.membership_count > memberships.len()
            || snapshot.memberships.len() > memberships.len(),
        memberships,
    }
}

#[cfg(any(unix, test))]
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

#[cfg(any(unix, test))]
fn known_owner_write_cause(cause: &'static str) -> Option<&'static str> {
    match cause {
        "reply_timeout" | "connection_lost" | "invalid_reply" | "unknown" => Some(cause),
        _ => Some("unknown"),
    }
}

/// Remove one deterministic suffix row. Counts are source totals and remain
/// untouched; each affected truncation flag is latched on.
#[cfg(unix)]
pub(super) fn trim_one_row(status: &mut RelayLocalStatus) -> bool {
    if let Some(session) = status
        .sessions
        .iter_mut()
        .rev()
        .find(|session| !session.stream_cursors.is_empty())
    {
        session.stream_cursors.pop();
        session.stream_cursors_truncated = true;
        return true;
    }
    if let Some(membership) = status.membership.as_mut()
        && membership.memberships.pop().is_some()
    {
        membership.memberships_truncated = true;
        return true;
    }
    if status.sessions.pop().is_some() {
        status.sessions_truncated = true;
        return true;
    }
    false
}

#[cfg(unix)]
pub(super) fn is_within_response_limit(length: usize) -> bool {
    length <= MAX_RESPONSE_BYTES
}
