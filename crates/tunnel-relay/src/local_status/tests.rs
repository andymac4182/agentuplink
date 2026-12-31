#[cfg(unix)]
use super::schema::MembershipStatus;
use super::schema::OwnerLeaseStatus;
#[cfg(unix)]
use super::schema::{StatusErrorCode, WireResponse};
use super::*;
use chrono::Utc;
#[cfg(unix)]
use std::time::Duration;
use tunnel_relay::{
    MembershipReadiness, MembershipSnapshot, RelayStatusSessionSnapshot, RelayStatusSnapshot,
    RelayStatusStreamCursorSnapshot, membership_runtime::RedactedMembershipSnapshot,
};

const MAX_SESSIONS: usize = tunnel_relay::MAX_RELAY_STATUS_SESSIONS;
const MAX_CURSORS: usize = tunnel_relay::MAX_RELAY_STATUS_STREAM_CURSORS_PER_SESSION;
const MAX_SESSION_ID_BYTES: usize = 256;
const MAX_NODE_ID_BYTES: usize = 128;

#[test]
fn projection_keeps_only_redacted_bounded_operator_fields() {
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
            session_budget_bytes_in_use: 42,
            retained_streams: 1,
            session_budget_bytes_limit: 256,
            control_queue_in_use: 2,
            control_queue_capacity: 16,
            active_data_queue_in_use: Some(3),
            active_data_queue_capacity: Some(64),
            candidate_data_queue_in_use: Some(4),
            candidate_data_queue_capacity: Some(64),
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
        readiness: MembershipReadiness::Ready,
        generation: 4,
        checkpoint_version: Some(8),
        checkpoint_expires_at: None,
        trust_expires_at: None,
        trust_deadline_ms: None,
        last_verified_at: None,
        membership_count: 1,
        active_peer_count: 1,
        memberships: vec![RedactedMembershipSnapshot {
            node_id: "node-visible".into(),
            record_version: 12,
            publisher_key_id: "SYNTHETIC_PUBLISHER_SECRET".into(),
            key_ids: vec!["SYNTHETIC_KEY_ID_SECRET".into()],
            spki_sha256: vec!["SYNTHETIC_DIGEST_SECRET".into()],
            valid_until: Utc::now(),
        }],
    };
    let projected = super::schema::project(&relay, Some(&membership));
    let json = serde_json::to_string(&projected).expect("encode projection");

    assert!(json.contains("tenant-visible"));
    assert!(json.contains("device-visible"));
    assert!(json.contains("session-visible"));
    assert!(json.contains("node-visible"));
    assert!(json.contains("\"phase\":\"draining\""));
    assert!(json.contains("\"owner_lease_remaining_ms\":80"));
    assert!(json.contains("\"relay_to_connector_emitted\":30"));
    assert!(json.contains("\"session_budget_bytes_in_use\":42"));
    assert!(json.contains("\"retained_streams\":1"));
    assert!(json.contains("\"control_queue_in_use\":2"));
    assert!(json.contains("\"active_data_queue_in_use\":3"));
    assert!(json.contains("\"candidate_data_queue_in_use\":4"));
    assert!(!json.contains("queue_messages"));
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
    let projected = super::schema::project(&relay, None);
    let session = &projected.sessions[0];
    assert_eq!(session.owner_lease_status, OwnerLeaseStatus::Unknown);
    assert_eq!(session.owner_lease_remaining_ms, None);
    assert_eq!(
        session.owner_write_unknown.as_deref(),
        Some("reply_timeout")
    );
}

#[test]
fn projection_uses_sorted_prefixes_and_preserves_omitted_totals() {
    let sessions = (0..=MAX_SESSIONS)
        .rev()
        .map(|index| RelayStatusSessionSnapshot {
            device_id: format!("device-{index:02}"),
            streams_total: MAX_CURSORS + 1,
            stream_cursors: (0..=MAX_CURSORS)
                .rev()
                .map(|stream_id| RelayStatusStreamCursorSnapshot {
                    stream_id: stream_id as u64,
                    ..RelayStatusStreamCursorSnapshot::default()
                })
                .collect(),
            ..RelayStatusSessionSnapshot::default()
        })
        .collect();
    let memberships = (0..=32)
        .rev()
        .map(|index| RedactedMembershipSnapshot {
            node_id: format!("node-{index:02}"),
            record_version: index as u64,
            publisher_key_id: String::new(),
            key_ids: Vec::new(),
            spki_sha256: Vec::new(),
            valid_until: Utc::now(),
        })
        .collect();
    let relay = RelayStatusSnapshot {
        sessions_total: MAX_SESSIONS + 1,
        sessions,
        ..RelayStatusSnapshot::default()
    };
    let membership = MembershipSnapshot {
        membership_count: 33,
        memberships,
        ..membership_snapshot_default()
    };
    let projected = super::schema::project(&relay, Some(&membership));

    assert_eq!(projected.sessions.len(), MAX_SESSIONS);
    assert!(projected.sessions_truncated);
    assert_eq!(projected.sessions[0].device_id, "device-00");
    assert_eq!(projected.sessions[0].stream_cursors.len(), MAX_CURSORS);
    assert_eq!(projected.sessions[0].stream_cursors[0].stream_id, 0);
    assert_eq!(projected.sessions[0].stream_cursors_total, MAX_CURSORS + 1);
    assert!(projected.sessions[0].stream_cursors_truncated);
    let membership = projected.membership.expect("project membership");
    assert_eq!(membership.memberships_total, 33);
    assert_eq!(membership.memberships.len(), 32);
    assert_eq!(membership.memberships[0].node_id, "node-00");
    assert!(membership.memberships_truncated);
}

fn membership_snapshot_default() -> MembershipSnapshot {
    MembershipSnapshot {
        readiness: MembershipReadiness::Ready,
        generation: 0,
        checkpoint_version: None,
        checkpoint_expires_at: None,
        trust_expires_at: None,
        trust_deadline_ms: None,
        last_verified_at: None,
        membership_count: 0,
        active_peer_count: 0,
        memberships: Vec::new(),
    }
}

#[cfg(unix)]
#[test]
fn maximum_legal_rows_encode_as_a_deterministic_bounded_success() {
    let sessions = (0..MAX_SESSIONS)
        .map(|index| RelayStatusSessionSnapshot {
            tenant_id: "00000000-0000-0000-0000-000000000000".to_owned(),
            device_id: format!("00000000-0000-0000-0000-{index:012x}"),
            session_id: format!("{index:02}{}", "s".repeat(MAX_SESSION_ID_BYTES - 2)),
            epoch: u64::MAX,
            phase: "draining",
            owner_lease_deadline_ms: Some(u64::MAX),
            owner_write_unknown: None,
            session_budget_bytes_in_use: usize::MAX,
            retained_streams: MAX_CURSORS,
            session_budget_bytes_limit: usize::MAX,
            control_queue_in_use: usize::MAX,
            control_queue_capacity: usize::MAX,
            active_data_queue_in_use: Some(usize::MAX),
            active_data_queue_capacity: Some(usize::MAX),
            candidate_data_queue_in_use: Some(usize::MAX),
            candidate_data_queue_capacity: Some(usize::MAX),
            streams_total: MAX_CURSORS,
            stream_cursors: (0..MAX_CURSORS)
                .rev()
                .map(|offset| RelayStatusStreamCursorSnapshot {
                    stream_id: u64::MAX - offset as u64,
                    relay_to_connector_emitted: u64::MAX,
                    relay_to_connector_acked: u64::MAX,
                    connector_to_relay_received: u64::MAX,
                    connector_to_relay_delivered: u64::MAX,
                })
                .collect(),
        })
        .collect();
    let relay = RelayStatusSnapshot {
        monotonic_now_ms: 0,
        sessions_total: MAX_SESSIONS,
        sessions,
    };
    let memberships = (0..32)
        .map(|index| RedactedMembershipSnapshot {
            node_id: format!("{index:02}{}", "n".repeat(MAX_NODE_ID_BYTES - 2)),
            record_version: u64::MAX,
            publisher_key_id: "SYNTHETIC_PUBLISHER_SECRET".into(),
            key_ids: vec!["SYNTHETIC_KEY_ID_SECRET".into()],
            spki_sha256: vec!["SYNTHETIC_DIGEST_SECRET".into()],
            valid_until: Utc::now(),
        })
        .collect();
    let membership = MembershipSnapshot {
        membership_count: 32,
        memberships,
        ..membership_snapshot_default()
    };
    let status = super::schema::project(&relay, Some(&membership));

    let first = super::unix::encode_response(Ok(status.clone())).expect("encode status");
    let second = super::unix::encode_response(Ok(status)).expect("encode status again");
    assert_eq!(first, second);
    assert!(first.len() <= MAX_RESPONSE_BYTES);
    let response: WireResponse = serde_json::from_slice(&first).expect("decode status response");
    let Ok(status) = response.result else {
        panic!("maximum legal rows must truncate to a successful response")
    };
    assert_eq!(status.sessions_total, MAX_SESSIONS);
    assert_eq!(status.sessions.len(), MAX_SESSIONS);
    assert_eq!(
        status
            .membership
            .as_ref()
            .expect("membership projection")
            .memberships_total,
        32
    );
    assert!(
        status.sessions_truncated
            || status
                .sessions
                .iter()
                .any(|session| session.stream_cursors_truncated)
            || status
                .membership
                .as_ref()
                .is_some_and(|membership| membership.memberships_truncated)
    );
    assert!(
        status
            .sessions
            .iter()
            .all(|session| session.stream_cursors_total == MAX_CURSORS)
    );
    assert!(
        !first
            .windows(b"SYNTHETIC_PUBLISHER_SECRET".len())
            .any(|window| window == b"SYNTHETIC_PUBLISHER_SECRET")
    );
}

#[cfg(unix)]
#[test]
fn response_falls_back_only_when_non_row_content_cannot_fit() {
    let status = RelayLocalStatus {
        schema_version: 1,
        sessions_total: 0,
        sessions_truncated: false,
        sessions: Vec::new(),
        membership: Some(MembershipStatus {
            readiness: "x".repeat(MAX_RESPONSE_BYTES),
            generation: 0,
            checkpoint_version: None,
            checkpoint_expires_at: None,
            trust_expires_at: None,
            active_peer_count: 0,
            memberships_total: 0,
            memberships_truncated: false,
            memberships: Vec::new(),
        }),
    };
    let bytes = super::unix::encode_response(Ok(status)).expect("encode bounded error response");
    let response: WireResponse = serde_json::from_slice(&bytes).expect("decode bounded error");
    assert!(bytes.len() <= MAX_RESPONSE_BYTES);
    assert_eq!(response.result, Err(StatusErrorCode::ResponseTooLarge));
}

#[cfg(unix)]
mod unix_tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
        path::PathBuf,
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
    fn peer_uid_check_refuses_another_user() {
        let uid = super::super::unix::test_effective_uid();
        assert!(super::super::unix::peer_is_authorized(uid, uid));
        assert!(!super::super::unix::peer_is_authorized(
            uid.wrapping_add(1),
            uid
        ));
    }

    #[tokio::test]
    async fn an_overlong_socket_path_is_invalid_not_unauthorized() {
        let path = PathBuf::from("x".repeat(MAX_SOCKET_PATH_BYTES + 1));
        let error = super::super::unix::query_for_uid(
            &path,
            super::super::unix::test_effective_uid(),
            Duration::from_millis(100),
        )
        .await
        .expect_err("overlong path must be rejected before connect");
        assert!(matches!(error, StatusClientError::InvalidPath));
    }

    #[tokio::test]
    async fn client_refuses_a_status_socket_served_by_another_uid() {
        let directory = TempDir::new();
        let path = directory.socket("status.sock");
        let listener = UnixListener::bind(&path).expect("bind fake status socket");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod socket");
        let expected_uid = super::super::unix::test_effective_uid().wrapping_add(1);
        let error =
            super::super::unix::query_for_uid(&path, expected_uid, Duration::from_millis(100))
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
        let error = super::super::unix::query_for_uid(
            &path,
            super::super::unix::test_effective_uid(),
            Duration::from_millis(100),
        )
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
        let error = super::super::unix::query_for_uid(
            &path,
            super::super::unix::test_effective_uid(),
            Duration::from_millis(25),
        )
        .await
        .expect_err("silent status server must time out");
        assert!(matches!(error, StatusClientError::Timeout));
        peer.abort();
        let _ = peer.await;
    }

    #[tokio::test]
    async fn binding_requires_private_owned_directory_and_removes_its_socket() {
        let directory = TempDir::new();
        let path = directory.socket("status.sock");
        let status = StatusIpc::bind(&path).expect("bind status socket");
        let metadata = fs::symlink_metadata(&path).expect("status socket metadata");
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        drop(status);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn binding_refuses_a_group_writable_directory() {
        let directory = TempDir::new();
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o770))
            .expect("make directory group writable");
        assert!(matches!(
            StatusIpc::bind(&directory.socket("status.sock")),
            Err(error) if error.kind() == io::ErrorKind::Other
        ));
    }

    #[tokio::test]
    async fn post_bind_metadata_failure_cleans_only_the_verified_socket() {
        let directory = TempDir::new();
        let path = directory.socket("status.sock");
        let listener = UnixListener::bind(&path).expect("bind test socket");
        let metadata = fs::symlink_metadata(&path).expect("read bound socket path");
        let identity = (metadata.dev(), metadata.ino());
        let error = super::super::unix::verify_bound_socket_path_with(
            &path,
            identity,
            super::super::unix::test_effective_uid(),
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected lstat failure",
                ))
            },
        )
        .expect_err("injected metadata failure must be returned");
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(
            !path.exists(),
            "the verified stale socket should be removed"
        );
        drop(listener);
    }

    #[tokio::test]
    async fn replacement_socket_survives_post_bind_validation_and_drop() {
        let directory = TempDir::new();
        let path = directory.socket("status.sock");
        let status = StatusIpc::bind(&path).expect("bind original status socket");
        fs::remove_file(&path).expect("unlink original socket path");
        let replacement = UnixListener::bind(&path).expect("bind replacement socket");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("set replacement socket mode");
        drop(status);
        let metadata = fs::symlink_metadata(&path).expect("replacement socket remains");
        assert!(metadata.file_type().is_socket());
        drop(replacement);
        fs::remove_file(&path).expect("remove replacement socket fixture");
    }
}
