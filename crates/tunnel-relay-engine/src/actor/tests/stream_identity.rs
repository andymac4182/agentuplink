use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::{Arc, atomic::AtomicU64},
};

use super::runtime::CarrierContext;
use super::{
    AUTHORITY_UNAVAILABLE, CarrierKey, ChallengeAuthorizationResult, ControlOutbound,
    ControlRegistration, DataCarrier, DataOutbound, DataRegistration, DeviceChallenge, DeviceScope,
    DeviceSession, DispatchRequest, IssuedMap, M2Stream, MAX_OWNER_UNREGISTER_EVENTS,
    MAX_RECHECKS_IN_FLIGHT, MAX_ROTATION_TOMBSTONES, MaintenanceAuthorityCategory,
    MaintenanceAuthorityFailure, MaintenanceAuthorityOperation, MaintenanceBacklog,
    OwnerUnregisterKind, PeerFaultCause, QueueBudget, RecoveryRuntime, RelayActor, RelayError,
    RelayHandle, RotationJournalDecision, RotationRuntime, SessionIdentity, SessionKey,
    TerminalCleanupDispatcher, UserSessionScope, allocate_stream_id,
    maintenance_authority_category,
};
use chrono::{Duration, Utc};
use tokio::sync::{mpsc, oneshot};
use tunnel_catalog::{
    ApprovedJwk, AttachmentTicket, AttachmentTicketLocator, AuthenticatedConsumer, Catalog,
    CatalogError, CatalogFixture, CredentialRecord, DeviceIdentity, FixtureDevice, GrantSnapshot,
    GrantSpec, MembershipRecord, MembershipRole, MemoryCatalog, OidcConfig, OidcVerifier,
    OwnerClaim, OwnerClaimRequest, OwnerToken, PermissionSet, ServiceSpec, SharedCatalog,
    TenantRecord, UserRecord,
};
use tunnel_protocol::control_journal::ControlJournal;
use tunnel_protocol::rotation::{RotationConfig, RotationPhase, RotationState};
use tunnel_protocol::rotation_control::{
    DataAttachmentPurpose, DrainProof, FenceSnapshot, RotateAborted, RotateRequest,
    RotationAttemptIdentity, StreamRoster,
};
use tunnel_protocol::{ControlMessage, Direction, Frame, FrameKind, StreamState};
use uuid::Uuid;

#[test]
fn m2_ack_filter_replies_only_to_sequenced_frames() {
    for (kind, expected) in [
        (FrameKind::Data, true),
        (FrameKind::Fin, true),
        (FrameKind::Reset, true),
        (FrameKind::Ack, false),
        (FrameKind::WindowUpdate, false),
    ] {
        assert_eq!(
            super::RelayActor::should_ack_m2_frame(kind),
            expected,
            "unexpected ACK feedback policy for {kind:?}"
        );
    }
}

#[tokio::test]
async fn m2_ack_feedback_replies_to_data_and_duplicate_but_not_control() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(1);
    let device_id = Uuid::from_u128(2);
    let service_id = Uuid::from_u128(3);
    let principal_id = Uuid::from_u128(4);
    let stream_id = 7;
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "ack-feedback".to_owned(),
        epoch: 1,
    });
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(5),
        spki_fingerprint: "test-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 1,
        connection_id: "ack-feedback-data".to_owned(),
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let sequence = StreamState::new(stream_id, crate::wire::M2_INITIAL_WINDOW_BYTES as u64)
        .expect("valid M2 stream sequence");
    {
        let session = actor.sessions.get_mut(&key.scope()).expect("test session");
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
        session.streams.insert(
            stream_id,
            Box::new(M2Stream {
                open_message_id: "ack-feedback-open".to_owned(),
                operation_id: "ack-feedback-op".to_owned(),
                request_id: None,
                service_id,
                consumer,
                grant: crate::actor::grant_digests::GrantDigests::default()
                    .bind_stream(grant, None)
                    .0,
                sequence,
                response_bytes: Vec::new(),
                response_records: Default::default(),
                orphaned_response_records: 0,
                echo_credit_owed: 0,
                credit_reissue_pending: false,
                late_response_records: 0,
                send_bytes: 0,
                receive_bytes: 0,
                opened_at: std::time::Instant::now(),
                authorized_until: None,
                consumer_expires_at: now + Duration::minutes(1),
                challenge_id: None,
                authorization_in_flight: false,
                authorization_started_at_ms: None,
                authorization_deadline_ms: None,
                authorization_admission_deadline_ms: None,
                pending_records: Default::default(),
                pending_record_bytes: 0,
                budget_bytes: 0,
                terminal: false,
                pending_terminal: None,
                terminal_fin_failure: false,
                clean_close: Default::default(),
                admission: crate::actor::StreamAdmission::Admitted,
                credit_held: false,
                closed: tokio_util::sync::CancellationToken::new(),
                admission_deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
                authorization_failure_code: None,
                http: None,
                open_refusal: Default::default(),
            }),
        );
    }

    actor
        .inbound_m2_stream_data(
            carrier.clone(),
            Frame::ack(key.epoch, carrier.generation, stream_id, 0),
            false,
        )
        .await;
    assert!(matches!(
        data_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    actor
        .inbound_m2_stream_data(
            carrier.clone(),
            Frame::window_update(
                key.epoch,
                carrier.generation,
                stream_id,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            ),
            false,
        )
        .await;
    assert!(matches!(
        data_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let data = Frame::data(
        key.epoch,
        carrier.generation,
        stream_id,
        1,
        0,
        vec![1, 2, 3],
    );
    for (label, frame) in [("first DATA", data.clone()), ("duplicate DATA", data)] {
        actor
            .inbound_m2_stream_data(carrier.clone(), frame, false)
            .await;
        let Some(DataOutbound::Binary(mut queued)) = data_rx.recv().await else {
            panic!("{label} did not produce an ACK");
        };
        let ack = Frame::decode(queued.as_slice()).expect("encoded ACK frame");
        assert_eq!(ack.kind, FrameKind::Ack, "{label} response kind");
        assert_eq!(ack.stream_id, stream_id, "{label} response stream");
        assert_eq!(ack.ack, 1, "{label} response cursor");
        queued.release();
    }
}

#[tokio::test]
async fn m2_maximum_records_wait_for_absolute_credit_without_partial_terminal() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(11);
    let device_id = Uuid::from_u128(12);
    let service_id = Uuid::from_u128(13);
    let principal_id = Uuid::from_u128(14);
    let stream_id = 9;
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "credit-retry".to_owned(),
        epoch: 1,
    });
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(15),
        spki_fingerprint: "credit-retry-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 1,
        connection_id: "credit-retry-data".to_owned(),
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let sequence = StreamState::new(stream_id, crate::wire::M2_INITIAL_WINDOW_BYTES as u64)
        .expect("valid M2 stream sequence");
    {
        let session = actor.sessions.get_mut(&key.scope()).expect("test session");
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
        session.streams.insert(
            stream_id,
            Box::new(M2Stream {
                open_message_id: "credit-retry-open".to_owned(),
                operation_id: "credit-retry-op".to_owned(),
                request_id: None,
                service_id,
                consumer,
                grant: crate::actor::grant_digests::GrantDigests::default()
                    .bind_stream(grant, None)
                    .0,
                sequence,
                response_bytes: Vec::new(),
                response_records: Default::default(),
                orphaned_response_records: 0,
                echo_credit_owed: 0,
                credit_reissue_pending: false,
                late_response_records: 0,
                send_bytes: 0,
                receive_bytes: 0,
                opened_at: std::time::Instant::now(),
                authorized_until: Some(
                    std::time::Instant::now() + std::time::Duration::from_secs(60),
                ),
                consumer_expires_at: now + Duration::minutes(1),
                challenge_id: None,
                authorization_in_flight: false,
                authorization_started_at_ms: None,
                authorization_deadline_ms: None,
                authorization_admission_deadline_ms: None,
                pending_records: Default::default(),
                pending_record_bytes: 0,
                budget_bytes: 0,
                terminal: false,
                pending_terminal: None,
                terminal_fin_failure: false,
                clean_close: Default::default(),
                admission: crate::actor::StreamAdmission::Admitted,
                credit_held: false,
                closed: tokio_util::sync::CancellationToken::new(),
                admission_deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
                authorization_failure_code: None,
                http: None,
                open_refusal: Default::default(),
            }),
        );
    }

    let maximum = vec![0xA5; crate::wire::MAX_BODY_BYTES];
    let mut response_receivers = Vec::new();
    for _ in 0..3 {
        let (response, receiver) = oneshot::channel();
        actor.write_echo_stream(
            key.clone(),
            stream_id,
            "credit-retry-op".to_owned(),
            maximum.clone(),
            response,
        );
        response_receivers.push(receiver);
    }

    let record_len = u64::try_from(maximum.len() + 4).expect("record length fits u64");
    {
        let stream = actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.streams.get(&stream_id))
            .expect("M2 stream remains active");
        assert_eq!(
            stream
                .sequence
                .direction(Direction::RelayToConnector)
                .last_emitted(),
            2
        );
        assert_eq!(stream.pending_records.len(), 2);
        assert_eq!(stream.pending_record_bytes, maximum.len() * 2);
        assert!(!stream.terminal);
    }
    for expected_sequence in 1..=2 {
        let Some(DataOutbound::Binary(mut bytes)) = data_rx.recv().await else {
            panic!("initial maximum record frame {expected_sequence} missing");
        };
        let frame = Frame::decode(bytes.as_slice()).expect("initial DATA frame decodes");
        assert_eq!(frame.kind, FrameKind::Data);
        assert_eq!(frame.sequence, expected_sequence);
        bytes.release();
    }

    let expanded_credit = record_len * 3;
    actor
        .inbound_m2_stream_data(
            carrier,
            Frame::window_update(key.epoch, 1, stream_id, expanded_credit),
            false,
        )
        .await;

    let stream = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&stream_id))
        .expect("M2 stream remains active after credit update");
    assert_eq!(stream.pending_records.len(), 0);
    assert_eq!(stream.pending_record_bytes, 0);
    assert_eq!(
        stream
            .sequence
            .direction(Direction::RelayToConnector)
            .last_emitted(),
        6
    );
    assert!(!stream.terminal);
    assert_eq!(
        stream
            .sequence
            .direction(Direction::RelayToConnector)
            .send_credit(),
        expanded_credit
    );

    for expected_sequence in 3..=6 {
        let Some(DataOutbound::Binary(mut bytes)) = data_rx.recv().await else {
            panic!("retried maximum record frame {expected_sequence} missing");
        };
        let frame = Frame::decode(bytes.as_slice()).expect("retried DATA frame decodes");
        assert_eq!(frame.kind, FrameKind::Data);
        assert_eq!(frame.sequence, expected_sequence);
        bytes.release();
    }
    assert!(matches!(
        data_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(response_receivers);
}

pub(super) fn shared_device_fixture() -> (CatalogFixture, Uuid, Uuid, Uuid, String, String) {
    let tenant_a = Uuid::from_u128(1);
    let tenant_b = Uuid::from_u128(2);
    let user_a = Uuid::from_u128(11);
    let user_b = Uuid::from_u128(12);
    let device_id = Uuid::from_u128(21);
    let service_id = Uuid::from_u128(31);
    let credential_a = Uuid::from_u128(41);
    let credential_b = Uuid::from_u128(42);
    let spki_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let spki_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let now = Utc::now();
    let permissions = || PermissionSet {
        operations: BTreeSet::from(["echo:invoke".to_owned()]),
    };
    let service = |tenant_id| ServiceSpec {
        tenant_id,
        device_id,
        service_id,
        service_type: "echo".to_owned(),
        display_name: "Echo".to_owned(),
        capabilities: serde_json::json!({"operations": ["echo:invoke"]}),
        version: 1,
        active: true,
    };
    let grant = |tenant_id, principal_id| GrantSpec {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        permissions: permissions(),
        constraints: serde_json::json!({}),
        expires_at: Some(now + Duration::hours(1)),
        active: true,
    };
    let fixture = CatalogFixture {
        tenants: vec![
            TenantRecord {
                tenant_id: tenant_a,
                display_name: "tenant-a".to_owned(),
                active: true,
            },
            TenantRecord {
                tenant_id: tenant_b,
                display_name: "tenant-b".to_owned(),
                active: true,
            },
        ],
        users: vec![
            UserRecord {
                user_id: user_a,
                display_name: "Alice".to_owned(),
            },
            UserRecord {
                user_id: user_b,
                display_name: "Bob".to_owned(),
            },
        ],
        identities: Vec::new(),
        memberships: vec![
            MembershipRecord {
                tenant_id: tenant_a,
                user_id: user_a,
                role: MembershipRole::Member,
                active: true,
            },
            MembershipRecord {
                tenant_id: tenant_b,
                user_id: user_b,
                role: MembershipRole::Member,
                active: true,
            },
        ],
        devices: vec![
            FixtureDevice {
                tenant_id: tenant_a,
                device_id,
                owner_user_id: user_a,
                display_name: "Alice Mac".to_owned(),
                active: true,
                last_seen_at: Some(now),
            },
            FixtureDevice {
                tenant_id: tenant_b,
                device_id,
                owner_user_id: user_b,
                display_name: "Bob Mac".to_owned(),
                active: true,
                last_seen_at: Some(now),
            },
        ],
        credentials: vec![
            CredentialRecord {
                tenant_id: tenant_a,
                device_id,
                credential_id: credential_a,
                spki_fingerprint: spki_a.to_owned(),
                serial: Some("a".to_owned()),
                not_before: now - Duration::seconds(1),
                expires_at: now + Duration::hours(1),
                revoked_at: None,
                active: true,
            },
            CredentialRecord {
                tenant_id: tenant_b,
                device_id,
                credential_id: credential_b,
                spki_fingerprint: spki_b.to_owned(),
                serial: Some("b".to_owned()),
                not_before: now - Duration::seconds(1),
                expires_at: now + Duration::hours(1),
                revoked_at: None,
                active: true,
            },
        ],
        services: vec![service(tenant_a), service(tenant_b)],
        grants: vec![grant(tenant_a, user_a), grant(tenant_b, user_b)],
    };
    (
        fixture,
        device_id,
        tenant_a,
        tenant_b,
        spki_a.to_owned(),
        spki_b.to_owned(),
    )
}

/// M6-C38: a HELLO naming another protocol major is refused with its own
/// typed error -- checked before the identity, so a device on another
/// major is told that and not that its identity is wrong -- and the
/// relay's own major is admitted past this check.
#[test]
fn a_hello_on_another_protocol_major_is_a_typed_refusal() {
    let device_id = Uuid::new_v4();
    let mut other = hello(device_id, "m6c38-major");
    other.protocol_major = u16::from(crate::PROTOCOL_MAJOR) + 1;
    assert!(matches!(
        super::validate_hello(&other, device_id),
        Err(RelayError::UnsupportedProtocolMajor)
    ));
    assert!(matches!(
        super::validate_hello(&other, Uuid::new_v4()),
        Err(RelayError::UnsupportedProtocolMajor)
    ));
    assert!(super::validate_hello(&hello(device_id, "m6c38-same"), device_id).is_ok());
}

pub(super) fn hello(device_id: Uuid, message_id: &str) -> tunnel_protocol::Hello {
    let mut hello = tunnel_protocol::Hello::new(
        message_id,
        device_id.to_string(),
        u16::from(crate::PROTOCOL_MAJOR),
        0,
    );
    hello.features.push("echo".to_owned());
    hello
}

/// EC-061 correlation identity for a fault tuple raised against the owner
/// state the test is about to unregister.
fn ec061_fault_context(key: &SessionKey) -> crate::peer_fault_diagnostics::PeerFaultContext {
    crate::peer_fault_diagnostics::PeerFaultContext {
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        session_id: Some(key.session_id.clone()),
        owner_epoch: Some(key.epoch),
        owner_node_id: Some("test-node".to_owned()),
        service_id: None,
        request_id: None,
    }
}

pub(super) fn ec061_identity(key: &SessionKey, now: chrono::DateTime<Utc>) -> DeviceIdentity {
    DeviceIdentity {
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        owner_user_id: Uuid::from_u128(4),
        credential_id: Uuid::from_u128(5),
        spki_fingerprint: "test-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    }
}

/// EC-061 ordering clause, data-carrier leg.  The relay records the peer
/// fault tuple and then unregisters the forwarded data carrier the tuple
/// refers to.  Both events draw from one diagnostic clock, so the ordering
/// is decidable instead of merely coexistent.
#[tokio::test]
async fn peer_fault_tuple_is_sequenced_before_the_data_carrier_it_refers_to_is_unregistered() {
    let now = Utc::now();
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: "ec061-carrier".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(ec061_identity(&key, now), key.clone());
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 1,
        connection_id: "ec061-carrier-data".to_owned(),
    };
    {
        let session = actor.sessions.get_mut(&key.scope()).expect("test session");
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }

    // This mirrors the owner-side peer data close path exactly: the
    // record call precedes `disconnect_data` for the same carrier.
    actor.peer_fault_diagnostics.record(
        &ec061_fault_context(&key),
        crate::peer_fault_diagnostics::PeerFaultRole::Owner,
        crate::PeerOpenDiagnosticStage::Body,
        PeerFaultCause::Closed,
    );
    actor.disconnect_data(carrier).await;

    let session = actor.sessions.get(&key.scope()).expect("session retained");
    assert!(
        session.active_carrier.is_none() && session.data_tx().is_none(),
        "the data carrier registration is actually gone"
    );

    let snapshot = actor.snapshot();
    let unregister = snapshot
        .owner_unregister_events
        .iter()
        .find(|event| {
            event.kind == OwnerUnregisterKind::DataCarrier
                && event.session_id == key.session_id
                && event.device_id == key.device_id.to_string()
                && event.epoch == key.epoch
        })
        .expect("data carrier tombstone retained after the unregister");
    let fault = snapshot
        .peer_fault_diagnostics
        .last_by_stage
        .get("body")
        .expect("fault tuple retained for the carrier");
    assert_eq!(fault.session_id.as_deref(), Some(key.session_id.as_str()));
    assert!(
        fault.sequence < unregister.sequence,
        "fault tuple {} must be sequenced before the unregister {} it refers to",
        fault.sequence,
        unregister.sequence,
    );
    assert!(
        fault.observed_at_ms <= unregister.unregistered_at_ms,
        "fault tuple timestamp {} must not follow the unregister timestamp {}",
        fault.observed_at_ms,
        unregister.unregistered_at_ms,
    );
}

/// EC-061 ordering clause, session leg, with its own negative control: a
/// tuple recorded after the session is removed lands on the far side of
/// the same tombstone, so the assertion above is not vacuous.
#[tokio::test]
async fn session_unregister_separates_fault_tuples_recorded_before_and_after_it() {
    let now = Utc::now();
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: "ec061-session".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(ec061_identity(&key, now), key.clone());
    let context = ec061_fault_context(&key);

    actor.peer_fault_diagnostics.record(
        &context,
        crate::peer_fault_diagnostics::PeerFaultRole::Owner,
        crate::PeerOpenDiagnosticStage::Body,
        PeerFaultCause::Closed,
    );
    actor.close_session(&key, "CONTROL_CLOSED").await;
    assert!(!actor.sessions.contains_key(&key.scope()));
    // Negative control: the same tuple shape, recorded after the removal.
    actor.peer_fault_diagnostics.record(
        &context,
        crate::peer_fault_diagnostics::PeerFaultRole::Owner,
        crate::PeerOpenDiagnosticStage::Head,
        PeerFaultCause::Closed,
    );

    let snapshot = actor.snapshot();
    let unregister = snapshot
        .owner_unregister_events
        .iter()
        .find(|event| {
            event.kind == OwnerUnregisterKind::Session && event.session_id == key.session_id
        })
        .expect("session tombstone retained after removal");
    let before = snapshot
        .peer_fault_diagnostics
        .last_by_stage
        .get("body")
        .expect("tuple recorded before the unregister");
    let after = snapshot
        .peer_fault_diagnostics
        .last_by_stage
        .get("head")
        .expect("tuple recorded after the unregister");
    assert!(
        before.sequence < unregister.sequence,
        "tuple {} recorded before the removal must precede the tombstone {}",
        before.sequence,
        unregister.sequence,
    );
    assert!(
        after.sequence > unregister.sequence,
        "tuple {} recorded after the removal must follow the tombstone {}; \
         an assertion that cannot fail here proves nothing",
        after.sequence,
        unregister.sequence,
    );
    assert_eq!(unregister.tenant_id, key.tenant_id.to_string());
    assert_eq!(unregister.epoch, key.epoch);
}

/// The tombstone ring is fixed-size: unbounded unregister churn cannot
/// grow the retained state.
#[test]
fn owner_unregister_tombstones_stay_bounded_under_churn() {
    let now = Utc::now();
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: "ec061-churn".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(ec061_identity(&key, now), key.clone());
    let overflow = MAX_OWNER_UNREGISTER_EVENTS + 7;
    for _ in 0..overflow {
        let event = RelayActor::owner_unregister_event(
            &actor.peer_fault_diagnostics,
            key.tenant_id,
            &key,
            OwnerUnregisterKind::Session,
        );
        actor.retain_owner_unregister_event(event);
    }
    assert_eq!(
        actor.owner_unregister_events.len(),
        MAX_OWNER_UNREGISTER_EVENTS
    );
    // The ring keeps the newest window, and the sequence is monotonic.
    let sequences: Vec<u64> = actor
        .owner_unregister_events
        .iter()
        .map(|event| event.sequence)
        .collect();
    assert_eq!(sequences.first().copied(), Some(8));
    assert_eq!(sequences.last().copied(), Some(overflow as u64));
    assert!(sequences.windows(2).all(|pair| pair[0] < pair[1]));
}

/// **Task row M6-C189 (review of #233).** `close_all` drains the owner
/// backlog without sealing it: the supervisor drains again after the
/// actor ends, so an owner kept between the two must still be kept, not
/// refused. Only the supervisor's final drain seals. Red if `close_all`
/// passes `seal = true`.
#[tokio::test]
async fn close_all_leaves_the_owner_backlog_open_for_the_supervisor() {
    let now = Utc::now();
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: "c189-close-all".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(ec061_identity(&key, now), key.clone());
    let backlog = actor.owner_backlog.clone();
    actor.close_all().await;
    assert!(
        !backlog.is_sealed(),
        "close_all sealed the backlog before the supervisor's drain"
    );
    let late = OwnerToken {
        deployment_incarnation: "test-incarnation".to_owned(),
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        node_id: "test-node".to_owned(),
        boot_id: "test-boot".to_owned(),
        session_id: "late".to_owned(),
        epoch: 2,
    };
    assert_eq!(
        backlog.try_keep(super::OwnerCleanupItem::Token(late)),
        super::BacklogKeep::Kept,
        "an owner kept after close_all must wait for the supervisor"
    );
}

/// The data writer is the active carrier's own sender: a session has
/// both or neither.
#[tokio::test]
async fn the_data_writer_exists_exactly_while_a_carrier_is_active() {
    let now = Utc::now();
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: "carrier-writer".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(ec061_identity(&key, now), key.clone());
    let session = actor.sessions.get_mut(&key.scope()).expect("session");
    assert!(session.active_carrier.is_none() && session.data_tx().is_none());

    let (data_tx, _data_rx) = mpsc::channel(1);
    session.attach_data_for_test(data_tx.clone());
    assert!(
        session
            .data_tx()
            .is_some_and(|writer| writer.same_channel(&data_tx))
    );
    let carrier = session.active_carrier.as_ref().expect("active carrier");
    assert_eq!(
        carrier.context,
        CarrierContext::new(key.session_id.clone(), key.epoch, 1, "test-data")
    );

    session.active_carrier = None;
    assert!(session.data_tx().is_none());
}

pub(super) fn admitted_control_actor(
    identity: DeviceIdentity,
    key: SessionKey,
) -> (RelayActor, ControlRegistration) {
    let oidc_key = ApprovedJwk::from_ed25519_der("test", &[0_u8; 32]).expect("test OIDC key");
    let oidc_config = OidcConfig::new(
        "https://issuer.example",
        ["audience".to_owned()],
        vec![oidc_key],
    )
    .expect("test OIDC config");
    let options = super::RelayOptions::new(Arc::new(
        OidcVerifier::new(oidc_config).expect("test OIDC verifier"),
    ));
    let owner = OwnerToken {
        deployment_incarnation: "test-incarnation".to_owned(),
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        node_id: "test-node".to_owned(),
        boot_id: "test-boot".to_owned(),
        session_id: key.session_id.clone(),
        epoch: key.epoch,
    };
    let (control_tx, control_rx) = mpsc::channel(options.limits.max_queue_messages);
    let queue_budget = QueueBudget::new(options.limits.max_queue_bytes);
    let session = DeviceSession {
        identity,
        owner,
        key: key.clone(),
        control_tx,
        silence_check: Default::default(),
        active_carrier: None,
        // Most tests go on as if the exit had its data socket.
        told_ready: true,
        generation: 1,
        connection_id: "test-data".to_owned(),
        profile: super::RuntimeProfile::M1,
        owner_fencing: super::OwnerFencing::NotRequired,
        next_stream_id: 1,
        pending: IssuedMap::default(),
        unary_tombstones: IssuedMap::default(),
        connector_rejected_log: Default::default(),
        streams: IssuedMap::default(),
        ended: std::collections::BTreeSet::new(),
        owner_id: std::sync::OnceLock::new(),
        forgotten_stream_through: 0,
        late_resets: Default::default(),
        owner_forget_deadline: crate::actor::FailClosedDeadline::Idle,
        terminal_fin_failure_deadline: crate::actor::FailClosedDeadline::Idle,
        owed_acks: Default::default(),
        terminal_fin_failed_at: Default::default(),
        flow_control_owed_deadline: crate::actor::FailClosedDeadline::Idle,
        http_credit_waiting: VecDeque::new(),
        http_freeze_published: false,
        rotation: None,
        last_rotation: std::time::Instant::now(),
        joined: std::time::Instant::now(),
        rotation_deferred_since: None,
        rotation_unready_since: None,
        rotations_completed: 0,
        total_replayed_frames: 0,
        last_activated_recovery_reason: None,
        queued_bytes: 0,
        queue_budget: queue_budget.clone(),
        settled: Default::default(),
        last_lease_renewal: std::time::Instant::now(),
        lease_maintenance: crate::actor::LeaseMaintenance::Idle,
        closed: false,
        end: Default::default(),
        principal_sessions_end: false,
        http_windows: super::http_stream::HttpWindows::legacy(crate::wire::M2_INITIAL_WINDOW_BYTES),
        candidate_failure_reports: false,
        warm: Default::default(),
        freeze_timing: Default::default(),
        http_openings: Default::default(),
        http_response_growth: false,
        http_body_zstd: false,
        round_trip: Arc::new(crate::round_trip::RoundTrip::new()),
        http_reclaim: Default::default(),
        http_retirement: None,
        max_roster_entries: tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES,
        idle_park: super::idle_park::SessionPark::default(),
        parked_rotation: None,
    };
    let (command_tx, command_rx) = mpsc::channel(4);
    let (terminal_tx, terminal_cleanup_rx) = mpsc::channel(super::TERMINAL_CLEANUP_BATCH);
    let dispatcher = TerminalCleanupDispatcher::new(terminal_tx);
    let mut sessions = IssuedMap::default();
    sessions.insert(key.scope(), Box::new(session));
    let mut active_sessions_by_user = HashMap::new();
    for session in sessions.values().filter(|session| !session.closed) {
        let count = active_sessions_by_user
            .entry(UserSessionScope::from_identity(&session.identity))
            .or_default();
        *count += 1;
    }
    let (owner_backlog, owner_backlog_drain) =
        super::OwnerBacklog::new(super::CLEANUP_QUEUE_CAPACITY);
    let actor = RelayActor {
        local_tickets: false,
        #[cfg(test)]
        dispatch_race_delay: None,
        options,
        catalog: Arc::new(MemoryCatalog::new()) as SharedCatalog,
        command_tx,
        rx: command_rx,
        terminal_cleanup_rx,
        terminal_cleanup_overflowed: dispatcher.overflowed.clone(),
        draining: Vec::new(),
        fault: tokio_util::sync::CancellationToken::new(),
        terminal_cleanup_notify: dispatcher.notify.clone(),
        sessions,
        active_sessions_by_user,
        connector_rejected_tenants: Default::default(),
        registering: Default::default(),
        pending_registering: Default::default(),
        tickets: Default::default(),
        owner_forgets: Default::default(),
        principal_watches: Default::default(),
        lifetime_application_dispatches: 0,
        control_registration_conflicts: 0,
        maintenance_backlog: MaintenanceBacklog::default(),
        maintenance_in_flight: 0,
        held_checks: Default::default(),
        renewal_repeat_turns: Arc::new(tokio::sync::Semaphore::new(
            super::renewal_repeat::REPEATS_IN_FLIGHT,
        )),
        admission_turns: Arc::default(),
        maintenance_cursor: None,
        pause_watch: Default::default(),
        device_watch: Default::default(),
        rotation_deadline_events: VecDeque::new(),
        owner_unregister_events: VecDeque::new(),
        session_terminal_events: VecDeque::new(),
        stream_terminal_events: VecDeque::new(),
        stream_terminal_receipt_events: VecDeque::new(),
        consumer_chunk_reads: Arc::new(AtomicU64::new(0)),
        consumer_write_diagnostics: super::ConsumerWriteDiagnostics::default(),
        peer_transport_diagnostics: super::PeerTransportDiagnostics::default(),
        peer_consumer_diagnostics: super::PeerConsumerDiagnostics::default(),
        peer_fault_diagnostics: super::PeerFaultDiagnostics::default(),
        http_forward_diagnostics: super::HttpForwardDiagnostics::default(),
        http_owner_records: super::OwnerRecords::default(),
        grant_digests: Default::default(),
        wide_credit: super::http_stream::WideCredit::new(2_048),
        due_readers: Default::default(),
        http_maintenance: super::HttpMaintenance::default(),
        cleanup: None,
        owner_backlog,
        owner_backlog_notify: Arc::new(tokio::sync::Notify::new()),
        cleanup_state: super::ActorCleanupBequest::unsupervised(super::ActorCleanupState {
            claims: super::ClaimHandoffs::default(),
            backlog: owner_backlog_drain,
        }),
        background_tasks: tokio::task::JoinSet::new(),
        background_failure: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        owner_release_complete: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        maintenance_tick_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        lifecycle: super::ActorLifecycle::Running,
        leaving: None,
        drain: Arc::default(),
        freeze_hold: super::freeze_hold::FreezeHold::default(),
        deadline_wakes: super::deadline_wake::DeadlineWakes::default(),
        scheduled_rotation_refill: super::fleet_rotation::ScheduledRotationRefill::default(),
        rotation_phase_allocator: super::fleet_rotation::InitialRotationPhaseAllocator::default(),
        candidate_attach_readiness: tokio::sync::watch::channel(None).0,
        node_fence: crate::node_fence::NodeFence::new("test", "test", "test"),
        preparing_scan_sessions: 0,
        scheduled_rotations_deferred: 0,
        candidate_failure_reports: super::CandidateFailureReports::default(),
        warm_fleet: Default::default(),
        freeze_times: Default::default(),
        actor_load: Arc::default(),
    };
    (
        actor,
        ControlRegistration {
            silence_check: Default::default(),
            key,
            welcome: String::new(),
            rx: control_rx,
            max_roster_entries: tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES,
            round_trip: Arc::new(crate::round_trip::RoundTrip::new()),
            place: None,
        },
    )
}

/// M3-16 (review of #173): a revoked watch sends `PRINCIPAL_SESSIONS_END`
/// exactly once, naming this session, epoch, service and the consumer's
/// binding; a failed or still-authorized catalog read sends nothing; and
/// a connector that did not advertise the feature is never sent one.
#[test]
fn a_revoked_watch_sends_principal_sessions_end_once_and_only_when_supported() {
    let now = Utc::now();
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(11),
        device_id: Uuid::from_u128(12),
        session_id: "m3-16-watch".to_owned(),
        epoch: 3,
    });
    let service_id = Uuid::from_u128(13);
    let consumer = AuthenticatedConsumer {
        tenant_id: key.tenant_id,
        principal_id: Uuid::from_u128(14),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (mut actor, mut control) =
            admitted_control_actor(ec061_identity(&key, now), key.clone());
        let drain = |control: &mut ControlRegistration| {
            let mut kinds = Vec::new();
            while let Ok(ControlOutbound::Text(mut text)) = control.rx.try_recv() {
                text.release();
                kinds.push(tunnel_protocol::decode_control(text.as_bytes()).expect("decodes"));
            }
            kinds
        };

        // An older connector: nothing is sent, and the refusal is counted.
        actor.watch_principal(key.clone(), consumer.clone(), service_id, key.tenant_id);
        actor.finish_principal_watch(&key, service_id, consumer.principal_id, Ok(false));
        assert!(
            drain(&mut control).is_empty(),
            "an older connector is never sent it"
        );
        assert_eq!(
            actor
                .http_forward_diagnostics
                .snapshot(&actor.http_owner_records)
                .principal_sessions_end_unsupported,
            1
        );

        // A connector that advertised the feature.
        actor
            .sessions
            .get_mut(&key.scope())
            .expect("session")
            .principal_sessions_end = true;
        actor.watch_principal(key.clone(), consumer.clone(), service_id, key.tenant_id);
        // A failed read, and a read that still authorizes, send nothing.
        actor.finish_principal_watch(&key, service_id, consumer.principal_id, Err(()));
        actor.finish_principal_watch(&key, service_id, consumer.principal_id, Ok(true));
        assert!(drain(&mut control).is_empty(), "only a revocation sends it");
        actor.finish_principal_watch(&key, service_id, consumer.principal_id, Ok(false));
        let sent = drain(&mut control);
        assert_eq!(sent.len(), 1, "{sent:?}");
        let ControlMessage::PrincipalSessionsEnd(end) = &sent[0] else {
            panic!("expected PRINCIPAL_SESSIONS_END, got {:?}", sent[0]);
        };
        assert_eq!(end.session_id, key.session_id);
        assert_eq!(end.epoch, key.epoch);
        assert_eq!(end.service_id, service_id.to_string());
        assert_eq!(
            end.principal_binding,
            crate::http::forward::principal_binding(
                key.tenant_id,
                consumer.principal_id,
                key.device_id,
                service_id,
            )
        );
        // The watch is gone: a second revocation result sends nothing.
        actor.finish_principal_watch(&key, service_id, consumer.principal_id, Ok(false));
        assert!(drain(&mut control).is_empty(), "sent once");
        assert_eq!(
            actor
                .http_forward_diagnostics
                .snapshot(&actor.http_owner_records)
                .principal_sessions_end_sent,
            1
        );
    });
}

/// One admitted forwarded M2 echo stream after the real OPEN/OPENED
/// exchange, so terminal-latch regressions start from a live logical
/// stream with a committed data carrier.
struct TerminalLatchFixture {
    actor: RelayActor,
    control: ControlRegistration,
    data_rx: mpsc::Receiver<DataOutbound>,
    key: SessionKey,
    carrier: CarrierKey,
    registration: super::ConsumerStreamRegistration,
}

async fn open_terminal_latch_stream(label: &str, request_id: &str) -> TerminalLatchFixture {
    let wait = std::time::Duration::from_secs(1);
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(701);
    let device_id = Uuid::from_u128(702);
    let principal_id = Uuid::from_u128(703);
    let service_id = Uuid::from_u128(704);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(705),
        spki_fingerprint: format!("{label}-spki"),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: label.to_owned(),
        epoch: 7,
    });
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 3,
        connection_id: format!("{label}-carrier"),
    };
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.generation = carrier.generation;
        session.connection_id = carrier.connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 9,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream_with_request_id(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        Some(request_id.to_owned()),
        open_tx,
    );
    let registration = tokio::time::timeout(wait, open_rx)
        .await
        .expect("echo registration response timed out")
        .expect("echo registration response")
        .expect("echo stream admitted");
    registration.claim_admission();
    let Some(ControlOutbound::Text(mut open)) = tokio::time::timeout(wait, control.rx.recv())
        .await
        .expect("echo OPEN wait timed out")
    else {
        panic!("echo OPEN was not queued");
    };
    open.release();
    let open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&registration.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("OPEN correlation");
    tokio::time::timeout(
        wait,
        actor.inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                format!("{label}-opened"),
                open_message_id,
                key.session_id.clone(),
                key.epoch,
                registration.stream_id,
                registration.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        ),
    )
    .await
    .expect("OPENED handling timed out");
    TerminalLatchFixture {
        actor,
        control,
        data_rx,
        key,
        carrier,
        registration,
    }
}

/// Consume the relay FIN already queued by a close, answer it with the
/// connector's terminal FIN, observe the relay ACK, then observe the owner
/// STREAM_FORGET.  Queuing that FORGET is the real path that removes the
/// live logical stream from the session table.
async fn drive_connector_fin_and_owner_forget(fixture: &mut TerminalLatchFixture) {
    let wait = std::time::Duration::from_secs(1);
    let stream_id = fixture.registration.stream_id;
    let Some(DataOutbound::Binary(mut fin)) = tokio::time::timeout(wait, fixture.data_rx.recv())
        .await
        .expect("relay FIN wait timed out")
    else {
        panic!("relay FIN was not queued");
    };
    let fin_frame = Frame::decode(fin.as_slice()).expect("relay FIN decodes");
    assert_eq!(fin_frame.kind, FrameKind::Fin);
    assert_eq!(fin_frame.stream_id, stream_id);
    fin.release();
    tokio::time::timeout(
        wait,
        fixture.actor.inbound_m2_stream_data(
            fixture.carrier.clone(),
            Frame::fin(
                fixture.key.epoch,
                fixture.carrier.generation,
                stream_id,
                1,
                fin_frame.sequence,
            ),
            false,
        ),
    )
    .await
    .expect("connector FIN handling timed out");
    let Some(DataOutbound::Binary(mut ack)) = tokio::time::timeout(wait, fixture.data_rx.recv())
        .await
        .expect("connector FIN ACK wait timed out")
    else {
        panic!("connector FIN ACK was not queued");
    };
    assert_eq!(
        Frame::decode(ack.as_slice())
            .expect("connector FIN ACK decodes")
            .kind,
        FrameKind::Ack
    );
    ack.release();
    let Some(ControlOutbound::Text(mut forget)) =
        tokio::time::timeout(wait, fixture.control.rx.recv())
            .await
            .expect("owner STREAM_FORGET wait timed out")
    else {
        panic!("owner STREAM_FORGET was not queued");
    };
    let forget_message =
        super::wire::parse_control(forget.as_bytes()).expect("owner STREAM_FORGET decodes");
    forget.release();
    assert!(matches!(
        forget_message,
        ControlMessage::StreamForget(ref value)
            if value.stream_id == stream_id
                && value.operation_id == fixture.registration.operation_id
    ));
}

/// Task row E1-31, the owner's half, for a stream that was never
/// confirmed (since task row E1-27 its close withdraws the refresh offer
/// at once; the case with the offer live is
/// `e1_31_the_owner_forgets_a_cleanly_closed_stream_whose_refresh_read_is_in_flight`
/// in `actor_clean_close_refresh_tests.rs`).  A device challenge whose catalog
/// read is still in flight is no part of the owner's STREAM_FORGET
/// proof: once the stream has closed in both directions the FORGET is
/// the next control message, with the challenge unanswered.  A challenge
/// that arrives after the FORGET names a stream this owner no longer
/// holds and gets no answer at all.  The connector must therefore take a
/// FORGET for a stream whose challenge is outstanding
/// (`release_input_withheld_from_a_forgotten_stream` in the client).
#[tokio::test]
async fn e1_31_the_owner_forgets_a_closed_stream_without_answering_its_challenge() {
    let mut fixture =
        open_terminal_latch_stream("e1-31-forget-unanswered", "forwarded-request-731").await;
    let stream_id = fixture.registration.stream_id;
    let operation_id = fixture.registration.operation_id.clone();
    let (service_id, digest, revision) = fixture
        .actor
        .sessions
        .get(&fixture.key.scope())
        .and_then(|session| session.streams.get(&stream_id))
        .map(|stream| {
            let service_id = stream.service_id.to_string();
            (
                service_id.clone(),
                stream.grant.digest().to_owned(),
                stream.grant.revision(),
            )
        })
        .expect("the admitted stream");
    let challenge = |label: &str| {
        ControlMessage::AuthorizationChallenge(tunnel_protocol::AuthorizationChallenge::new(
            format!("{label}-message"),
            fixture.key.session_id.clone(),
            fixture.key.epoch,
            stream_id,
            format!("{label}-challenge"),
            format!("{label}-nonce"),
            service_id.clone(),
            digest.clone(),
            revision,
        ))
    };
    let in_flight = challenge("in-flight");
    let late = challenge("late");

    // The challenge is accepted and its catalog read started.  The
    // read's result returns through the actor's command queue, which
    // this test never drains: the read stays in flight, as it does for
    // the length of a real catalog round trip.
    fixture
        .actor
        .inbound_control(fixture.key.clone(), in_flight)
        .await;
    assert!(
        fixture
            .actor
            .sessions
            .get(&fixture.key.scope())
            .and_then(|session| session.streams.get(&stream_id))
            .is_some_and(|stream| stream.authorization_in_flight && !stream.terminal),
        "the control: the challenge is in flight on a live stream"
    );

    assert!(
        fixture
            .actor
            .close_echo_stream(&fixture.key, stream_id, &operation_id)
    );
    // Asserts that the next control message is the STREAM_FORGET: no
    // answer to the challenge precedes it.
    drive_connector_fin_and_owner_forget(&mut fixture).await;
    assert!(
        !fixture
            .actor
            .sessions
            .get(&fixture.key.scope())
            .expect("the owner session is live")
            .streams
            .contains_key(&stream_id),
        "the owner reclaimed the stream with its challenge unanswered"
    );

    // A challenge that reaches the owner after the FORGET is dropped.
    fixture
        .actor
        .inbound_control(fixture.key.clone(), late)
        .await;
    assert!(
        fixture.control.rx.try_recv().is_err(),
        "a challenge for a forgotten stream gets no answer"
    );
}

#[tokio::test]
async fn dropped_forwarded_stream_guard_latches_membership_expiry_cause_before_forget() {
    let mut fixture =
        open_terminal_latch_stream("terminal-latch-expiry", "forwarded-request-701").await;
    let stream_id = fixture.registration.stream_id;
    let operation_id = fixture.registration.operation_id.clone();

    // The forwarded handler is dropped at the membership cancellation
    // edge before its loop can classify the exit.  The admission's own
    // monotonic trust deadline has passed while the local invalidation
    // dispatcher has not cancelled the edge yet (the ingress relay
    // enforces the same deadline and may reset first).  The guard must
    // still resolve the typed first cause instead of a generic close.
    let (cleanup_tx, mut cleanup_rx) = mpsc::channel(super::TERMINAL_CLEANUP_BATCH);
    let dispatcher = TerminalCleanupDispatcher::new(cleanup_tx);
    let admission = super::PeerAdmissionCancellation::from_token_with_deadline(
        tokio_util::sync::CancellationToken::new(),
        std::time::Instant::now() - std::time::Duration::from_millis(1),
    );
    assert!(!admission.is_cancelled());
    drop(dispatcher.guard(
        super::TerminalCleanup::EchoStream {
            key: fixture.key.clone(),
            stream_id,
            operation_id: operation_id.clone(),
            cause: None,
            peer_admission: Default::default(),
        },
        None,
        Some(admission),
    ));
    let cleanup = cleanup_rx
        .try_recv()
        .expect("dropped guard enqueued exact cleanup without awaiting");
    assert_eq!(
        cleanup,
        super::TerminalCleanup::EchoStream {
            key: fixture.key.clone(),
            stream_id,
            operation_id: operation_id.clone(),
            cause: Some(super::StreamTerminalCause::PeerMembershipExpired),
            // E1-27: the guard also reports the lost admission itself.
            peer_admission: super::PeerAdmissionAtClose::Cancelled,
        }
    );
    fixture.actor.handle_terminal_cleanup(cleanup).await;

    // A later cause-less close of the same logical stream (for example
    // the handler's own cleanup racing the guard) is accepted but can
    // never replace the first terminal transition or queue a second FIN.
    assert!(
        fixture
            .actor
            .close_echo_stream(&fixture.key, stream_id, &operation_id)
    );

    drive_connector_fin_and_owner_forget(&mut fixture).await;

    // STREAM_FORGET reclaimed the exact logical stream while the owner
    // session itself is still live: the latch, not the stream table, is
    // the only remaining evidence and it must carry the typed cause.
    let session = fixture
        .actor
        .sessions
        .get(&fixture.key.scope())
        .expect("owner session remains live after STREAM_FORGET");
    assert!(!session.streams.contains_key(&stream_id));
    let expected_owner = session.owner.clone();
    let snapshot = fixture.actor.snapshot();
    assert!(
        snapshot
            .sessions
            .iter()
            .flat_map(|session| session.streams.iter())
            .all(|stream| stream.stream_id != stream_id)
    );
    let events = snapshot
        .stream_terminal_events
        .iter()
        .filter(|event| event.stream_id == stream_id && event.operation_id == operation_id)
        .collect::<Vec<_>>();
    assert_eq!(
        events.len(),
        1,
        "exactly one terminal latch per logical stream"
    );
    let event = events[0];
    assert_eq!(
        event.cause,
        Some(super::StreamTerminalCause::PeerMembershipExpired)
    );
    assert_eq!(event.reason, "STREAM_CLOSED");
    assert!(event.authorization_failure_code.is_none());
    assert_eq!(event.tenant_id, fixture.key.tenant_id.to_string());
    assert_eq!(event.device_id, fixture.key.device_id.to_string());
    assert_eq!(event.session_id, fixture.key.session_id);
    assert_eq!(event.epoch, fixture.key.epoch);
    assert_eq!(
        event.deployment_incarnation,
        expected_owner.deployment_incarnation
    );
    assert_eq!(event.node_id, expected_owner.node_id);
    assert_eq!(event.boot_id, expected_owner.boot_id);
    assert_eq!(event.owner_id, super::runtime::owner_id(&expected_owner));
    assert_eq!(event.request_id.as_deref(), Some("forwarded-request-701"));
    assert_eq!(event.active_generation, fixture.carrier.generation);
    assert_eq!(event.active_connection_id, fixture.carrier.connection_id);
    assert_eq!(event.last_emitted_relay_to_connector, 1);
    assert_eq!(event.recv_contiguous_connector_to_relay, 0);
}

#[test]
fn dropped_guard_without_trust_expiry_evidence_keeps_unclassified_close() {
    let (cleanup_tx, mut cleanup_rx) = mpsc::channel(super::TERMINAL_CLEANUP_BATCH);
    let dispatcher = TerminalCleanupDispatcher::new(cleanup_tx);
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: "guard-unclassified".to_owned(),
        epoch: 3,
    });
    let cleanup = super::TerminalCleanup::EchoStream {
        key,
        stream_id: 11,
        operation_id: "operation-11".to_owned(),
        cause: None,
        peer_admission: Default::default(),
    };

    // A local public stream has no admission edge.
    drop(dispatcher.guard(cleanup.clone(), None, None));
    // A live admission with a future deadline is not expiry, and neither
    // is an unclassified cancellation of that edge (a closed connection).
    let live = super::PeerAdmissionCancellation::from_token_with_deadline(
        tokio_util::sync::CancellationToken::new(),
        std::time::Instant::now() + std::time::Duration::from_secs(60),
    );
    live.token().cancel();
    drop(dispatcher.guard(cleanup.clone(), None, Some(live)));

    // E1-27: the cause stays unclassified in both, and the second also
    // reports that its admission edge was cancelled.
    let cancelled_edge = super::TerminalCleanup::EchoStream {
        key: SessionKey::new(SessionIdentity {
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            session_id: "guard-unclassified".to_owned(),
            epoch: 3,
        }),
        stream_id: 11,
        operation_id: "operation-11".to_owned(),
        cause: None,
        peer_admission: super::PeerAdmissionAtClose::Cancelled,
    };
    for expected in [cleanup, cancelled_edge] {
        assert_eq!(
            cleanup_rx.try_recv().expect("guard enqueued cleanup"),
            expected,
            "no trust-expiry evidence must leave the terminal cause unclassified"
        );
    }
}

fn terminal_latch_event(
    stream_id: u64,
    closed_at_ms: u64,
    cause: Option<super::StreamTerminalCause>,
) -> super::StreamTerminalEvent {
    super::StreamTerminalEvent {
        tenant_id: "tenant-1".to_owned(),
        device_id: "device-1".to_owned(),
        session_id: "session-1".to_owned(),
        epoch: 7,
        deployment_incarnation: "incarnation-1".to_owned(),
        node_id: "node-1".to_owned(),
        boot_id: "boot-1".to_owned(),
        owner_id: "owner-1".to_owned(),
        stream_id,
        operation_id: format!("operation-{stream_id}"),
        request_id: Some(format!("request-{stream_id}")),
        active_generation: 3,
        active_connection_id: "carrier-3".to_owned(),
        rotations_completed: 2,
        total_replayed_frames: 0,
        last_emitted_relay_to_connector: 11,
        peer_acked_relay_to_connector: 10,
        recv_contiguous_connector_to_relay: 9,
        delivered_contiguous_connector_to_relay: 9,
        closed_at_ms,
        authorization_failure_code: None,
        reason: "STREAM_CLOSED",
        cause,
    }
}

#[test]
fn stream_terminal_latch_retention_is_bounded_and_first_transition_only() {
    let capacity = super::MAX_STREAM_TERMINAL_EVENTS as u64;
    let mut events = VecDeque::new();
    for stream_id in 1..=capacity + 1 {
        super::retain_bounded_stream_terminal_event(
            &mut events,
            terminal_latch_event(stream_id, stream_id, None),
        );
    }
    // Memory stays bounded: the oldest latch is evicted first and the
    // most recent transition is always present.
    assert_eq!(events.len(), super::MAX_STREAM_TERMINAL_EVENTS);
    assert_eq!(events.front().map(|event| event.stream_id), Some(2));
    assert_eq!(
        events.back().map(|event| event.stream_id),
        Some(capacity + 1)
    );

    // One logical stream has one terminal latch.  A later record for the
    // same exact identity, even one carrying a typed cause, neither
    // replaces the first transition nor consumes retention capacity.
    super::retain_bounded_stream_terminal_event(
        &mut events,
        terminal_latch_event(
            10,
            9_999,
            Some(super::StreamTerminalCause::PeerMembershipExpired),
        ),
    );
    assert_eq!(events.len(), super::MAX_STREAM_TERMINAL_EVENTS);
    let retained = events
        .iter()
        .filter(|event| event.stream_id == 10)
        .collect::<Vec<_>>();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].closed_at_ms, 10);
    assert!(retained[0].cause.is_none());

    // A first transition that carries the typed cause keeps it across
    // later eviction pressure until it is itself the oldest entry.
    super::retain_bounded_stream_terminal_event(
        &mut events,
        terminal_latch_event(
            capacity + 2,
            capacity + 2,
            Some(super::StreamTerminalCause::PeerMembershipExpired),
        ),
    );
    assert_eq!(events.len(), super::MAX_STREAM_TERMINAL_EVENTS);
    assert_eq!(events.front().map(|event| event.stream_id), Some(3));
    assert_eq!(
        events.back().and_then(|event| event.cause),
        Some(super::StreamTerminalCause::PeerMembershipExpired)
    );
}

#[tokio::test]
async fn stream_terminal_latch_survives_forget_with_exact_owner_and_request() {
    let wait = std::time::Duration::from_secs(1);
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(601);
    let device_id = Uuid::from_u128(602);
    let principal_id = Uuid::from_u128(603);
    let service_id = Uuid::from_u128(604);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(605),
        spki_fingerprint: "terminal-latch-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "terminal-latch".to_owned(),
        epoch: 7,
    });
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 3,
        connection_id: "terminal-latch-carrier".to_owned(),
    };
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.generation = carrier.generation;
        session.connection_id = carrier.connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 9,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream_with_request_id(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        Some("forwarded-request-601".to_owned()),
        open_tx,
    );
    let registration = tokio::time::timeout(wait, open_rx)
        .await
        .expect("echo registration response timed out")
        .expect("echo registration response")
        .expect("echo stream admitted");
    registration.claim_admission();
    let Some(ControlOutbound::Text(mut open)) = tokio::time::timeout(wait, control.rx.recv())
        .await
        .expect("echo OPEN wait timed out")
    else {
        panic!("echo OPEN was not queued");
    };
    open.release();
    let open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&registration.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("OPEN correlation");
    tokio::time::timeout(
        wait,
        actor.inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "terminal-latch-opened",
                open_message_id,
                key.session_id.clone(),
                key.epoch,
                registration.stream_id,
                registration.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        ),
    )
    .await
    .expect("OPENED handling timed out");

    assert!(actor.close_echo_stream(&key, registration.stream_id, &registration.operation_id,));
    let Some(DataOutbound::Binary(mut fin)) = tokio::time::timeout(wait, data_rx.recv())
        .await
        .expect("relay FIN wait timed out")
    else {
        panic!("relay FIN was not queued");
    };
    let fin_frame = Frame::decode(fin.as_slice()).expect("relay FIN decodes");
    assert_eq!(fin_frame.kind, FrameKind::Fin);
    assert_eq!(fin_frame.stream_id, registration.stream_id);
    fin.release();

    // The connector's terminal frame acknowledges the relay FIN and
    // supplies the receive-side terminal cursor.  This is the real path
    // that makes the owner FORGET eligible and removes the live stream.
    tokio::time::timeout(
        wait,
        actor.inbound_m2_stream_data(
            carrier.clone(),
            Frame::fin(key.epoch, 3, registration.stream_id, 1, fin_frame.sequence),
            false,
        ),
    )
    .await
    .expect("connector FIN handling timed out");
    let Some(DataOutbound::Binary(mut ack)) = tokio::time::timeout(wait, data_rx.recv())
        .await
        .expect("connector FIN ACK wait timed out")
    else {
        panic!("connector FIN ACK was not queued");
    };
    assert_eq!(
        Frame::decode(ack.as_slice())
            .expect("connector FIN ACK decodes")
            .kind,
        FrameKind::Ack
    );
    ack.release();
    let Some(ControlOutbound::Text(mut forget)) = tokio::time::timeout(wait, control.rx.recv())
        .await
        .expect("owner STREAM_FORGET wait timed out")
    else {
        panic!("owner STREAM_FORGET was not queued");
    };
    let forget_message =
        super::wire::parse_control(forget.as_bytes()).expect("owner STREAM_FORGET decodes");
    forget.release();
    assert!(matches!(
        forget_message,
        ControlMessage::StreamForget(ref value)
            if value.stream_id == registration.stream_id
                && value.operation_id == registration.operation_id
    ));

    // The terminal latch must already exist before a later malformed
    // connector frame takes the session through its protocol-failure
    // close path. This proves the early FIN transition is not inferred
    // from the later session removal.
    let expected_owner = actor
        .sessions
        .get(&key.scope())
        .expect("owner session remains before late error")
        .owner
        .clone();
    tokio::time::timeout(
        wait,
        actor.inbound_m2_stream_data(
            carrier,
            Frame::data(key.epoch, 3, registration.stream_id, 0, 0, Vec::new()),
            false,
        ),
    )
    .await
    .expect("late malformed frame handling timed out");

    let snapshot = actor.snapshot();
    assert!(
        snapshot
            .sessions
            .iter()
            .flat_map(|session| session.streams.iter())
            .all(|stream| stream.stream_id != registration.stream_id)
    );
    let event = snapshot
        .stream_terminal_events
        .iter()
        .find(|event| event.stream_id == registration.stream_id)
        .expect("terminal event survives STREAM_FORGET");
    assert_eq!(event.tenant_id, tenant_id.to_string());
    assert_eq!(event.device_id, device_id.to_string());
    assert_eq!(event.session_id, key.session_id);
    assert_eq!(event.epoch, key.epoch);
    assert_eq!(
        event.deployment_incarnation,
        expected_owner.deployment_incarnation
    );
    assert_eq!(event.node_id, expected_owner.node_id);
    assert_eq!(event.boot_id, expected_owner.boot_id);
    assert_eq!(event.owner_id, super::runtime::owner_id(&expected_owner));
    assert_eq!(event.operation_id, registration.operation_id);
    assert_eq!(event.request_id.as_deref(), Some("forwarded-request-601"));
    assert_eq!(event.active_generation, 3);
    assert_eq!(event.reason, "STREAM_CLOSED");
    assert!(event.cause.is_none());

    // The first-terminal latch above was captured by the relay-initiated
    // close, which predates the connector FIN.  The separate receipt must
    // prove the actual connector FIN was accepted with the final receive
    // cursor and exact forwarded identity, and it must survive the later
    // STREAM_FORGET/removal just like the first-terminal latch.
    let receipt = snapshot
        .stream_terminal_receipt_events
        .iter()
        .find(|receipt| receipt.stream_id == registration.stream_id)
        .expect("connector FIN receipt survives STREAM_FORGET");
    assert_eq!(receipt.tenant_id, tenant_id.to_string());
    assert_eq!(receipt.device_id, device_id.to_string());
    assert_eq!(receipt.session_id, key.session_id);
    assert_eq!(receipt.epoch, key.epoch);
    assert_eq!(
        receipt.deployment_incarnation,
        expected_owner.deployment_incarnation
    );
    assert_eq!(receipt.node_id, expected_owner.node_id);
    assert_eq!(receipt.boot_id, expected_owner.boot_id);
    assert_eq!(receipt.owner_id, super::runtime::owner_id(&expected_owner));
    assert_eq!(receipt.operation_id, registration.operation_id);
    assert_eq!(receipt.request_id.as_deref(), Some("forwarded-request-601"));
    assert_eq!(receipt.active_generation, 3);
    assert_eq!(receipt.active_connection_id, "terminal-latch-carrier");
    assert_eq!(receipt.recv_contiguous_connector_to_relay, 1);
    assert_eq!(receipt.delivered_contiguous_connector_to_relay, 1);
    assert_eq!(receipt.receive_terminal_sequence, 1);
    assert_eq!(receipt.replay_bytes_relay_to_connector, 0);
    assert_eq!(receipt.queue_bytes, 0);
}

/// The connector FIN receipt must be observable while the exact terminal
/// stream is still present, before the owner STREAM_FORGET reclaims it on
/// the following ACK, and must then persist across that reclamation with
/// the same exact identity and a gap-free, replay-free terminal cursor.
#[tokio::test]
async fn stream_terminal_receipt_observable_before_reclamation() {
    let wait = std::time::Duration::from_secs(1);
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(621);
    let device_id = Uuid::from_u128(622);
    let principal_id = Uuid::from_u128(623);
    let service_id = Uuid::from_u128(624);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(625),
        spki_fingerprint: "receipt-order-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "receipt-order".to_owned(),
        epoch: 9,
    });
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 4,
        connection_id: "receipt-order-carrier".to_owned(),
    };
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.generation = carrier.generation;
        session.connection_id = carrier.connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 9,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream_with_request_id(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        Some("forwarded-request-621".to_owned()),
        open_tx,
    );
    let registration = tokio::time::timeout(wait, open_rx)
        .await
        .expect("echo registration response timed out")
        .expect("echo registration response")
        .expect("echo stream admitted");
    registration.claim_admission();
    let Some(ControlOutbound::Text(mut open)) = tokio::time::timeout(wait, control.rx.recv())
        .await
        .expect("echo OPEN wait timed out")
    else {
        panic!("echo OPEN was not queued");
    };
    open.release();
    let open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&registration.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("OPEN correlation");
    tokio::time::timeout(
        wait,
        actor.inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "receipt-order-opened",
                open_message_id,
                key.session_id.clone(),
                key.epoch,
                registration.stream_id,
                registration.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        ),
    )
    .await
    .expect("OPENED handling timed out");

    let expected_owner = actor
        .sessions
        .get(&key.scope())
        .expect("owner session remains after OPENED")
        .owner
        .clone();

    // The connector half-closes first with a FIN that acks nothing, so
    // the relay replies with its own FIN that stays unacknowledged. The
    // stream therefore remains live and terminal, not yet reclaimable.
    tokio::time::timeout(
        wait,
        actor.inbound_m2_stream_data(
            carrier.clone(),
            Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 0),
            false,
        ),
    )
    .await
    .expect("connector FIN handling timed out");
    // Drain the relay's ACK and its own FIN reply from the data writer.
    for _ in 0..2 {
        let Some(DataOutbound::Binary(mut frame)) = tokio::time::timeout(wait, data_rx.recv())
            .await
            .expect("relay terminal writer frame timed out")
        else {
            panic!("relay terminal writer frame was not queued");
        };
        frame.release();
    }

    // The exact terminal stream is still present, so a mismatched carrier
    // must not be able to forge a receipt for it.
    let mismatched_carrier = CarrierKey {
        session: key.clone(),
        generation: 99,
        connection_id: "unrelated-carrier".to_owned(),
    };
    assert!(
        actor
            .stream_terminal_receipt_event(
                &key,
                &mismatched_carrier,
                registration.stream_id,
                &registration.operation_id,
            )
            .is_none()
    );

    let before = actor.snapshot();
    let live_stream = before
        .sessions
        .iter()
        .flat_map(|session| session.streams.iter())
        .find(|stream| stream.stream_id == registration.stream_id)
        .expect("terminal stream is still present before reclamation");
    assert!(live_stream.terminal);
    assert_eq!(live_stream.recv_contiguous_connector_to_relay, 1);
    assert_eq!(live_stream.delivered_contiguous_connector_to_relay, 1);
    let receipt_before = before
        .stream_terminal_receipt_events
        .iter()
        .find(|receipt| receipt.stream_id == registration.stream_id)
        .expect("connector FIN receipt observable before reclamation");
    assert_eq!(receipt_before.tenant_id, tenant_id.to_string());
    assert_eq!(receipt_before.device_id, device_id.to_string());
    assert_eq!(receipt_before.session_id, key.session_id);
    assert_eq!(receipt_before.epoch, key.epoch);
    assert_eq!(
        receipt_before.owner_id,
        super::runtime::owner_id(&expected_owner)
    );
    assert_eq!(receipt_before.operation_id, registration.operation_id);
    assert_eq!(
        receipt_before.request_id.as_deref(),
        Some("forwarded-request-621")
    );
    assert_eq!(receipt_before.active_generation, carrier.generation);
    assert_eq!(receipt_before.active_connection_id, carrier.connection_id);
    assert_eq!(receipt_before.recv_contiguous_connector_to_relay, 1);
    assert_eq!(receipt_before.delivered_contiguous_connector_to_relay, 1);
    assert_eq!(receipt_before.receive_terminal_sequence, 1);
    // The receipt is captured before the relay queues its own FIN, so the
    // relay-to-connector direction is fully acked with no replay backlog.
    assert_eq!(receipt_before.last_emitted_relay_to_connector, 0);
    assert_eq!(receipt_before.peer_acked_relay_to_connector, 0);
    assert_eq!(receipt_before.replay_bytes_relay_to_connector, 0);
    assert_eq!(receipt_before.queue_bytes, 0);
    let receipt_snapshot = receipt_before.clone();

    // The connector now acks the relay FIN, which makes both directions
    // terminal and fully acked: the owner queues STREAM_FORGET and removes
    // the live stream.
    tokio::time::timeout(
        wait,
        actor.inbound_m2_stream_data(
            carrier.clone(),
            Frame::ack(key.epoch, carrier.generation, registration.stream_id, 1),
            false,
        ),
    )
    .await
    .expect("connector ACK handling timed out");
    let Some(ControlOutbound::Text(mut forget)) = tokio::time::timeout(wait, control.rx.recv())
        .await
        .expect("owner STREAM_FORGET wait timed out")
    else {
        panic!("owner STREAM_FORGET was not queued");
    };
    let forget_message =
        super::wire::parse_control(forget.as_bytes()).expect("owner STREAM_FORGET decodes");
    forget.release();
    assert!(matches!(
        forget_message,
        ControlMessage::StreamForget(ref value)
            if value.stream_id == registration.stream_id
                && value.operation_id == registration.operation_id
    ));

    let after = actor.snapshot();
    assert!(
        after
            .sessions
            .iter()
            .flat_map(|session| session.streams.iter())
            .all(|stream| stream.stream_id != registration.stream_id),
        "terminal stream must be reclaimed after the acked FIN"
    );
    let receipt_after = after
        .stream_terminal_receipt_events
        .iter()
        .find(|receipt| receipt.stream_id == registration.stream_id)
        .expect("connector FIN receipt persists across reclamation");
    assert_eq!(*receipt_after, receipt_snapshot);
}

#[tokio::test]
async fn lifetime_application_dispatch_counter_survives_session_cleanup() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(1);
    let device_id = Uuid::from_u128(2);
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "lifetime-dispatch".to_owned(),
        epoch: 1,
    });
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: Uuid::from_u128(3),
        credential_id: Uuid::from_u128(4),
        spki_fingerprint: "test-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let (mut actor, _registration) = admitted_control_actor(identity, key);

    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let session_key = actor
        .sessions
        .values()
        .next()
        .expect("test session")
        .key
        .clone();
    let carrier = CarrierKey {
        session: session_key,
        generation: 1,
        connection_id: "lifetime-data".to_owned(),
    };
    if let Some(session) = actor.sessions.get_mut(&carrier.session.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }
    let now = Utc::now();
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id: Uuid::from_u128(3),
    };
    let service_id = Uuid::from_u128(5);
    let grant = GrantSnapshot {
        tenant_id,
        principal_id: consumer.principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let (registration_tx, registration_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        registration_tx,
    );
    let registration = registration_rx
        .await
        .expect("echo registration response")
        .expect("echo stream admitted");
    let stream = actor
        .sessions
        .get_mut(&carrier.session.scope())
        .expect("test session")
        .streams
        .get_mut(&registration.stream_id)
        .expect("test stream");
    // A real echo grant follows the connector's admission of this OPEN.
    assert!(stream.admission.apply(super::AdmissionEvent::Admitted));
    stream.authorized_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
    let (write_tx, _write_rx) = oneshot::channel();
    actor.write_echo_stream(
        registration.key.clone(),
        registration.stream_id,
        registration.operation_id,
        b"application-record".to_vec(),
        write_tx,
    );
    let outbound = data_rx.try_recv().expect("application data enqueue");
    assert!(matches!(outbound, DataOutbound::Binary(_)));
    assert_eq!(actor.lifetime_application_dispatches, 1);

    actor.sessions.clear();

    let snapshot = actor.snapshot();
    assert!(snapshot.sessions.is_empty());
    assert_eq!(snapshot.lifetime_application_dispatches, 1);
}

#[tokio::test]
async fn owner_local_non_stream_dispatch_counts_authorized_empty_body_once() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(101);
    let device_id = Uuid::from_u128(102);
    let principal_id = Uuid::from_u128(103);
    let service_id = Uuid::from_u128(104);
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "owner-local-empty-dispatch".to_owned(),
        epoch: 1,
    });
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(105),
        spki_fingerprint: "owner-local-empty-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let (mut actor, _registration) = admitted_control_actor(identity.clone(), key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("test session")
        .attach_data_for_test(data_tx);

    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let (response, _response_rx) = oneshot::channel();
    actor
        .dispatch_echo(DispatchRequest {
            consumer: consumer.clone(),
            device_id,
            service_id,
            grant: grant.clone(),
            body: Vec::new(),
            consumer_expires_at: now + Duration::minutes(1),
            response,
        })
        .await;

    let stream_id = 1;
    let challenge_id = "owner-local-empty-challenge";
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        let pending = session
            .pending
            .get_mut(&stream_id)
            .expect("owner-local pending request");
        assert!(pending.body.is_empty());
        // Rebuilt through the transition (was a direct flag write).
        assert!(
            pending
                .exchange
                .apply(crate::actor::UnaryEvent::ChallengeAccepted)
                .is_ok()
        );
        pending.challenge_id = Some(challenge_id.to_owned());
    } else {
        panic!("test session disappeared before authorization");
    }
    let make_challenge = || DeviceChallenge {
        message_id: "owner-local-empty-auth".to_owned(),
        stream_id,
        service_id: service_id.to_string(),
        challenge_id: challenge_id.to_owned(),
        nonce: "owner-local-empty-nonce".to_owned(),
        permission_digest: super::wire::permission_digest(&grant, &service_id.to_string()),
        grant_revision: grant.revision,
        received_at: std::time::Instant::now(),
        lifetime: std::time::Duration::from_secs(5),
    };
    let owner_token = actor
        .sessions
        .get(&key.scope())
        .expect("test session")
        .owner
        .clone();
    let authorization_result = || -> ChallengeAuthorizationResult {
        Ok((
            Some(grant.clone()),
            Some(OwnerClaim {
                token: owner_token.clone(),
                lease_expires_at: now + Duration::minutes(1),
            }),
            Some(identity.clone()),
            Some(std::time::Instant::now() + std::time::Duration::from_secs(60)),
        ))
    };

    actor.finish_device_challenge(key.clone(), make_challenge(), authorization_result());
    assert_eq!(actor.lifetime_application_dispatches, 1);
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.pending.get(&stream_id))
            .is_some_and(|pending| pending.exchange.dispatched())
    );

    let Some(DataOutbound::Binary(mut bytes)) = data_rx.recv().await else {
        panic!("authorized empty body DATA frame missing");
    };
    let data = Frame::decode(bytes.as_slice()).expect("empty body DATA frame decodes");
    assert_eq!(data.kind, FrameKind::Data);
    assert!(data.payload.is_empty());
    bytes.release();
    let Some(DataOutbound::Binary(mut bytes)) = data_rx.recv().await else {
        panic!("authorized empty body FIN frame missing");
    };
    let fin = Frame::decode(bytes.as_slice()).expect("empty body FIN frame decodes");
    assert_eq!(fin.kind, FrameKind::Fin);
    bytes.release();

    // A duplicate authorization result is ignored after the logical
    // request is marked dispatched; it must not enqueue or count again.
    actor.finish_device_challenge(key.clone(), make_challenge(), authorization_result());
    assert_eq!(actor.lifetime_application_dispatches, 1);
    assert!(matches!(
        data_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn echo_admission_marks_only_carrier_or_fence_loss_as_retryable() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(1);
    let device_id = Uuid::from_u128(2);
    let principal_id = Uuid::from_u128(3);
    let service_id = Uuid::from_u128(4);
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "owner-not-ready".to_owned(),
        epoch: 1,
    });
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(5),
        spki_fingerprint: "owner-not-ready-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let grant = || GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let consumer = || AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };

    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
    }
    let (response, receiver) = oneshot::channel();
    actor.open_echo_stream(
        consumer(),
        device_id,
        service_id,
        grant(),
        now + Duration::minutes(1),
        response,
    );
    assert!(matches!(
        receiver.await.expect("carrier readiness response"),
        Err(RelayError::OwnerNotReady)
    ));

    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M1;
    }
    let (response, receiver) = oneshot::channel();
    actor.open_echo_stream(
        consumer(),
        device_id,
        service_id,
        grant(),
        now + Duration::minutes(1),
        response,
    );
    assert!(matches!(
        receiver.await.expect("profile readiness response"),
        Err(RelayError::Conflict("M2 ordered stream is not available"))
    ));

    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.owner_fencing =
            super::OwnerFencing::awaiting_ack_for_test(&session.key, &session.owner);
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierKey {
                session: key.clone(),
                generation: 1,
                connection_id: "owner-not-ready-data".to_owned(),
            }
            .context(),
            tx: data_tx,
        });
    }
    let (response, receiver) = oneshot::channel();
    actor.open_echo_stream(
        consumer(),
        device_id,
        service_id,
        grant(),
        now + Duration::minutes(1),
        response,
    );
    assert!(matches!(
        receiver.await.expect("owner fence readiness response"),
        Err(RelayError::OwnerNotReady)
    ));
}

#[tokio::test]
async fn rejected_m2_open_reclaims_exact_stream_without_touching_sibling() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(101);
    let device_id = Uuid::from_u128(102);
    let principal_id = Uuid::from_u128(103);
    let service_id = Uuid::from_u128(104);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(105),
        spki_fingerprint: "rejected-m2-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "rejected-m2".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                "rejected-m2-data".to_owned(),
            ),
            tx: data_tx,
        });
    }
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };

    let (first_tx, first_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer.clone(),
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        first_tx,
    );
    let first = first_rx
        .await
        .expect("first registration response")
        .expect("first M2 stream admission");
    let (sibling_tx, sibling_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        sibling_tx,
    );
    let sibling = sibling_rx
        .await
        .expect("sibling registration response")
        .expect("sibling M2 stream admission");
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .expect("session")
            .streams
            .len(),
        2
    );
    let first_open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&first.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("first OPEN correlation");

    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Rejected(tunnel_protocol::Rejected::new(
                "connector-rejected-wrong-reply",
                "different-open",
                key.session_id.clone(),
                key.epoch,
                first.stream_id,
                first.operation_id.clone(),
                "RESOURCE_EXHAUSTED",
                "stream limit reached",
            )),
        )
        .await;
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .is_some_and(|session| session.streams.contains_key(&first.stream_id)),
        "a mismatched reply_to must not reclaim a pending M2 stream"
    );

    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Rejected(tunnel_protocol::Rejected::new(
                "connector-rejected",
                first_open_message_id,
                key.session_id.clone(),
                key.epoch,
                first.stream_id,
                first.operation_id.clone(),
                "RESOURCE_EXHAUSTED",
                "stream limit reached",
            )),
        )
        .await;

    assert!(
        first.closed.is_cancelled(),
        "connector rejection must close the corresponding consumer stream"
    );
    assert!(actor.sessions.get(&key.scope()).is_some_and(|session| {
        !session.streams.contains_key(&first.stream_id)
            && session.streams.contains_key(&sibling.stream_id)
    }));

    // An exact rejected OPEN is a no-stream tombstone, but it still needs
    // an owner FORGET so the connector can compact its operation journal.
    // The two OPENs are already queued ahead of it; inspect the whole
    // bounded FIFO instead of assuming a particular queue position.
    let mut rejected_forget = None;
    while let Ok(outbound) = control.rx.try_recv() {
        if let ControlOutbound::Text(mut text) = outbound {
            let message = super::wire::parse_control(text.as_bytes())
                .expect("queued rejected OPEN control must decode");
            text.release();
            if let ControlMessage::StreamForget(forget) = message {
                rejected_forget = Some(forget);
            }
        }
    }
    let rejected_forget = rejected_forget.expect("exact rejected OPEN must queue FORGET");
    assert_eq!(rejected_forget.session_id, key.session_id);
    assert_eq!(rejected_forget.epoch, key.epoch);
    assert_eq!(rejected_forget.stream_id, first.stream_id);
    assert_eq!(rejected_forget.operation_id, first.operation_id);
    assert_eq!(rejected_forget.direction, Direction::RelayToConnector);
    assert_eq!(rejected_forget.final_state.stream_id, first.stream_id);
    assert!(rejected_forget.final_state.send_terminal.is_none());
    assert!(rejected_forget.final_state.receive_terminal.is_none());

    let sibling_open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&sibling.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("sibling OPEN correlation");
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "connector-opened-sibling",
                sibling_open_message_id.clone(),
                key.session_id.clone(),
                key.epoch,
                sibling.stream_id,
                sibling.operation_id.clone(),
                262_144,
                262_144,
            )),
        )
        .await;
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Rejected(tunnel_protocol::Rejected::new(
                "connector-rejected-admitted",
                sibling_open_message_id,
                key.session_id.clone(),
                key.epoch,
                sibling.stream_id,
                sibling.operation_id.clone(),
                "RESOURCE_EXHAUSTED",
                "stale rejection",
            )),
        )
        .await;
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .is_some_and(|session| session.streams.contains_key(&sibling.stream_id)),
        "a rejection after OPEN acknowledgement must not remove an admitted stream"
    );
    let mut sibling_forget = false;
    while let Ok(outbound) = control.rx.try_recv() {
        if let ControlOutbound::Text(mut text) = outbound {
            let message = super::wire::parse_control(text.as_bytes())
                .expect("queued sibling control must decode");
            text.release();
            sibling_forget |= matches!(message, ControlMessage::StreamForget(_));
        }
    }
    assert!(
        !sibling_forget,
        "a stale rejection must not emit FORGET for an admitted sibling"
    );
    drop(sibling);
}

#[tokio::test]
async fn same_device_id_can_register_in_two_tenants_and_disconnect_is_scoped() {
    let (fixture, device_id, tenant_a, tenant_b, spki_a, spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed shared-device fixture");
    let identity_a = catalog
        .resolve_device(&spki_a, Utc::now())
        .await
        .expect("resolve tenant A device")
        .expect("tenant A identity");
    let identity_b = catalog
        .resolve_device(&spki_b, Utc::now())
        .await
        .expect("resolve tenant B device")
        .expect("tenant B identity");
    assert_eq!(identity_a.tenant_id, tenant_a);
    assert_eq!(identity_b.tenant_id, tenant_b);
    assert_eq!(identity_a.device_id, identity_b.device_id);

    let oidc_key = ApprovedJwk::from_ed25519_der("test", &[0_u8; 32]).expect("test OIDC key");
    let oidc_config = OidcConfig::new(
        "https://issuer.example",
        ["audience".to_owned()],
        vec![oidc_key],
    )
    .expect("test OIDC config");
    let oidc = Arc::new(OidcVerifier::new(oidc_config).expect("test OIDC verifier"));
    let mut options = super::RelayOptions::new(oidc);
    options.device_follow_network = true;
    let handle = RelayHandle::spawn(options, Arc::new(catalog.clone()));

    let registration_a = handle
        .register_forwarded_control(identity_a, spki_a.clone(), hello(device_id, "hello-a"))
        .await
        .expect("register tenant A device");
    let registration_b = handle
        .register_forwarded_control(identity_b, spki_b.clone(), hello(device_id, "hello-b"))
        .await
        .expect("register tenant B device with same device ID");

    let duplicate_a = handle
        .register_forwarded_control(
            catalog
                .resolve_device(&spki_a, Utc::now())
                .await
                .expect("resolve duplicate tenant A device")
                .expect("duplicate tenant A identity"),
            spki_a.clone(),
            hello(device_id, "hello-a-duplicate"),
        )
        .await;
    assert!(matches!(duplicate_a, Err(RelayError::OwnerBusy)));
    // The refusal asks the same device's session to answer, and never
    // another tenant's with the same device ID.
    let soon = std::time::Duration::from_millis(100);
    let asked_a = tokio::time::timeout(soon, registration_a.silence_check.asked());
    assert!(asked_a.await.is_ok());
    let asked_b = tokio::time::timeout(soon, registration_b.silence_check.asked());
    assert!(asked_b.await.is_err());

    handle.disconnect_control(registration_a.key).await;
    let snapshot = handle
        .snapshot()
        .await
        .expect("snapshot after tenant A close");
    assert_eq!(snapshot.sessions.len(), 1);

    let duplicate_b = handle
        .register_forwarded_control(
            catalog
                .resolve_device(&spki_b, Utc::now())
                .await
                .expect("resolve surviving tenant B device")
                .expect("surviving tenant B identity"),
            spki_b,
            hello(device_id, "hello-b-duplicate"),
        )
        .await;
    assert!(matches!(duplicate_b, Err(RelayError::OwnerBusy)));
    assert_eq!(registration_b.key.tenant_id, tenant_b);
    let snapshot = handle
        .snapshot()
        .await
        .expect("snapshot after duplicate controls");
    assert_eq!(snapshot.control_registration_conflicts, 2);

    handle.shutdown().await.expect("shutdown relay actor");
}

/// The actor has delivered the admission, and the device's task ends
/// before it looks at it (M6-C893).
#[tokio::test]
async fn an_admission_that_nobody_took_is_not_in_the_way_of_the_next() {
    let (fixture, device_id, _, _, spki, _) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog.seed_fixture(&fixture).await.expect("seed");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve")
        .expect("identity");
    let key = ApprovedJwk::from_ed25519_der("test", &[0_u8; 32]).expect("key");
    let audience = ["audience".to_owned()];
    let oidc = OidcConfig::new("https://issuer.example", audience, vec![key]).expect("config");
    let oidc = Arc::new(OidcVerifier::new(oidc).expect("verifier"));
    let handle = RelayHandle::spawn(super::RelayOptions::new(oidc), Arc::new(catalog));
    let join = |name| {
        handle.register_forwarded_control(identity.clone(), spki.clone(), hello(device_id, name))
    };
    let sessions = async |count| {
        let reached = async {
            while handle.snapshot().await.expect("snapshot").sessions.len() != count {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached)
            .await
            .expect("so many sessions");
    };

    let mut leaves = Box::pin(join("leaves"));
    assert!(futures_util::poll!(leaves.as_mut()).is_pending());
    sessions(1).await;
    drop(leaves);
    sessions(0).await;
    let next = async {
        loop {
            match join("next").await {
                // Its lease is given back after its session has ended.
                Err(RelayError::OwnerBusy) => {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                other => break other,
            }
        }
    };
    let next = tokio::time::timeout(std::time::Duration::from_secs(5), next).await;
    next.expect("not in its way").expect("admitted");
    handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn control_registration_conflict_counter_classifies_owner_busy_only() {
    let (fixture, device_id, tenant_a, _tenant_b, spki_a, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed owner-busy fixture");
    let identity = catalog
        .resolve_device(&spki_a, Utc::now())
        .await
        .expect("resolve owner-busy identity")
        .expect("owner-busy identity");
    catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: "existing-deployment".to_owned(),
            tenant_id: tenant_a,
            device_id,
            node_id: "existing-relay".to_owned(),
            boot_id: "existing-boot".to_owned(),
            session_id: "existing-session".to_owned(),
            lease_expires_at: Utc::now() + Duration::minutes(1),
        })
        .await
        .expect("preclaim owner");

    let oidc_key =
        ApprovedJwk::from_ed25519_der("owner-busy", &[0_u8; 32]).expect("owner-busy OIDC key");
    let oidc_config = OidcConfig::new(
        "https://issuer.example",
        ["audience".to_owned()],
        vec![oidc_key],
    )
    .expect("owner-busy OIDC config");
    let oidc = Arc::new(OidcVerifier::new(oidc_config).expect("owner-busy OIDC verifier"));
    let handle = RelayHandle::spawn(super::RelayOptions::new(oidc), Arc::new(catalog));

    let owner_busy = handle
        .register_forwarded_control(identity.clone(), spki_a.clone(), hello(device_id, "busy"))
        .await;
    assert!(matches!(owner_busy, Err(RelayError::OwnerBusy)));
    let snapshot = handle
        .snapshot()
        .await
        .expect("snapshot after owner-busy rejection");
    assert_eq!(snapshot.control_registration_conflicts, 1);

    let unauthorized = handle
        .register_forwarded_control(identity, "wrong-spki".to_owned(), hello(device_id, "auth"))
        .await;
    assert!(matches!(unauthorized, Err(RelayError::Unauthorized)));
    let snapshot = handle
        .snapshot()
        .await
        .expect("snapshot after unauthorized rejection");
    assert_eq!(snapshot.control_registration_conflicts, 1);

    handle
        .shutdown()
        .await
        .expect("shutdown owner-busy relay actor");
}

#[tokio::test]
async fn dropped_stale_control_cleanup_cannot_close_successor_session() {
    let (fixture, device_id, tenant_a, _tenant_b, spki_a, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed shared-device fixture");
    let identity = catalog
        .resolve_device(&spki_a, Utc::now())
        .await
        .expect("resolve tenant A device")
        .expect("tenant A identity");
    let oidc_key = ApprovedJwk::from_ed25519_der("test", &[0_u8; 32]).expect("test OIDC key");
    let oidc_config = OidcConfig::new(
        "https://issuer.example",
        ["audience".to_owned()],
        vec![oidc_key],
    )
    .expect("test OIDC config");
    let oidc = Arc::new(OidcVerifier::new(oidc_config).expect("test OIDC verifier"));
    let handle = RelayHandle::spawn(super::RelayOptions::new(oidc), Arc::new(catalog.clone()));

    let first = handle
        .register_forwarded_control(
            identity.clone(),
            spki_a.to_owned(),
            hello(device_id, "stale-first"),
        )
        .await
        .expect("first registration");
    let stale_key = first.key.clone();
    assert!(handle.disconnect_control(stale_key.clone()).await);

    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            if catalog
                .current_owner(tenant_a, device_id, Utc::now())
                .await
                .expect("current owner")
                .is_none()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first owner release");

    let successor = handle
        .register_forwarded_control(
            identity,
            spki_a.to_owned(),
            hello(device_id, "stale-successor"),
        )
        .await
        .expect("successor registration");
    assert!(successor.key.epoch > stale_key.epoch);

    drop(handle.control_cleanup_guard(stale_key, None));
    let snapshot = handle
        .snapshot()
        .await
        .expect("snapshot after stale cleanup");
    assert_eq!(snapshot.sessions.len(), 1);
    assert_eq!(snapshot.sessions[0].session_id, successor.key.session_id);
    assert_eq!(snapshot.sessions[0].epoch, successor.key.epoch);

    handle.shutdown().await.expect("shutdown relay actor");
}

#[tokio::test]
async fn dropped_control_reply_preserves_open_correlation_and_bounded_reclamation() {
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed shared-device fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve device")
        .expect("device identity");
    let stale_key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "dropped-reply".to_owned(),
        epoch: 1,
    });
    let (mut actor, registration) = admitted_control_actor(identity.clone(), stale_key.clone());
    let (response, receiver) = oneshot::channel();
    drop(receiver);
    actor
        .send_control_registration(response, registration)
        .await;
    assert!(actor.sessions.is_empty());

    let successor_key = SessionKey::new(SessionIdentity {
        session_id: "successor".to_owned(),
        epoch: 2,
        ..(*stale_key).clone()
    });
    let (successor, successor_rx) = {
        let (control_tx, control_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
        let queue_budget = QueueBudget::new(actor.options.limits.max_queue_bytes);
        (
            DeviceSession {
                identity: identity.clone(),
                owner: OwnerToken {
                    deployment_incarnation: "test-incarnation".to_owned(),
                    tenant_id,
                    device_id,
                    node_id: "test-node".to_owned(),
                    boot_id: "test-boot".to_owned(),
                    session_id: successor_key.session_id.clone(),
                    epoch: successor_key.epoch,
                },
                key: successor_key.clone(),
                control_tx,
                silence_check: Default::default(),
                active_carrier: None,
                told_ready: true,
                generation: 1,
                connection_id: "successor-data".to_owned(),
                profile: super::RuntimeProfile::M1,
                owner_fencing: super::OwnerFencing::NotRequired,
                next_stream_id: 1,
                pending: IssuedMap::default(),
                unary_tombstones: IssuedMap::default(),
                connector_rejected_log: Default::default(),
                streams: IssuedMap::default(),
                ended: std::collections::BTreeSet::new(),
                owner_id: std::sync::OnceLock::new(),
                forgotten_stream_through: 0,
                late_resets: Default::default(),
                owner_forget_deadline: crate::actor::FailClosedDeadline::Idle,
                terminal_fin_failure_deadline: crate::actor::FailClosedDeadline::Idle,
                owed_acks: Default::default(),
                terminal_fin_failed_at: Default::default(),
                flow_control_owed_deadline: crate::actor::FailClosedDeadline::Idle,
                http_credit_waiting: VecDeque::new(),
                http_freeze_published: false,
                rotation: None,
                last_rotation: std::time::Instant::now(),
                joined: std::time::Instant::now(),
                rotation_deferred_since: None,
                rotation_unready_since: None,
                rotations_completed: 0,
                total_replayed_frames: 0,
                last_activated_recovery_reason: None,
                queued_bytes: 0,
                queue_budget: queue_budget.clone(),
                settled: Default::default(),
                last_lease_renewal: std::time::Instant::now(),
                lease_maintenance: crate::actor::LeaseMaintenance::Idle,
                closed: false,
                end: Default::default(),
                principal_sessions_end: false,
                http_windows: super::http_stream::HttpWindows::legacy(
                    crate::wire::M2_INITIAL_WINDOW_BYTES,
                ),
                candidate_failure_reports: false,
                warm: Default::default(),
                freeze_timing: Default::default(),
                http_openings: Default::default(),
                http_response_growth: false,
                http_body_zstd: false,
                round_trip: Arc::new(crate::round_trip::RoundTrip::new()),
                http_reclaim: Default::default(),
                http_retirement: None,
                max_roster_entries: tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES,
                idle_park: super::idle_park::SessionPark::default(),
                parked_rotation: None,
            },
            control_rx,
        )
    };
    actor
        .sessions
        .insert(successor_key.scope(), Box::new(successor));
    drop(successor_rx);
    actor.disconnect_control(stale_key.clone()).await;
    assert!(
        actor
            .sessions
            .get(&successor_key.scope())
            .is_some_and(|session| session.key == successor_key)
    );

    let (mut data_actor, control_registration) =
        admitted_control_actor(identity.clone(), stale_key.clone());
    let (data_tx, data_rx) = mpsc::channel(data_actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: stale_key.clone(),
        generation: 1,
        connection_id: "dropped-data".to_owned(),
    };
    if let Some(session) = data_actor.sessions.get_mut(&stale_key.scope()) {
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                stale_key.session_id.clone(),
                stale_key.epoch,
                carrier.generation,
                carrier.connection_id.clone(),
            ),
            tx: data_tx,
        });
    }
    let (data_response, data_receiver) = oneshot::channel();
    drop(data_receiver);
    let data_registration = DataRegistration {
        disconnecting: Default::default(),
        ended: Default::default(),
        draining: Default::default(),
        carrier: carrier.clone(),
        rx: data_rx,
        warm: None,
        place: None,
    };
    data_actor
        .send_data_registration(data_response, Ok(data_registration))
        .await;
    assert!(
        data_actor
            .sessions
            .get(&stale_key.scope())
            .is_some_and(|session| session.data_tx().is_none() && session.active_carrier.is_none())
    );
    drop(control_registration);

    let (mut echo_actor, mut control_registration) =
        admitted_control_actor(identity, stale_key.clone());
    let (echo_data_tx, echo_data_rx) = mpsc::channel(echo_actor.options.limits.max_queue_messages);
    if let Some(session) = echo_actor.sessions.get_mut(&stale_key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: echo_data_tx,
        });
    }
    let now = Utc::now();
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id: Uuid::from_u128(11),
    };
    let service_id = Uuid::from_u128(31);
    let grant = GrantSnapshot {
        tenant_id,
        principal_id: consumer.principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let baseline_streams = echo_actor
        .sessions
        .get(&stale_key.scope())
        .expect("echo session remains active")
        .streams
        .len();
    let (echo_response, echo_receiver) = oneshot::channel();
    echo_actor.open_echo_stream(
        consumer.clone(),
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        echo_response,
    );
    let registration = echo_receiver
        .await
        .expect("echo registration response")
        .expect("echo stream admitted");
    let stream_id = registration.stream_id;
    let operation_id = registration.operation_id.clone();
    let open_message_id = echo_actor
        .sessions
        .get(&stale_key.scope())
        .and_then(|session| session.streams.get(&stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("exact OPEN correlation");
    let Some(ControlOutbound::Text(mut open)) = control_registration.rx.recv().await else {
        panic!("echo OPEN was queued");
    };
    open.release();
    let closed = registration.closed.clone();
    let (dropped_response, dropped_receiver) = oneshot::channel();
    drop(dropped_receiver);
    echo_actor.send_echo_registration(dropped_response, registration, None);
    assert!(
        echo_actor
            .sessions
            .get(&stale_key.scope())
            .is_some_and(|session| {
                session.streams.len() == baseline_streams + 1
                    && session.streams.get(&stream_id).is_some_and(|stream| {
                        stream.admission.open_pending()
                            && stream.admission.registration_dropped()
                            && stream.closed.is_cancelled()
                    })
            })
    );
    assert!(closed.is_cancelled());

    // A stale REJECTED cannot reclaim a different OPEN. Exact operation
    // and reply-to correlation is required before owner FORGET is queued.
    echo_actor
        .inbound_control(
            stale_key.clone(),
            ControlMessage::Rejected(tunnel_protocol::Rejected::new(
                "wrong-reply",
                "wrong-open-message",
                stale_key.session_id.clone(),
                stale_key.epoch,
                stream_id,
                operation_id.clone(),
                "OWNER_REJECTED",
                "stale test reply",
            )),
        )
        .await;
    assert!(
        echo_actor
            .sessions
            .get(&stale_key.scope())
            .is_some_and(|session| { session.streams.contains_key(&stream_id) })
    );

    // The exact owner rejection queues STREAM_FORGET before removing the
    // pending tombstone. This is the only no-stream reclamation path.
    echo_actor
        .inbound_control(
            stale_key.clone(),
            ControlMessage::Rejected(tunnel_protocol::Rejected::new(
                "owner-rejected",
                open_message_id.clone(),
                stale_key.session_id.clone(),
                stale_key.epoch,
                stream_id,
                operation_id.clone(),
                "OWNER_REJECTED",
                "exact test reply",
            )),
        )
        .await;
    let Some(ControlOutbound::Text(mut forget)) = control_registration.rx.recv().await else {
        panic!("exact REJECTED must queue owner STREAM_FORGET");
    };
    let forget_message =
        super::wire::parse_control(forget.as_bytes()).expect("owner STREAM_FORGET decodes");
    forget.release();
    assert!(matches!(
        forget_message,
        ControlMessage::StreamForget(ref message)
            if message.stream_id == stream_id
                && message.operation_id == operation_id
                && message.direction == Direction::RelayToConnector
                && message.final_state.send_terminal.is_none()
                && message.final_state.receive_terminal.is_none()
    ));
    assert!(
        echo_actor
            .sessions
            .get(&stale_key.scope())
            .is_some_and(|session| {
                session.streams.len() == baseline_streams
                    && session.forgotten_stream_through == stream_id
            })
    );

    // An exact OPENED after the consumer disappears is an admitted stream,
    // not a no-stream rejection. It must enter the normal terminal path
    // and remain bounded until its terminal proof/debt deadline resolves.
    let (opened_response, opened_receiver) = oneshot::channel();
    echo_actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        opened_response,
    );
    let opened_registration = opened_receiver
        .await
        .expect("second echo registration response")
        .expect("second echo stream admitted");
    let opened_stream_id = opened_registration.stream_id;
    let opened_operation_id = opened_registration.operation_id.clone();
    let opened_message_id = echo_actor
        .sessions
        .get(&stale_key.scope())
        .and_then(|session| session.streams.get(&opened_stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("second OPEN correlation");
    let Some(ControlOutbound::Text(mut second_open)) = control_registration.rx.recv().await else {
        panic!("second echo OPEN was queued");
    };
    second_open.release();
    // Lose the writer after OPEN enters control. A writer already
    // closed at admission would refuse this stream before the race.
    drop(echo_data_rx);
    let (opened_drop_response, opened_drop_receiver) = oneshot::channel();
    drop(opened_drop_receiver);
    echo_actor.send_echo_registration(opened_drop_response, opened_registration, None);
    echo_actor
        .inbound_control(
            stale_key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "opened-after-drop",
                opened_message_id,
                stale_key.session_id.clone(),
                stale_key.epoch,
                opened_stream_id,
                opened_operation_id,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await;
    assert!(
        echo_actor
            .sessions
            .get(&stale_key.scope())
            .is_some_and(|session| {
                session.streams.len() == baseline_streams + 1
                    && session
                        .streams
                        .get(&opened_stream_id)
                        .is_some_and(|stream| {
                            !stream.admission.open_pending()
                                && stream.admission.registration_dropped()
                                && stream.terminal
                                && stream.terminal_fin_failure
                        })
            })
    );
    if let Some(session) = echo_actor.sessions.get_mut(&stale_key.scope()) {
        session.terminal_fin_failure_deadline.set(Some(
            std::time::Instant::now() - std::time::Duration::from_millis(1),
        ));
    }
    echo_actor.tick().await;
    assert!(
        echo_actor.sessions.is_empty(),
        "admitted dropped registration must resolve through bounded terminal debt"
    );
    drop(control_registration);
}

#[tokio::test]
async fn close_echo_stream_records_expired_credential_at_first_terminal_transition() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(501);
    let device_id = Uuid::from_u128(502);
    let principal_id = Uuid::from_u128(503);
    let service_id = Uuid::from_u128(504);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(505),
        spki_fingerprint: "expiry-close-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    for (expired, prior_code, expected_code) in [
        (true, None, Some("AUTHORIZATION_EXPIRED")),
        (false, None, None),
        (
            true,
            Some("AUTHORIZATION_REVOKED"),
            Some("AUTHORIZATION_REVOKED"),
        ),
    ] {
        let key = SessionKey::new(SessionIdentity {
            tenant_id,
            device_id,
            session_id: "expiry-close".to_owned(),
            epoch: 1,
        });
        let (mut actor, mut control) = admitted_control_actor(identity.clone(), key.clone());
        let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
        let session = actor.sessions.get_mut(&key.scope()).expect("test session");
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                "expiry-data".to_owned(),
            ),
            tx: data_tx,
        });
        let (open_tx, open_rx) = oneshot::channel();
        actor.open_echo_stream(
            consumer.clone(),
            device_id,
            service_id,
            grant.clone(),
            now + Duration::minutes(1),
            open_tx,
        );
        let admitted = open_rx
            .await
            .expect("open response")
            .expect("stream admitted");
        drop(control.rx.try_recv().expect("OPEN queued"));
        let stream = actor
            .sessions
            .get_mut(&key.scope())
            .expect("test session")
            .streams
            .get_mut(&admitted.stream_id)
            .expect("admitted stream");
        stream
            .admission
            .apply(crate::actor::AdmissionEvent::Admitted);
        stream.authorization_in_flight = true;
        stream.authorization_failure_code = prior_code;
        if expired {
            stream.consumer_expires_at = now - Duration::seconds(1);
        }
        // An uncorrelated cleanup cannot terminalize or relabel this stream.
        assert!(actor.close_echo_stream(&key, admitted.stream_id, "different-operation"));
        assert!(!actor.sessions[&key.scope()].streams[&admitted.stream_id].terminal);
        assert!(actor.close_echo_stream(&key, admitted.stream_id, &admitted.operation_id));
        let stream = &actor.sessions[&key.scope()].streams[&admitted.stream_id];
        assert!(stream.terminal && stream.closed.is_cancelled());
        assert_eq!(stream.authorization_failure_code, expected_code);
        assert_eq!(actor.lifetime_application_dispatches, 0);
        let Some(DataOutbound::Binary(mut fin)) = data_rx.try_recv().ok() else {
            panic!("terminal FIN must be queued");
        };
        assert_eq!(
            Frame::decode(fin.as_slice()).expect("FIN decodes").kind,
            FrameKind::Fin
        );
        fin.release();
        // A later duplicate close must not reclassify a valid earlier close
        // just because its credential has expired in the meantime.
        actor
            .sessions
            .get_mut(&key.scope())
            .expect("test session")
            .streams
            .get_mut(&admitted.stream_id)
            .expect("terminal stream")
            .consumer_expires_at = now - Duration::seconds(1);
        assert!(actor.close_echo_stream(&key, admitted.stream_id, &admitted.operation_id));
        assert_eq!(
            actor.sessions[&key.scope()].streams[&admitted.stream_id].authorization_failure_code,
            expected_code
        );
        assert!(data_rx.try_recv().is_err());
    }
}

#[tokio::test]
async fn stream_challenge_confirmation_never_postdates_the_earliest_grant_deadline() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(601);
    let device_id = Uuid::from_u128(602);
    let principal_id = Uuid::from_u128(603);
    let service_id = Uuid::from_u128(604);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(605),
        spki_fingerprint: "admission-anchor-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "admission-anchor".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut control) = admitted_control_actor(identity.clone(), key.clone());
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let session = actor.sessions.get_mut(&key.scope()).expect("test session");
    session.profile = super::RuntimeProfile::M2;
    session.active_carrier = Some(DataCarrier {
        disconnecting: Default::default(),
        context: CarrierContext::new(
            key.session_id.clone(),
            key.epoch,
            1,
            "admission-anchor-data".to_owned(),
        ),
        tx: data_tx,
    });
    // The consumer credential is the earliest deadline by a wide margin;
    // the challenge lifetime, grant, owner lease and device credential
    // all remain valid for far longer.
    let consumer_expires_at = now + Duration::milliseconds(1_200);
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant.clone(),
        consumer_expires_at,
        open_tx,
    );
    let admitted = open_rx
        .await
        .expect("open response")
        .expect("stream admitted");
    drop(control.rx.try_recv().expect("OPEN queued"));
    let challenge_id = "admission-anchor-challenge";
    let started_at_ms = super::monotonic_millis();
    {
        let stream = actor
            .sessions
            .get_mut(&key.scope())
            .expect("test session")
            .streams
            .get_mut(&admitted.stream_id)
            .expect("admitted stream");
        stream
            .admission
            .apply(crate::actor::AdmissionEvent::Admitted);
        stream.authorization_in_flight = true;
        stream.authorization_started_at_ms = Some(started_at_ms);
        stream.authorization_deadline_ms = Some(started_at_ms + 2_000);
        stream.challenge_id = Some(challenge_id.to_owned());
    }
    let owner_token = actor.sessions[&key.scope()].owner.clone();
    actor.finish_stream_challenge(
        key.clone(),
        DeviceChallenge {
            message_id: "admission-anchor-auth".to_owned(),
            stream_id: admitted.stream_id,
            service_id: service_id.to_string(),
            challenge_id: challenge_id.to_owned(),
            nonce: "admission-anchor-nonce".to_owned(),
            permission_digest: super::wire::permission_digest(&grant, &service_id.to_string()),
            grant_revision: grant.revision,
            received_at: std::time::Instant::now(),
            lifetime: std::time::Duration::from_secs(2),
        },
        Ok((
            Some(grant.clone()),
            Some(OwnerClaim {
                token: owner_token,
                lease_expires_at: now + Duration::minutes(1),
            }),
            Some(identity),
            Some(std::time::Instant::now() + std::time::Duration::from_secs(60)),
        )),
    );
    // Sample the wall clock first: this projection of the credential
    // deadline onto the monotonic clock can then only be later than the
    // real instant, never earlier, so the bounds below are exact rather
    // than probabilistic.
    let wall_now = Utc::now();
    let projected_token_expiry = std::time::Instant::now()
        + (consumer_expires_at - wall_now)
            .to_std()
            .unwrap_or_default();
    let stream = &actor.sessions[&key.scope()].streams[&admitted.stream_id];
    assert!(!stream.authorization_in_flight && !stream.terminal);
    assert_eq!(stream.authorization_failure_code, None);
    assert!(
        control.rx.try_recv().is_ok(),
        "AUTHORIZATION_CONFIRMED must be queued"
    );
    let admission_deadline_ms = stream
        .authorization_admission_deadline_ms
        .expect("confirmed grant retains its admission deadline");
    assert!(
        admission_deadline_ms > started_at_ms,
        "admission deadline {admission_deadline_ms} must follow challenge start {started_at_ms}"
    );
    let projected_ms = super::runtime::monotonic_millis_at(projected_token_expiry);
    assert!(
        admission_deadline_ms <= projected_ms,
        "admission deadline {admission_deadline_ms} postdates the consumer deadline {projected_ms}"
    );
    assert!(
        stream
            .authorized_until
            .is_some_and(|until| until <= projected_token_expiry),
        "dispatch gate must not outlive the consumer credential"
    );
}

/// A stream that goes terminal while its authorization is in flight must
/// still receive the answer to that exact challenge.  The relay releases
/// its admission slot at the terminal transition, but the connector holds
/// the stream — and the slot it charges against its own `max_streams` —
/// until the challenge it sent is answered.  Dropping the resolution
/// leaves the two sides disagreeing about capacity for the connector's
/// whole grant deadline, so a replacement OPEN the relay admits is
/// refused by the connector with `RESOURCE_EXHAUSTED`.
#[tokio::test]
async fn terminal_stream_challenge_resolution_is_answered_to_the_connector() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(611);
    let device_id = Uuid::from_u128(612);
    let principal_id = Uuid::from_u128(613);
    let service_id = Uuid::from_u128(614);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(615),
        spki_fingerprint: "terminal-challenge-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "terminal-challenge".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut control) = admitted_control_actor(identity.clone(), key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let session = actor.sessions.get_mut(&key.scope()).expect("test session");
    session.profile = super::RuntimeProfile::M2;
    session.active_carrier = Some(DataCarrier {
        disconnecting: Default::default(),
        context: CarrierContext::new(
            key.session_id.clone(),
            key.epoch,
            1,
            "terminal-challenge-data".to_owned(),
        ),
        tx: data_tx,
    });
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        open_tx,
    );
    let admitted = open_rx
        .await
        .expect("open response")
        .expect("stream admitted");
    drop(control.rx.try_recv().expect("OPEN queued"));
    // The connector answered OPENED and raised its initial challenge, so
    // the relay is waiting on the catalog for this exact challenge.
    let challenge_id = "terminal-challenge-id";
    let started_at_ms = super::monotonic_millis();
    {
        let stream = actor
            .sessions
            .get_mut(&key.scope())
            .expect("test session")
            .streams
            .get_mut(&admitted.stream_id)
            .expect("admitted stream");
        stream
            .admission
            .apply(crate::actor::AdmissionEvent::Admitted);
        stream.authorization_in_flight = true;
        stream.authorization_started_at_ms = Some(started_at_ms);
        stream.authorization_deadline_ms = Some(started_at_ms + 2_000);
        stream.challenge_id = Some(challenge_id.to_owned());
    }
    // The public consumer registration disappears while that catalog read
    // is outstanding: the stream goes terminal and the relay releases its
    // own admission slot.
    assert!(actor.close_echo_stream(&key, admitted.stream_id, &admitted.operation_id));
    assert!(actor.sessions[&key.scope()].streams[&admitted.stream_id].terminal);
    assert!(data_rx.try_recv().is_ok(), "terminal FIN must be queued");
    let owner_token = actor.sessions[&key.scope()].owner.clone();
    actor.finish_stream_challenge(
        key.clone(),
        DeviceChallenge {
            message_id: "terminal-challenge-auth".to_owned(),
            stream_id: admitted.stream_id,
            service_id: service_id.to_string(),
            challenge_id: challenge_id.to_owned(),
            nonce: "terminal-challenge-nonce".to_owned(),
            permission_digest: super::wire::permission_digest(&grant, &service_id.to_string()),
            grant_revision: grant.revision,
            received_at: std::time::Instant::now(),
            lifetime: std::time::Duration::from_secs(2),
        },
        Ok((
            Some(grant.clone()),
            Some(OwnerClaim {
                token: owner_token,
                lease_expires_at: now + Duration::minutes(1),
            }),
            Some(identity),
            Some(std::time::Instant::now() + std::time::Duration::from_secs(60)),
        )),
    );
    let mut invalidated = None;
    while let Ok(outbound) = control.rx.try_recv() {
        if let ControlOutbound::Text(mut text) = outbound {
            let message =
                super::wire::parse_control(text.as_bytes()).expect("queued control must decode");
            text.release();
            match message {
                ControlMessage::AuthorizationInvalidated(message) => {
                    invalidated = Some(message);
                }
                ControlMessage::AuthorizationConfirmed(_) => {
                    panic!("a terminal stream must never be confirmed");
                }
                _ => {}
            }
        }
    }
    let invalidated =
        invalidated.expect("a terminal stream's challenge must be answered, not dropped");
    assert_eq!(invalidated.session_id, key.session_id);
    assert_eq!(invalidated.epoch, key.epoch);
    assert_eq!(invalidated.stream_id, admitted.stream_id);
    assert_eq!(invalidated.challenge_id, challenge_id);
    assert_eq!(invalidated.grant_revision, grant.revision);
    // The answer reports the already-terminal stream; it must not invent
    // FIN debt or arm the fail-closed terminal-FIN deadline for a stream
    // whose FIN was queued normally above.
    let session = &actor.sessions[&key.scope()];
    assert!(!session.streams[&admitted.stream_id].terminal_fin_failure);
    assert!(session.terminal_fin_failure_deadline.is_idle());
}

/// A refused challenge on a **live** filesystem stream must reach the
/// consumer as an authorization invalidation, not as a bare cancellation.
///
/// `docs/filesystem-api.md` and `http/fs.rs:633-651` require an
/// authorization invalidation — an expired snapshot, a revoked grant and
/// a moved revision alike — to close the consumer session with **1008**.
/// The consumer ingress task learns the code from exactly one place: the
/// stream's reset watch, which it reads out of band because the
/// connector's own RESET can never be delivered in order once this
/// function cancels the registration.  If the reason is not published
/// here, `pump` exits through `closed.cancelled()` with nothing to map
/// and the socket ends **codeless**.
///
/// This was M4-25, and it was reachable only after M4-22 let a
/// filesystem stream refresh at all: before that no fs stream ever
/// challenged, so revocation was always observed through the connector's
/// own grant deadline, whose `expire_stream` does emit the reason.
#[tokio::test]
async fn an_invalidated_fs_stream_challenge_publishes_the_authorization_reset() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(621);
    let device_id = Uuid::from_u128(622);
    let principal_id = Uuid::from_u128(623);
    let service_id = Uuid::from_u128(624);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(625),
        spki_fingerprint: "fs-invalidation-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from([crate::FS_SESSION_OPERATION.to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "fs-invalidation".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let session = actor.sessions.get_mut(&key.scope()).expect("test session");
    session.profile = super::RuntimeProfile::M2;
    session.active_carrier = Some(DataCarrier {
        disconnecting: Default::default(),
        context: CarrierContext::new(
            key.session_id.clone(),
            key.epoch,
            1,
            "fs-invalidation-data".to_owned(),
        ),
        tx: data_tx,
    });
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_consumer_stream(
        consumer,
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        None,
        super::StreamAdmissionReply::Fs {
            response: open_tx,
            capabilities: "read,list".to_owned(),
        },
    );
    let registration = open_rx
        .await
        .expect("open response")
        .expect("fs stream admitted");
    drop(control.rx.try_recv().expect("OPEN queued"));
    let stream_id = registration.base.stream_id;
    // The connector raised a refresh challenge on a live stream — the
    // path M4-22's fix made reachable for filesystem streams.
    let challenge_id = "fs-invalidation-challenge";
    let started_at_ms = super::monotonic_millis();
    {
        let stream = actor
            .sessions
            .get_mut(&key.scope())
            .expect("test session")
            .streams
            .get_mut(&stream_id)
            .expect("admitted stream");
        stream
            .admission
            .apply(crate::actor::AdmissionEvent::Admitted);
        stream.authorization_in_flight = true;
        stream.authorization_started_at_ms = Some(started_at_ms);
        stream.authorization_deadline_ms = Some(started_at_ms + 2_000);
        stream.challenge_id = Some(challenge_id.to_owned());
    }
    assert!(
        registration.peer_reset.borrow().is_none(),
        "no reset before the challenge is answered"
    );
    actor.invalidate_stream_challenge(
        &key,
        &DeviceChallenge {
            message_id: "fs-invalidation-auth".to_owned(),
            stream_id,
            service_id: service_id.to_string(),
            challenge_id: challenge_id.to_owned(),
            nonce: "fs-invalidation-nonce".to_owned(),
            permission_digest: super::wire::permission_digest(&grant, &service_id.to_string()),
            grant_revision: grant.revision,
            received_at: std::time::Instant::now(),
            lifetime: std::time::Duration::from_secs(2),
        },
        "authorization expired",
    );
    // The stream is terminal and the consumer registration is cancelled —
    // that much was already true and is not what this guard protects.
    assert!(actor.sessions[&key.scope()].streams[&stream_id].terminal);
    assert!(registration.base.closed.is_cancelled());
    // The reason must be readable by the time the cancellation is, or the
    // consumer's socket closes with no code where 1008 is required.
    let observed = *registration.peer_reset.borrow();
    let observed = observed.expect(
        "an invalidated challenge must publish a reset reason before cancelling the consumer",
    );
    assert_eq!(
        observed.reason,
        tunnel_protocol::reset_reason::AUTHORIZATION_EXPIRED,
        "the wire carries one reason for the whole authorization class, and it maps to 1008"
    );
    assert!(
        !observed.after_fin,
        "the connector sent no FIN before this invalidation"
    );
}

/// A failure to *reach* an authority must not be dressed up as a
/// revocation.
///
/// Only three of `invalidate_stream_challenge`'s eight call sites are the
/// authority answering that the authorization is gone, and those three
/// are exactly the 1008 class the contract names.  The reasons below are
/// not verdicts about the authorization at all: a catalog read that
/// returned `Err`, the relay failing to queue its own confirmation, a
/// challenge mismatch, and two absences no test covers.
///
/// If the consumer socket were closed **1008** for them it would read
/// that as "your authorization is dead" and stop retrying, so a transient
/// catalog outage would present as a revocation.  These must keep
/// publishing no reason at all, which leaves the ingress exiting through
/// `closed.cancelled()` and `session_close_for_reset(None)` mapping it to
/// **1011** — retryable, and what they did before M4-25.
///
/// `"grant unavailable"` is deliberately **not** in this list despite its
/// name: there the catalog read succeeded and returned no grant, which is
/// a revoked grant, and the contract puts it in the 1008 class.  It is
/// covered by `verify-m4-fs-real-path`.
#[tokio::test]
async fn an_unavailable_authority_does_not_close_the_consumer_as_a_revocation() {
    for reason in [
        "authorization unavailable",
        "owner unavailable",
        "device authorization unavailable",
        "control unavailable",
        super::CHALLENGE_MISMATCH_REASON,
    ] {
        let now = Utc::now();
        let tenant_id = Uuid::from_u128(641);
        let device_id = Uuid::from_u128(642);
        let principal_id = Uuid::from_u128(643);
        let service_id = Uuid::from_u128(644);
        let identity = DeviceIdentity {
            tenant_id,
            device_id,
            owner_user_id: principal_id,
            credential_id: Uuid::from_u128(645),
            spki_fingerprint: "fs-unavailable-spki".to_owned(),
            credential_not_before: now - Duration::minutes(1),
            expires_at: now + Duration::minutes(1),
            credential_revoked_at: None,
            device_active: true,
            credential_active: true,
            device_version: 1,
            owner_epoch: 1,
            last_seen_at: Some(now),
        };
        let consumer = AuthenticatedConsumer {
            tenant_id,
            principal_id,
        };
        let grant = GrantSnapshot {
            tenant_id,
            principal_id,
            device_id,
            service_id,
            revision: 1,
            permissions: PermissionSet {
                operations: BTreeSet::from([crate::FS_SESSION_OPERATION.to_owned()]),
            },
            constraints: serde_json::json!({}),
            valid_until: now + Duration::minutes(1),
            read_started_at: now,
        };
        let key = SessionKey::new(SessionIdentity {
            tenant_id,
            device_id,
            session_id: format!("fs-unavailable-{}", reason.replace(' ', "-")),
            epoch: 1,
        });
        let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
        let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
        let session = actor.sessions.get_mut(&key.scope()).expect("test session");
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                "fs-unavailable-data".to_owned(),
            ),
            tx: data_tx,
        });
        let (open_tx, open_rx) = oneshot::channel();
        actor.open_consumer_stream(
            consumer,
            device_id,
            service_id,
            grant.clone(),
            now + Duration::minutes(1),
            None,
            super::StreamAdmissionReply::Fs {
                response: open_tx,
                capabilities: "read,list".to_owned(),
            },
        );
        let registration = open_rx
            .await
            .expect("open response")
            .expect("fs stream admitted");
        drop(control.rx.try_recv().expect("OPEN queued"));
        let stream_id = registration.base.stream_id;
        let challenge_id = "fs-unavailable-challenge";
        let started_at_ms = super::monotonic_millis();
        {
            let stream = actor
                .sessions
                .get_mut(&key.scope())
                .expect("test session")
                .streams
                .get_mut(&stream_id)
                .expect("admitted stream");
            stream
                .admission
                .apply(crate::actor::AdmissionEvent::Admitted);
            stream.authorization_in_flight = true;
            stream.authorization_started_at_ms = Some(started_at_ms);
            stream.authorization_deadline_ms = Some(started_at_ms + 2_000);
            stream.challenge_id = Some(challenge_id.to_owned());
        }
        actor.invalidate_stream_challenge(
            &key,
            &DeviceChallenge {
                message_id: "fs-unavailable-auth".to_owned(),
                stream_id,
                service_id: service_id.to_string(),
                challenge_id: challenge_id.to_owned(),
                nonce: "fs-unavailable-nonce".to_owned(),
                permission_digest: super::wire::permission_digest(&grant, &service_id.to_string()),
                grant_revision: grant.revision,
                received_at: std::time::Instant::now(),
                lifetime: std::time::Duration::from_secs(2),
            },
            reason,
        );
        // The stream still goes terminal and the consumer is still
        // released — only the *code* it closes with differs.
        assert!(
            actor.sessions[&key.scope()].streams[&stream_id].terminal,
            "{reason}: the stream is still terminal"
        );
        assert!(
            registration.base.closed.is_cancelled(),
            "{reason}: the consumer registration is still cancelled"
        );
        assert!(
            registration.peer_reset.borrow().is_none(),
            "{reason} is not a verdict that the authorization is gone: publishing a \
             reset reason here closes the consumer 1008 and tells it to stop retrying"
        );
        // And the connector is not told this expired either, so the two
        // channels agree about what happened.
        assert_ne!(
            actor.sessions[&key.scope()].streams[&stream_id].authorization_failure_code,
            Some("AUTHORIZATION_EXPIRED"),
            "{reason}: the connector is not told this expired either"
        );
    }
}

/// The reset a refused challenge publishes must not be charged twice:
/// `accept_reset` discards the stream's undelivered bytes and the caller
/// owes their charge back to the session budget on the same turn, exactly
/// as the ordered RESET path at `inbound_data` does.  Releasing nothing
/// leaks the queue budget for the session's whole life; releasing without
/// bounding it against `budget_bytes` under-counts the budget instead.
#[tokio::test]
async fn an_invalidated_fs_stream_challenge_returns_its_discarded_bytes() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(631);
    let device_id = Uuid::from_u128(632);
    let principal_id = Uuid::from_u128(633);
    let service_id = Uuid::from_u128(634);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(635),
        spki_fingerprint: "fs-invalidation-bytes-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from([crate::FS_SESSION_OPERATION.to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "fs-invalidation-bytes".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let session = actor.sessions.get_mut(&key.scope()).expect("test session");
    session.profile = super::RuntimeProfile::M2;
    session.active_carrier = Some(DataCarrier {
        disconnecting: Default::default(),
        context: CarrierContext::new(
            key.session_id.clone(),
            key.epoch,
            1,
            "fs-invalidation-bytes-data".to_owned(),
        ),
        tx: data_tx,
    });
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_consumer_stream(
        consumer,
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        None,
        super::StreamAdmissionReply::Fs {
            response: open_tx,
            capabilities: "read,list".to_owned(),
        },
    );
    let registration = open_rx
        .await
        .expect("open response")
        .expect("fs stream admitted");
    if let ControlOutbound::Text(mut text) = control.rx.try_recv().expect("OPEN queued") {
        text.release();
    }
    let stream_id = registration.base.stream_id;
    let challenge_id = "fs-invalidation-bytes-challenge";
    let started_at_ms = super::monotonic_millis();
    // Device→owner bytes buffered and charged, waiting for the reader.
    const BUFFERED: &[u8] = b"nine-p-reply-bytes-in-flight";
    let charged_before = {
        let session = actor.sessions.get_mut(&key.scope()).expect("test session");
        let stream = session
            .streams
            .get_mut(&stream_id)
            .expect("admitted stream");
        stream
            .admission
            .apply(crate::actor::AdmissionEvent::Admitted);
        stream.authorization_in_flight = true;
        stream.authorization_started_at_ms = Some(started_at_ms);
        stream.authorization_deadline_ms = Some(started_at_ms + 2_000);
        stream.challenge_id = Some(challenge_id.to_owned());
        assert!(
            stream
                .http
                .as_mut()
                .expect("an fs stream carries raw bidirectional state")
                .accept_data(BUFFERED.to_vec()),
            "the window admits this much"
        );
        assert!(session.queue_budget.reserve_data(BUFFERED.len()));
        stream.budget_bytes = stream.budget_bytes.saturating_add(BUFFERED.len());
        session.queue_budget.used()
    };
    assert!(charged_before >= BUFFERED.len());
    actor.invalidate_stream_challenge(
        &key,
        &DeviceChallenge {
            message_id: "fs-invalidation-bytes-auth".to_owned(),
            stream_id,
            service_id: service_id.to_string(),
            challenge_id: challenge_id.to_owned(),
            nonce: "fs-invalidation-bytes-nonce".to_owned(),
            permission_digest: super::wire::permission_digest(&grant, &service_id.to_string()),
            grant_revision: grant.revision,
            received_at: std::time::Instant::now(),
            lifetime: std::time::Duration::from_secs(2),
        },
        "authorization expired",
    );
    // The invalidation itself queues a control message, which carries its
    // own charge until it is sent.  Drain and release it so what remains
    // is the stream's data charge alone.
    while let Ok(outbound) = control.rx.try_recv() {
        if let ControlOutbound::Text(mut text) = outbound {
            text.release();
        }
    }
    let session = &actor.sessions[&key.scope()];
    assert_eq!(
        session.streams[&stream_id].budget_bytes, 0,
        "the discarded bytes must leave the stream's own charge"
    );
    assert_eq!(
        session.queue_budget.used(),
        charged_before - BUFFERED.len(),
        "and must be released to the session budget on the same turn"
    );
}

/// Task row M4-29: receive credit a consumer read released while the
/// session had no active data carrier -- a failed data socket awaiting its
/// retained recovery -- must still reach the connector once a carrier is
/// writable again.  Before the fix only the *next* read advertised it, so
/// a connector whose next write needed that credit parked forever while
/// the consumer waited for the reply the write carried.
#[tokio::test]
async fn fs_credit_released_without_a_carrier_is_advertised_once_one_returns() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(641);
    let device_id = Uuid::from_u128(642);
    let principal_id = Uuid::from_u128(643);
    let service_id = Uuid::from_u128(644);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(645),
        spki_fingerprint: "fs-owed-credit-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from([crate::FS_SESSION_OPERATION.to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "fs-owed-credit".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let session = actor.sessions.get_mut(&key.scope()).expect("test session");
    session.profile = super::RuntimeProfile::M2;
    session.active_carrier = Some(DataCarrier {
        disconnecting: Default::default(),
        context: CarrierContext::new(
            key.session_id.clone(),
            key.epoch,
            1,
            "fs-owed-credit-data".to_owned(),
        ),
        tx: data_tx.clone(),
    });
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_consumer_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        None,
        super::StreamAdmissionReply::Fs {
            response: open_tx,
            capabilities: "read,list".to_owned(),
        },
    );
    let registration = open_rx
        .await
        .expect("open response")
        .expect("fs stream admitted");
    if let ControlOutbound::Text(mut text) = control.rx.try_recv().expect("OPEN queued") {
        text.release();
    }
    let stream_id = registration.base.stream_id;
    let operation_id = registration.base.operation_id.clone();
    // A 9P reply the device sent before its data socket failed, received
    // and charged, waiting for the consumer.
    const REPLY: &[u8] = b"an-rread-held-across-a-failed-data-socket";
    let credit_before = {
        let session = actor.sessions.get_mut(&key.scope()).expect("test session");
        let stream = session
            .streams
            .get_mut(&stream_id)
            .expect("admitted stream");
        stream
            .admission
            .apply(crate::actor::AdmissionEvent::Admitted);
        assert!(
            stream
                .http
                .as_mut()
                .expect("an fs stream carries raw bidirectional state")
                .accept_data(REPLY.to_vec())
        );
        assert!(session.queue_budget.reserve_data(REPLY.len()));
        stream.budget_bytes = stream.budget_bytes.saturating_add(REPLY.len());
        let credit = stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit();
        // The data socket failed: no active carrier until recovery
        // activates its successor.
        session.active_carrier = None;
        credit
    };
    let (read_tx, read_rx) = oneshot::channel();
    actor.read_http_stream(&key, stream_id, &operation_id, read_tx);
    assert_eq!(
        read_rx.await.expect("read answered"),
        super::HttpRead::Data(REPLY.to_vec()),
        "the consumer receives the held reply"
    );
    let owed = |actor: &RelayActor| {
        actor.sessions[&key.scope()].streams[&stream_id]
            .http
            .as_ref()
            .expect("fs state")
            .credit_owed()
    };
    assert_eq!(
        owed(&actor),
        REPLY.len() as u64,
        "with no carrier the released credit can only be owed"
    );
    assert!(data_rx.try_recv().is_err(), "nothing was queued anywhere");

    // Recovery installs the successor carrier.
    {
        let session = actor.sessions.get_mut(&key.scope()).expect("test session");
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                "fs-owed-credit-data".to_owned(),
            ),
            tx: data_tx,
        });
    }
    actor.tick().await;
    let mut advertised = None;
    while let Ok(outbound) = data_rx.try_recv() {
        if let DataOutbound::Binary(mut bytes) = outbound {
            let frame = Frame::decode(bytes.as_slice()).expect("frame decodes");
            bytes.release();
            if frame.kind == FrameKind::WindowUpdate && frame.stream_id == stream_id {
                advertised = Some(frame.window);
            }
        }
    }
    assert_eq!(
        advertised,
        Some(credit_before + REPLY.len() as u64),
        "the owed credit must reach the connector without another read"
    );
    assert_eq!(owed(&actor), 0, "and the debt is settled");
    assert!(actor.sessions.contains_key(&key.scope()));
    drop(registration);
}

/// Task row M4-52, measured on hosted x86_64 Linux: a WINDOW_UPDATE the
/// owner queued on the data socket that then died was recorded as
/// advertised and lost with the socket; recovery reconciles cursors but
/// not credit, so the connector parked a 65,536-byte `Rread` for credit
/// the owner believed it had granted. Activation must reissue each live
/// stream's whole credit on the successor, not only a debt it knows of.
#[tokio::test]
async fn recovery_activation_reissues_credit_a_dead_carrier_swallowed() {
    let (mut actor, _control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_521, "m4-52-lost-credit").await;
    let stream_id = registration.stream_id;
    let granted = {
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        let stream = session.streams.get_mut(&stream_id).expect("stream");
        let current = stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit();
        // An update the owner queued and recorded, then lost with the
        // socket: the sequence says advertised, the connector never saw it.
        let lost = Frame::window_update(key.epoch, carrier.generation, stream_id, current + 4_096);
        stream
            .sequence
            .send_frame(Direction::RelayToConnector, &lost)
            .expect("recorded as advertised");
        current + 4_096
    };
    while data_rx.try_recv().is_ok() {}
    actor.reissue_receive_credit_after_recovery(&key);
    let mut reissued = None;
    while let Ok(outbound) = data_rx.try_recv() {
        if let DataOutbound::Binary(mut bytes) = outbound {
            let frame = Frame::decode(bytes.as_slice()).expect("frame decodes");
            bytes.release();
            if frame.kind == FrameKind::WindowUpdate && frame.stream_id == stream_id {
                reissued = Some(frame.window);
            }
        }
    }
    assert_eq!(
        reissued,
        Some(granted),
        "the successor carries the whole advertised credit again"
    );
    drop(registration);
}

/// Review of M4-52: the reissue at activation competes for the
/// successor's bounded channel with the re-driven held frames, and a
/// refusal must not lose it. With the channel full, nothing is queued and
/// the stream stays marked; once room returns the actor tick delivers
/// the whole credit. On an echo stream, which has no read path of its own
/// to pay a debt later.
#[tokio::test]
async fn a_refused_recovery_credit_reissue_is_retried_from_the_tick() {
    let (mut actor, _control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_531, "m4-52-refused-reissue").await;
    let stream_id = registration.stream_id;
    let granted = {
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        let stream = session.streams.get_mut(&stream_id).expect("stream");
        let current = stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit();
        let lost = Frame::window_update(key.epoch, carrier.generation, stream_id, current + 4_096);
        stream
            .sequence
            .send_frame(Direction::RelayToConnector, &lost)
            .expect("recorded as advertised");
        current + 4_096
    };
    let drain = |rx: &mut mpsc::Receiver<DataOutbound>| {
        let mut window = None;
        while let Ok(outbound) = rx.try_recv() {
            if let DataOutbound::Binary(mut bytes) = outbound {
                // The 1-byte filler items below are not frames.
                let frame = Frame::decode(bytes.as_slice()).ok();
                bytes.release();
                if let Some(frame) = frame
                    && frame.kind == FrameKind::WindowUpdate
                    && frame.stream_id == stream_id
                {
                    window = Some(frame.window);
                }
            }
        }
        window
    };
    drain(&mut data_rx);
    // The successor's channel is full at activation.
    let data_tx = actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("live carrier");
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    while data_tx.capacity() > 0 {
        assert!(budget.reserve_data(1));
        data_tx
            .try_send(DataOutbound::Binary(super::QueuedBytes::new(
                vec![0_u8; 1],
                budget.clone(),
            )))
            .expect("a free slot");
    }
    actor.reissue_receive_credit_after_recovery(&key);
    assert!(
        actor.sessions[&key.scope()].streams[&stream_id].credit_reissue_pending,
        "a refused reissue stays pending"
    );
    assert_eq!(drain(&mut data_rx), None, "nothing fitted");
    // Room returns; the tick pays the reissue.
    actor.tick().await;
    assert_eq!(
        drain(&mut data_rx),
        Some(granted),
        "the whole credit reaches the connector once the queue has room"
    );
    assert!(!actor.sessions[&key.scope()].streams[&stream_id].credit_reissue_pending);
    drop(registration);
}

#[tokio::test]
async fn close_echo_stream_reclaims_when_writer_is_missing_or_closed() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(401);
    let device_id = Uuid::from_u128(402);
    let principal_id = Uuid::from_u128(403);
    let service_id = Uuid::from_u128(404);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(405),
        spki_fingerprint: "close-echo-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "close-echo-failures".to_owned(),
        epoch: 1,
    });
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };

    let (mut actor, mut registration) = admitted_control_actor(identity.clone(), key.clone());
    // Two slots: the failed-FIN tombstone below keeps one of them,
    // because the connector never saw a terminal for it and still counts
    // it against its own active limit (task row M7-C109).
    actor.options.limits.max_streams_per_device = 2;
    // Keep the writer live but full so a failed FIN and an independent
    // OPEN can coexist. The closed-writer case below checks fencing.
    let (carrier_tx, mut carrier_rx) = mpsc::channel(1);
    carrier_tx
        .try_send(DataOutbound::Close)
        .expect("fill queue");
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                "full-writer".to_owned(),
            ),
            tx: carrier_tx,
        });
    }
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer.clone(),
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        open_tx,
    );
    let admitted = open_rx
        .await
        .expect("echo registration response")
        .expect("echo stream admitted");
    // Complete the independent OPEN control write so the budget assertion
    // below measures only cleanup and a failed FIN reservation.
    drop(
        registration
            .rx
            .try_recv()
            .expect("OPEN control response queued"),
    );
    let admitted_stream_id = admitted.stream_id;
    // The connector admits the OPEN before the public lease expires: an
    // unadmitted OPEN is deferred rather than terminalized, so the failed
    // FIN reservation below requires an admitted stream.
    let admitted_open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&admitted_stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("admitted OPEN correlation");
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "full-writer-opened",
                admitted_open_message_id,
                key.session_id.clone(),
                key.epoch,
                admitted_stream_id,
                admitted.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await;
    if let Some(stream) = actor
        .sessions
        .get_mut(&key.scope())
        .and_then(|session| session.streams.get_mut(&admitted_stream_id))
    {
        stream.admission_deadline = std::time::Instant::now() - std::time::Duration::from_secs(1);
    }
    // Dropping the registration before the upgrade callback must leave
    // the actor-owned lease live so the bounded tick can reclaim it.
    drop(admitted);
    actor.expire_unclaimed_echo_streams(&key, std::time::Instant::now());
    assert!(actor.sessions.get(&key.scope()).is_some_and(|session| {
        session
            .streams
            .get(&admitted_stream_id)
            .is_some_and(|stream| stream.terminal && stream.closed.is_cancelled())
    }));
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.streams.get(&admitted_stream_id))
            .is_some_and(|stream| {
                let snapshot = stream.sequence.snapshot();
                let direction = snapshot.direction(Direction::RelayToConnector);
                direction.last_emitted == 0 && direction.send_terminal.is_none()
            })
    );
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .expect("echo session remains active")
            .queue_budget
            .used(),
        0
    );
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.terminal_fin_failure_deadline.deadline())
            .is_some(),
        "a failed terminal FIN must start a bounded fail-closed fence"
    );
    let (next_tx, next_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer.clone(),
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        next_tx,
    );
    let next = next_rx
        .await
        .expect("second echo registration response")
        .expect("the second slot is free beside the failed-FIN tombstone");
    assert_ne!(next.stream_id, admitted_stream_id);
    let next_open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&next.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("second OPEN correlation");
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Rejected(tunnel_protocol::Rejected::new(
                "independent-rejection",
                next_open_message_id,
                key.session_id.clone(),
                key.epoch,
                next.stream_id,
                next.operation_id.clone(),
                "RESOURCE_EXHAUSTED",
                "independently eligible rejection",
            )),
        )
        .await;
    while let Ok(outbound) = registration.rx.try_recv() {
        if let ControlOutbound::Text(mut text) = outbound {
            text.release();
        }
    }
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.terminal_fin_failure_deadline.deadline())
            .is_some(),
        "an unrelated successful FORGET must not clear failed-FIN debt"
    );
    let (retained_tx, retained_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer.clone(),
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        retained_tx,
    );
    let retained = retained_rx
        .await
        .expect("retained stream registration response")
        .expect("a removed rejection frees one active slot");
    let retained_open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&retained.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("retained OPEN correlation");
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "retained-opened",
                retained_open_message_id,
                key.session_id.clone(),
                key.epoch,
                retained.stream_id,
                retained.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await;
    assert!(actor.close_echo_stream(&key, retained.stream_id, &retained.operation_id));
    let (bounded_tx, bounded_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer.clone(),
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        bounded_tx,
    );
    assert!(matches!(
        bounded_rx.await.expect("bounded stream response"),
        Err(RelayError::StreamLimit)
    ));
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .expect("echo session remains active")
            .streams
            .len(),
        2,
        "the two streams still holding connector slots must reject without evicting either identity"
    );
    assert!(matches!(carrier_rx.try_recv(), Ok(DataOutbound::Close)));
    drop(retained);
    drop(next);
    drop(registration);

    let (mut actor, mut registration) = admitted_control_actor(identity, key.clone());
    let (data_tx, data_rx) = mpsc::channel(1);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                "closed-writer".to_owned(),
            ),
            tx: data_tx,
        });
    }
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer.clone(),
        device_id,
        service_id,
        grant.clone(),
        now + Duration::minutes(1),
        open_tx,
    );
    let admitted = open_rx
        .await
        .expect("echo registration response")
        .expect("echo stream admitted");
    // Complete the independent OPEN control write so the budget assertion
    // below measures only cleanup and a failed FIN reservation.
    drop(
        registration
            .rx
            .try_recv()
            .expect("OPEN control response queued"),
    );
    // Admit the OPEN first: only an admitted stream reaches the terminal
    // FIN reservation that the closed writer must fail.
    let closed_writer_open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&admitted.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("closed-writer OPEN correlation");
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "closed-writer-opened",
                closed_writer_open_message_id,
                key.session_id.clone(),
                key.epoch,
                admitted.stream_id,
                admitted.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await;
    drop(data_rx);
    let (rejected_tx, rejected_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        rejected_tx,
    );
    assert!(matches!(
        rejected_rx.await.expect("closed writer admission response"),
        Err(RelayError::OwnerNotReady)
    ));
    assert_eq!(actor.sessions[&key.scope()].streams.len(), 1);
    assert!(actor.close_echo_stream(&key, admitted.stream_id, &admitted.operation_id));
    assert!(actor.sessions.get(&key.scope()).is_some_and(|session| {
        session
            .streams
            .get(&admitted.stream_id)
            .is_some_and(|stream| stream.terminal && stream.closed.is_cancelled())
    }));
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.streams.get(&admitted.stream_id))
            .is_some_and(|stream| {
                let snapshot = stream.sequence.snapshot();
                let direction = snapshot.direction(Direction::RelayToConnector);
                direction.last_emitted == 0 && direction.send_terminal.is_none()
            })
    );
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .expect("echo session remains active")
            .queue_budget
            .used(),
        0
    );
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.terminal_fin_failure_deadline.deadline())
            .is_some(),
        "a closed writer must start a bounded fail-closed fence"
    );
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.terminal_fin_failure_deadline.set(Some(
            std::time::Instant::now() - std::time::Duration::from_secs(1),
        ));
    }
    actor.tick().await;
    assert!(
        !actor.sessions.contains_key(&key.scope()),
        "an unpublishable terminal FIN must fail closed at its bounded deadline"
    );
    drop(registration);
}

#[tokio::test]
async fn closed_echo_stream_keeps_late_fin_and_credit_fenced() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(411);
    let device_id = Uuid::from_u128(412);
    let principal_id = Uuid::from_u128(413);
    let service_id = Uuid::from_u128(414);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(415),
        spki_fingerprint: "late-fin-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "late-fin-credit".to_owned(),
        epoch: 1,
    });
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let (mut actor, mut registration) = admitted_control_actor(identity, key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 1,
        connection_id: "late-fin-data".to_owned(),
    };
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        open_tx,
    );
    let admitted = open_rx
        .await
        .expect("echo registration response")
        .expect("echo stream admitted");
    let stream_id = admitted.stream_id;
    let operation_id = admitted.operation_id.clone();
    let Some(ControlOutbound::Text(mut open)) = registration.rx.recv().await else {
        panic!("echo OPEN was not queued");
    };
    let open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("OPEN correlation");
    open.release();

    // Drop the public registration while OPEN is still in flight.  The
    // relay must retain the exact OPEN identity and wait for its owner
    // outcome instead of publishing a fabricated no-stream FORGET.
    let (dropped_response, dropped_receiver) = oneshot::channel();
    drop(dropped_receiver);
    actor.send_echo_registration(dropped_response, admitted, None);
    assert!(actor.sessions.get(&key.scope()).is_some_and(|session| {
        session.streams.get(&stream_id).is_some_and(|stream| {
            stream.admission.open_pending()
                && stream.admission.registration_dropped()
                && !stream.terminal
                && stream.closed.is_cancelled()
        })
    }));
    assert!(data_rx.try_recv().is_err());

    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "opened-late-fin",
                open_message_id,
                key.session_id.clone(),
                key.epoch,
                stream_id,
                operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await;
    let Some(DataOutbound::Binary(mut fin)) = data_rx.recv().await else {
        panic!("terminal FIN was not queued");
    };
    assert_eq!(
        Frame::decode(fin.as_slice())
            .expect("terminal FIN decodes")
            .kind,
        FrameKind::Fin
    );
    fin.release();

    actor
        .inbound_m2_stream_data(
            carrier.clone(),
            // The connector's FIN may arrive before it has acknowledged
            // the relay FIN. The owner must retain replay history and
            // emit no FORGET in that intermediate state.
            Frame::fin(key.epoch, carrier.generation, stream_id, 1, 0),
            false,
        )
        .await;
    let Some(DataOutbound::Binary(mut ack)) = data_rx.recv().await else {
        panic!("late FIN was not acknowledged");
    };
    let ack_frame = Frame::decode(ack.as_slice()).expect("late FIN ACK decodes");
    assert_eq!(ack_frame.kind, FrameKind::Ack);
    assert_eq!(ack_frame.stream_id, stream_id);
    assert_eq!(ack_frame.ack, 1);
    ack.release();
    assert!(
        registration.rx.try_recv().is_err(),
        "owner must not forget before the relay FIN is acknowledged"
    );

    // Fill a replacement control queue so the first critical publication
    // has to remain pending. The old registration receiver is deliberately
    // left detached; this exercises the actor-owned queue and retry path.
    let (replacement_tx, mut replacement_rx) = mpsc::channel(2);
    replacement_tx
        .try_send(ControlOutbound::Close)
        .expect("first control queue filler");
    replacement_tx
        .try_send(ControlOutbound::Close)
        .expect("second control queue filler");
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("echo session remains active")
        .control_tx = replacement_tx;

    let now_ms = super::monotonic_millis();
    let recovery_attempt = test_attempt("recovery-hold", 1);
    let mut recovering =
        test_rotation_runtime(now_ms, recovery_attempt, now_ms.saturating_add(20_000));
    recovering.recovery = Some(Box::new(test_recovery_runtime(now_ms, stream_id)));
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("echo session remains active")
        .rotation = Some(recovering);

    actor
        .inbound_m2_stream_data(
            carrier.clone(),
            // A recovery episode owns the immutable roster and its cursor
            // references. Even with both terminal cursors accounted, the
            // owner must retain the tombstone until recovery releases it.
            Frame::ack(key.epoch, carrier.generation, stream_id, 1),
            false,
        )
        .await;
    assert!(
        !actor.owner_forgets.contains_key(&key),
        "active recovery must suppress owner FORGET publication"
    );
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .is_some_and(|session| session.streams.contains_key(&stream_id)),
        "active recovery must retain the terminal tombstone"
    );

    let attempt = test_attempt("forget-order", 2);
    let mut rotation = test_rotation_runtime(now_ms, attempt.clone(), now_ms + 20_000);
    rotation
        .state
        .prepare(attempt.clone(), now_ms)
        .expect("rotation prepares");
    rotation
        .state
        .candidate_ready(&attempt, now_ms)
        .expect("candidate is ready");
    rotation.candidate = Some(DataCarrier {
        disconnecting: Default::default(),
        context: carrier.context(),
        tx: actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.data_tx().cloned())
            .expect("active data writer for candidate retry"),
    });
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("echo session remains active")
        .rotation = Some(rotation);

    // The recovery hold has been released, but the same full queue still
    // forces the first FORGET attempt to remain pending.
    actor.begin_rotation_quiesce(&key);
    let pending_message_id = actor
        .owner_forgets
        .get(&key)
        .and_then(|pending| pending.get(&stream_id))
        .map(|pending| pending.message_id.clone())
        .expect("full control queue retains owner FORGET");
    actor.tick().await;
    assert_eq!(
        actor
            .owner_forgets
            .get(&key)
            .and_then(|pending| pending.get(&stream_id))
            .map(|pending| pending.message_id.as_str()),
        Some(pending_message_id.as_str()),
        "a full queue retry must retain the original FORGET message ID"
    );
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .map(|rotation| rotation.state.phase()),
        Some(RotationPhase::Preparing),
        "a full control queue must not advance rotation past PREPARING"
    );
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .is_some_and(|session| session.streams.contains_key(&stream_id))
    );
    for _ in 0..2 {
        assert!(matches!(
            replacement_rx.try_recv(),
            Ok(ControlOutbound::Close)
        ));
    }

    // The same message identity is retried before QUIESCE after capacity
    // returns. The tombstone is removed only after FORGET is queued, and
    // the immutable roster is then allowed to omit that stream.
    actor.tick().await;
    let Some(ControlOutbound::Text(mut forget_text)) = replacement_rx.try_recv().ok() else {
        panic!("owner must emit STREAM_FORGET before QUIESCE");
    };
    let forget_message = super::wire::parse_control(forget_text.as_bytes())
        .expect("owner STREAM_FORGET must be valid bounded control");
    forget_text.release();
    assert!(matches!(
        forget_message,
        ControlMessage::StreamForget(ref forget)
            if forget.message_id == pending_message_id
                && forget.session_id == key.session_id
                && forget.epoch == key.epoch
                && forget.stream_id == stream_id
                && forget.operation_id == operation_id
                && forget.direction == Direction::RelayToConnector
                && forget.final_state.stream_id == stream_id
                && forget.final_state.send_terminal.is_some()
    ));
    let Some(ControlOutbound::Text(mut quiesce_text)) = replacement_rx.try_recv().ok() else {
        panic!("QUIESCE must follow owner STREAM_FORGET");
    };
    let quiesce_message = super::wire::parse_control(quiesce_text.as_bytes())
        .expect("owner ROTATE_QUIESCE must be valid bounded control");
    quiesce_text.release();
    assert!(matches!(
        quiesce_message,
        ControlMessage::RotateQuiesce(ref quiesce)
            if quiesce.roster.stream_ids.is_empty()
    ));

    // The owner removed the stream only after the authenticated control
    // item was queued. A delayed credit frame is now ignored while the
    // session and sibling namespace remain live.
    actor
        .inbound_m2_stream_data(
            carrier.clone(),
            Frame::window_update(
                key.epoch,
                1,
                stream_id,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            ),
            false,
        )
        .await;
    for frame in [
        Frame::data(key.epoch, 1, stream_id, 1, 0, vec![0x2a]),
        Frame::fin(key.epoch, 1, stream_id, 1, 0),
        Frame::reset(key.epoch, 1, stream_id, 1, 0, 4_002),
    ] {
        actor
            .inbound_data(carrier.clone(), frame.encode().expect("late frame encodes"))
            .await;
    }
    assert!(actor.sessions.contains_key(&key.scope()));
    assert!(
        !actor
            .sessions
            .get(&key.scope())
            .is_some_and(|session| session.streams.contains_key(&stream_id))
    );
    drop(registration);
}

#[tokio::test]
async fn duplicate_peer_reset_does_not_emit_second_reset_or_close_session() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(431);
    let device_id = Uuid::from_u128(432);
    let principal_id = Uuid::from_u128(433);
    let service_id = Uuid::from_u128(434);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(435),
        spki_fingerprint: "duplicate-reset-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "duplicate-reset".to_owned(),
        epoch: 1,
    });
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, mut data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 1,
        connection_id: "duplicate-reset-data".to_owned(),
    };
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        open_tx,
    );
    let registration = open_rx
        .await
        .expect("echo registration response")
        .expect("echo stream admitted");
    registration.claim_admission();
    let Some(ControlOutbound::Text(mut open)) = control.rx.recv().await else {
        panic!("echo OPEN was not queued");
    };
    let open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&registration.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("OPEN correlation");
    open.release();
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "opened-duplicate-reset",
                open_message_id,
                key.session_id.clone(),
                key.epoch,
                registration.stream_id,
                registration.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await;

    let reset = Frame::reset(
        key.epoch,
        carrier.generation,
        registration.stream_id,
        1,
        0,
        4_002,
    );
    actor
        .inbound_m2_stream_data(carrier.clone(), reset.clone(), false)
        .await;
    let Some(DataOutbound::Binary(mut ack)) = data_rx.recv().await else {
        panic!("first reset ACK was not queued");
    };
    assert_eq!(
        Frame::decode(ack.as_slice()).expect("ACK decodes").kind,
        FrameKind::Ack
    );
    ack.release();
    let Some(DataOutbound::Binary(mut reciprocal)) = data_rx.recv().await else {
        panic!("reciprocal reset was not queued");
    };
    assert_eq!(
        Frame::decode(reciprocal.as_slice())
            .expect("reciprocal reset decodes")
            .kind,
        FrameKind::Reset
    );
    reciprocal.release();

    actor.inbound_m2_stream_data(carrier, reset, false).await;
    let Some(DataOutbound::Binary(mut duplicate_ack)) = data_rx.recv().await else {
        panic!("duplicate reset ACK was not queued");
    };
    assert_eq!(
        Frame::decode(duplicate_ack.as_slice())
            .expect("duplicate ACK decodes")
            .kind,
        FrameKind::Ack
    );
    duplicate_ack.release();
    assert!(data_rx.try_recv().is_err(), "duplicate RESET must not echo");
    assert!(actor.sessions.contains_key(&key.scope()));
    drop(registration);
}

/// The catalog read for each stream in the M4-37 fixture. A live stream
/// only retains the fields it needs to verify a fresh read.
pub(super) fn m4_37_echo_grant(
    consumer: &AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    now: chrono::DateTime<Utc>,
) -> GrantSnapshot {
    GrantSnapshot {
        tenant_id: consumer.tenant_id,
        principal_id: consumer.principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    }
}

/// An M2 echo stream opened on a live data carrier, for the M4-37 cases.
/// Returns the actor, its control registration, the carrier's receiver,
/// the carrier, the session key and the registration.
pub(super) async fn m4_37_opened_echo_stream(
    seed: u128,
    label: &str,
) -> (
    RelayActor,
    ControlRegistration,
    mpsc::Receiver<DataOutbound>,
    CarrierKey,
    SessionKey,
    super::ConsumerStreamRegistration,
) {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(seed);
    let device_id = Uuid::from_u128(seed + 1);
    let principal_id = Uuid::from_u128(seed + 2);
    let service_id = Uuid::from_u128(seed + 3);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(seed + 4),
        spki_fingerprint: format!("{label}-spki"),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: label.to_owned(),
        epoch: 1,
    });
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let grant = m4_37_echo_grant(&consumer, device_id, service_id, now);
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 1,
        connection_id: format!("{label}-data"),
    };
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }
    let (open_tx, open_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        open_tx,
    );
    let registration = open_rx
        .await
        .expect("echo registration response")
        .expect("echo stream admitted");
    registration.claim_admission();
    let Some(ControlOutbound::Text(mut open)) = control.rx.recv().await else {
        panic!("echo OPEN was not queued");
    };
    let open_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&registration.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("OPEN correlation");
    open.release();
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                format!("{label}-opened"),
                open_message_id,
                key.session_id.clone(),
                key.epoch,
                registration.stream_id,
                registration.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await;
    (actor, control, data_rx, carrier, key, registration)
}

/// Task row M7-C109.  The consumer closes its stream: the owner queues
/// its FIN on the data socket and latches the stream terminal at once,
/// but the connector counts the stream against its active limit until it
/// has processed that FIN and ended its own direction.  Before the fix
/// the owner admitted the next consumer here -- its OPEN overtakes the
/// FIN on the independent control socket, the connector refuses it
/// `RESOURCE_EXHAUSTED` "stream limit reached", and the consumer that was
/// already upgraded sees a bare Close.  The owner must instead answer the
/// typed, retryable `StreamLimit` before any upgrade, and admit again as
/// soon as the connector's own terminal arrives.
#[tokio::test]
async fn a_closed_stream_holds_its_connector_slot_until_the_connector_terminal_arrives() {
    let seed = 1_090_109;
    let (mut actor, _control, _data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(seed, "m7-c109").await;
    actor.options.limits.max_streams_per_device = 1;
    let now = Utc::now();
    let consumer = AuthenticatedConsumer {
        tenant_id: key.tenant_id,
        principal_id: Uuid::from_u128(seed + 2),
    };
    let grant = GrantSnapshot {
        tenant_id: key.tenant_id,
        principal_id: Uuid::from_u128(seed + 2),
        device_id: key.device_id,
        service_id: Uuid::from_u128(seed + 3),
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };

    assert!(actor.close_echo_stream(&key, registration.stream_id, &registration.operation_id));
    assert!(
        actor.sessions[&key.scope()].streams[&registration.stream_id].terminal,
        "the consumer's close latches the owner's terminal at once"
    );

    let (refused_tx, refused_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer.clone(),
        key.device_id,
        grant.service_id,
        grant.clone(),
        now + Duration::minutes(1),
        refused_tx,
    );
    assert!(
        matches!(
            refused_rx.await.expect("admission answer"),
            Err(RelayError::StreamLimit)
        ),
        "the connector has not ended its direction yet, so its slot is still taken"
    );

    // The connector processes the owner's FIN and ends its own direction.
    let fin = Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 1);
    actor.inbound_m2_stream_data(carrier, fin, false).await;

    let (admitted_tx, admitted_rx) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        key.device_id,
        grant.service_id,
        grant,
        now + Duration::minutes(1),
        admitted_tx,
    );
    let admitted = admitted_rx
        .await
        .expect("admission answer")
        .expect("the connector's terminal released its slot");
    assert_ne!(admitted.stream_id, registration.stream_id);
}

/// The typed close reason a torn-down session sent its device, if any.
pub(super) fn m4_37_session_close_code(control: &mut ControlRegistration) -> Option<String> {
    let mut code = None;
    while let Ok(outbound) = control.rx.try_recv() {
        if let ControlOutbound::Text(mut text) = outbound {
            if let Ok(ControlMessage::Rejected(rejected)) =
                super::wire::parse_control(text.as_bytes())
            {
                code = Some(rejected.code);
            }
            text.release();
        }
    }
    code
}

/// Task row M4-37, the case its acceptance names: the **budget** branch
/// driven with a **live** carrier.  The relay's own buffering has
/// saturated the data lane -- received bytes held for a slow consumer --
/// and the connector finishes a stream.  The relay's ACK is flow
/// control; protocol.md reserves capacity for exactly it
/// ("must not pause reserved bounded capacity for ACKs, cancellation and
/// rotation control").  Before the fix it was charged to the saturated
/// data lane, the refusal became `protocol_failure(REVERSE_CHANNEL_
/// UNAVAILABLE)`, and the whole device session -- every stream, every
/// pending call -- was torn down over backpressure the relay applied to
/// itself.
#[tokio::test]
async fn a_data_lane_budget_refusal_does_not_fence_a_live_device_session() {
    let (mut actor, mut control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_371, "m4-37-budget").await;
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    let room = budget.data_limit().saturating_sub(budget.used());
    assert!(budget.reserve_data(room), "saturate the data lane");
    assert!(budget.data_exhausted(), "no data-lane headroom remains");
    assert!(
        !data_rx.is_closed(),
        "the carrier is live: its receiver is held"
    );

    // A FIN carries no payload, so its own receive charge is zero and
    // the only thing the saturated lane can refuse is the relay's ACK.
    // (A RESET's reason payload is charged to the data lane on receipt
    // and is refused as `INVALID_SEQUENCE` first -- task row M4-47.)
    let fin = Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 0);
    actor.inbound_m2_stream_data(carrier, fin, false).await;

    let close = m4_37_session_close_code(&mut control);
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "backpressure the relay applied itself must not fence the device session \
         (it closed as {close:?})"
    );
    assert_eq!(close, None, "no session close was sent to the device");
    let mut kinds = Vec::new();
    while let Ok(outbound) = data_rx.try_recv() {
        if let DataOutbound::Binary(mut bytes) = outbound {
            kinds.push(Frame::decode(bytes.as_slice()).expect("frame decodes").kind);
            bytes.release();
        }
    }
    assert_eq!(
        kinds.first(),
        Some(&FrameKind::Ack),
        "the ACK reached the live carrier"
    );
    assert!(
        budget.data_exhausted(),
        "and they drew on the reserved capacity, not the saturated data lane"
    );
    budget.release(room);
    drop(registration);
}

/// Task row M4-47, site 1 (terminal frames).  A connector `RESET`'s
/// two-byte reason is its payload, and it was charged to the data lane on
/// receipt like application DATA.  With the lane saturated by the relay's
/// own buffering and the carrier live, the refused charge set `invalid`
/// and the whole session closed `INVALID_SEQUENCE` -- a peer protocol
/// violation -- for backpressure the relay applied to itself, before the
/// RESET was even sequenced.  A terminal is cancellation, which
/// docs/protocol.md gives reserved capacity; it is now charged there.
#[tokio::test]
async fn m4_47_a_connector_reset_on_a_saturated_data_lane_does_not_fence_the_session() {
    let (mut actor, mut control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_471, "m4-47-reset").await;
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    let room = budget.data_limit().saturating_sub(budget.used());
    assert!(budget.reserve_data(room), "saturate the data lane");
    assert!(budget.data_exhausted() && !data_rx.is_closed());

    let reset = Frame::reset(
        key.epoch,
        carrier.generation,
        registration.stream_id,
        1,
        0,
        tunnel_protocol::reset_reason::CANCELLED,
    );
    actor.inbound_m2_stream_data(carrier, reset, false).await;

    let close = m4_37_session_close_code(&mut control);
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "a connector RESET within protocol must not fence the device session over the \
         relay's own backpressure (it closed as {close:?})"
    );
    assert_eq!(close, None, "no session close was sent to the device");
    let stream = &actor.sessions[&key.scope()].streams[&registration.stream_id];
    assert!(
        stream.terminal,
        "the RESET was sequenced and ended the stream"
    );
    assert_eq!(
        stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous(),
        1,
        "the RESET was received in order"
    );
    let _ = m6c160_drain_kinds(&mut data_rx);
    budget.release(room);
    drop(registration);
}

/// Fill a live carrier's bounded channel with charged one-byte items, as
/// `queue_data` would, and return how many it took.
fn m6c160_fill_live_carrier(data_tx: &mpsc::Sender<DataOutbound>, budget: &QueueBudget) -> usize {
    let mut filler = 0_usize;
    while data_tx.capacity() > 0 {
        assert!(budget.reserve_data(1));
        data_tx
            .try_send(DataOutbound::Binary(super::QueuedBytes::new(
                vec![0_u8; 1],
                budget.clone(),
            )))
            .expect("a free slot");
        filler += 1;
    }
    filler
}

/// Drain a carrier's channel, returning the kinds of the frames on it
/// (filler items that are not frames are skipped).
pub(super) fn m6c160_drain_kinds(data_rx: &mut mpsc::Receiver<DataOutbound>) -> Vec<FrameKind> {
    let mut kinds = Vec::new();
    while let Ok(outbound) = data_rx.try_recv() {
        if let DataOutbound::Binary(mut bytes) = outbound {
            if let Ok(frame) = Frame::decode(bytes.as_slice()) {
                kinds.push(frame.kind);
            }
            bytes.release();
        }
    }
    kinds
}

/// Task row M6-C160 (supersedes M4-37's fence on a full carrier).  A
/// relay ACK refused because a **live** carrier's bounded channel is
/// momentarily full is backpressure.  Before the fix it ended the whole
/// device session `FLOW_CONTROL_UNDELIVERABLE`, which is what took the
/// device offline under hosted MCP load at 32 closed-loop workers (probe
/// run 36222746741: `refusal: Full`, `slots_free: 0`, 18 KiB of budget in
/// use, then `close_session FLOW_CONTROL_UNDELIVERABLE`).  The ACK is
/// now owed and put on the wire once the writer drains.
#[tokio::test]
async fn m6c160_a_full_live_carrier_owes_the_ack_and_keeps_the_session() {
    let (mut actor, mut control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_381, "m6-c160-full-ack").await;
    let data_tx = actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("live carrier");
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    let filler = m6c160_fill_live_carrier(&data_tx, &budget);
    assert!(filler > 0 && !data_rx.is_closed(), "full, and live");

    let fin = Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 0);
    actor.inbound_m2_stream_data(carrier, fin, false).await;

    let close = m4_37_session_close_code(&mut control);
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "a full live carrier must not end the device session (it closed as {close:?})"
    );
    assert_eq!(close, None, "no session close was sent to the device");
    let session = &actor.sessions[&key.scope()];
    assert_eq!(
        session
            .owed_acks
            .get(&registration.stream_id)
            .map(|owed| owed.sequence),
        Some(1),
        "the refused ACK is owed, not dropped"
    );
    assert!(session.flow_control_owed_deadline.is_armed());

    // The writer drains; the next retry puts the owed ACK on the wire.
    assert!(m6c160_drain_kinds(&mut data_rx).is_empty());
    actor.retry_owed_acks(&key);
    assert!(m6c160_drain_kinds(&mut data_rx).contains(&FrameKind::Ack));
    let session = &actor.sessions[&key.scope()];
    assert!(session.owed_acks.is_empty());
    assert_eq!(session.flow_control_owed_deadline.deadline(), None);
    drop(registration);
}

/// Task row M6-C160: the relay's RESET answering a connector RESET,
/// refused by a full live carrier, is kept as the stream's pending
/// terminal and retried by the tick instead of fencing the session.
#[tokio::test]
async fn m6c160_a_full_live_carrier_defers_the_reset_reply() {
    let (mut actor, mut control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_382, "m6-c160-full-reset").await;
    let data_tx = actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("live carrier");
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    assert!(m6c160_fill_live_carrier(&data_tx, &budget) > 0);

    let reset = Frame::reset(
        key.epoch,
        carrier.generation,
        registration.stream_id,
        1,
        0,
        4_002,
    );
    actor.inbound_m2_stream_data(carrier, reset, false).await;

    let close = m4_37_session_close_code(&mut control);
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "a full live carrier must not end the device session (it closed as {close:?})"
    );
    assert_eq!(close, None);

    assert!(m6c160_drain_kinds(&mut data_rx).is_empty());
    actor.tick().await;
    assert!(actor.sessions.contains_key(&key.scope()));
    let kinds = m6c160_drain_kinds(&mut data_rx);
    assert!(
        kinds.contains(&FrameKind::Reset),
        "the tick retried the deferred RESET reply: {kinds:?}"
    );
    drop(registration);
}

/// Task row M6-C160, the bound: backpressure is latency only while the
/// carrier makes progress.  A carrier that takes none of the owed ACKs
/// for the whole window still fences, under the typed backpressure
/// reason (M4-37), never as a lost device.
#[tokio::test]
async fn m6c160_a_carrier_that_takes_no_owed_ack_for_the_window_is_fenced() {
    let (mut actor, _control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_383, "m6-c160-stuck").await;
    let data_tx = actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("live carrier");
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    assert!(m6c160_fill_live_carrier(&data_tx, &budget) > 0);
    let fin = Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 0);
    actor.inbound_m2_stream_data(carrier, fin, false).await;
    actor.tick().await;
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "inside the window the ACK waits"
    );

    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session
            .flow_control_owed_deadline
            .set(Some(std::time::Instant::now()));
    }
    actor.tick().await;
    assert!(!actor.sessions.contains_key(&key.scope()), "fenced");
    assert_eq!(
        actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some(super::FLOW_CONTROL_UNDELIVERABLE),
        "a stuck live carrier is backpressure, not a lost device"
    );
    let _ = m6c160_drain_kinds(&mut data_rx);
    drop(registration);
}

/// A one-slot carrier channel whose only slot is taken, and its receiver.
fn m6c160_full_channel(
    budget: &QueueBudget,
) -> (mpsc::Sender<DataOutbound>, mpsc::Receiver<DataOutbound>) {
    let (tx, rx) = mpsc::channel(1);
    m6c160_fill_live_carrier(&tx, budget);
    (tx, rx)
}

/// Review of #199, item 1: an owed ACK for a stream the session no
/// longer retains is dropped by the next tick, with its deadline, so the
/// table cannot grow with streams that are gone.
#[tokio::test]
async fn m6c160_an_owed_ack_for_a_forgotten_stream_is_dropped() {
    let (mut actor, _control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_384, "m6-c160-forgotten").await;
    let data_tx = actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("live carrier");
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    assert!(m6c160_fill_live_carrier(&data_tx, &budget) > 0);
    let fin = Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 0);
    actor.inbound_m2_stream_data(carrier, fin, false).await;
    assert!(
        actor.sessions[&key.scope()]
            .owed_acks
            .contains_key(&registration.stream_id)
    );

    // The stream is reclaimed while its ACK is still owed.
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.streams.remove(&registration.stream_id);
        session.forgotten_stream_through = registration.stream_id;
    }
    actor.tick().await;
    let session = &actor.sessions[&key.scope()];
    assert!(
        session.owed_acks.is_empty(),
        "the ACK for a gone stream is dropped"
    );
    assert_eq!(session.flow_control_owed_deadline.deadline(), None);
    let _ = m6c160_drain_kinds(&mut data_rx);
    drop(registration);
}

/// Second review of #199: `forgotten_stream_through` is a high-water
/// mark and echoes finish out of order, so forgetting a higher stream
/// must not drop the owed ACK of a lower stream that is still retained
/// (the connector's forget proof for it needs that ACK).
#[tokio::test]
async fn m6c160_forgetting_a_higher_stream_keeps_a_lower_streams_owed_ack() {
    let (mut actor, _control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_389, "m6-c160-out-of-order").await;
    let data_tx = actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("live carrier");
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    assert!(m6c160_fill_live_carrier(&data_tx, &budget) > 0);
    let fin = Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 0);
    actor.inbound_m2_stream_data(carrier, fin, false).await;
    assert!(
        actor.sessions[&key.scope()]
            .owed_acks
            .contains_key(&registration.stream_id)
    );

    // A higher stream is forgotten first; this one is still retained.
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.forgotten_stream_through = registration.stream_id + 5;
        assert!(session.streams.contains_key(&registration.stream_id));
    }
    actor.tick().await;
    assert!(actor.sessions.contains_key(&key.scope()));
    assert!(
        actor.sessions[&key.scope()]
            .owed_acks
            .contains_key(&registration.stream_id),
        "the retained lower stream keeps its owed ACK"
    );
    let _ = m6c160_drain_kinds(&mut data_rx);
    drop(registration);
}

/// Review of #199, item 1: the table is hard-capped.  A session asked to
/// owe more than `owed_ack_limit` is fenced under its own typed reason.
#[tokio::test]
async fn m6c160_owing_more_than_the_cap_fences_with_a_typed_reason() {
    let (mut actor, _control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_385, "m6-c160-cap").await;
    let data_tx = actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("live carrier");
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    assert!(m6c160_fill_live_carrier(&data_tx, &budget) > 0);
    let limit = actor.owed_ack_limit(&key);
    assert_eq!(
        limit,
        actor.options.limits.max_streams_per_device.max(1) * super::RETAINED_ECHO_STREAM_FACTOR * 2
    );
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        for stream_id in 0..limit as u64 {
            session.owed_acks.insert(
                1_000 + stream_id,
                super::OwedAck {
                    tx: data_tx.clone(),
                    generation: carrier.generation,
                    sequence: 1,
                },
            );
        }
    }
    let fin = Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 0);
    actor.inbound_m2_stream_data(carrier, fin, false).await;
    assert!(!actor.sessions.contains_key(&key.scope()), "fenced");
    assert_eq!(
        actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some(super::FLOW_CONTROL_OWED_LIMIT)
    );
    let _ = m6c160_drain_kinds(&mut data_rx);
    drop(registration);
}

/// Review of #199, item 2: a later cumulative ACK for the stream clears
/// the owed one whichever carrier took it, so a stale entry on a carrier
/// that stopped draining cannot outlive the stream's progress.
#[tokio::test]
async fn m6c160_a_later_ack_on_another_carrier_clears_the_owed_one() {
    let (mut actor, _control, mut data_rx, _carrier, key, registration) =
        m4_37_opened_echo_stream(4_386, "m6-c160-other-carrier").await;
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    let (old_tx, mut old_rx) = m6c160_full_channel(&budget);
    let (new_tx, mut new_rx) = mpsc::channel(8);
    let stream_id = registration.stream_id;
    let ack = |generation| {
        Frame::ack(key.epoch, generation, stream_id, 3)
            .encode()
            .expect("ack encodes")
    };
    assert_eq!(
        actor.queue_ack_or_owe(&key, &old_tx, &budget, ack(1), 1, stream_id, 3),
        Ok(())
    );
    assert!(
        actor.sessions[&key.scope()]
            .owed_acks
            .contains_key(&stream_id)
    );
    assert_eq!(
        actor.queue_ack_or_owe(&key, &new_tx, &budget, ack(2), 2, stream_id, 3),
        Ok(())
    );
    let session = &actor.sessions[&key.scope()];
    assert!(
        session.owed_acks.is_empty(),
        "the ACK on the new carrier supersedes the owed one on the old"
    );
    assert_eq!(session.flow_control_owed_deadline.deadline(), None);
    assert_eq!(m6c160_drain_kinds(&mut new_rx), vec![FrameKind::Ack]);
    let _ = m6c160_drain_kinds(&mut old_rx);
    let _ = m6c160_drain_kinds(&mut data_rx);
    drop(registration);
}

/// Review of #199, item 2: one full carrier does not hold back the ACKs
/// owed on another; the retry skips past it.
#[tokio::test]
async fn m6c160_a_full_carrier_does_not_block_owed_acks_on_another() {
    let (mut actor, _control, mut data_rx, _carrier, key, registration) =
        m4_37_opened_echo_stream(4_387, "m6-c160-skip-full").await;
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    let (full_tx, mut full_rx) = m6c160_full_channel(&budget);
    let (open_tx, mut open_rx) = mpsc::channel(8);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.owed_acks.insert(
            10,
            super::OwedAck {
                tx: full_tx.clone(),
                generation: 1,
                sequence: 1,
            },
        );
        session.owed_acks.insert(
            11,
            super::OwedAck {
                tx: open_tx.clone(),
                generation: 2,
                sequence: 1,
            },
        );
        session
            .flow_control_owed_deadline
            .set(Some(std::time::Instant::now()));
    }
    actor.retry_owed_acks(&key);
    let session = &actor.sessions[&key.scope()];
    assert!(
        session.owed_acks.contains_key(&10),
        "still owed on the full carrier"
    );
    assert!(
        !session.owed_acks.contains_key(&11),
        "the ACK owed on the other carrier went out past the full one"
    );
    assert!(
        session
            .flow_control_owed_deadline
            .deadline()
            .is_some_and(|deadline| deadline > std::time::Instant::now()),
        "progress restarted the window"
    );
    assert_eq!(m6c160_drain_kinds(&mut open_rx), vec![FrameKind::Ack]);
    let _ = m6c160_drain_kinds(&mut full_rx);
    let _ = m6c160_drain_kinds(&mut data_rx);
    drop(registration);
}

#[tokio::test]
async fn echo_credit_covers_a_maximum_response_before_coalescing() {
    let (mut actor, _control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_398, "echo-credit-boundary").await;
    let id = registration.stream_id;
    let stream = actor
        .sessions
        .get_mut(&key.scope())
        .expect("live echo session")
        .streams
        .get_mut(&id)
        .expect("opened echo stream");
    stream.authorized_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
    let initial = crate::wire::M2_INITIAL_WINDOW_BYTES;
    let maximum = crate::wire::MAX_BODY_BYTES + super::MAX_ECHO_RESPONSE_EXTRA_BYTES + 4;
    let mut sequence = 0;
    for (ack, total) in [(1, initial - maximum), (2, maximum)] {
        let (response, reply) = oneshot::channel();
        actor.write_echo_stream(
            key.clone(),
            id,
            registration.operation_id.clone(),
            vec![1],
            response,
        );
        assert_eq!(m6c160_drain_kinds(&mut data_rx), [FrameKind::Data]);
        let mut bytes = vec![42; total];
        bytes[..4].copy_from_slice(&((total - 4) as u32).to_be_bytes());
        for chunk in bytes.chunks(tunnel_protocol::MAX_PAYLOAD_LEN) {
            sequence += 1;
            let data = Frame::data(
                key.epoch,
                carrier.generation,
                id,
                sequence,
                ack,
                chunk.to_vec(),
            );
            actor
                .inbound_m2_stream_data(carrier.clone(), data.clone(), false)
                .await;
            let stream = &actor.sessions[&key.scope()].streams[&id];
            let receive = stream.sequence.direction(Direction::ConnectorToRelay);
            let credit = receive.receive_credit();
            if sequence < 3 {
                assert_eq!(credit, initial as u64);
                assert_eq!(stream.echo_credit_owed, (initial - maximum) as u64);
                assert_eq!(m6c160_drain_kinds(&mut data_rx), [FrameKind::Ack]);
            } else {
                assert_eq!(receive.received_bytes(), initial as u64);
                assert_eq!(credit, (2 * initial) as u64);
                assert_eq!(stream.echo_credit_owed, 0);
                assert_eq!(
                    m6c160_drain_kinds(&mut data_rx),
                    [FrameKind::Ack, FrameKind::WindowUpdate]
                );
            }
            actor
                .inbound_m2_stream_data(carrier.clone(), data, false)
                .await;
            assert_eq!(m6c160_drain_kinds(&mut data_rx), [FrameKind::Ack]);
            let stream = &actor.sessions[&key.scope()].streams[&id];
            assert_eq!(
                stream
                    .sequence
                    .direction(Direction::ConnectorToRelay)
                    .receive_credit(),
                credit
            );
        }
        let received = reply.await.expect("response").expect("complete");
        assert_eq!(received.len(), total);
        assert!(received == bytes);
        if ack == 1 {
            // Reissuing the grant on a replacement must neither lose
            // withheld bytes nor charge them twice on the next update.
            actor.reissue_receive_credit_after_recovery(&key);
            let DataOutbound::Binary(bytes) = data_rx.try_recv().expect("credit reissue") else {
                panic!("expected a binary credit update");
            };
            let update = Frame::decode(bytes.as_slice()).expect("reissued credit");
            assert_eq!(update.kind, FrameKind::WindowUpdate);
            assert_eq!(update.window, initial as u64);
            assert_eq!(
                actor.sessions[&key.scope()].streams[&id].echo_credit_owed,
                total as u64
            );
        }
    }
}

/// Review of #199, item 4: an echo `WINDOW_UPDATE` a full live carrier
/// refuses is re-sent by the tick's credit redrive, not lost and not
/// fenced.
#[tokio::test]
async fn m6c160_a_refused_window_update_is_resent_by_the_tick() {
    let (mut actor, mut control, mut data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_388, "m6-c160-window").await;
    let stream_id = registration.stream_id;
    // The device's authorization answer is not part of this fixture.
    if let Some(stream) = actor
        .sessions
        .get_mut(&key.scope())
        .and_then(|session| session.streams.get_mut(&stream_id))
    {
        stream.authorized_until =
            Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
    }
    // Leave less than one full response of headroom to force an update.
    let body = vec![b'w'; tunnel_protocol::MAX_PAYLOAD_LEN - 4];
    let (response, _reply) = oneshot::channel();
    actor.write_echo_stream(
        key.clone(),
        stream_id,
        registration.operation_id.clone(),
        body.clone(),
        response,
    );
    assert_eq!(m6c160_drain_kinds(&mut data_rx), vec![FrameKind::Data]);
    let data_tx = actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("live carrier");
    let budget = actor.sessions[&key.scope()].queue_budget.clone();
    assert!(m6c160_fill_live_carrier(&data_tx, &budget) > 0);

    let mut payload = (body.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(&body);
    let data = Frame::data(key.epoch, carrier.generation, stream_id, 1, 1, payload);
    actor.inbound_m2_stream_data(carrier, data, false).await;
    let close = m4_37_session_close_code(&mut control);
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "a refused WINDOW_UPDATE must not end the session (it closed as {close:?})"
    );
    assert!(
        actor.sessions[&key.scope()].streams[&stream_id].credit_reissue_pending,
        "the refused credit is marked for reissue"
    );
    assert!(m6c160_drain_kinds(&mut data_rx).is_empty());

    actor.tick().await;
    assert!(actor.sessions.contains_key(&key.scope()));
    let kinds = m6c160_drain_kinds(&mut data_rx);
    assert!(
        kinds.contains(&FrameKind::WindowUpdate),
        "the tick re-sent the refused WINDOW_UPDATE: {kinds:?}"
    );
    assert!(!actor.sessions[&key.scope()].streams[&stream_id].credit_reissue_pending);
    drop(registration);
}

/// Task row M4-37, the control: a carrier whose receiver is gone is the
/// one event `REVERSE_CHANNEL_UNAVAILABLE` names, and it keeps that
/// reason.  Green before and after the fix; it pins that the split did not
/// move the dead-carrier case.
#[tokio::test]
async fn a_closed_carrier_still_fences_as_reverse_channel_unavailable() {
    let (mut actor, mut control, data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_391, "m4-37-closed").await;
    drop(data_rx);

    let reset = Frame::reset(
        key.epoch,
        carrier.generation,
        registration.stream_id,
        1,
        0,
        4_002,
    );
    actor.inbound_m2_stream_data(carrier, reset, false).await;

    assert!(!actor.sessions.contains_key(&key.scope()), "fenced");
    assert_eq!(
        m4_37_session_close_code(&mut control).as_deref(),
        Some(super::REVERSE_CHANNEL_UNAVAILABLE_REASON)
    );
    drop(registration);
}

/// Task row M4-37: the three refusals are three values.
#[test]
fn queue_data_names_which_of_the_three_refusals_it_was() {
    let budget = QueueBudget::new(262_144);
    let (data_tx, data_rx) = mpsc::channel(1);
    assert_eq!(super::queue_data(&data_tx, &budget, vec![0; 8]), Ok(()));
    assert_eq!(
        super::queue_data(&data_tx, &budget, vec![0; 8]),
        Err(super::QueueRefusal::Full)
    );
    let room = budget.data_limit().saturating_sub(budget.used());
    assert!(budget.reserve_data(room));
    assert_eq!(
        super::queue_data(&data_tx, &budget, vec![0; 1]),
        Err(super::QueueRefusal::Budget)
    );
    budget.release(room);
    drop(data_rx);
    assert_eq!(
        super::queue_data(&data_tx, &budget, vec![0; 1]),
        Err(super::QueueRefusal::Closed)
    );
    assert_eq!(
        super::QueueRefusal::Closed.flow_control_close_reason(),
        super::REVERSE_CHANNEL_UNAVAILABLE_REASON
    );
    for refusal in [super::QueueRefusal::Budget, super::QueueRefusal::Full] {
        assert_eq!(
            refusal.flow_control_close_reason(),
            super::FLOW_CONTROL_UNDELIVERABLE
        );
    }
}

/// M6-C163 fixture: the relay emits one frame on an M2 stream, the data
/// carrier is lost with its ACK, a recovery candidate attaches, the relay
/// sends its SNAPSHOT pair, and the connector answers with a pair whose
/// relay-to-connector receive cursor is the relay's emitted fence plus
/// `beyond`.  Returns the actor, its control receiver, the session key,
/// the stream id, the emitted fence, the relay-to-connector replay bytes
/// before the pair arrived, and the stream registration.
#[allow(clippy::too_many_lines, clippy::type_complexity)]
async fn m6_c163_snapshot_pair_after_lost_ack(
    seed: u128,
    label: &str,
    beyond: u64,
) -> (
    RelayActor,
    ControlRegistration,
    SessionKey,
    u64,
    u64,
    usize,
    super::ConsumerStreamRegistration,
) {
    let (mut actor, control, _data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(seed, label).await;
    let stream_id = registration.stream_id;
    let now_ms = super::monotonic_millis();
    // The relay emits one frame; the connector receives it, and its ACK is
    // lost with the carrier.
    let emitted = {
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        let stream = session.streams.get_mut(&stream_id).expect("stream");
        let r2c = stream
            .sequence
            .direction(Direction::RelayToConnector)
            .snapshot();
        let c2r = stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .snapshot();
        let sequence = r2c.last_emitted + 1;
        let frame = Frame::data(
            key.epoch,
            carrier.generation,
            stream_id,
            sequence,
            c2r.recv_contiguous,
            b"held-tread".to_vec(),
        );
        stream
            .sequence
            .send_frame(Direction::RelayToConnector, &frame)
            .expect("the relay emits the frame");
        sequence
    };
    // The rotation machine names the active carrier; the data socket the
    // session holds is that carrier.
    let active = {
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        let owner_id = super::runtime::owner_id(&session.owner);
        let attempt = session_attempt(&key, &owner_id, label, 1);
        let old_connection_id = attempt.old_connection_id.clone();
        let mut rotation = test_rotation_runtime(now_ms, attempt, now_ms.saturating_add(30_000));
        rotation.attempt = None;
        rotation.old_connection_id = old_connection_id.clone();
        session.rotation = Some(rotation);
        session.connection_id = old_connection_id.clone();
        let active = CarrierKey {
            session: key.clone(),
            generation: carrier.generation,
            connection_id: old_connection_id,
        };
        let data_tx = session.data_tx().cloned().expect("active data writer");
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: active.context(),
            tx: data_tx,
        });
        active
    };
    actor.disconnect_data(active).await;
    assert_eq!(
        actor.sessions[&key.scope()]
            .rotation
            .as_ref()
            .map(|rotation| rotation.state.phase()),
        Some(RotationPhase::Recovering),
        "the data loss enters recovery"
    );
    attach_ready_recovery_candidate(&mut actor, &key);
    actor.start_recovery_snapshots(&key);

    let (attempt, snapshot_id, resume_ids, r2c, c2r) = {
        let session = &actor.sessions[&key.scope()];
        let rotation = session.rotation.as_ref().expect("rotation");
        let recovery = rotation.recovery.as_ref().expect("recovery");
        let stream = &session.streams[&stream_id];
        (
            rotation.attempt.clone().expect("attempt"),
            recovery.roster.snapshot_id.clone(),
            recovery.resume_message_ids.clone(),
            stream
                .sequence
                .direction(Direction::RelayToConnector)
                .snapshot(),
            stream
                .sequence
                .direction(Direction::ConnectorToRelay)
                .snapshot(),
        )
    };
    assert!(
        r2c.peer_acked < emitted,
        "precondition: the relay never saw the ACK"
    );
    let replay_bytes_before = r2c.replay_bytes;
    // The connector's snapshot pair: it received everything the relay
    // emitted, and everything it emitted was acknowledged.
    let connector_r2c = tunnel_protocol::rotation_control::ResumeDirectionState {
        stream_id,
        recv_contiguous: emitted + beyond,
        delivered_contiguous: emitted + beyond,
        received_bytes: r2c.sent_bytes,
        receive_credit: r2c.send_credit,
        ..Default::default()
    };
    let connector_c2r = tunnel_protocol::rotation_control::ResumeDirectionState {
        stream_id,
        last_emitted: c2r.recv_contiguous,
        peer_acked: c2r.recv_contiguous,
        sent_bytes: c2r.received_bytes,
        send_credit: c2r.receive_credit,
        ..Default::default()
    };
    for (index, direction, entry) in [
        (0, Direction::RelayToConnector, connector_r2c),
        (1, Direction::ConnectorToRelay, connector_c2r),
    ] {
        actor
            .handle_recovery_resumed(
                &key,
                tunnel_protocol::rotation_control::Resumed {
                    message_id: format!("{label}-resumed-{index}"),
                    reply_to: resume_ids[index].clone().expect("RESUME sent"),
                    attempt: attempt.clone(),
                    snapshot_id: snapshot_id.clone(),
                    stage: tunnel_protocol::rotation_control::ResumeStage::Snapshot,
                    direction,
                    entries: vec![entry],
                    replay: Vec::new(),
                },
            )
            .await;
    }
    (
        actor,
        control,
        key,
        stream_id,
        emitted,
        replay_bytes_before,
        registration,
    )
}

/// Use the same real SNAPSHOT exchange as the lost-ACK case. Only
/// the DATA reservation is occupied artificially to isolate this race.
#[tokio::test]
async fn m4_47_post_ready_overload_applies_only_on_recovery_activation() {
    let (mut actor, mut control, key, stream_id, emitted, _, registration) =
        m6_c163_snapshot_pair_after_lost_ack(4_571, "m4-47-after-ready", 0).await;
    let (tx, mut rx) = mpsc::channel(16);
    let (carrier, budget, before) = {
        let session = actor.sessions.get_mut(&key.scope()).unwrap();
        let rotation = session.rotation.as_mut().unwrap();
        let candidate = rotation.candidate.as_mut().unwrap();
        candidate.tx = tx;
        assert!(rotation.recovery.as_ref().unwrap().progress.ready_sent());
        let snapshot = session.streams[&stream_id]
            .sequence
            .direction(Direction::ConnectorToRelay)
            .snapshot();
        (
            CarrierKey {
                session: key.clone(),
                generation: candidate.context.generation,
                connection_id: candidate.context.connection_id.clone(),
            },
            session.queue_budget.clone(),
            snapshot,
        )
    };
    let reservation = budget.data_limit() - budget.used();
    assert!(budget.reserve_data(reservation));
    let incoming = Frame::data(
        key.epoch,
        carrier.generation,
        stream_id,
        before.recv_contiguous + 1,
        emitted,
        vec![0x51; 16 * 1024],
    );
    // Enter through the carrier reader so the held DATA already has
    // its duplicate fingerprint before the payload is discarded.
    let encoded = incoming.encode().unwrap();
    actor.inbound_data(carrier.clone(), encoded.clone()).await;
    let session = &actor.sessions[&key.scope()];
    let recovery = session
        .rotation
        .as_ref()
        .unwrap()
        .recovery
        .as_ref()
        .unwrap();
    assert_eq!(recovery.deferred_bytes, 0);
    assert_eq!(recovery.deferred_frames.len(), 1);
    let (_, held, charged) = &recovery.deferred_frames[0];
    assert!(held.data_omitted());
    assert!(held.frame().payload.is_empty());
    assert_eq!(*charged, 0);
    assert_eq!(
        session.streams[&stream_id]
            .sequence
            .direction(Direction::ConnectorToRelay)
            .snapshot(),
        before
    );
    assert_eq!(registration.terminal_reason(), None);
    assert!(rx.try_recv().is_err(), "no early ACK or RESET");
    // Memory became available, but the bytes cannot reappear.
    budget.release(reservation);
    for (index, direction) in [Direction::RelayToConnector, Direction::ConnectorToRelay]
        .into_iter()
        .enumerate()
    {
        let rotation = actor.sessions[&key.scope()].rotation.as_ref().unwrap();
        let recovery = rotation.recovery.as_ref().unwrap();
        actor
            .handle_recovery_resumed(
                &key,
                tunnel_protocol::rotation_control::Resumed {
                    message_id: format!("m4-47-ready-{index}"),
                    reply_to: recovery.ready_message_ids[index].clone().unwrap(),
                    attempt: rotation.attempt.clone().unwrap(),
                    snapshot_id: recovery.roster.snapshot_id.clone(),
                    stage: tunnel_protocol::rotation_control::ResumeStage::Ready,
                    direction,
                    entries: recovery.remote_snapshots[index].clone(),
                    replay: Vec::new(),
                },
            )
            .await;
    }
    let session = &actor.sessions[&key.scope()];
    assert_eq!(session.generation, carrier.generation);
    assert_eq!(m4_37_session_close_code(&mut control), None);
    let received = session.streams[&stream_id]
        .sequence
        .direction(Direction::ConnectorToRelay);
    assert!(received.discarding_data());
    assert_eq!(received.recv_contiguous(), incoming.sequence);
    assert_eq!(
        received.received_bytes(),
        before.received_bytes + incoming.payload.len() as u64
    );
    assert_eq!(received.ready_bytes(), 0);
    assert_eq!(received.reorder_bytes(), 0);
    assert_eq!(received.receive_credit(), before.receive_credit);
    assert_eq!(
        registration.terminal_reason(),
        Some(super::StreamTerminalCause::QueueExhausted)
    );
    let mut resets = 0;
    let mut acknowledged = false;
    while let Ok(DataOutbound::Binary(mut bytes)) = rx.try_recv() {
        let frame = Frame::decode(bytes.as_slice()).unwrap();
        bytes.release();
        assert_eq!(frame.generation, carrier.generation);
        if frame.kind == FrameKind::Reset {
            assert_eq!(
                frame.reset_reason().unwrap(),
                Some(tunnel_protocol::reset_reason::ADAPTER_FAILURE)
            );
            resets += 1;
        }
        acknowledged |= frame.ack == incoming.sequence;
    }
    assert!(acknowledged);
    assert_eq!(resets, 1);

    let after = received.snapshot();
    actor.inbound_data(carrier.clone(), encoded.clone()).await;
    let stream = &actor.sessions[&key.scope()].streams[&stream_id];
    assert_eq!(
        stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .snapshot(),
        after,
        "an identical replay cannot consume credit or deliver data"
    );
    while let Ok(DataOutbound::Binary(mut bytes)) = rx.try_recv() {
        let frame = Frame::decode(bytes.as_slice()).unwrap();
        bytes.release();
        assert_eq!(frame.kind, FrameKind::Ack);
        assert_eq!(frame.ack, incoming.sequence);
    }

    let mut changed = encoded;
    *changed.last_mut().unwrap() ^= 1;
    actor.inbound_data(carrier, changed).await;
    assert!(!actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("INVALID_SEQUENCE"),
        "a changed replay must still conflict with the omitted frame"
    );
}

#[tokio::test]
async fn m4_47_snapshot_pending_holds_are_bounded_even_without_payload() {
    for premature in [false, true] {
        let (mut actor, mut control, _data_rx, _carrier, key, registration) =
            m4_37_opened_echo_stream(4_572, "m4-47-before-resumed").await;
        let stream_id = registration.stream_id;
        let candidate = CarrierKey {
            session: key.clone(),
            generation: 2,
            connection_id: "m4-47-candidate".to_owned(),
        };
        let now = super::monotonic_millis();
        let (tx, mut rx) = mpsc::channel(16);
        let session = actor.sessions.get_mut(&key.scope()).unwrap();
        session.active_carrier = None;
        let mut rotation = test_rotation_runtime(
            now,
            session_attempt(&key, "owner", "m4-47", 1),
            now.saturating_add(20_000),
        );
        rotation.recovery = Some(Box::new(test_recovery_runtime(now, stream_id)));
        rotation.candidate = Some(DataCarrier {
            disconnecting: Default::default(),
            context: candidate.context(),
            tx,
        });
        session.rotation = Some(rotation);
        let budget = session.queue_budget.clone();
        let reservation = budget.data_limit() - budget.used();
        assert!(budget.reserve_data(reservation));
        let incoming = Frame::data(key.epoch, 2, stream_id, 1, 0, vec![1, 2, 3]);
        actor
            .inbound_m2_stream_data(candidate.clone(), incoming.clone(), true)
            .await;
        let session = actor.sessions.get_mut(&key.scope()).unwrap();
        let recovery = session
            .rotation
            .as_mut()
            .unwrap()
            .recovery
            .as_mut()
            .unwrap();
        assert_eq!(recovery.unclassified_frames.len(), 1);
        assert!(recovery.unclassified_frames[0].1.data_omitted());
        assert_eq!(recovery.unclassified_frames[0].2, 0);
        assert_eq!(
            session.streams[&stream_id]
                .sequence
                .direction(Direction::ConnectorToRelay)
                .recv_contiguous(),
            0
        );
        assert_eq!(registration.terminal_reason(), None);
        assert!(rx.try_recv().is_err());
        if premature {
            let c2r = Direction::ConnectorToRelay.index();
            recovery.snapshot_reply_ids[c2r] = Some("before-ready".to_owned());
            recovery.remote_snapshots[c2r].push(
                tunnel_protocol::rotation_control::ResumeDirectionState {
                    stream_id,
                    last_emitted: 0,
                    ..Default::default()
                },
            );
            actor.classify_unclassified_recovery_frames(&key).await;
        } else {
            // Another omitted frame must not bypass the message cap.
            actor.options.limits.max_queue_messages = 1;
            actor
                .inbound_m2_stream_data(candidate, incoming, true)
                .await;
        }
        budget.release(reservation);
        assert!(!actor.sessions.contains_key(&key.scope()));
        assert_eq!(
            m4_37_session_close_code(&mut control).as_deref(),
            Some("RECOVERY_QUEUE_LIMIT")
        );
    }
}

/// Task row M6-C163, measured on hosted Linux once accepted sockets set
/// `TCP_NODELAY` (#193): the relay's last frame reached the connector on
/// the data socket that then failed, and the connector's ACK for it died
/// with that socket.  The connector's SNAPSHOT reports the frame
/// received, so nothing is replayed, and its writes stay frozen until
/// READY, so no ACK frame follows.  READY needs the relay's emitted fence
/// acknowledged; the snapshot's receive cursor must count as that
/// acknowledgement, or READY waits out the recovery deadline.  Red before
/// the fix: `ready_sent` stayed `[false, false]`.
#[tokio::test]
async fn a_snapshot_receive_cursor_acknowledges_a_fence_whose_ack_died() {
    let (actor, mut control, key, stream_id, emitted, _replay_before, registration) =
        m6_c163_snapshot_pair_after_lost_ack(4_541, "m6-c163-lost-ack", 0).await;
    let close = m4_37_session_close_code(&mut control);
    let session = actor
        .sessions
        .get(&key.scope())
        .unwrap_or_else(|| panic!("recovery must not fence the session ({close:?})"));
    assert_eq!(
        session
            .rotation
            .as_ref()
            .and_then(|rotation| rotation.recovery.as_ref())
            .map(|recovery| recovery.progress.ready_sent()),
        Some(true),
        "READY is sent without waiting for an ACK frame that cannot come"
    );
    let r2c = session.streams[&stream_id]
        .sequence
        .direction(Direction::RelayToConnector)
        .snapshot();
    assert_eq!(
        r2c.peer_acked, emitted,
        "the snapshot's receive cursor acknowledged the fence"
    );
    assert_eq!(r2c.replay_bytes, 0, "the acknowledged frame is pruned");
    drop(registration);
}

/// The peer claimed a cursor beyond the emitted fence. The planner
/// test checks replay before teardown. Here the control exchange must
/// fail closed without ever advertising READY.
#[tokio::test]
async fn a_snapshot_cursor_beyond_the_emitted_fence_acknowledges_nothing() {
    let (actor, mut control, key, _, _, replay_before, registration) =
        m6_c163_snapshot_pair_after_lost_ack(4_551, "m6-c163-beyond-fence", 1).await;
    assert!(replay_before > 0);
    assert!(!actor.sessions.contains_key(&key.scope()));
    assert!(registration.closed.is_cancelled());
    let mut snapshots = 0;
    let mut refused = false;
    while let Ok(outbound) = control.rx.try_recv() {
        if let ControlOutbound::Text(mut text) = outbound {
            let message = super::wire::parse_control(text.as_bytes()).expect("control message");
            text.release();
            match message {
                ControlMessage::Resume(resume) => {
                    assert_eq!(
                        resume.stage,
                        tunnel_protocol::rotation_control::ResumeStage::Snapshot
                    );
                    snapshots += 1;
                }
                ControlMessage::Rejected(rejected) => {
                    assert_eq!(rejected.code, "RECOVERY_STATE_LOST");
                    refused = true;
                }
                _ => {}
            }
        }
    }
    assert_eq!(snapshots, 2);
    assert!(refused);
}

/// Task row M4-48 (M4-29's mode A), measured before it was fixed: the
/// connector queues its retained replay on the recovery candidate when the
/// relay's SNAPSHOT arrives, and replay (data socket) can overtake the
/// connector's own `RESUMED` (control socket). The relay refused an
/// in-range replay frame it could not yet classify and fenced the session
/// as `RECOVERY_QUEUE_LIMIT`. It must hold the frame until the snapshot
/// arrives, then process it as replay -- and still refuse a frame the
/// snapshot shows to be a premature new write.
#[tokio::test]
async fn replay_that_overtakes_the_connector_snapshot_is_held_then_classified() {
    let (mut actor, mut control, _data_rx, _carrier, key, registration) =
        m4_37_opened_echo_stream(4_481, "m4-48-replay-first").await;
    let stream_id = registration.stream_id;
    let now_ms = super::monotonic_millis();
    let candidate = CarrierKey {
        session: key.clone(),
        generation: 2,
        connection_id: "m4-48-candidate".to_owned(),
    };
    let (candidate_tx, mut candidate_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    {
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        // The active data socket failed; a recovery candidate is attached
        // and no RESUMED has arrived from the connector yet.
        session.active_carrier = None;
        let mut rotation = test_rotation_runtime(
            now_ms,
            session_attempt(&key, "owner", "m4-48", 1),
            now_ms.saturating_add(20_000),
        );
        rotation.recovery = Some(Box::new(test_recovery_runtime(now_ms, stream_id)));
        rotation.candidate = Some(DataCarrier {
            disconnecting: Default::default(),
            context: candidate.context(),
            tx: candidate_tx,
        });
        session.rotation = Some(rotation);
    }
    let c2r = Direction::ConnectorToRelay.index();

    // Sequence 1 of the connector's retained replay, ahead of its RESUMED.
    actor
        .inbound_m2_stream_data(
            candidate.clone(),
            Frame::data(key.epoch, 2, stream_id, 1, 0, vec![0, 0, 0, 16, 1, 2, 3, 4]),
            true,
        )
        .await;
    let close = m4_37_session_close_code(&mut control);
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "replay that overtook the connector's snapshot must be held, not fenced \
         (it closed as {close:?})"
    );
    assert_eq!(
        actor.sessions[&key.scope()]
            .rotation
            .as_ref()
            .and_then(|rotation| rotation.recovery.as_ref())
            .map(|recovery| recovery.unclassified_frames.len()),
        Some(1),
        "held for classification"
    );

    // The connector's connector-to-relay snapshot arrives: its immutable
    // fence covers sequence 1, so the held frame is in-range replay.
    {
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        let recovery = session
            .rotation
            .as_mut()
            .and_then(|rotation| rotation.recovery.as_mut())
            .expect("recovery");
        recovery.snapshot_reply_ids[c2r] = Some("m4-48-resumed".to_owned());
        recovery.remote_snapshots[c2r].push(
            tunnel_protocol::rotation_control::ResumeDirectionState {
                stream_id,
                last_emitted: 1,
                ..Default::default()
            },
        );
    }
    actor.classify_unclassified_recovery_frames(&key).await;
    let close = m4_37_session_close_code(&mut control);
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "still live ({close:?})"
    );
    let session = &actor.sessions[&key.scope()];
    assert_eq!(
        session.streams[&stream_id]
            .sequence
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous(),
        1,
        "the held replay was received"
    );
    assert!(
        session
            .rotation
            .as_ref()
            .and_then(|rotation| rotation.recovery.as_ref())
            .is_some_and(|recovery| recovery.unclassified_frames.is_empty())
    );
    let Ok(DataOutbound::Binary(mut ack)) = candidate_rx.try_recv() else {
        panic!("the replay is acknowledged on the candidate");
    };
    assert_eq!(
        Frame::decode(ack.as_slice()).expect("ack").kind,
        FrameKind::Ack
    );
    ack.release();

    // Control: with the snapshot known, a frame beyond its fence before
    // READY is still an unaccounted write and is still refused.
    actor
        .inbound_m2_stream_data(
            candidate,
            Frame::data(key.epoch, 2, stream_id, 2, 0, b"premature".to_vec()),
            true,
        )
        .await;
    assert!(!actor.sessions.contains_key(&key.scope()), "fenced");
    assert_eq!(
        m4_37_session_close_code(&mut control).as_deref(),
        Some("RECOVERY_QUEUE_LIMIT")
    );
    drop(registration);
}

/// Task row M4-49: a connector that stops closes both sockets, and on
/// hosted Linux the relay can process the data socket's loss first. It
/// then tries to start retained recovery, which needs the control socket
/// that is also gone, and closed the session as `RECOVERY_START_FAILED` --
/// a reason that publishes no `DeviceGone`, so the consumer's close lost
/// its 1012 (`verify-m4-fs-epoch-change`, 2 of 5 hosted runs). With the
/// control sender closed that is the device going away, and it must
/// close as `CONTROL_CLOSED`.
#[tokio::test]
async fn data_loss_after_the_control_socket_ended_closes_as_control_closed() {
    let (mut actor, control, _data_rx, carrier, key, registration) =
        m4_37_opened_echo_stream(4_491, "m4-49-order").await;
    let now_ms = super::monotonic_millis();
    {
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        let attempt = RotationAttemptIdentity::new(
            key.session_id.clone(),
            key.epoch,
            "owner",
            "rotation-m4-49",
            carrier.generation,
            carrier.generation + 1,
            carrier.connection_id.clone(),
            "m4-49-next",
        );
        let mut rotation = test_rotation_runtime(now_ms, attempt, now_ms.saturating_add(20_000));
        rotation.attempt = None;
        rotation.attempt_deadline_ms = None;
        session.rotation = Some(rotation);
    }
    // The control socket's task has finished: its receiver is gone.
    drop(control);
    assert!(actor.sessions[&key.scope()].control_tx.is_closed());

    actor.disconnect_data(carrier).await;

    assert!(
        !actor.sessions.contains_key(&key.scope()),
        "the session ended"
    );
    let reason = actor
        .session_terminal_events
        .iter()
        .rev()
        .find(|event| event.session_id == key.session_id)
        .map(|event| event.reason);
    assert_eq!(
        reason,
        Some(super::CONTROL_CLOSED_REASON),
        "with both sockets gone this is the device going away"
    );
    drop(registration);
}

#[tokio::test]
async fn connector_stream_forget_cannot_reclaim_failed_relay_fin() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(421);
    let device_id = Uuid::from_u128(422);
    let principal_id = Uuid::from_u128(423);
    let service_id = Uuid::from_u128(424);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: principal_id,
        credential_id: Uuid::from_u128(425),
        spki_fingerprint: "failed-relay-fin-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "failed-relay-fin".to_owned(),
        epoch: 1,
    });
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: BTreeSet::from(["echo:invoke".to_owned()]),
        },
        constraints: serde_json::json!({}),
        valid_until: now + Duration::minutes(1),
        read_started_at: now,
    };
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let (mut actor, mut control) = admitted_control_actor(identity, key.clone());
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let carrier = CarrierKey {
        session: key.clone(),
        generation: 1,
        connection_id: "failed-relay-fin-data".to_owned(),
    };
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
    }

    let (open_response, open_receiver) = oneshot::channel();
    actor.open_echo_stream(
        consumer,
        device_id,
        service_id,
        grant,
        now + Duration::minutes(1),
        open_response,
    );
    let registration = open_receiver
        .await
        .expect("echo registration response")
        .expect("echo stream admitted");
    registration.claim_admission();
    let Some(ControlOutbound::Text(mut open)) = control.rx.recv().await else {
        panic!("echo OPEN was not queued");
    };
    open.release();

    // The connector admits the OPEN; an unadmitted OPEN would be deferred
    // instead of reaching the FIN reservation below.
    let opened_message_id = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&registration.stream_id))
        .map(|stream| stream.open_message_id.clone())
        .expect("failed-relay-fin OPEN correlation");
    actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(tunnel_protocol::Opened::new(
                "failed-relay-fin-opened",
                opened_message_id,
                key.session_id.clone(),
                key.epoch,
                registration.stream_id,
                registration.operation_id.clone(),
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
                crate::wire::M2_INITIAL_WINDOW_BYTES as u64,
            )),
        )
        .await;
    // Removing the active writer before close forces the relay's FIN
    // publication to fail. The terminal tombstone and its independent
    // failure deadline must remain retained until the owner proof path
    // can reclaim it; a connector-originated FORGET cannot substitute for
    // that proof.
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.active_carrier = None;
    }
    assert!(actor.close_echo_stream(&key, registration.stream_id, &registration.operation_id,));
    assert!(actor.sessions.get(&key.scope()).is_some_and(|session| {
        session
            .streams
            .get(&registration.stream_id)
            .is_some_and(|stream| stream.terminal_fin_failure)
            && session.terminal_fin_failure_deadline.is_armed()
    }));

    // Restore a live carrier with room for one frame so the connector's
    // terminal cursor is accounted by ACK while the relay's local FIN
    // still fails to publish. This leaves the failed relay FIN debt
    // present while making the forged opposite-direction FORGET evidence
    // realistic.
    let (peer_tx, mut peer_rx) = mpsc::channel(1);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: peer_tx,
        });
    }
    let now_ms = super::monotonic_millis();
    let mut recovery = test_rotation_runtime(
        now_ms,
        session_attempt(&key, "owner", "forged-forget", 1),
        now_ms.saturating_add(20_000),
    );
    recovery.recovery = Some(Box::new(test_recovery_runtime(
        now_ms,
        registration.stream_id,
    )));
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("echo session remains active")
        .rotation = Some(recovery);
    actor
        .inbound_m2_stream_data(
            carrier.clone(),
            Frame::fin(key.epoch, carrier.generation, registration.stream_id, 1, 0),
            false,
        )
        .await;
    let Some(DataOutbound::Binary(mut bytes)) = peer_rx.recv().await else {
        panic!("peer terminal accounting must emit ACK");
    };
    bytes.release();
    let receive_state = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.streams.get(&registration.stream_id))
        .and_then(|stream| {
            assert!(stream.terminal_fin_failure);
            assert!(
                stream
                    .sequence
                    .direction(Direction::ConnectorToRelay)
                    .receive_terminal()
                    .is_some()
            );
            tunnel_protocol::rotation_control::ResumeDirectionState::from_sequence_snapshot(
                registration.stream_id,
                stream
                    .sequence
                    .snapshot()
                    .direction(Direction::ConnectorToRelay),
            )
            .ok()
        })
        .expect("connector terminal cursor remains fenced");

    actor
        .inbound_control(
            key.clone(),
            ControlMessage::StreamForget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "connector-forged-forget".to_owned(),
                reply_to: String::new(),
                session_id: key.session_id.clone(),
                epoch: key.epoch,
                stream_id: registration.stream_id,
                operation_id: registration.operation_id,
                direction: Direction::ConnectorToRelay,
                final_state: receive_state,
            }),
        )
        .await;
    assert!(
        !actor.sessions.contains_key(&key.scope()),
        "connector-originated STREAM_FORGET must fail closed, never reclaim selectively"
    );
    let Some(ControlOutbound::Text(mut rejected)) = control.rx.recv().await else {
        panic!("protocol violation must emit bounded rejection");
    };
    let rejected_message =
        super::wire::parse_control(rejected.as_bytes()).expect("protocol rejection decodes");
    rejected.release();
    assert!(matches!(
        rejected_message,
        ControlMessage::Rejected(ref message)
            if message.code == "UNEXPECTED_STREAM_FORGET"
                && message.reason == "device session closed"
    ));
}

#[tokio::test]
async fn connector_http_stream_forget_is_rejected_as_owner_only_control() {
    let now = Utc::now();
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(431),
        device_id: Uuid::from_u128(432),
        session_id: "http-forget-direction".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut control) = admitted_control_actor(ec061_identity(&key, now), key.clone());
    let message = ControlMessage::HttpStreamForget(tunnel_protocol::HttpStreamForget {
        forget: tunnel_protocol::rotation_control::StreamForget {
            message_id: "connector-http-forget".to_owned(),
            reply_to: String::new(),
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            stream_id: 1,
            operation_id: "http-operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state: tunnel_protocol::rotation_control::ResumeDirectionState::new(
                1,
                1,
                1,
                0,
                0,
                0,
                0,
                1024,
                1024,
                Some(tunnel_protocol::rotation_control::TerminalState::Fin),
                None,
                None,
            ),
        },
        ack: tunnel_protocol::HttpTerminalAck {
            generation: 1,
            sequence: 1,
            received_bytes: 0,
        },
    });
    message
        .validate()
        .expect("well-formed proof in the wrong direction");
    actor.inbound_control(key.clone(), message).await;
    assert!(!actor.sessions.contains_key(&key.scope()));
    let Some(ControlOutbound::Text(mut rejected)) = control.rx.recv().await else {
        panic!("wrong-direction HTTP FORGET must close the session");
    };
    let message = super::wire::parse_control(rejected.as_bytes()).expect("rejection decodes");
    rejected.release();
    assert!(matches!(
        message,
        ControlMessage::Rejected(ref message)
            if message.code == "UNEXPECTED_STREAM_FORGET"
                && message.reason == "device session closed"
    ));
}

async fn maintenance_rejection_reason(
    identity: DeviceIdentity,
    key: SessionKey,
    renewed: Option<Result<bool, MaintenanceAuthorityFailure>>,
    identity_result: Result<Option<DeviceIdentity>, MaintenanceAuthorityFailure>,
) -> String {
    let (mut actor, registration) = admitted_control_actor(identity, key.clone());
    actor
        .finish_maintenance(
            key,
            renewed.map(|renewed| (std::time::Instant::now(), renewed)),
            identity_result,
        )
        .await;
    assert!(
        actor.sessions.is_empty(),
        "maintenance failure must close session"
    );
    let mut rx = registration.rx;
    let Some(ControlOutbound::Text(mut text)) = rx.recv().await else {
        panic!("maintenance closure must enqueue REJECTED");
    };
    let message = super::wire::parse_control(text.as_bytes()).expect("REJECTED message");
    text.release();
    match message {
        ControlMessage::Rejected(rejected) => rejected.code,
        other => panic!("expected REJECTED, got {other:?}"),
    }
}

#[tokio::test]
async fn maintenance_diagnostics_distinguish_authority_and_terminal_denials() {
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed shared-device fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve maintenance identity")
        .expect("maintenance identity");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "maintenance-diagnostics".to_owned(),
        epoch: 1,
    });

    let cases = [
        (
            Some(Err(MaintenanceAuthorityFailure {
                operation: MaintenanceAuthorityOperation::RenewOwner,
                category: MaintenanceAuthorityCategory::RedisBackend,
                elapsed_ms: 2_000,
                unknown_cause: None,
            })),
            Ok(Some(identity.clone())),
            AUTHORITY_UNAVAILABLE,
        ),
        (
            Some(Err(MaintenanceAuthorityFailure {
                operation: MaintenanceAuthorityOperation::RenewOwner,
                category: MaintenanceAuthorityCategory::RedisBackend,
                elapsed_ms: 2_001,
                unknown_cause: None,
            })),
            Ok(None),
            "AUTHORIZATION_REVOKED",
        ),
        (Some(Ok(false)), Ok(Some(identity.clone())), "OWNER_FENCED"),
        (None, Ok(None), "AUTHORIZATION_REVOKED"),
        // M6-C31 review: `revoke_device` deletes the owner lease in the
        // same script that deactivates the device, so a renewal landing
        // on that tick fails.  The revocation, not the fence, is the
        // cause, in both shapes the identity read can take.
        (Some(Ok(false)), Ok(None), "AUTHORIZATION_REVOKED"),
        (
            Some(Ok(false)),
            Ok(Some(DeviceIdentity {
                device_active: false,
                device_version: identity.device_version + 1,
                ..identity.clone()
            })),
            "AUTHORIZATION_REVOKED",
        ),
        (
            None,
            Err(MaintenanceAuthorityFailure {
                operation: MaintenanceAuthorityOperation::ResolveDevice,
                category: MaintenanceAuthorityCategory::WrongType,
                elapsed_ms: 17,
                unknown_cause: None,
            }),
            AUTHORITY_UNAVAILABLE,
        ),
    ];
    for (renewed, identity_result, expected) in cases {
        let actual =
            maintenance_rejection_reason(identity.clone(), key.clone(), renewed, identity_result)
                .await;
        assert_eq!(actual, expected);
    }
}

#[test]
fn maintenance_authority_diagnostics_are_typed_and_redacted() {
    let serialization = CatalogError::Serialization("credential-and-payload-secret".to_owned());
    let serialization_failure = MaintenanceAuthorityFailure::from_catalog(
        MaintenanceAuthorityOperation::ResolveDevice,
        &serialization,
        std::time::Duration::from_millis(23),
    );
    assert_eq!(
        serialization_failure,
        MaintenanceAuthorityFailure {
            operation: MaintenanceAuthorityOperation::ResolveDevice,
            category: MaintenanceAuthorityCategory::Serialization,
            elapsed_ms: 23,
            unknown_cause: None,
        }
    );
    assert_eq!(serialization_failure.operation.as_str(), "resolve_device");
    assert_eq!(serialization_failure.category.as_str(), "serialization");
    assert!(!format!("{serialization_failure:?}").contains("credential-and-payload-secret"));

    let conflict = CatalogError::Conflict("device-id-and-owner-token-secret");
    let conflict_failure = MaintenanceAuthorityFailure::from_catalog(
        MaintenanceAuthorityOperation::RenewOwner,
        &conflict,
        std::time::Duration::from_millis(41),
    );
    assert_eq!(
        conflict_failure.category,
        MaintenanceAuthorityCategory::Conflict
    );
    assert_eq!(conflict_failure.category.as_str(), "conflict");
    assert!(!format!("{conflict_failure:?}").contains("device-id-and-owner-token-secret"));
}

/// A minimal admitted M1 session for actor-level maintenance tests.
fn test_device_session(
    identity: DeviceIdentity,
    key: SessionKey,
    control_tx: mpsc::Sender<ControlOutbound>,
    queue_budget: QueueBudget,
) -> DeviceSession {
    DeviceSession {
        identity,
        owner: OwnerToken {
            deployment_incarnation: "test-incarnation".to_owned(),
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            node_id: "test-node".to_owned(),
            boot_id: "test-boot".to_owned(),
            session_id: key.session_id.clone(),
            epoch: key.epoch,
        },
        key,
        control_tx,
        silence_check: Default::default(),
        active_carrier: None,
        told_ready: true,
        generation: 1,
        connection_id: "test-data".to_owned(),
        profile: super::RuntimeProfile::M1,
        owner_fencing: super::OwnerFencing::NotRequired,
        next_stream_id: 1,
        pending: IssuedMap::default(),
        unary_tombstones: IssuedMap::default(),
        connector_rejected_log: Default::default(),
        streams: IssuedMap::default(),
        ended: std::collections::BTreeSet::new(),
        owner_id: std::sync::OnceLock::new(),
        forgotten_stream_through: 0,
        late_resets: Default::default(),
        owner_forget_deadline: crate::actor::FailClosedDeadline::Idle,
        terminal_fin_failure_deadline: crate::actor::FailClosedDeadline::Idle,
        owed_acks: Default::default(),
        terminal_fin_failed_at: Default::default(),
        flow_control_owed_deadline: crate::actor::FailClosedDeadline::Idle,
        http_credit_waiting: VecDeque::new(),
        http_freeze_published: false,
        rotation: None,
        last_rotation: std::time::Instant::now(),
        joined: std::time::Instant::now(),
        rotation_deferred_since: None,
        rotation_unready_since: None,
        rotations_completed: 0,
        total_replayed_frames: 0,
        last_activated_recovery_reason: None,
        queued_bytes: 0,
        queue_budget,
        settled: Default::default(),
        last_lease_renewal: std::time::Instant::now(),
        lease_maintenance: crate::actor::LeaseMaintenance::Idle,
        closed: false,
        end: Default::default(),
        principal_sessions_end: false,
        http_windows: super::http_stream::HttpWindows::legacy(crate::wire::M2_INITIAL_WINDOW_BYTES),
        candidate_failure_reports: false,
        warm: Default::default(),
        freeze_timing: Default::default(),
        http_openings: Default::default(),
        http_response_growth: false,
        http_body_zstd: false,
        round_trip: Arc::new(crate::round_trip::RoundTrip::new()),
        http_reclaim: Default::default(),
        http_retirement: None,
        max_roster_entries: tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES,
        idle_park: super::idle_park::SessionPark::default(),
        parked_rotation: None,
    }
}

/// M7-C32: one tick starts maintenance authority work for at most
/// `MAX_RECHECKS_IN_FLIGHT` sessions, starts overdue
/// renewals before identity re-checks regardless of where they sort,
/// starts nothing more while that work is outstanding, and rotates the
/// identity re-checks so every session is visited within
/// `ceil(sessions / bound)` ticks.
#[tokio::test]
async fn tick_bounds_maintenance_fan_out_and_rotates_identity_rechecks() {
    const SESSIONS: usize = 2 * MAX_RECHECKS_IN_FLIGHT + 5;
    const OVERDUE_RENEWALS: usize = 3;
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed shared-device fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve identity")
        .expect("identity");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "maintenance-budget".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity.clone(), key);
    let mut control_receivers = Vec::with_capacity(SESSIONS);
    for index in 1..SESSIONS {
        let key = SessionKey::new(SessionIdentity {
            tenant_id,
            device_id: Uuid::from_u128(10_000 + index as u128),
            session_id: format!("maintenance-budget-{index}"),
            epoch: 1,
        });
        let (control_tx, control_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
        let queue_budget = QueueBudget::new(actor.options.limits.max_queue_bytes);
        let session = test_device_session(identity.clone(), key.clone(), control_tx, queue_budget);
        actor.sessions.insert(key.scope(), Box::new(session));
        control_receivers.push(control_rx);
    }
    assert_eq!(actor.sessions.len(), SESSIONS);
    let mut scopes: Vec<DeviceScope> = actor.sessions.keys().cloned().collect();
    scopes.sort();
    // The overdue renewals sort last, where a naive first-N selection
    // would never reach them on the first tick.
    let overdue: BTreeSet<DeviceScope> = scopes
        .iter()
        .rev()
        .take(OVERDUE_RENEWALS)
        .cloned()
        .collect();
    let overdue_since = std::time::Instant::now()
        .checked_sub(actor.options.owner_lease / 2)
        .expect("monotonic clock has run longer than half a lease");
    for scope in &overdue {
        actor
            .sessions
            .get_mut(scope)
            .expect("overdue session")
            .last_lease_renewal = overdue_since;
    }
    let in_flight = |actor: &RelayActor| -> BTreeSet<DeviceScope> {
        actor
            .sessions
            .values()
            .filter(|session| session.lease_maintenance.is_in_flight())
            .map(|session| session.key.scope())
            .collect()
    };
    let complete = |actor: &mut RelayActor| {
        for session in actor.sessions.values_mut() {
            session
                .lease_maintenance
                .on_event(crate::actor::LeaseEvent::RoundFinished { lost_reply: None })
                .expect("a finished round is always accepted");
        }
        // This fixture settles rounds directly rather than delivering the
        // result commands that normally decrement the actor-owned pump
        // counter.
        actor.maintenance_in_flight = 0;
    };

    actor.tick().await;
    let first = in_flight(&actor);
    assert_eq!(
        first.len(),
        MAX_RECHECKS_IN_FLIGHT,
        "one tick starts exactly the bounded number of sessions"
    );
    assert!(
        overdue.is_subset(&first),
        "overdue renewals must be started on the first tick"
    );

    actor.tick().await;
    assert_eq!(
        in_flight(&actor),
        first,
        "a tick with the bound already in flight starts nothing more"
    );

    complete(&mut actor);
    actor.tick().await;
    let second = in_flight(&actor);
    assert_eq!(second.len(), MAX_RECHECKS_IN_FLIGHT);
    assert!(
        overdue.is_subset(&second),
        "renewals stay ahead of re-checks"
    );
    let repeated: Vec<_> = first
        .intersection(&second)
        .filter(|scope| !overdue.contains(scope))
        .collect();
    assert!(
        repeated.is_empty(),
        "identity re-checks must rotate to unvisited sessions: {repeated:?}"
    );

    complete(&mut actor);
    actor.tick().await;
    let third = in_flight(&actor);
    let visited: BTreeSet<DeviceScope> = first
        .iter()
        .chain(second.iter())
        .chain(third.iter())
        .cloned()
        .collect();
    assert_eq!(
        visited.len(),
        SESSIONS,
        "every session is visited within ceil(sessions / bound) ticks"
    );
    drop(control_receivers);
}

/// M7-C32: the closed maintenance vocabulary separates an authority that
/// did not answer within its deadline (`timeout`) from a connection that
/// was severed (`redis_io`).  redis-rs reports both as I/O errors, so the
/// classifier must ask for the timeout explicitly rather than inspect an
/// error source chain that the library does not expose.
#[test]
fn maintenance_authority_category_separates_timeout_from_transport_loss() {
    let io_kind =
        |kind: std::io::ErrorKind| CatalogError::Database(std::io::Error::from(kind).into());
    assert_eq!(
        maintenance_authority_category(&io_kind(std::io::ErrorKind::TimedOut)),
        MaintenanceAuthorityCategory::Timeout
    );
    for kind in [
        std::io::ErrorKind::BrokenPipe,
        std::io::ErrorKind::ConnectionReset,
        std::io::ErrorKind::UnexpectedEof,
    ] {
        assert_eq!(
            maintenance_authority_category(&io_kind(kind)),
            MaintenanceAuthorityCategory::RedisIo,
            "{kind:?} is a transport loss, not a timeout"
        );
    }
}

/// Streams and sessions take the same errors for silence (T3C-67). What
/// is not an I/O error is in `only_silence_is_no_answer` of the catalog.
#[test]
fn a_session_and_its_streams_agree_on_what_is_no_answer() {
    use std::io::ErrorKind;
    let io = |kind| CatalogError::Database(std::io::Error::from(kind).into());
    for (silent, error) in [
        (true, io(ErrorKind::TimedOut)),
        (true, io(ErrorKind::ConnectionRefused)),
        (true, io(ErrorKind::ConnectionReset)),
        (true, io(ErrorKind::UnexpectedEof)),
        (false, CatalogError::Conflict("another Redis run")),
        (false, CatalogError::StaleOwner),
        (
            false,
            CatalogError::WriteOutcomeUnknown(tunnel_catalog::UnknownWriteCause::ConnectionLost),
        ),
    ] {
        let category = maintenance_authority_category(&error);
        assert_eq!(category.is_silence(), silent, "{error}: {category:?}");
        assert_eq!(error.is_no_answer(), silent, "{error}");
    }
}

#[test]
fn allocation_never_wraps_or_reuses_an_exhausted_identity() {
    let mut next = 1;
    assert_eq!(allocate_stream_id(&mut next), Some(1));
    assert_eq!(allocate_stream_id(&mut next), Some(2));
    next = u64::MAX - 1;
    assert_eq!(allocate_stream_id(&mut next), Some(u64::MAX - 1));
    assert_eq!(allocate_stream_id(&mut next), None);
    assert_eq!(allocate_stream_id(&mut next), None);
    assert_eq!(next, u64::MAX);
    next = 0;
    assert_eq!(allocate_stream_id(&mut next), None);
}

#[test]
fn abort_ack_waits_for_actual_owner_closure() {
    let pending = Some(RotateAborted::default());
    assert!(RelayActor::pending_abort_ack_if_active(RotationPhase::Aborting, &pending).is_none());
    assert!(pending.is_some());
    assert!(RelayActor::pending_abort_ack_if_active(RotationPhase::Active, &pending).is_some());
}

fn test_attempt(label: &str, generation: u64) -> RotationAttemptIdentity {
    RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        format!("rotation-{label}"),
        generation,
        generation + 1,
        format!("old-{label}"),
        format!("new-{label}"),
    )
}

pub(super) fn session_attempt(
    key: &SessionKey,
    owner_id: &str,
    label: &str,
    generation: u64,
) -> RotationAttemptIdentity {
    RotationAttemptIdentity::new(
        key.session_id.clone(),
        key.epoch,
        owner_id,
        format!("rotation-{label}"),
        generation,
        generation + 1,
        format!("old-{label}"),
        format!("new-{label}"),
    )
}

pub(super) fn test_rotation_runtime(
    now: u64,
    attempt: RotationAttemptIdentity,
    deadline: u64,
) -> Box<RotationRuntime> {
    test_rotation_runtime_with_config(now, attempt, deadline, RotationConfig::default())
}

/// [`test_rotation_runtime`] with an explicit policy. The rotation-due
/// tests use a short interval: making a rotation due means backdating
/// `last_rotation` by one interval, and `Instant` cannot go back further
/// than the host's monotonic clock, which starts near boot. The default
/// 300 s interval failed on a freshly booted Windows CI runner and would
/// on any host up for less than that.
pub(super) fn test_rotation_runtime_with_config(
    now: u64,
    attempt: RotationAttemptIdentity,
    deadline: u64,
    config: RotationConfig,
) -> Box<RotationRuntime> {
    let session_id = attempt.session_id.clone();
    let owner_id = attempt.owner_id.clone();
    let epoch = attempt.epoch;
    Box::new(RotationRuntime {
        state: RotationState::new(
            session_id,
            owner_id,
            epoch,
            attempt.old_generation,
            attempt.old_connection_id.clone(),
            config,
        )
        .expect("test rotation state"),
        max_roster_entries: config.max_roster_entries,
        attempt: Some(attempt),
        attempt_deadline_ms: Some(deadline),
        snapshot_id: String::new(),
        barrier_rx: None,
        candidate: None,
        old_connection_id: String::new(),
        prepare_message_id: String::new(),
        last_message_id: String::new(),
        abort: crate::actor::AbortExchange::NotSent,
        peer_message_id: String::new(),
        quiesce_message_id: String::new(),
        frozen_message_id: String::new(),
        commit_message_id: String::new(),
        retire_message_id: String::new(),
        peer_pins: crate::actor::PeerPhasePins::default(),
        tombstones: VecDeque::new(),
        fences: crate::actor::RotationFences::default(),
        replayed_frames: 0,
        refused_control_bytes: None,
        pending_ticket: None,
        journal: ControlJournal::new(128, 4 * 1024 * 1024, now, deadline).expect("test journal"),
        pending_recovery: None,
        recovery: None,
        completed_rotation_diagnostics: None,
    })
}

pub(super) fn enable_active_rotation(actor: &mut RelayActor, key: &SessionKey) {
    let now = super::monotonic_millis();
    let session = actor.session_mut(key).expect("attached test session");
    let mut attempt = session_attempt(
        key,
        &super::runtime::owner_id(&session.owner),
        "open-loss",
        session.generation,
    );
    attempt.old_connection_id.clone_from(&session.connection_id);
    let mut rotation = test_rotation_runtime(now, attempt, now + 60_000);
    rotation.attempt = None;
    rotation
        .old_connection_id
        .clone_from(&session.connection_id);
    session.rotation = Some(rotation);
}

pub(super) fn test_recovery_runtime(now: u64, stream_id: u64) -> RecoveryRuntime {
    RecoveryRuntime {
        episode_id: "recovery-episode".to_owned(),
        attempt_no: 1,
        episode_deadline_ms: now.saturating_add(20_000),
        prepare_sent_at_ms: None,
        roster: StreamRoster::new("recovery-roster", vec![stream_id]),
        local_closed: None,
        unanswered_closure: None,
        progress: crate::actor::RecoveryProgress::local_closed(),
        resume_message_ids: [None, None],
        snapshot_reply_ids: [None, None],
        ready_message_ids: [None, None],
        remote_snapshots: Default::default(),
        ready_remote_snapshots: Default::default(),
        replay: None,
        deferred_frames: VecDeque::new(),
        deferred_bytes: 0,
        unclassified_frames: VecDeque::new(),
    }
}

fn attach_ready_recovery_candidate(actor: &mut RelayActor, key: &SessionKey) -> (u64, String) {
    let (candidate_tx, _candidate_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let session = actor
        .sessions
        .get_mut(&key.scope())
        .expect("recovery candidate session");
    let rotation = session.rotation.as_mut().expect("recovery rotation");
    let attempt = rotation.attempt.clone().expect("recovery attempt");
    rotation
        .state
        .reserve_recovery_socket(super::monotonic_millis())
        .expect("reserve recovery candidate");
    rotation
        .recovery
        .as_mut()
        .expect("recovery runtime")
        .progress
        .attach_candidate_for_test();
    let context = CarrierContext::new(
        key.session_id.clone(),
        key.epoch,
        attempt.new_generation,
        attempt.new_connection_id.clone(),
    );
    rotation.candidate = Some(DataCarrier {
        disconnecting: Default::default(),
        context,
        tx: candidate_tx,
    });
    (attempt.new_generation, attempt.new_connection_id)
}

fn retired_message(attempt: RotationAttemptIdentity, message_id: &str) -> ControlMessage {
    ControlMessage::RotateRetired(tunnel_protocol::rotation_control::RotateRetired {
        message_id: message_id.to_owned(),
        reply_to: "relay-retire".to_owned(),
        closed_connection_id: attempt.old_connection_id.clone(),
        attempt,
        snapshot_id: "snapshot".to_owned(),
    })
}

#[tokio::test]
async fn duplicate_catalog_rotation_request_waits_for_one_callback() {
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed duplicate-request fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve duplicate-request identity")
        .expect("duplicate-request identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "duplicate-catalog-request".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("duplicate-request owner identity");
    let now_ms = super::monotonic_millis();
    let seed_attempt = session_attempt(&key, &owner_id, "duplicate-catalog-request", 1);
    let old_connection_id = seed_attempt.old_connection_id.clone();
    let mut rotation = test_rotation_runtime(now_ms, seed_attempt, now_ms.saturating_add(60_000));
    rotation.attempt = None;
    rotation.old_connection_id = old_connection_id.clone();
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.owner_fencing = super::OwnerFencing::fenced_for_test(&session.key, &session.owner);
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: data_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("duplicate-request fixture session missing");
    }
    let request = RotateRequest {
        message_id: "duplicate-catalog-request".to_owned(),
        reply_to: String::new(),
        session_id: key.session_id.clone(),
        epoch: key.epoch,
        owner_id: owner_id.clone(),
        generation: 1,
        connection_id: old_connection_id,
        desired_interval_ms: None,
        reason: Some("client_request".to_owned()),
    };

    // The first request reserves the exact attempt and leaves its catalog
    // callback outstanding. The duplicate follows through the actual
    // inbound path before that callback is delivered.
    actor
        .inbound_control(key.clone(), ControlMessage::RotateRequest(request.clone()))
        .await;
    let attempt = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .and_then(|rotation| rotation.pending_ticket.as_ref())
        .map(|pending| pending.attempt.clone())
        .expect("catalog rotation callback still pending");
    actor
        .inbound_control(key.clone(), ControlMessage::RotateRequest(request.clone()))
        .await;
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .and_then(|rotation| rotation.pending_ticket.as_ref())
            .is_some(),
        "duplicate must leave the original callback pending"
    );

    let ticket = AttachmentTicket {
        ticket: "duplicate-catalog-ticket".to_owned(),
        locator: AttachmentTicketLocator {
            tenant_id,
            device_id,
            digest: "duplicate-catalog-digest".to_owned(),
        },
        expires_at: Utc::now() + chrono::Duration::seconds(5),
    };
    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket))
        .await;
    assert!(actor.sessions.contains_key(&key.scope()));
    assert!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .and_then(|rotation| rotation.pending_ticket.as_ref())
            .is_none(),
        "one callback must clear the original pending ticket"
    );

    // Completion must have recorded the first request exactly once; a
    // later retry replays the cached PREPARE rather than conflicting with
    // the callback or starting another catalog operation.
    actor
        .inbound_control(key, ControlMessage::RotateRequest(request))
        .await;
    assert!(
        actor.sessions.contains_key(
            &SessionKey::new(SessionIdentity {
                tenant_id,
                device_id,
                session_id: "duplicate-catalog-request".to_owned(),
                epoch: 1,
            })
            .scope()
        )
    );
}

#[tokio::test]
async fn active_loss_during_client_rotation_request_enters_recovery() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed lifecycle race fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve race identity")
        .expect("race identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "client-request-loss-race".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("owner identity");
    let attempt = session_attempt(&key, &owner_id, "client-request-loss-race", 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let mut rotation = test_rotation_runtime(now_ms, attempt.clone(), now_ms + 60_000);
    rotation
        .state
        .prepare(attempt.clone(), now_ms)
        .expect("prepare ordinary client rotation");
    rotation.attempt_deadline_ms = rotation.state.status().deadline_ms;
    rotation.old_connection_id = old_connection_id.clone();
    let request = RotateRequest {
        message_id: "client-request-loss-race".to_owned(),
        reply_to: String::new(),
        session_id: key.session_id.clone(),
        epoch: key.epoch,
        owner_id,
        generation: 1,
        connection_id: old_connection_id.clone(),
        desired_interval_ms: None,
        reason: Some("data_loss".to_owned()),
    };
    rotation.pending_ticket = Some(Box::new(super::PendingCatalogTicket {
        attempt: attempt.clone(),
        purpose: DataAttachmentPurpose::RotationCandidate,
        catalog_purpose: "rotation-candidate".to_owned(),
        binding_digest: "bounded-test-binding".to_owned(),
        reply_to: "client-request-loss-race".to_owned(),
        request: Some(ControlMessage::RotateRequest(request.clone())),
    }));
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.owner_fencing = super::OwnerFencing::fenced_for_test(&session.key, &session.owner);
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: data_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("race fixture session missing");
    }

    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: 1,
            connection_id: old_connection_id.clone(),
        })
        .await;

    let session = actor
        .sessions
        .get(&key.scope())
        .expect("request/disconnect race must retain session");
    assert!(session.data_tx().is_none());
    assert!(session.active_carrier.is_none());
    let rotation = session.rotation.as_ref().expect("recovery state retained");
    assert!(rotation.pending_ticket.is_none());
    assert!(rotation.candidate.is_none());
    assert!(rotation.recovery.is_some());
    let status = rotation.state.status();
    assert_eq!(status.phase, RotationPhase::Recovering);
    assert_eq!(status.active_generation, 1);
    assert_eq!(status.active_connection_id, old_connection_id);
    let recovery_attempt = status.attempt.expect("recovery attempt");
    assert_eq!(recovery_attempt.old_generation, 1);
    assert_eq!(recovery_attempt.old_connection_id, old_connection_id);
    assert_eq!(recovery_attempt.new_generation, 3);
    assert!(
        status.socket_count <= 3,
        "recovery exceeded the three-socket bound"
    );
    assert!(
        actor.tickets.is_empty(),
        "ordinary candidate ticket was canceled"
    );

    // The client can deliver its loss notification after the relay has
    // already entered recovery. It is authenticated by the same active
    // generation/connection context, so consume it as an idempotent
    // journal entry rather than opening a second attempt.
    actor
        .inbound_control(key.clone(), ControlMessage::RotateRequest(request.clone()))
        .await;
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "late loss request must not close the recovering session"
    );

    let stale_ticket = AttachmentTicket {
        ticket: "late-canceled-ticket".to_owned(),
        locator: AttachmentTicketLocator {
            tenant_id,
            device_id,
            digest: "late-canceled-digest".to_owned(),
        },
        expires_at: Utc::now() + chrono::Duration::seconds(5),
    };
    actor
        .finish_catalog_ticket(
            &key,
            &attempt,
            Err(CatalogError::Conflict("late canceled error")),
        )
        .await;
    actor
        .finish_catalog_ticket(&key, &attempt, Ok(stale_ticket))
        .await;
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "late catalog results must not close the recovering session"
    );
}

#[tokio::test]
async fn queued_prepare_loss_carries_candidate_closure_and_ignores_late_results() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed queued-prepare fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve queued-prepare identity")
        .expect("queued-prepare identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "queued-prepare-loss".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("queued-prepare owner identity");
    let attempt = session_attempt(&key, &owner_id, "queued-prepare-loss", 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let mut rotation = test_rotation_runtime(now_ms, attempt.clone(), now_ms + 60_000);
    rotation
        .state
        .prepare(attempt.clone(), now_ms)
        .expect("prepare queued candidate");
    rotation.attempt_deadline_ms = rotation.state.status().deadline_ms;
    rotation.old_connection_id = old_connection_id.clone();
    rotation.prepare_message_id = "queued-prepare-message".to_owned();
    // The catalog result has already issued and queued PREPARE. There is
    // no pending ticket left to resolve, but the reserved candidate must
    // still be included in the recovery closure proof.
    assert!(rotation.pending_ticket.is_none());
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.owner_fencing = super::OwnerFencing::fenced_for_test(&session.key, &session.owner);
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: data_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("queued-prepare fixture session missing");
    }

    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: 1,
            connection_id: old_connection_id.clone(),
        })
        .await;

    let rotation = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .expect("queued-prepare recovery state");
    assert_eq!(rotation.state.phase(), RotationPhase::Recovering);
    let recovery = rotation.recovery.as_ref().expect("recovery runtime");
    let mut expected_closed = vec![old_connection_id.clone(), attempt.new_connection_id.clone()];
    expected_closed.sort_unstable();
    let local_closed = recovery.local_closed.as_ref().expect("local closure proof");
    assert_eq!(local_closed.closed_connection_ids, expected_closed);
    assert_eq!(
        local_closed.closure_digest,
        local_closed
            .closure_digest_for(super::RecoverySide::Relay)
            .expect("local closure digest")
    );

    let request = RotateRequest {
        message_id: "queued-prepare-loss-request".to_owned(),
        reply_to: String::new(),
        session_id: key.session_id.clone(),
        epoch: key.epoch,
        owner_id,
        generation: 1,
        connection_id: old_connection_id,
        desired_interval_ms: None,
        reason: Some("data_loss".to_owned()),
    };
    // The first delivery creates the recovery journal entry and the
    // duplicate must replay its empty, idempotent completion.
    actor
        .inbound_control(key.clone(), ControlMessage::RotateRequest(request.clone()))
        .await;
    actor
        .inbound_control(key.clone(), ControlMessage::RotateRequest(request))
        .await;
    assert!(actor.sessions.contains_key(&key.scope()));

    let stale_ticket = AttachmentTicket {
        ticket: "late-queued-prepare-ticket".to_owned(),
        locator: AttachmentTicketLocator {
            tenant_id,
            device_id,
            digest: "late-queued-prepare-digest".to_owned(),
        },
        expires_at: Utc::now() + chrono::Duration::seconds(5),
    };
    actor
        .finish_catalog_ticket(
            &key,
            &attempt,
            Err(CatalogError::Conflict("late queued-prepare error")),
        )
        .await;
    actor
        .finish_catalog_ticket(&key, &attempt, Ok(stale_ticket))
        .await;
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "late queued-prepare results must not close the recovering session"
    );
}

#[tokio::test]
async fn active_loss_before_client_rotation_request_enters_recovery() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed disconnect-first fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve disconnect-first identity")
        .expect("disconnect-first identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "disconnect-first-loss".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("disconnect-first owner identity");
    let attempt = session_attempt(&key, &owner_id, "disconnect-first-loss", 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let mut rotation = test_rotation_runtime(now_ms, attempt, now_ms + 60_000);
    rotation.attempt = None;
    rotation.old_connection_id = old_connection_id.clone();
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.owner_fencing = super::OwnerFencing::fenced_for_test(&session.key, &session.owner);
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: data_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("disconnect-first fixture session missing");
    }

    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: 1,
            connection_id: old_connection_id.clone(),
        })
        .await;
    let status = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .map(|rotation| rotation.state.status())
        .expect("disconnect-first recovery state");
    assert_eq!(status.phase, RotationPhase::Recovering);
    assert_eq!(status.active_connection_id, old_connection_id);
    assert_eq!(status.active_generation, 1);

    let request = RotateRequest {
        message_id: "disconnect-first-loss-request".to_owned(),
        reply_to: String::new(),
        session_id: key.session_id.clone(),
        epoch: key.epoch,
        owner_id,
        generation: 1,
        connection_id: old_connection_id,
        desired_interval_ms: None,
        reason: Some("data_loss".to_owned()),
    };
    actor
        .inbound_control(key.clone(), ControlMessage::RotateRequest(request))
        .await;
    assert!(
        actor.sessions.contains_key(&key.scope()),
        "request after disconnect must be coalesced into recovery"
    );
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .map(|rotation| rotation.state.phase()),
        Some(RotationPhase::Recovering)
    );
}

/// Task row M7-C178: the connector's `data_loss` ROTATE_REQUEST can reach
/// the owner over the control socket before the owner observes the
/// physical close of a data carrier that another relay terminates (that
/// close crosses a peer hop).  The request is the connector's
/// authenticated report that the carrier is gone (protocol.md, "Recovery
/// control handshake"), so the owner must enter retained recovery at once.
/// It used to start an ordinary scheduled rotation instead: a
/// `rotation-candidate` ticket was issued and PREPARE sent, the connector
/// (still `Active`) dialed a doomed extra candidate carrier, and only the
/// later physical close converted the attempt into recovery.
#[tokio::test]
async fn loss_request_before_the_physical_close_enters_recovery_without_a_rotation_ticket() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed request-first fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve request-first identity")
        .expect("request-first identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "request-first-loss".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("request-first owner identity");
    let attempt = session_attempt(&key, &owner_id, "request-first-loss", 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let mut rotation = test_rotation_runtime(now_ms, attempt, now_ms + 60_000);
    rotation.attempt = None;
    rotation.old_connection_id = old_connection_id.clone();
    let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.owner_fencing = super::OwnerFencing::fenced_for_test(&session.key, &session.owner);
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: data_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("request-first fixture session missing");
    }

    let request = RotateRequest {
        message_id: "request-first-loss-request".to_owned(),
        reply_to: String::new(),
        session_id: key.session_id.clone(),
        epoch: key.epoch,
        owner_id,
        generation: 1,
        connection_id: old_connection_id.clone(),
        desired_interval_ms: None,
        reason: Some("data_loss".to_owned()),
    };
    actor
        .inbound_control(key.clone(), ControlMessage::RotateRequest(request.clone()))
        .await;

    let session = actor
        .sessions
        .get(&key.scope())
        .expect("a connector loss report must retain the session");
    let rotation = session.rotation.as_ref().expect("rotation state retained");
    assert!(
        rotation.pending_ticket.is_none(),
        "a data_loss report must not start a scheduled rotation-candidate ticket (M7-C178)"
    );
    assert_eq!(
        rotation.state.phase(),
        RotationPhase::Recovering,
        "a data_loss report naming the active carrier enters retained recovery (M7-C178)"
    );
    assert!(session.data_tx().is_none());
    assert!(session.active_carrier.is_none());
    let status = rotation.state.status();
    assert_eq!(status.active_generation, 1);
    assert_eq!(status.active_connection_id, old_connection_id);
    let recovery_attempt = status.attempt.expect("recovery attempt");
    assert_eq!(recovery_attempt.old_connection_id, old_connection_id);
    assert!(rotation.recovery.is_some());

    // A retransmission of the same report is the idempotent journal
    // entry the late-request path already consumes.
    actor
        .inbound_control(key.clone(), ControlMessage::RotateRequest(request))
        .await;
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .map(|rotation| rotation.state.phase()),
        Some(RotationPhase::Recovering)
    );

    // The physical close that follows names a carrier the owner already
    // released; it must not open a second episode or close the session.
    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: 1,
            connection_id: old_connection_id,
        })
        .await;
    let rotation = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .expect("late physical close keeps the recovering session");
    assert_eq!(rotation.state.phase(), RotationPhase::Recovering);
    assert_eq!(
        rotation
            .state
            .status()
            .attempt
            .map(|attempt| attempt.new_generation),
        Some(recovery_attempt.new_generation),
        "the late physical close must not start another recovery attempt"
    );
}

/// The exception is narrow: a scheduled request (no `data_loss` reason)
/// naming the same, consistent active carrier still starts an ordinary
/// rotation and never releases the carrier.  Stale-generation and
/// candidate-naming loss reports are covered mid-rotation in
/// `actor_rotation_freeze_tests.rs` (`m7c178_*`).
#[tokio::test]
async fn a_scheduled_request_naming_the_active_carrier_does_not_release_it() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed narrow-loss fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve narrow-loss identity")
        .expect("narrow-loss identity present");
    {
        let name = "scheduled-request";
        let key = SessionKey::new(SessionIdentity {
            tenant_id,
            device_id,
            session_id: name.to_owned(),
            epoch: 1,
        });
        let (mut actor, _registration) = admitted_control_actor(identity.clone(), key.clone());
        let owner_id = actor
            .sessions
            .get(&key.scope())
            .map(|session| super::runtime::owner_id(&session.owner))
            .expect("narrow-loss owner identity");
        let attempt = session_attempt(&key, &owner_id, name, 1);
        let old_connection_id = attempt.old_connection_id.clone();
        let mut rotation = test_rotation_runtime(now_ms, attempt, now_ms + 60_000);
        rotation.attempt = None;
        rotation.old_connection_id = old_connection_id.clone();
        let (data_tx, _data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
        if let Some(session) = actor.sessions.get_mut(&key.scope()) {
            session.profile = super::RuntimeProfile::M2;
            session.owner_fencing =
                super::OwnerFencing::fenced_for_test(&session.key, &session.owner);
            session.connection_id = old_connection_id.clone();
            session.active_carrier = Some(DataCarrier {
                disconnecting: Default::default(),
                context: CarrierContext::new(
                    key.session_id.clone(),
                    key.epoch,
                    1,
                    old_connection_id.clone(),
                ),
                tx: data_tx,
            });
            session.rotation = Some(rotation);
        } else {
            panic!("narrow-loss fixture session missing");
        }
        let request = RotateRequest {
            message_id: format!("{name}-request"),
            reply_to: String::new(),
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            owner_id,
            generation: 1,
            connection_id: old_connection_id,
            desired_interval_ms: None,
            reason: None,
        };
        actor
            .inbound_control(key.clone(), ControlMessage::RotateRequest(request))
            .await;
        let session = actor
            .sessions
            .get(&key.scope())
            .expect("the session is retained");
        assert!(
            session.active_carrier.is_some() && session.data_tx().is_some(),
            "{name}: the owner's active carrier must not be released"
        );
        assert_ne!(
            session
                .rotation
                .as_ref()
                .map(|rotation| rotation.state.phase()),
            Some(RotationPhase::Recovering),
            "{name}: no recovery episode may start"
        );
        assert!(
            session
                .rotation
                .as_ref()
                .is_some_and(|rotation| rotation.pending_ticket.is_some()),
            "{name}: a scheduled request still starts an ordinary rotation"
        );
    }
}

/// The connector's `RECOVERY_CLOSED` for the session's current recovery
/// attempt, attesting exactly what the relay expects it to have closed.
pub(super) fn connector_recovery_closed(
    actor: &RelayActor,
    key: &SessionKey,
) -> super::RecoveryClosed {
    let rotation = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .expect("recovery rotation");
    let recovery = rotation.recovery.as_ref().expect("recovery runtime");
    let mut closed = super::RecoveryClosed {
        message_id: super::wire::random_token(),
        reply_to: rotation.last_message_id.clone(),
        attempt: rotation.attempt.clone().expect("recovery attempt"),
        episode_id: recovery.episode_id.clone(),
        attempt_no: recovery.attempt_no,
        closed_connection_ids: recovery
            .local_closed
            .as_ref()
            .expect("retained relay closure")
            .closed_connection_ids
            .clone(),
        closure_digest: String::new(),
    };
    closed.closure_digest = closed
        .closure_digest_for(super::RecoverySide::Connector)
        .expect("connector closure digest");
    closed
}

/// The recovery PREPARE that waits for a catalog ticket arms the
/// candidate window's wake when it is finally sent (task row E1-62,
/// item 2).
///
/// A cluster owner cannot answer the connector's closure record at once:
/// `handle_recovery_closed` asks the catalog for the attachment ticket
/// and returns, and `finish_catalog_ticket` queues the PREPARE when the
/// ticket arrives.  That is the second place the candidate's window
/// starts, and the one every cluster recovery takes; the relay-issued
/// path is asserted in the test below.  Without the wake the window's
/// end is polled only on the maintenance tick, up to half a second late.
#[tokio::test]
async fn a_recovery_prepare_sent_with_a_catalog_ticket_arms_the_candidate_wake() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed catalog-recovery fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve catalog-recovery identity")
        .expect("catalog-recovery identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "catalog-recovery-wake".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("catalog-recovery owner identity");
    let initial_attempt = session_attempt(&key, &owner_id, "catalog-recovery-wake", 1);
    let old_connection_id = initial_attempt.old_connection_id.clone();
    let config = RotationConfig::new(300_000, 1_000, 2_000).expect("fixture rotation policy");
    let window_ms =
        tunnel_protocol::rotation::unattached_recovery_window_ms(config.recovery_timeout_ms);
    let mut rotation = test_rotation_runtime_with_config(
        now_ms,
        initial_attempt,
        now_ms.saturating_add(30_000),
        config,
    );
    rotation.attempt = None;
    rotation.old_connection_id = old_connection_id.clone();
    let (active_tx, _active_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: active_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("catalog-recovery session missing");
    }
    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: 1,
            connection_id: old_connection_id,
        })
        .await;

    // From here the session is a cluster owner's: the closure record is
    // answered through the catalog, not with a relay-issued ticket.
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.owner_fencing = super::OwnerFencing::fenced_for_test(&session.key, &session.owner);
    }
    let closed = connector_recovery_closed(&actor, &key);
    actor.handle_recovery_closed(&key, closed).await;
    let recovery_state = |actor: &RelayActor| {
        let rotation = actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .expect("the recovery session is retained");
        (
            rotation
                .pending_ticket
                .as_ref()
                .map(|pending| pending.attempt.clone()),
            rotation
                .recovery
                .as_ref()
                .and_then(|recovery| recovery.prepare_sent_at_ms),
        )
    };
    let (pending_attempt, prepare_sent_at_ms) = recovery_state(&actor);
    let attempt = pending_attempt.expect("the closure record left a catalog ticket pending");
    assert_eq!(
        prepare_sent_at_ms, None,
        "no PREPARE has been sent while the ticket is pending"
    );
    assert!(
        actor.tickets.is_empty(),
        "no relay-issued ticket stands in for the catalog's"
    );
    // Nothing armed earlier may satisfy the assertion below.
    actor.deadline_wakes.remove(&key);

    let ticket = AttachmentTicket {
        ticket: "catalog-recovery-ticket".to_owned(),
        locator: AttachmentTicketLocator {
            tenant_id,
            device_id,
            digest: "catalog-recovery-digest".to_owned(),
        },
        expires_at: Utc::now() + chrono::Duration::seconds(5),
    };
    actor
        .finish_catalog_ticket(&key, &attempt, Ok(ticket))
        .await;

    let (pending_attempt, prepare_sent_at_ms) = recovery_state(&actor);
    assert_eq!(pending_attempt, None, "the pending ticket was consumed");
    assert!(
        prepare_sent_at_ms.is_some(),
        "queuing the PREPARE starts the candidate's window"
    );
    assert!(
        actor.tickets.contains_key("catalog-recovery-ticket"),
        "the catalog ticket is the candidate's"
    );
    let armed = actor
        .deadline_wakes
        .armed_for(&key)
        .expect("the catalog-ticket PREPARE arms the candidate window's wake");
    let until_wake = armed.saturating_duration_since(tokio::time::Instant::now());
    assert!(
        until_wake
            <= std::time::Duration::from_millis(window_ms) + super::deadline_wake::WAKE_MARGIN
            && until_wake + std::time::Duration::from_secs(2)
                > std::time::Duration::from_millis(window_ms),
        "the wake is {until_wake:?} away, not the {window_ms} ms window"
    );
}

/// E1-33.  A recovery candidate that never reaches the owner produces no
/// loss event there, so only a clock can end its attempt.  That clock
/// used to be the attempt deadline, and it closed the session
/// `ROTATION_DEADLINE_EXPIRED` on the first attempt with the episode
/// budget unused.  While another attempt still fits in the episode the
/// attempt deadline must not end it; when the attempt's window runs out
/// the next attempt begins under the same episode deadline, attesting the
/// abandoned candidate; the third attempt is final and keeps the
/// deadline it always had.  Explicit clocks throughout: nothing waits.
#[tokio::test]
async fn an_unattached_recovery_candidate_is_replaced_within_the_episode() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed unattached-candidate fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve unattached-candidate identity")
        .expect("unattached-candidate identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "unattached-candidate".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("unattached-candidate owner identity");
    let initial_attempt = session_attempt(&key, &owner_id, "unattached-candidate", 1);
    let old_connection_id = initial_attempt.old_connection_id.clone();
    // A 2 second overlap inside the 30 second episode, as the production
    // fixture configures: the attempt deadline falls long before the
    // 10 second window.
    let config = RotationConfig::new(300_000, 1_000, 2_000).expect("fixture rotation policy");
    let window_ms =
        tunnel_protocol::rotation::unattached_recovery_window_ms(config.recovery_timeout_ms);
    let mut rotation = test_rotation_runtime_with_config(
        now_ms,
        initial_attempt,
        now_ms.saturating_add(30_000),
        config,
    );
    rotation.attempt = None;
    rotation.old_connection_id = old_connection_id.clone();
    let (active_tx, _active_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: active_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("unattached-candidate session missing");
    }
    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: 1,
            connection_id: old_connection_id.clone(),
        })
        .await;

    struct Attempt {
        no: u64,
        identity: RotationAttemptIdentity,
        started_at_ms: u64,
        deadline_ms: u64,
        episode_deadline_ms: u64,
        prepare_sent_at_ms: Option<u64>,
        expected_closed: Vec<String>,
        reason: Option<super::RecoveryReason>,
    }
    fn current(actor: &RelayActor, key: &SessionKey) -> Attempt {
        let rotation = actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .expect("the recovery session is retained");
        let recovery = rotation.recovery.as_ref().expect("recovery runtime");
        let status = rotation.state.status();
        Attempt {
            no: recovery.attempt_no,
            identity: rotation.attempt.clone().expect("recovery attempt"),
            started_at_ms: status.started_at_ms.expect("attempt start"),
            deadline_ms: status.deadline_ms.expect("attempt deadline"),
            episode_deadline_ms: recovery.episode_deadline_ms,
            prepare_sent_at_ms: recovery.prepare_sent_at_ms,
            expected_closed: recovery
                .local_closed
                .as_ref()
                .expect("retained relay closure")
                .closed_connection_ids
                .clone(),
            reason: status.recovery_reason,
        }
    }
    /// Move the attempt's recorded PREPARE time, as a slow closure round
    /// trip or ticket issue would have.
    fn set_prepare_sent_at(actor: &mut RelayActor, key: &SessionKey, at_ms: u64) {
        actor
            .sessions
            .get_mut(&key.scope())
            .and_then(|session| session.rotation.as_mut())
            .and_then(|rotation| rotation.recovery.as_mut())
            .expect("recovery runtime")
            .prepare_sent_at_ms = Some(at_ms);
    }
    /// Present a ticket on a data socket and return the actor's answer.
    async fn present(
        actor: &mut RelayActor,
        identity: &tunnel_transport::TlsIdentity,
        ticket: &str,
    ) -> Option<Result<(), RelayError>> {
        let (response, answer) = oneshot::channel();
        actor.begin_attach_data(
            identity.clone(),
            ticket.to_owned(),
            super::DataPath::WebSocket,
            response,
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), answer)
            .await
            .ok()
            .and_then(Result::ok)
            .map(|result| result.map(|_| ()))
    }
    let device_tls = {
        let tls_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("synthetic key");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        params.subject_alt_names.push(rcgen::SanType::URI(
            format!("urn:agent-tunnel:device:{device_id}")
                .try_into()
                .expect("URI"),
        ));
        let certificate = params.self_signed(&tls_key).expect("synthetic certificate");
        tunnel_transport::leaf_identity_from_der(certificate.der()).expect("device identity")
    };
    fn candidate_tickets(actor: &RelayActor, connection_id: &str) -> usize {
        actor
            .tickets
            .values()
            .filter(|ticket| ticket.is_candidate() && ticket.connection_id == connection_id)
            .count()
    }

    let first = current(&actor, &key);
    assert_eq!(first.no, 1);
    assert_eq!(first.reason, Some(super::RecoveryReason::OldTransportLost));
    assert!(first.deadline_ms < first.episode_deadline_ms);

    // Before the connector's closure record there is no PREPARE and the
    // connector has reserved nothing: the ordinary deadline still rules.
    assert_eq!(first.prepare_sent_at_ms, None);
    assert_eq!(
        actor.poll_unattached_recovery_candidate(&key, first.deadline_ms),
        (super::UnattachedCandidate::NotApplicable, None)
    );
    let closed = connector_recovery_closed(&actor, &key);
    actor.handle_recovery_closed(&key, closed).await;
    assert_eq!(
        candidate_tickets(&actor, &first.identity.new_connection_id),
        1,
        "the closure record is answered with the attempt's PREPARE and ticket"
    );
    assert!(
        current(&actor, &key).prepare_sent_at_ms.is_some(),
        "queuing PREPARE starts the candidate's window"
    );
    // The window's end is polled when it passes, not at the next
    // maintenance tick: sending the PREPARE arms the session's deadline
    // wake for it.
    let armed = actor
        .deadline_wakes
        .armed_for(&key)
        .expect("the recovery PREPARE arms the candidate window's wake");
    let until_wake = armed.saturating_duration_since(tokio::time::Instant::now());
    assert!(
        until_wake
            <= std::time::Duration::from_millis(window_ms) + super::deadline_wake::WAKE_MARGIN
            && until_wake + std::time::Duration::from_secs(2)
                > std::time::Duration::from_millis(window_ms),
        "the wake is {until_wake:?} away, not the {window_ms} ms window"
    );
    // The window is the candidate's, so it runs from PREPARE.  A closure
    // round trip that took 9.6 seconds must not leave the candidate 400
    // milliseconds: measured from the attempt's start it would be
    // abandoned here.
    let prepared_at_ms = first.started_at_ms + 9_600;
    set_prepare_sent_at(&mut actor, &key, prepared_at_ms);
    assert_eq!(
        actor.poll_unattached_recovery_candidate(&key, first.started_at_ms + window_ms),
        (super::UnattachedCandidate::Waiting, None),
        "the window is not measured from the attempt's start"
    );
    // A candidate whose ticket this owner is redeeming has reached it and
    // is not abandoned while that lasts, even past its window.
    let first_ticket = actor
        .tickets
        .values()
        .find(|ticket| ticket.connection_id == first.identity.new_connection_id)
        .cloned()
        .expect("the first candidate's ticket");
    if let Some(ticket) = actor.tickets.get_mut(&first_ticket.value) {
        ticket.spki = device_tls.spki_sha256().to_hex();
        ticket
            .transition(super::TicketEvent::BeginConsume)
            .expect("an issued ticket begins its redemption");
    }
    assert_eq!(
        actor.poll_unattached_recovery_candidate(&key, prepared_at_ms + window_ms),
        (super::UnattachedCandidate::Waiting, None),
        "a redemption in flight defers the replacement"
    );
    if let Some(ticket) = actor.tickets.get_mut(&first_ticket.value) {
        ticket
            .transition(super::TicketEvent::RollBack)
            .expect("the redemption is rolled back");
    }

    // The candidate never attaches.  Past the attempt deadline and inside
    // the window the episode is kept.
    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, first.deadline_ms + 1),
        None,
        "an unattached candidate's attempt deadline must not end an episode with budget"
    );
    assert_eq!(current(&actor, &key).identity, first.identity);
    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, prepared_at_ms + window_ms - 1),
        None
    );
    assert_eq!(current(&actor, &key).no, 1);

    // The window has run out: attempt two replaces the candidate.
    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, prepared_at_ms + window_ms),
        None
    );
    let second = current(&actor, &key);
    assert_eq!(second.no, 2);
    assert_eq!(second.episode_deadline_ms, first.episode_deadline_ms);
    assert_eq!(
        second.expected_closed,
        vec![first.identity.new_connection_id.clone()]
    );
    assert_eq!(
        second.reason,
        Some(super::RecoveryReason::CandidateTransportLost)
    );
    assert_eq!(
        second.identity.new_generation,
        first.identity.new_generation + 1
    );
    assert_eq!(second.identity.old_connection_id, old_connection_id);
    assert_ne!(
        second.identity.new_connection_id,
        first.identity.new_connection_id
    );
    assert_eq!(
        candidate_tickets(&actor, &first.identity.new_connection_id),
        0,
        "the abandoned candidate's ticket is withdrawn"
    );
    // The abandoned candidate's credential is dead: its ticket was
    // withdrawn with the attempt, so presenting it is refused at once,
    // before any background redemption starts.  No candidate appears and
    // the socket bound is untouched.
    assert!(matches!(
        present(&mut actor, &device_tls, &first_ticket.value).await,
        Some(Err(RelayError::Unauthorized))
    ));
    assert!(
        actor.rx.try_recv().is_err(),
        "a refused presentation must not start background work"
    );
    {
        let session = actor.sessions.get(&key.scope()).expect("session retained");
        let rotation = session.rotation.as_ref().expect("rotation retained");
        assert!(rotation.candidate.is_none(), "no candidate was admitted");
        assert!(session.active_carrier.is_none());
        assert_eq!(current(&actor, &key).no, 2);
    }
    // The abandoned identity cannot be replaced a second time.
    assert!(!actor.retry_recovery_after_candidate_loss(
        &key,
        &first.identity.new_connection_id,
        super::CandidateLoss::NeverAttached
    ));

    // Attempt two, the same way, to the third and final attempt.
    let closed = connector_recovery_closed(&actor, &key);
    actor.handle_recovery_closed(&key, closed).await;
    assert_eq!(
        candidate_tickets(&actor, &second.identity.new_connection_id),
        1
    );
    let second_prepared_at_ms = current(&actor, &key)
        .prepare_sent_at_ms
        .expect("attempt two's PREPARE time");
    assert!(second_prepared_at_ms >= second.started_at_ms);
    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, second_prepared_at_ms + window_ms),
        None
    );
    let third = current(&actor, &key);
    assert_eq!(third.no, 3);
    assert_eq!(third.episode_deadline_ms, first.episode_deadline_ms);
    assert_eq!(
        third.expected_closed,
        vec![second.identity.new_connection_id.clone()]
    );

    // The final attempt is never replaced: inside its attempt deadline
    // nothing happens, and at that deadline the session closes with the
    // reason it always had.
    let closed = connector_recovery_closed(&actor, &key);
    actor.handle_recovery_closed(&key, closed).await;
    assert_eq!(
        actor.poll_unattached_recovery_candidate(&key, third.started_at_ms + window_ms),
        (super::UnattachedCandidate::NotApplicable, None)
    );
    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, third.deadline_ms - 1),
        None
    );
    assert_eq!(
        actor.poll_recovery_and_rotation_deadline_at(&key, third.deadline_ms),
        Some("ROTATION_DEADLINE_EXPIRED")
    );
    actor.options.shutdown.cancel();
    let shutdown_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
    assert!(
        actor
            .shutdown_background_tasks(shutdown_deadline, shutdown_deadline)
            .await
    );
}

#[tokio::test]
async fn recovery_retry_waits_for_policy_gap_and_stale_timer_cannot_resurrect() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed paced-recovery fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve paced-recovery identity")
        .expect("paced-recovery identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "paced-recovery".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("paced-recovery owner identity");
    let initial_attempt = session_attempt(&key, &owner_id, "paced-recovery", 1);
    let old_connection_id = initial_attempt.old_connection_id.clone();
    let mut rotation =
        test_rotation_runtime(now_ms, initial_attempt, now_ms.saturating_add(30_000));
    rotation.attempt = None;
    rotation.old_connection_id = old_connection_id.clone();
    let (active_tx, _active_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: active_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("paced-recovery session missing");
    }

    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: 1,
            connection_id: old_connection_id.clone(),
        })
        .await;
    let first_attempt = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .and_then(|rotation| rotation.attempt.clone())
        .expect("initial recovery attempt");
    let first_started_at_ms = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .and_then(|rotation| rotation.state.status().started_at_ms)
        .expect("initial recovery timestamp");
    let episode_deadline_ms = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .and_then(|rotation| rotation.recovery.as_ref())
        .map(|recovery| recovery.episode_deadline_ms)
        .expect("initial recovery episode deadline");
    let (candidate_generation, candidate_connection_id) =
        attach_ready_recovery_candidate(&mut actor, &key);
    let observed_loss_at_ms = super::monotonic_millis();

    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: candidate_generation,
            connection_id: candidate_connection_id.clone(),
        })
        .await;

    let session = actor
        .sessions
        .get(&key.scope())
        .expect("candidate loss keeps the recovery session");
    let rotation = session.rotation.as_ref().expect("rotation runtime");
    let recovery = rotation.recovery.as_ref().expect("recovery runtime");
    assert_eq!(recovery.attempt_no, 1);
    assert_eq!(rotation.attempt.as_ref(), Some(&first_attempt));
    assert_eq!(
        recovery
            .progress
            .retry()
            .map(|retry| retry.failed_connection_id.as_str()),
        Some(candidate_connection_id.as_str())
    );
    assert!(
        recovery
            .progress
            .retry()
            .is_some_and(|retry| retry.not_before_ms >= observed_loss_at_ms + 100)
    );
    assert!(matches!(
        actor.rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(!actor.retry_recovery_after_candidate_loss(
        &key,
        "stale-candidate",
        super::CandidateLoss::Attached
    ));

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let retry_command =
        tokio::time::timeout(std::time::Duration::from_millis(100), actor.rx.recv())
            .await
            .expect("first retry timer must enqueue its command")
            .expect("retry command channel remains open");
    actor.handle(retry_command).await;
    assert!(matches!(
        actor.rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let session = actor
        .sessions
        .get(&key.scope())
        .expect("eligible retry keeps the session");
    let rotation = session.rotation.as_ref().expect("retry rotation runtime");
    let recovery = rotation.recovery.as_ref().expect("retry recovery runtime");
    assert_eq!(recovery.attempt_no, 2);
    assert_eq!(recovery.episode_deadline_ms, episode_deadline_ms);
    assert_eq!(
        recovery
            .local_closed
            .as_ref()
            .expect("retained relay closure")
            .closed_connection_ids,
        vec![candidate_connection_id.clone()]
    );
    let second_started_at_ms = rotation
        .state
        .status()
        .started_at_ms
        .expect("second recovery timestamp");
    assert!(second_started_at_ms >= first_started_at_ms + 100);
    let second_attempt = rotation.attempt.clone().expect("second attempt");
    assert_eq!(second_attempt.old_connection_id, old_connection_id);
    assert_eq!(
        second_attempt.new_generation,
        first_attempt.new_generation + 1
    );
    assert_ne!(second_attempt.new_connection_id, candidate_connection_id);

    // A duplicate timer command after the pending marker was consumed is
    // a no-op and cannot allocate a second candidate for the same loss.
    actor.handle_recovery_retry(key.clone()).await;
    let duplicate_attempt = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .and_then(|rotation| rotation.attempt.as_ref())
        .expect("duplicate retry retains the second attempt");
    assert_eq!(duplicate_attempt, &second_attempt);

    let (second_candidate_generation, second_candidate_connection_id) =
        attach_ready_recovery_candidate(&mut actor, &key);
    let second_loss_at_ms = super::monotonic_millis();
    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: second_candidate_generation,
            connection_id: second_candidate_connection_id.clone(),
        })
        .await;
    let session = actor
        .sessions
        .get(&key.scope())
        .expect("second candidate loss keeps the session");
    let recovery = session
        .rotation
        .as_ref()
        .and_then(|rotation| rotation.recovery.as_ref())
        .expect("second retry recovery");
    assert_eq!(recovery.attempt_no, 2);
    assert!(
        recovery
            .progress
            .retry()
            .is_some_and(|retry| retry.not_before_ms >= second_loss_at_ms + 200)
    );
    assert!(matches!(
        actor.rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    tokio::time::sleep(std::time::Duration::from_millis(220)).await;
    let retry_command =
        tokio::time::timeout(std::time::Duration::from_millis(100), actor.rx.recv())
            .await
            .expect("second retry timer must enqueue its command")
            .expect("retry command channel remains open");
    actor.handle(retry_command).await;
    assert!(matches!(
        actor.rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let session = actor
        .sessions
        .get(&key.scope())
        .expect("third attempt keeps the session");
    let rotation = session.rotation.as_ref().expect("third retry rotation");
    let recovery = rotation.recovery.as_ref().expect("third retry recovery");
    assert_eq!(recovery.attempt_no, 3);
    assert_eq!(recovery.episode_deadline_ms, episode_deadline_ms);
    assert_eq!(
        recovery
            .local_closed
            .as_ref()
            .expect("retained relay closure")
            .closed_connection_ids,
        vec![second_candidate_connection_id.clone()]
    );
    assert_ne!(
        rotation
            .attempt
            .as_ref()
            .expect("third attempt")
            .new_connection_id,
        second_candidate_connection_id
    );
    let third_started_at_ms = rotation
        .state
        .status()
        .started_at_ms
        .expect("third recovery timestamp");
    assert!(third_started_at_ms >= second_started_at_ms + 200);

    let (third_candidate_generation, third_candidate_connection_id) =
        attach_ready_recovery_candidate(&mut actor, &key);
    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: third_candidate_generation,
            connection_id: third_candidate_connection_id,
        })
        .await;
    assert!(!actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("RECOVERY_CANDIDATE_FAILED")
    );

    actor.handle_recovery_retry(key.clone()).await;
    assert!(!actor.sessions.contains_key(&key.scope()));
    actor.options.shutdown.cancel();
    let shutdown_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
    assert!(
        actor
            .shutdown_background_tasks(shutdown_deadline, shutdown_deadline)
            .await
    );
}

#[tokio::test]
async fn pending_recovery_retry_timer_is_joined_before_shutdown_returns() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed shutdown-timer fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve shutdown-timer identity")
        .expect("shutdown-timer identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "pending-retry-shutdown".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("shutdown-timer owner identity");
    let initial_attempt = session_attempt(&key, &owner_id, "pending-retry-shutdown", 1);
    let old_connection_id = initial_attempt.old_connection_id.clone();
    let mut rotation =
        test_rotation_runtime(now_ms, initial_attempt, now_ms.saturating_add(30_000));
    rotation.attempt = None;
    rotation.old_connection_id = old_connection_id.clone();
    let (active_tx, _active_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    if let Some(session) = actor.sessions.get_mut(&key.scope()) {
        session.profile = super::RuntimeProfile::M2;
        session.connection_id = old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                1,
                old_connection_id.clone(),
            ),
            tx: active_tx,
        });
        session.rotation = Some(rotation);
    } else {
        panic!("shutdown-timer session missing");
    }

    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: 1,
            connection_id: old_connection_id,
        })
        .await;
    let (candidate_generation, candidate_connection_id) =
        attach_ready_recovery_candidate(&mut actor, &key);
    actor
        .disconnect_data(CarrierKey {
            session: key.clone(),
            generation: candidate_generation,
            connection_id: candidate_connection_id,
        })
        .await;

    let recovery = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .and_then(|rotation| rotation.recovery.as_ref())
        .expect("pending retry recovery");
    assert!(recovery.progress.retry().is_some());
    assert_eq!(actor.background_tasks.len(), 1);
    assert!(matches!(
        actor.rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    // Leave the retry timer pending and exercise the supervisor's bounded
    // abort/join path directly.  A timer that remains in the JoinSet after
    // this return could later enqueue RetryRecovery against a torn-down
    // actor and would make shutdown ownership unprovable.
    let graceful_deadline = tokio::time::Instant::now();
    let abort_deadline = graceful_deadline + std::time::Duration::from_secs(1);
    assert!(
        actor
            .shutdown_background_tasks(graceful_deadline, abort_deadline)
            .await
    );
    assert!(actor.background_tasks.is_empty());
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(matches!(
        actor.rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[test]
fn completed_rotation_journal_replays_after_attempt_clear_and_new_attempt() {
    let now = 1_000;
    let deadline_a = 2_000;
    let attempt_a = test_attempt("a", 1);
    let retired = retired_message(attempt_a.clone(), "retired-a");
    let mut rotation = test_rotation_runtime(now, attempt_a.clone(), deadline_a);
    match RelayActor::observe_rotation_journal(&mut rotation, &retired, now + 1) {
        RotationJournalDecision::New => {}
        other => panic!("expected new retired request, got {other:?}"),
    }
    let complete = super::wire::rotate_complete(
        retired.message_id(),
        attempt_a.clone(),
        "snapshot",
        false,
        None,
    );
    let complete_bytes = super::wire::encode_control_message(&complete)
        .expect("encoded completion")
        .into_bytes();
    rotation
        .journal
        .complete(retired.message_id(), &complete_bytes, now + 2)
        .expect("complete retired journal entry");
    assert!(RelayActor::retain_rotation_tombstone(&mut rotation));
    rotation.attempt = None;
    rotation.attempt_deadline_ms = None;
    rotation.attempt = Some(test_attempt("b", 2));
    rotation.attempt_deadline_ms = Some(3_000);
    rotation.journal =
        ControlJournal::new(128, 4 * 1024 * 1024, now + 2, 3_000).expect("new attempt journal");

    for retry_now in [now + 3, now + 4] {
        match RelayActor::observe_rotation_journal(&mut rotation, &retired, retry_now) {
            RotationJournalDecision::CompletedDuplicate(response) => {
                assert_eq!(response, vec![complete_bytes.clone()]);
            }
            other => panic!("expected cached completion, got {other:?}"),
        }
    }
    assert_eq!(rotation.tombstones.len(), 1);
    RelayActor::prune_rotation_tombstones(&mut rotation, deadline_a);
    assert!(matches!(
        RelayActor::observe_rotation_journal(&mut rotation, &retired, deadline_a),
        RotationJournalDecision::Error(
            tunnel_protocol::control_journal::JournalError::MissingMessage
        )
    ));
}

#[test]
fn rotation_tombstone_capacity_rejects_without_evicting_live_history() {
    let now = 10_000;
    let mut rotation = test_rotation_runtime(now, test_attempt("0", 1), 20_000);
    for index in 0..MAX_ROTATION_TOMBSTONES {
        let generation = (index as u64) + 1;
        let attempt = test_attempt(&index.to_string(), generation);
        rotation.attempt = Some(attempt);
        rotation.attempt_deadline_ms = Some(20_000 + generation);
        rotation.journal = ControlJournal::new(128, 4 * 1024 * 1024, now, 20_000 + generation)
            .expect("bounded attempt journal");
        assert!(RelayActor::retain_rotation_tombstone(&mut rotation));
    }
    let oldest = rotation
        .tombstones
        .front()
        .map(|tombstone| tombstone.attempt.clone())
        .expect("oldest tombstone");
    rotation.attempt = Some(test_attempt("overflow", 20));
    rotation.attempt_deadline_ms = Some(30_000);
    assert!(!RelayActor::rotation_tombstone_capacity_available(
        &mut rotation,
        now,
    ));
    assert!(!RelayActor::retain_rotation_tombstone(&mut rotation));
    assert_eq!(rotation.tombstones.len(), MAX_ROTATION_TOMBSTONES);
    assert_eq!(
        rotation.tombstones.front().map(|item| &item.attempt),
        Some(&oldest)
    );
}

#[test]
fn drained_deadline_latches_before_session_removal_with_exact_error_identity() {
    let now = Utc::now();
    let tenant_id = Uuid::from_u128(1);
    let device_id = Uuid::from_u128(2);
    let attempt = test_attempt("drained-deadline", 2);
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: attempt.session_id.clone(),
        epoch: attempt.epoch,
    });
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: Uuid::from_u128(3),
        credential_id: Uuid::from_u128(4),
        spki_fingerprint: "test-spki".to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: key.epoch,
        last_seen_at: Some(now),
    };
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let mut rotation = test_rotation_runtime(0, attempt.clone(), 30_000);
    rotation
        .state
        .prepare(attempt.clone(), 0)
        .expect("prepare rotation");
    rotation
        .state
        .candidate_ready(&attempt, 1)
        .expect("candidate ready");
    rotation
        .state
        .quiesce(
            &attempt,
            tunnel_protocol::rotation_control::StreamRoster::new("drained", vec![]),
            2,
        )
        .expect("quiesce");
    let empty_fence = FenceSnapshot::new("drained", vec![]);
    rotation
        .state
        .frozen(
            &attempt,
            empty_fence.clone(),
            Direction::RelayToConnector,
            3,
        )
        .expect("relay frozen");
    rotation
        .state
        .frozen(
            &attempt,
            empty_fence.clone(),
            Direction::ConnectorToRelay,
            4,
        )
        .expect("connector frozen");
    let proof = DrainProof::new(
        "drained",
        empty_fence.digest().expect("empty fence digest"),
        Direction::RelayToConnector,
        vec![],
    );
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("test session")
        .rotation = Some(rotation);

    let result = actor.with_rotation_mut(&key, |_session, rotation| {
        rotation.state.drained(&attempt, proof, 30_000)
    });
    assert!(matches!(
        result,
        Err(tunnel_protocol::rotation::RotationError::DeadlineExpired {
            now: 30_000,
            deadline: 30_000,
        })
    ));
    let event = actor
        .snapshot()
        .rotation_deadline_events
        .first()
        .cloned()
        .expect("drained deadline event");
    assert_eq!(event.tenant_id, tenant_id.to_string());
    assert_eq!(event.device_id, device_id.to_string());
    assert_eq!(event.session_id, attempt.session_id);
    assert_eq!(event.epoch, attempt.epoch);
    assert_eq!(event.old_generation, attempt.old_generation);
    assert_eq!(event.old_connection_id, attempt.old_connection_id);
    assert_eq!(event.candidate_generation, attempt.new_generation);
    assert_eq!(event.candidate_connection_id, attempt.new_connection_id);
    assert_eq!(event.started_at_ms, 0);
    assert_eq!(event.deadline_ms, 30_000);
    assert_eq!(event.fired_at_ms, 30_000);
    assert_eq!(event.reason, "deadline");

    actor.sessions.clear();
    let snapshot = actor.snapshot();
    assert!(snapshot.sessions.is_empty());
    assert_eq!(snapshot.rotation_deadline_events, vec![event]);
}

#[test]
fn deadline_event_survives_owner_session_removal_with_exact_attempt_identity() {
    let now = 0;
    let attempt = test_attempt("deadline-event", 2);
    let mut rotation = test_rotation_runtime(now, attempt.clone(), 30_000);
    rotation
        .state
        .prepare(attempt.clone(), now)
        .expect("start rotation attempt");
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: attempt.session_id.clone(),
        epoch: attempt.epoch,
    });
    let event = RelayActor::rotation_deadline_event(&key, &rotation, 30_001)
        .expect("deadline event from authoritative attempt");
    assert_eq!(event.tenant_id, key.tenant_id.to_string());
    assert_eq!(event.device_id, key.device_id.to_string());
    assert_eq!(event.old_generation, attempt.old_generation);
    assert_eq!(event.old_connection_id, attempt.old_connection_id);
    assert_eq!(event.candidate_generation, attempt.new_generation);
    assert_eq!(event.candidate_connection_id, attempt.new_connection_id);
    assert_eq!(event.started_at_ms, 0);
    assert_eq!(event.deadline_ms, 30_000);
    assert_eq!(event.fired_at_ms, 30_001);
    assert_eq!(event.reason, "deadline");

    let identity = DeviceIdentity {
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        owner_user_id: Uuid::from_u128(3),
        credential_id: Uuid::from_u128(4),
        spki_fingerprint: "test-spki".to_owned(),
        credential_not_before: Utc::now() - Duration::minutes(1),
        expires_at: Utc::now() + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: key.epoch,
        last_seen_at: Some(Utc::now()),
    };
    let (mut actor, _registration) = admitted_control_actor(identity, key);
    actor.retain_rotation_deadline_event(event.clone());
    actor.sessions.clear();
    let snapshot = actor.snapshot();
    assert!(snapshot.sessions.is_empty());
    assert_eq!(snapshot.rotation_deadline_events, vec![event]);
}

#[test]
fn progressive_rotation_replay_preserves_frozen_then_drained_replies() {
    let now = 40_000;
    let attempt = test_attempt("progressive", 1);
    let request = retired_message(attempt.clone(), "shared-request");
    let snapshot = tunnel_protocol::rotation_control::FenceSnapshot::new("snapshot", vec![]);
    let proof = tunnel_protocol::rotation_control::DrainProof::new(
        "snapshot",
        snapshot.digest().expect("snapshot digest"),
        tunnel_protocol::Direction::ConnectorToRelay,
        vec![],
    );
    let frozen = super::wire::rotate_frozen(request.message_id(), attempt.clone(), snapshot);
    let drained = super::wire::rotate_drained(request.message_id(), attempt, proof);
    let frozen_bytes = super::wire::encode_control_message(&frozen)
        .expect("encoded frozen")
        .into_bytes();
    let drained_bytes = super::wire::encode_control_message(&drained)
        .expect("encoded drained")
        .into_bytes();
    let mut rotation = test_rotation_runtime(now, test_attempt("progressive", 1), 50_000);
    match RelayActor::observe_rotation_journal(&mut rotation, &request, now + 1) {
        RotationJournalDecision::New => {}
        other => panic!("expected new shared request, got {other:?}"),
    }
    rotation
        .journal
        .append_response(
            request.message_id(),
            frozen.message_id(),
            &frozen_bytes,
            now + 2,
        )
        .expect("append frozen response");
    rotation
        .journal
        .append_response(
            request.message_id(),
            drained.message_id(),
            &drained_bytes,
            now + 3,
        )
        .expect("append drained response");
    match RelayActor::observe_rotation_journal(&mut rotation, &request, now + 4) {
        RotationJournalDecision::CompletedDuplicate(responses) => {
            assert_eq!(responses, vec![frozen_bytes, drained_bytes]);
            let cached: Vec<_> = rotation
                .journal
                .response_handles(request.message_id(), now + 5)
                .unwrap()
                .map(|bytes| bytes.as_ptr())
                .collect();
            let (tx, mut rx) = mpsc::channel(2);
            let budget = QueueBudget::new(4 * 1024 * 1024);
            let total = responses.iter().map(bytes::Bytes::len).sum::<usize>();
            for bytes in responses {
                let text = axum::extract::ws::Utf8Bytes::try_from(bytes).unwrap();
                super::reserve_control_slot(&tx, &budget, text)
                    .unwrap()
                    .send();
            }
            // A writer can finish after the tombstone is gone. Neither the
            // encoding nor the writer's charge depends on a journal borrow.
            drop(rotation);
            assert_eq!(budget.used(), total);
            for pointer in cached {
                let ControlOutbound::Text(item) = rx.try_recv().unwrap() else {
                    panic!("expected a cached control message");
                };
                assert_eq!(item.as_bytes().as_ptr(), pointer);
            }
            assert_eq!(budget.used(), 0);
        }
        other => panic!("expected progressive replay, got {other:?}"),
    }
}

#[tokio::test]
async fn rotate_drained_reply_stays_pinned_when_connector_proof_arrives_first() {
    assert_drain_reply_correlation(false).await;
}

#[tokio::test]
async fn pending_rotation_waits_for_the_last_cursor_then_proves_the_completed_stream() {
    assert_drain_reply_correlation(true).await;
}

async fn assert_drain_reply_correlation(pending: bool) {
    use super::{UnaryForgetIdentity, UnaryTombstone, UnaryTombstoneEvidence};
    use tunnel_protocol::rotation_control::{StreamAck, StreamFence};

    let now = super::monotonic_millis();
    let tenant_id = Uuid::from_u128(501);
    let device_id = Uuid::from_u128(502);
    let identity = DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id: Uuid::from_u128(503),
        credential_id: Uuid::from_u128(504),
        spki_fingerprint: "drained-reply-spki".to_owned(),
        credential_not_before: Utc::now() - Duration::minutes(1),
        expires_at: Utc::now() + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(Utc::now()),
    };
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "drained-reply-correlation".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("rotation owner identity");
    let attempt = session_attempt(&key, &owner_id, "drained-reply-correlation", 1);
    let mut rotation = test_rotation_runtime(now, attempt.clone(), now + 60_000);
    rotation
        .state
        .prepare(attempt.clone(), now)
        .expect("rotation prepares");
    rotation
        .state
        .candidate_ready(&attempt, now)
        .expect("candidate is ready");
    let ids: Vec<_> = pending.then_some(11).into_iter().collect();
    let roster = StreamRoster::new("drained-reply", ids.clone());
    rotation
        .state
        .quiesce(&attempt, roster, now)
        .expect("rotation quiesces");
    let fence = |direction| {
        FenceSnapshot::new(
            "drained-reply",
            ids.iter()
                .map(|id| StreamFence::new(*id, direction, 2))
                .collect(),
        )
    };
    let relay_fence = fence(Direction::RelayToConnector);
    let connector_fence = fence(Direction::ConnectorToRelay);
    rotation
        .state
        .frozen(
            &attempt,
            relay_fence.clone(),
            Direction::RelayToConnector,
            now,
        )
        .expect("relay fence is accepted");
    rotation
        .state
        .frozen(
            &attempt,
            connector_fence.clone(),
            Direction::ConnectorToRelay,
            now,
        )
        .expect("connector fence is accepted");
    rotation.snapshot_id = "drained-reply".to_owned();
    rotation.frozen_message_id = "relay-frozen".to_owned();
    assert!(rotation.peer_pins.frozen.pin("connector-frozen"));
    // This is the ordering that used to corrupt the next reply: the
    // connector's DRAINED proof is accepted before the relay's own ACK
    // cursor reaches its fence, so the generic peer ID becomes the
    // connector DRAINED ID instead of the pinned FROZEN ID.
    rotation.peer_message_id = "connector-frozen".to_owned();
    rotation
        .fences
        .record_remote(Direction::ConnectorToRelay.index(), connector_fence)
        .expect("the connector fence is recorded once");
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("test session")
        .rotation = Some(rotation);

    let connector_proof = DrainProof::new(
        "drained-reply",
        relay_fence.digest().expect("relay fence digest"),
        Direction::RelayToConnector,
        ids.iter().map(|id| StreamAck::new(*id, 2)).collect(),
    );
    actor
        .handle_rotate_drained(
            &key,
            tunnel_protocol::rotation_control::RotateDrained {
                message_id: "connector-drained".to_owned(),
                reply_to: "relay-frozen".to_owned(),
                attempt: attempt.clone(),
                proof: connector_proof,
            },
        )
        .await;

    if pending {
        // Every old-carrier event can wake the coordinator. No proof or
        // commit may be queued while stream 11 is short of its fence.
        for _ in 0..3 {
            actor.progress_rotation_drain(&key).expect("still waiting");
            assert!(matches!(
                registration.rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
        let session = actor.sessions.get_mut(&key.scope()).unwrap();
        let rotation = session.rotation.as_ref().unwrap();
        assert_eq!(rotation.state.phase(), RotationPhase::Draining);
        assert_eq!(
            rotation.state.attempt_status().unwrap().drain_proofs,
            [true, false]
        );
        session.unary_tombstones.insert(
            11,
            UnaryTombstone {
                operation_id: "last-unary".to_owned(),
                evidence: UnaryTombstoneEvidence::Completed(UnaryForgetIdentity {
                    response_sequence: 2,
                    ..Default::default()
                }),
                frozen_snapshot_id: Some("drained-reply".to_owned()),
            },
        );
        actor
            .progress_rotation_drain(&key)
            .expect("completed stream reached the fence");
    }

    let Some(ControlOutbound::Text(mut queued)) =
        tokio::time::timeout(std::time::Duration::from_secs(1), registration.rx.recv())
            .await
            .expect("relay DRAINED must be emitted within the test bound")
    else {
        panic!("relay must emit its DRAINED reply");
    };
    let response =
        super::wire::parse_control(queued.as_bytes()).expect("relay DRAINED response decodes");
    queued.release();
    let ControlMessage::RotateDrained(response) = response else {
        panic!("expected relay DRAINED response");
    };
    assert_eq!(response.reply_to, "connector-frozen");
    assert_eq!(response.attempt, attempt);
    assert_eq!(response.proof.direction, Direction::ConnectorToRelay);
    assert_eq!(
        response.proof.ack_cursors,
        ids.iter()
            .map(|id| StreamAck::new(*id, 2))
            .collect::<Vec<_>>()
    );

    // Both proofs are now present, so the same handler may queue COMMIT;
    // release that item as part of the test-owned queue cleanup.
    if let Ok(ControlOutbound::Text(mut queued)) = registration.rx.try_recv() {
        queued.release();
    }
}

#[test]
fn peer_phase_message_ids_reject_fresh_same_attempt_messages() {
    for first in ["frozen-first", "retired-first", "aborted-first"] {
        let mut pinned = super::rotation_attempt_state::MessagePin::default();
        assert!(pinned.pin(first));
        assert!(pinned.is_acceptable(first));
        assert!(!pinned.is_acceptable("fresh-conflicting-id"));
        assert!(!pinned.pin("fresh-conflicting-id"));
        assert_eq!(pinned.get(), Some(first));
    }
}

/// A valid policy whose interval is short enough to backdate on a freshly
/// booted host (see `test_rotation_runtime_with_config`).
fn due_test_config() -> RotationConfig {
    RotationConfig::new(5_000, 1_000, 2_000).expect("short rotation-due policy")
}

/// Install an M2 session whose pure rotation machine is `Active` on
/// `old_connection_id` with no attempt, a live data carrier, and a policy
/// timer that is already due, so the next maintenance tick starts a
/// local (non-catalog) rotation.
fn install_rotation_due_session(
    actor: &mut RelayActor,
    key: &SessionKey,
    rotation: Box<RotationRuntime>,
    old_connection_id: &str,
    queue_budget: QueueBudget,
) -> mpsc::Receiver<DataOutbound> {
    let (data_tx, data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
    let session = actor
        .sessions
        .get_mut(&key.scope())
        .expect("rotation-due session");
    session.profile = super::RuntimeProfile::M2;
    session.generation = 1;
    session.connection_id = old_connection_id.to_owned();
    session.active_carrier = Some(DataCarrier {
        disconnecting: Default::default(),
        context: CarrierContext::new(
            key.session_id.clone(),
            key.epoch,
            1,
            old_connection_id.to_owned(),
        ),
        tx: data_tx,
    });
    session.queue_budget = queue_budget;
    session.rotation = Some(rotation);
    // Due by exactly one configured interval, which the callers keep short
    // (see `test_rotation_runtime_with_config`).
    let interval = std::time::Duration::from_millis(
        session
            .rotation
            .as_ref()
            .map_or(0, |rotation| rotation.state.config().rotation_interval_ms),
    );
    session.last_rotation = std::time::Instant::now()
        .checked_sub(interval)
        .expect("the host's monotonic clock is younger than the test rotation interval");
    data_rx
}

#[tokio::test]
async fn local_prepare_queue_failure_fails_closed_with_typed_reason() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed prepare-queue fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve prepare-queue identity")
        .expect("prepare-queue identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "local-prepare-queue".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("owner identity");
    let attempt = session_attempt(&key, &owner_id, "local-prepare-queue", 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let mut rotation =
        test_rotation_runtime_with_config(now_ms, attempt, now_ms + 60_000, due_test_config());
    rotation.attempt = None;
    rotation.attempt_deadline_ms = None;
    rotation.old_connection_id = old_connection_id.clone();
    // A budget smaller than any encoded PREPARE makes the bounded control
    // queue refuse the message deterministically.
    let _data_rx = install_rotation_due_session(
        &mut actor,
        &key,
        rotation,
        &old_connection_id,
        QueueBudget::new(1),
    );

    actor.tick().await;

    assert!(
        !actor.sessions.contains_key(&key.scope()),
        "a local PREPARE that cannot be queued must fail closed immediately instead of \
         stranding an attempt-less Preparing machine until ROTATION_DEADLINE_EXPIRED"
    );
    assert_eq!(
        actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("ROTATION_PREPARE_QUEUE"),
        "the local path must report the same typed outcome as the catalog ticket path"
    );
    assert!(
        actor.tickets.is_empty(),
        "the never-published candidate ticket must be withdrawn"
    );
}

#[tokio::test]
async fn a_256_stream_session_prepares_with_the_standard_control_message_journal() {
    let (mut actor, _control, key, _data) =
        actor_with_a_rotation_due("large-profile-prepare", 1_000, 2_000).await;
    let session = actor.sessions.get_mut(&key.scope()).unwrap();
    let limit = tunnel_protocol::MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES;
    session.http_openings = super::Reservations::negotiated_profile(true, true);
    session.max_roster_entries = limit;
    let rotation = session.rotation.as_mut().unwrap();
    let mut config = rotation.state.config();
    config.max_roster_entries = limit;
    rotation.max_roster_entries = limit;
    rotation.state = RotationState::new(
        key.session_id.clone(),
        super::runtime::owner_id(&session.owner),
        key.epoch,
        session.generation,
        session.connection_id.clone(),
        config,
    )
    .unwrap();
    // Thousands of streams over a session never imply hundreds of
    // control messages in one rotation attempt.
    assert!(matches!(
        actor.start_rotation(&key, None, "policy_timer", None),
        super::RotationStart::Started(_)
    ));
    let rotation = actor.sessions[&key.scope()].rotation.as_ref().unwrap();
    assert_eq!(rotation.state.phase(), RotationPhase::Preparing);
    assert_eq!(rotation.state.config().max_roster_entries, 256);
    assert!(rotation.attempt.is_some());
}

/// An admitted session whose scheduled rotation has just been started
/// and is `Preparing` with no candidate, its deadline wake armed.  The
/// attempt's overlap deadline is two seconds after the start.
pub(super) async fn actor_with_a_preparing_rotation(
    session: &str,
    handshake_ms: u64,
) -> (
    RelayActor,
    ControlRegistration,
    SessionKey,
    mpsc::Receiver<DataOutbound>,
    std::time::Instant,
) {
    actor_with_a_preparing_rotation_within(session, handshake_ms, 2_000).await
}

/// A session whose rotation is due and not yet started, on the policy
/// `actor_with_a_preparing_rotation_within` describes.  The caller
/// starts the rotation, so it can choose the local or the catalog path.
pub(super) async fn actor_with_a_rotation_due(
    session: &str,
    handshake_ms: u64,
    overlap_ms: u64,
) -> (
    RelayActor,
    ControlRegistration,
    SessionKey,
    mpsc::Receiver<DataOutbound>,
) {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed deadline-wake fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve deadline-wake identity")
        .expect("deadline-wake identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: session.to_owned(),
        epoch: 1,
    });
    let (mut actor, registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("owner identity");
    let attempt = session_attempt(&key, &owner_id, session, 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let config =
        RotationConfig::new(5_000, handshake_ms, overlap_ms).expect("deadline-wake policy");
    let mut rotation = test_rotation_runtime_with_config(now_ms, attempt, now_ms + 60_000, config);
    rotation.attempt = None;
    rotation.attempt_deadline_ms = None;
    rotation.old_connection_id = old_connection_id.clone();
    let budget = QueueBudget::new(actor.options.limits.max_queue_bytes);
    let data_rx =
        install_rotation_due_session(&mut actor, &key, rotation, &old_connection_id, budget);
    (actor, registration, key, data_rx)
}

/// [`actor_with_a_preparing_rotation`] with the attempt's overlap window
/// chosen by the test: the attempt's absolute deadline, the one the pure
/// machine refuses work after, is `overlap_ms` after the start.
pub(super) async fn actor_with_a_preparing_rotation_within(
    session: &str,
    handshake_ms: u64,
    overlap_ms: u64,
) -> (
    RelayActor,
    ControlRegistration,
    SessionKey,
    mpsc::Receiver<DataOutbound>,
    std::time::Instant,
) {
    let (mut actor, registration, key, data_rx) =
        actor_with_a_rotation_due(session, handshake_ms, overlap_ms).await;

    // Started as the policy timer starts it, without the rest of a
    // maintenance tick (whose identity recheck has no catalog here).
    let started = std::time::Instant::now();
    assert!(matches!(
        actor.start_rotation(&key, None, "policy_timer", None),
        super::RotationStart::Started(_)
    ));
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .map(|rotation| rotation.state.phase()),
        Some(RotationPhase::Preparing),
        "the rotation is waiting for its candidate"
    );
    assert_eq!(actor.deadline_wakes.len(), 1, "its deadline wake is armed");

    (actor, registration, key, data_rx, started)
}

/// The owner's ROTATE_ABORT for a candidate that never attached leaves
/// at the candidate handshake deadline, through the real actor loop and
/// with no maintenance tick at all: only the deadline wake can send it.
///
/// Measured in `verify-m7-trust-expiry` (4 failures in 30 runs).  The
/// deadline was polled on the 500 ms maintenance tick only, so the ABORT
/// left up to a tick late; the connector, which enforces the same
/// deadline itself, sat frozen for that long and refused the OPENs the
/// owner forwarded.  The rotation clock is the process monotonic clock,
/// so this runs in real time against a 300 ms handshake window.
#[tokio::test]
async fn the_handshake_deadline_abort_leaves_at_the_deadline_without_a_tick() {
    const HANDSHAKE_MS: u64 = 300;
    // Far inside one maintenance tick, generous for a loaded host.
    const LATEST_AFTER_DEADLINE: std::time::Duration = std::time::Duration::from_millis(250);
    const _: () = assert!(LATEST_AFTER_DEADLINE.as_millis() < super::MAINTENANCE_TICK.as_millis());
    let (actor, mut registration, _key, _data_rx, started) =
        actor_with_a_preparing_rotation("handshake-deadline-wake", HANDSHAKE_MS).await;

    // No Tick is ever sent: the sender only keeps the loop's inbox open.
    let commands = actor.command_tx.clone();
    let running = tokio::spawn(actor.run());
    let abort = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            match registration.rx.recv().await {
                Some(ControlOutbound::Text(mut queued)) => {
                    let message = crate::wire::parse_control(queued.as_bytes())
                        .expect("relay control message decodes");
                    queued.release();
                    if let ControlMessage::RotateAbort(abort) = message {
                        break abort;
                    }
                }
                Some(ControlOutbound::Close) => panic!("the relay closed the control socket"),
                None => panic!("the control queue closed before ROTATE_ABORT"),
            }
        }
    })
    .await
    .expect("ROTATE_ABORT leaves without a maintenance tick");
    let elapsed = started.elapsed();
    assert_eq!(abort.reason, "candidate handshake timeout");
    assert!(
        elapsed >= std::time::Duration::from_millis(HANDSHAKE_MS),
        "not before the handshake deadline: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_millis(HANDSHAKE_MS) + LATEST_AFTER_DEADLINE,
        "ROTATE_ABORT left {elapsed:?} after the rotation started, not at its {HANDSHAKE_MS} ms deadline"
    );
    drop(commands);
    running.abort();
}

/// A deadline wake that moves an attempt to `Aborting` does the work the
/// loop does after a command that names the session: the owner's writer
/// freeze is published to the session's HTTP exchanges in the same turn,
/// not at the next command or maintenance tick.
#[tokio::test]
async fn a_deadline_wake_that_aborts_an_attempt_publishes_the_writer_freeze_at_once() {
    const HANDSHAKE_MS: u64 = 1_000;
    let (mut actor, _registration, key, _data_rx, _started) =
        actor_with_a_preparing_rotation("deadline-wake-freeze", HANDSHAKE_MS).await;
    let published = |actor: &RelayActor| {
        actor
            .sessions
            .get(&key.scope())
            .map(|session| session.http_freeze_published)
    };
    assert_eq!(published(&actor), Some(false));
    let now = tokio::time::Instant::now();
    actor.deadline_wakes.arm(now, &key);
    // Past the handshake deadline and inside the overlap deadline on the
    // rotation clock, so the poll aborts the attempt and keeps the session.
    actor
        .service_deadline_wakes(now, super::monotonic_millis() + HANDSHAKE_MS + 1)
        .await;
    assert_eq!(
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .map(|rotation| rotation.state.phase()),
        Some(RotationPhase::Aborting),
        "the poll aborted the attempt at its handshake deadline"
    );
    assert_eq!(
        published(&actor),
        Some(true),
        "the wake published the writer freeze itself"
    );
    assert!(actor.deadline_wakes.is_empty());
}

/// Ending a session takes its deadline wake with it (task row E1-62,
/// item 1).  The set is bounded by the sessions only because of that:
/// `close_session` is the one place a session leaves the actor, and a
/// wake left behind would keep the loop's deadline branch armed for a
/// session that no longer exists.  `DeadlineWakes::remove` is proven in
/// the test below; this shows the actor calls it.
#[tokio::test]
async fn closing_a_session_removes_its_deadline_wake() {
    let (mut actor, _registration, key, _data_rx, _started) =
        actor_with_a_preparing_rotation("deadline-wake-close", 1_000).await;
    assert!(
        actor.deadline_wakes.armed_for(&key).is_some(),
        "the preparing rotation armed this session's wake"
    );

    actor.close_session(&key, "ROTATION_PREPARE_QUEUE").await;

    assert!(!actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        actor.deadline_wakes.armed_for(&key),
        None,
        "the closed session's wake is gone"
    );
    assert!(
        actor.deadline_wakes.is_empty() && actor.deadline_wakes.next_deadline().is_none(),
        "nothing is left for the loop's deadline branch to sleep on"
    );
}

/// The deadline-wake set holds one entry for each session, so it is
/// bounded by the sessions and never refuses: re-arming a session
/// replaces its wake in place, due entries leave earliest first, and a
/// closed session's wake is removed.
#[tokio::test(start_paused = true)]
async fn deadline_wakes_hold_one_entry_per_session_and_are_served_in_order() {
    use super::deadline_wake::DeadlineWakes;
    let key = |tenant: u128, n: usize| {
        SessionKey::new(SessionIdentity {
            tenant_id: Uuid::from_u128(tenant),
            device_id: Uuid::from_u128(2),
            session_id: format!("wake-{n}"),
            epoch: 1,
        })
    };
    let now = tokio::time::Instant::now();
    let at = |ms: u64| now + std::time::Duration::from_millis(ms);
    let mut wakes = DeadlineWakes::default();
    assert!(wakes.is_empty() && wakes.next_deadline().is_none());
    wakes.arm(at(30), &key(1, 3));
    wakes.arm(at(10), &key(1, 1));
    wakes.arm(at(10), &key(1, 2));
    assert_eq!(wakes.next_deadline(), Some(at(10)));
    assert!(wakes.take_due(at(9)).is_empty());
    assert_eq!(wakes.take_due(at(10)), [key(1, 1), key(1, 2)]);
    assert_eq!(wakes.next_deadline(), Some(at(30)));

    // Re-arming replaces: the earlier instant is gone, not served twice.
    wakes.arm(at(50), &key(1, 3));
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes.armed_for(&key(1, 3)), Some(at(50)));
    assert!(wakes.take_due(at(30)).is_empty());
    assert_eq!(wakes.take_due(at(50)), [key(1, 3)]);
    assert!(wakes.is_empty());

    // A closed session's wake is removed; removing twice is harmless.
    wakes.arm(at(60), &key(1, 4));
    wakes.remove(&key(1, 4));
    wakes.remove(&key(1, 4));
    assert!(wakes.is_empty() && wakes.next_deadline().is_none());
}

/// One session re-arming over and over (a connector asking for rotation
/// after rotation, each aborted before its deadline) holds one entry
/// however often it churns, and many sessions each keep their own: no
/// wake is refused or displaced.  With a capped set that dropped new
/// entries when full, about thirty churning sessions cost every other
/// session its wake.
#[tokio::test(start_paused = true)]
async fn churning_sessions_cannot_cost_another_tenant_its_deadline_wake() {
    use super::deadline_wake::DeadlineWakes;
    let key = |tenant: u128, n: usize| {
        SessionKey::new(SessionIdentity {
            tenant_id: Uuid::from_u128(tenant),
            device_id: Uuid::from_u128(n as u128),
            session_id: format!("wake-{tenant}-{n}"),
            epoch: 1,
        })
    };
    let now = tokio::time::Instant::now();
    let at = |ms: u64| now + std::time::Duration::from_millis(ms);
    let mut wakes = DeadlineWakes::default();
    // Tenant B's one session arms first, for a deadline far out.
    let quiet = key(0xB, 0);
    wakes.arm(at(10_000), &quiet);
    // Tenant A: 64 sessions, each re-arming 200 times.
    const CHURNING: usize = 64;
    for round in 0..200_u64 {
        for n in 0..CHURNING {
            wakes.arm(at(20_000 + round), &key(0xA, n));
        }
    }
    assert_eq!(wakes.len(), CHURNING + 1, "one entry for each session");
    assert_eq!(wakes.armed_for(&quiet), Some(at(10_000)));
    assert_eq!(wakes.next_deadline(), Some(at(10_000)));
    assert_eq!(
        wakes.take_due(at(10_000)),
        [quiet],
        "tenant B's wake is served at its own instant"
    );
    // A fleet-sized arming keeps every session's wake.
    const FLEET: usize = 5_000;
    for n in 0..FLEET {
        wakes.arm(at(30_000), &key(0xC, n));
    }
    assert_eq!(wakes.len(), CHURNING + FLEET);
    assert_eq!(wakes.take_due(at(30_000)).len(), CHURNING + FLEET);
    assert!(wakes.is_empty());
}

/// Task row E1-34.  While this relay's own device data route would
/// refuse a rotation candidate (a cluster relay whose peer runtime is not
/// ready), a due policy timer starts no rotation: no attempt, no ticket
/// and no PREPARE, and the machine stays `Active`.  The session stays
/// due, so the first tick after readiness returns starts the rotation.
///
/// Before this, the owner sent PREPARE, refused the candidate it had
/// asked for with `503 CLUSTER_UNREADY`, and learned nothing; the
/// connector froze admission until the owner's handshake deadline, and
/// every OPEN in between was answered `503 DEVICE_REJECTED`
/// (`verify-m8-acp-cluster`, 3 of 40 runs).
#[tokio::test]
async fn e134_a_due_scheduled_rotation_waits_while_the_relay_would_refuse_its_candidate() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed deferred-rotation fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve deferred-rotation identity")
        .expect("deferred-rotation identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "e134-deferred-rotation".to_owned(),
        epoch: 1,
    });
    let (mut actor, mut registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("owner identity");
    let attempt = session_attempt(&key, &owner_id, "e134-deferred-rotation", 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let mut rotation =
        test_rotation_runtime_with_config(now_ms, attempt, now_ms + 60_000, due_test_config());
    rotation.attempt = None;
    rotation.attempt_deadline_ms = None;
    rotation.old_connection_id = old_connection_id.clone();
    let budget = QueueBudget::new(actor.options.limits.max_queue_bytes);
    let _data_rx =
        install_rotation_due_session(&mut actor, &key, rotation, &old_connection_id, budget);
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (reader, reader_asked) = (ready.clone(), asked.clone());
    // Published on the watch the handle shares with the actor; the
    // handle-to-actor wiring is proven through the real router
    // constructor in `peer_runtime_probe_tests`.
    actor
        .candidate_attach_readiness
        .send_replace(Some(Arc::new(move || {
            reader_asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            reader.load(std::sync::atomic::Ordering::SeqCst)
        })));
    let phase = |actor: &RelayActor| {
        actor
            .sessions
            .get(&key.scope())
            .and_then(|session| session.rotation.as_ref())
            .map(|rotation| (rotation.state.phase(), rotation.attempt.is_some()))
    };

    // Two ticks, so a deferral that consumed the due timer would show.
    for _ in 0..2 {
        actor.tick().await;
        assert_eq!(
            phase(&actor),
            Some((RotationPhase::Active, false)),
            "an unready relay must not begin a rotation it would refuse the candidate of"
        );
        assert!(
            actor.tickets.is_empty(),
            "no candidate ticket is issued for a deferred rotation"
        );
        assert!(
            registration.rx.try_recv().is_err(),
            "no PREPARE reaches the connector for a deferred rotation"
        );
    }
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the policy timer consulted the readiness once for each due tick"
    );

    ready.store(true, std::sync::atomic::Ordering::SeqCst);
    actor.tick().await;
    assert_eq!(
        phase(&actor),
        Some((RotationPhase::Preparing, true)),
        "the deferred rotation starts on the first tick after readiness returns"
    );
    assert_eq!(actor.tickets.len(), 1, "the candidate ticket is issued");
    match registration.rx.try_recv() {
        Ok(ControlOutbound::Text(mut queued)) => queued.release(),
        _ => panic!("PREPARE was queued for the connector"),
    }
}

/// One more rotation-due M2 session in `actor`, on a device of its own.
fn add_rotation_due_session(
    actor: &mut RelayActor,
    identity: &DeviceIdentity,
    tenant_id: Uuid,
    index: usize,
) -> (
    SessionKey,
    ControlRegistration,
    mpsc::Receiver<DataOutbound>,
) {
    let now_ms = super::monotonic_millis();
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id: Uuid::new_v4(),
        session_id: format!("e134-session-{index}"),
        epoch: 1,
    });
    let (mut donor, registration) = admitted_control_actor(identity.clone(), key.clone());
    let session = donor
        .sessions
        .remove(&key.scope())
        .expect("the donor actor holds the session");
    let owner_id = super::runtime::owner_id(&session.owner);
    actor.sessions.insert(key.scope(), session);
    let attempt = session_attempt(&key, &owner_id, &format!("e134-attempt-{index}"), 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let mut rotation =
        test_rotation_runtime_with_config(now_ms, attempt, now_ms + 60_000, due_test_config());
    rotation.attempt = None;
    rotation.attempt_deadline_ms = None;
    rotation.old_connection_id = old_connection_id.clone();
    let budget = QueueBudget::new(actor.options.limits.max_queue_bytes);
    let data_rx = install_rotation_due_session(actor, &key, rotation, &old_connection_id, budget);
    (key, registration, data_rx)
}

fn preparing(actor: &RelayActor) -> usize {
    actor
        .sessions
        .values()
        .filter(|session| {
            session
                .rotation
                .as_ref()
                .is_some_and(|rotation| rotation.state.phase() == RotationPhase::Preparing)
        })
        .count()
}

/// Task row E1-34 (review M2).  Forty sessions due on one tick -- more
/// than the 32 pending key proofs a relay admits -- do not all start:
/// at most [`super::MAX_SCHEDULED_ROTATIONS_PREPARING`] are preparing at
/// once, the rest stay due and are counted as deferred, and they start
/// as the earlier ones leave `Preparing`.  Before this every one of them
/// sent PREPARE on the same tick.
#[tokio::test]
async fn e134_sessions_due_together_start_a_bounded_number_of_rotations_at_once() {
    let (fixture, _device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve identity")
        .expect("identity present");
    let first = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id: Uuid::new_v4(),
        session_id: "e134-cap-seed".to_owned(),
        epoch: 1,
    });
    let (mut actor, _seed_registration) = admitted_control_actor(identity.clone(), first.clone());
    actor.sessions.remove(&first.scope());
    const DUE: usize = 40;
    let mut held = Vec::new();
    for index in 0..DUE {
        held.push(add_rotation_due_session(
            &mut actor, &identity, tenant_id, index,
        ));
    }
    let cap = super::MAX_SCHEDULED_ROTATIONS_PREPARING;
    assert!(
        cap < 32 && DUE > 32,
        "the case is about more sessions than proofs"
    );

    actor.tick().await;
    assert_eq!(
        preparing(&actor),
        cap,
        "one tick starts the cap and no more"
    );
    assert_eq!(
        actor.tickets.len(),
        cap,
        "one candidate ticket for each started"
    );
    let snapshot = actor.snapshot();
    assert_eq!(snapshot.scheduled_rotations_deferred, (DUE - cap) as u64);
    assert_eq!(
        snapshot
            .sessions
            .iter()
            .filter(|session| session.scheduled_rotation_deferred_ms.is_some())
            .count(),
        DUE - cap,
        "every held session reports that it is deferred"
    );

    actor.tick().await;
    assert_eq!(
        preparing(&actor),
        cap,
        "nothing more starts while those prepare"
    );
    assert_eq!(
        actor.snapshot().scheduled_rotations_deferred,
        (DUE - cap) as u64,
        "a session still held is one episode, not one per tick"
    );

    // Those rotations leave `Preparing` (here: their sessions end).
    let started: Vec<_> = actor
        .sessions
        .iter()
        .filter(|(_, session)| {
            session
                .rotation
                .as_ref()
                .is_some_and(|rotation| rotation.state.phase() == RotationPhase::Preparing)
        })
        .map(|(scope, _)| scope.clone())
        .collect();
    for scope in started {
        actor.sessions.remove(&scope);
    }
    actor.tick().await;
    assert_eq!(
        preparing(&actor),
        cap,
        "the next batch starts once the first has left"
    );
    assert_eq!(actor.sessions.len(), DUE - cap);
}

/// E1-34 fleet refill: once each eight-slot batch leaves `Preparing`, the
/// next batch starts on the 25 ms paced wake instead of waiting for the
/// next 500 ms policy tick. The direct slot release below is the same
/// actor-owned edge used by candidate attach/quiesce and closure paths.
#[tokio::test(start_paused = true)]
async fn e134_scheduled_rotation_refill_reuses_slots_before_next_tick() {
    let (mut actor, identity, tenant_id) = e134_empty_actor("e134-refill-seed").await;
    const DUE: usize = 32;
    let mut held = Vec::new();
    for index in 0..DUE {
        held.push(add_rotation_due_session(
            &mut actor, &identity, tenant_id, index,
        ));
    }
    let cap = super::MAX_SCHEDULED_ROTATIONS_PREPARING;

    actor.tick().await;
    assert_eq!(preparing(&actor), cap, "the policy tick fills eight slots");

    let started_at = tokio::time::Instant::now();
    let mut released = 0;
    for batch in 0..(DUE / cap) {
        let preparing: Vec<_> = actor
            .sessions
            .values()
            .filter(|session| {
                session
                    .rotation
                    .as_ref()
                    .is_some_and(|rotation| rotation.state.phase() == RotationPhase::Preparing)
            })
            .map(|session| session.key.clone())
            .collect();
        assert_eq!(preparing.len(), cap);
        let metrics = actor.metrics_snapshot();
        assert_eq!(
            metrics.sessions.sockets,
            2 * (DUE - released) as u64,
            "a scheduled reservation does not attach a third carrier"
        );
        assert_eq!(
            metrics.sessions.socket_slots,
            metrics.sessions.sockets + cap as u64
        );
        assert_eq!(
            metrics,
            crate::metrics::ActorMetrics::from(&actor.snapshot()),
            "the aggregate metrics match detailed snapshots with mixed phases"
        );
        if batch == DUE / cap - 1 {
            break;
        }
        for key in preparing {
            actor.sessions.remove(&key.scope());
            actor.scheduled_rotation_refill.remove_preparing(&key, cap);
            released += 1;
        }
        tokio::time::advance(super::fleet_rotation::SCHEDULED_ROTATION_REFILL_INTERVAL).await;
        actor.refill_scheduled_rotations().await;
    }
    assert_eq!(released, DUE - cap);
    assert_eq!(preparing(&actor), cap);
    assert!(
        tokio::time::Instant::now() < started_at + std::time::Duration::from_millis(500),
        "the paced path is bounded below one policy interval"
    );
    drop(held);
}

/// Task row E1-34 (second review, L2).  The cap's count of preparing
/// sessions is taken once a tick.  It was taken once for every due
/// session, a pass over every session each time, so a tick with many
/// due sessions did work quadratic in the session count on the actor
/// task.  The pass counts the sessions it visits: with 300 due sessions
/// one tick visits 300, not 300 for each of them.
#[tokio::test]
async fn e134_the_preparing_count_is_taken_once_a_tick() {
    let (fixture, _device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve identity")
        .expect("identity present");
    let seed = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id: Uuid::new_v4(),
        session_id: "e134-linear-seed".to_owned(),
        epoch: 1,
    });
    let (mut actor, _seed_registration) = admitted_control_actor(identity.clone(), seed.clone());
    // Keep the settled seed as an idle bystander.
    assert!(actor.sessions[&seed.scope()].only_authority_due(std::time::Instant::now()));
    const DUE: usize = 300;
    let mut held = Vec::new();
    for index in 0..DUE {
        held.push(add_rotation_due_session(
            &mut actor, &identity, tenant_id, index,
        ));
    }
    let cap = super::MAX_SCHEDULED_ROTATIONS_PREPARING;

    actor.tick().await;
    assert_eq!(
        actor.preparing_scan_sessions, DUE,
        "one pass over the due sessions and no revisit of the idle seed"
    );
    assert_eq!(
        preparing(&actor),
        cap,
        "the running count still stops the tick at the cap"
    );
    assert_eq!(
        actor.snapshot().scheduled_rotations_deferred,
        (DUE - cap) as u64
    );

    assert!(actor.sessions.remove(&seed.scope()).is_some());
    // A tick with nothing due does not count at all.
    let scope = actor
        .sessions
        .keys()
        .next()
        .cloned()
        .expect("a session remains");
    actor.sessions.retain(|kept, _| *kept == scope);
    if let Some(session) = actor.sessions.get_mut(&scope) {
        session.last_rotation = std::time::Instant::now();
    }
    let before = actor.preparing_scan_sessions;
    actor.tick().await;
    let due_now = actor.sessions.values().any(|session| {
        session.rotation.as_ref().is_some_and(|rotation| {
            rotation.state.phase() == RotationPhase::Active
                && session.last_rotation.elapsed()
                    >= std::time::Duration::from_millis(
                        rotation.state.config().rotation_interval_ms,
                    )
        })
    });
    assert!(!due_now, "the remaining session is not due");
    assert_eq!(actor.preparing_scan_sessions, before);
}

/// Task row E1-34 (second review, L3).  The cap counts every session in
/// `Preparing`, however its rotation began: a connector-requested
/// rotation is a candidate dial like any other.  It is never held
/// itself -- it starts although the relay reads unready and the cap is
/// full -- but it occupies a slot, so a scheduled rotation waits behind
/// it.
#[tokio::test]
async fn e134_a_connector_requested_rotation_is_not_held_and_occupies_a_slot() {
    let (fixture, _device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve identity")
        .expect("identity present");
    let seed = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id: Uuid::new_v4(),
        session_id: "e134-requested-seed".to_owned(),
        epoch: 1,
    });
    let (mut actor, _seed_registration) = admitted_control_actor(identity.clone(), seed.clone());
    actor.sessions.remove(&seed.scope());
    actor
        .candidate_attach_readiness
        .send_replace(Some(Arc::new(|| false)));
    let cap = super::MAX_SCHEDULED_ROTATIONS_PREPARING;
    let mut held = Vec::new();
    // One more than the cap, every one asked for by its connector.
    for index in 0..=cap {
        let (key, registration, data_rx) =
            add_rotation_due_session(&mut actor, &identity, tenant_id, index);
        assert!(
            matches!(
                actor.start_rotation(&key, None, "client_request", None),
                super::RotationStart::Started(_) | super::RotationStart::Pending
            ),
            "a connector-requested rotation starts while the relay is unready and the cap is full"
        );
        held.push((registration, data_rx));
    }
    assert_eq!(preparing(&actor), cap + 1);
    assert_eq!(actor.snapshot().scheduled_rotations_deferred, 0);

    // The relay is ready again; a scheduled rotation still waits for a
    // slot that connector-requested rotations hold.
    actor
        .candidate_attach_readiness
        .send_replace(Some(Arc::new(|| true)));
    held.push({
        let (_key, registration, data_rx) =
            add_rotation_due_session(&mut actor, &identity, tenant_id, cap + 1);
        (registration, data_rx)
    });
    actor.tick().await;
    assert_eq!(
        preparing(&actor),
        cap + 1,
        "the scheduled rotation did not start"
    );
    assert_eq!(actor.snapshot().scheduled_rotations_deferred, 1);
}

/// Task row E1-34 (review L1).  The deferral for this relay's own
/// unreadiness has a ceiling of one candidate handshake window: the
/// candidate may land on a relay that would accept it, so past the
/// ceiling the rotation is attempted anyway.  The session reports how
/// long it has been deferred until then.
#[tokio::test]
async fn e134_a_deferred_rotation_is_attempted_after_one_handshake_window() {
    let (fixture, _device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve identity")
        .expect("identity present");
    let seed = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id: Uuid::new_v4(),
        session_id: "e134-ceiling-seed".to_owned(),
        epoch: 1,
    });
    let (mut actor, _seed_registration) = admitted_control_actor(identity.clone(), seed.clone());
    actor.sessions.remove(&seed.scope());
    let (key, _registration, _data_rx) =
        add_rotation_due_session(&mut actor, &identity, tenant_id, 0);
    actor
        .candidate_attach_readiness
        .send_replace(Some(Arc::new(|| false)));

    actor.tick().await;
    assert_eq!(preparing(&actor), 0, "an unready relay defers");
    let snapshot = actor.snapshot();
    assert_eq!(snapshot.scheduled_rotations_deferred, 1);
    assert!(
        snapshot.sessions[0]
            .scheduled_rotation_deferred_ms
            .is_some()
    );

    let window = actor
        .sessions
        .get(&key.scope())
        .and_then(|session| session.rotation.as_ref())
        .map(|rotation| {
            std::time::Duration::from_millis(rotation.state.config().handshake_timeout_ms)
        })
        .expect("rotation config");
    let session = actor.sessions.get_mut(&key.scope()).expect("session");
    assert!(
        session.rotation_unready_since.is_some(),
        "the unready reading started the readiness clock"
    );
    session.rotation_unready_since = Some(
        std::time::Instant::now()
            .checked_sub(window)
            .expect("the monotonic clock is older than one handshake window"),
    );
    actor.tick().await;
    assert_eq!(
        preparing(&actor),
        1,
        "past the ceiling the rotation is attempted although the relay still reads unready"
    );
    assert_eq!(
        actor.snapshot().sessions[0].scheduled_rotation_deferred_ms,
        None,
        "a started rotation is no longer deferred"
    );
}

/// An actor holding no session, and the identity its sessions use.
async fn e134_empty_actor(seed: &str) -> (RelayActor, DeviceIdentity, Uuid) {
    let (fixture, _device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve identity")
        .expect("identity present");
    let first = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id: Uuid::new_v4(),
        session_id: seed.to_owned(),
        epoch: 1,
    });
    let (mut actor, _seed_registration) = admitted_control_actor(identity.clone(), first.clone());
    actor.sessions.remove(&first.scope());
    (actor, identity, tenant_id)
}

fn preparing_keys(actor: &RelayActor) -> BTreeSet<String> {
    actor
        .sessions
        .values()
        .filter(|session| {
            session
                .rotation
                .as_ref()
                .is_some_and(|rotation| rotation.state.phase() == RotationPhase::Preparing)
        })
        .map(|session| session.key.session_id.clone())
        .collect()
}

/// Task row E1-34 (third review, 1).  The cap is a hard cap, and the
/// sessions waiting under it start longest-due first.  Twenty-four
/// sessions are due, each a second later than the one before, in an
/// order unrelated to the session map's: every tick that has slots
/// starts exactly the eight that have been due longest, and sessions
/// due at the same instant start in session-key order.  Released in
/// map order, as before, some session could wait behind every later one.
#[tokio::test]
async fn e134_the_longest_due_session_starts_first_under_the_cap() {
    let (mut actor, identity, tenant_id) = e134_empty_actor("e134-order-seed").await;
    let cap = super::MAX_SCHEDULED_ROTATIONS_PREPARING;
    const DUE: usize = 24;
    let now = std::time::Instant::now();
    let mut held = Vec::new();
    for index in 0..DUE {
        let (key, registration, data_rx) =
            add_rotation_due_session(&mut actor, &identity, tenant_id, index);
        // Session `index` has been due `index / 2` seconds longer than
        // session 0: pairs tie on the instant.
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        session.last_rotation = now
            .checked_sub(std::time::Duration::from_secs(3_600 + (index / 2) as u64))
            .expect("the monotonic clock is old enough");
        held.push((key, registration, data_rx));
    }
    let name = |index: usize| format!("e134-session-{index}");
    let mut expected_order: Vec<usize> = (0..DUE).collect();
    // Longest due first; a tie goes to the smaller session key.  All
    // sessions share a tenant, so the device id decides a tie.
    expected_order.sort_by(|left, right| {
        (right / 2)
            .cmp(&(left / 2))
            .then_with(|| held[*left].0.device_id.cmp(&held[*right].0.device_id))
    });

    for batch in expected_order.chunks(cap) {
        actor.tick().await;
        let expected: BTreeSet<String> = batch.iter().map(|index| name(*index)).collect();
        assert_eq!(
            preparing_keys(&actor),
            expected,
            "a tick starts the sessions that have been due longest"
        );
        actor.tick().await;
        assert_eq!(
            preparing_keys(&actor),
            expected,
            "the cap is hard: nothing starts while those prepare"
        );
        // Those rotations leave `Preparing` (here: their sessions end).
        for index in batch {
            actor.sessions.remove(&held[*index].0.scope());
        }
    }
    assert!(actor.sessions.is_empty());
}

/// Task row E1-34 (third review, 2).  The readiness ceiling counts only
/// time held for readiness.  A session held by the cap for longer than
/// one handshake window, on a relay that read ready throughout, has
/// spent none of it: when a slot frees and the relay now reads unready,
/// it does not PREPARE, and it starts only once the relay has read
/// unready for a whole handshake window.  Before this the time under
/// the cap was counted, so the rotation started into a relay that had
/// just become unready -- the freeze the deferral exists to prevent.
#[tokio::test]
async fn e134_time_held_by_the_cap_does_not_spend_the_readiness_ceiling() {
    let (mut actor, identity, tenant_id) = e134_empty_actor("e134-split-seed").await;
    let cap = super::MAX_SCHEDULED_ROTATIONS_PREPARING;
    let mut held = Vec::new();
    for index in 0..cap {
        let (key, registration, data_rx) =
            add_rotation_due_session(&mut actor, &identity, tenant_id, index);
        assert!(matches!(
            actor.start_rotation(&key, None, "client_request", None),
            super::RotationStart::Started(_) | super::RotationStart::Pending
        ));
        held.push((key, registration, data_rx));
    }
    let (waiting, _registration, _data_rx) =
        add_rotation_due_session(&mut actor, &identity, tenant_id, cap);
    actor.tick().await;
    assert_eq!(preparing(&actor), cap, "the cap holds the waiting session");
    let window = actor
        .sessions
        .get(&waiting.scope())
        .and_then(|session| session.rotation.as_ref())
        .map(|rotation| {
            std::time::Duration::from_millis(rotation.state.config().handshake_timeout_ms)
        })
        .expect("rotation config");
    let long_ago = std::time::Instant::now()
        .checked_sub(window * 2)
        .expect("the monotonic clock is older than two handshake windows");
    {
        let session = actor.sessions.get_mut(&waiting.scope()).expect("session");
        assert!(session.rotation_deferred_since.is_some(), "held by the cap");
        assert_eq!(
            session.rotation_unready_since, None,
            "a ready relay starts no readiness clock"
        );
        // Held by the cap for two handshake windows.
        session.rotation_deferred_since = Some(long_ago);
    }

    // The slots free and the relay turns unready on the same tick.
    for (key, _, _) in &held {
        actor.sessions.remove(&key.scope());
    }
    actor
        .candidate_attach_readiness
        .send_replace(Some(Arc::new(|| false)));
    actor.tick().await;
    assert_eq!(
        preparing(&actor),
        0,
        "no PREPARE into an unready relay on the strength of time spent under the cap"
    );
    assert_eq!(
        actor.snapshot().scheduled_rotations_deferred,
        1,
        "still the same deferral episode"
    );

    // A ready reading resets the readiness clock.
    actor
        .sessions
        .get_mut(&waiting.scope())
        .expect("session")
        .rotation_unready_since = Some(long_ago);
    actor
        .candidate_attach_readiness
        .send_replace(Some(Arc::new(|| true)));
    // Keep the session from starting on this ready tick: fill the cap.
    let mut refill = Vec::new();
    for index in 0..cap {
        let (key, registration, data_rx) =
            add_rotation_due_session(&mut actor, &identity, tenant_id, 100 + index);
        assert!(matches!(
            actor.start_rotation(&key, None, "client_request", None),
            super::RotationStart::Started(_) | super::RotationStart::Pending
        ));
        refill.push((key, registration, data_rx));
    }
    actor.tick().await;
    assert_eq!(preparing(&actor), cap);
    assert_eq!(
        actor
            .sessions
            .get(&waiting.scope())
            .expect("session")
            .rotation_unready_since,
        None,
        "a ready reading clears the time held for readiness"
    );
    for (key, _, _) in &refill {
        actor.sessions.remove(&key.scope());
    }

    // Unready for a whole window: the ceiling now applies.
    actor
        .candidate_attach_readiness
        .send_replace(Some(Arc::new(|| false)));
    actor.tick().await;
    assert_eq!(preparing(&actor), 0, "the readiness clock started afresh");
    actor
        .sessions
        .get_mut(&waiting.scope())
        .expect("session")
        .rotation_unready_since = Some(long_ago);
    actor.tick().await;
    assert_eq!(
        preparing(&actor),
        1,
        "past the readiness ceiling itself the rotation is attempted"
    );
}

#[tokio::test]
async fn exhausted_connection_history_terminates_session_with_typed_reason() {
    let now_ms = super::monotonic_millis();
    let (fixture, device_id, tenant_id, _tenant_b, spki, _spki_b) = shared_device_fixture();
    let catalog = MemoryCatalog::new();
    catalog
        .seed_fixture(&fixture)
        .await
        .expect("seed history-exhaustion fixture");
    let identity = catalog
        .resolve_device(&spki, Utc::now())
        .await
        .expect("resolve history-exhaustion identity")
        .expect("history-exhaustion identity present");
    let key = SessionKey::new(SessionIdentity {
        tenant_id,
        device_id,
        session_id: "connection-history-exhausted".to_owned(),
        epoch: 1,
    });
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    let owner_id = actor
        .sessions
        .get(&key.scope())
        .map(|session| super::runtime::owner_id(&session.owner))
        .expect("owner identity");
    let attempt = session_attempt(&key, &owner_id, "connection-history-exhausted", 1);
    let old_connection_id = attempt.old_connection_id.clone();
    let mut rotation =
        test_rotation_runtime_with_config(now_ms, attempt, now_ms + 60_000, due_test_config());
    rotation.attempt = None;
    rotation.attempt_deadline_ms = None;
    rotation.old_connection_id = old_connection_id.clone();
    // Drive the pure machine to its bounded connection-ID history with
    // coordinated aborts on the same old carrier.  Every step observes
    // the same instant: the machine accepts equal timestamps, no attempt
    // deadline can expire, and the actor's later real prepare cannot be
    // seen as a clock going backwards.
    let clock = now_ms;
    for index in 0..(tunnel_protocol::rotation::MAX_CONNECTION_ID_HISTORY - 1) {
        let identity = RotationAttemptIdentity::new(
            key.session_id.clone(),
            key.epoch,
            owner_id.clone(),
            format!("history-{index}"),
            1,
            2 + index as u64,
            old_connection_id.clone(),
            format!("history-candidate-{index}"),
        );
        rotation
            .state
            .prepare(identity.clone(), clock)
            .expect("prepare history attempt");
        rotation
            .state
            .abort(
                &identity,
                clock,
                tunnel_protocol::rotation::RecoveryReason::CandidateTransportLost,
            )
            .expect("abort history attempt");
        for side in [
            tunnel_protocol::rotation::RotationSide::Owner,
            tunnel_protocol::rotation::RotationSide::Connector,
        ] {
            rotation
                .state
                .candidate_closed(
                    &identity,
                    side,
                    tunnel_protocol::rotation::ClosureEvidence::closed(
                        identity.new_connection_id.clone(),
                    ),
                    clock,
                )
                .expect("release history candidate");
        }
    }
    assert_eq!(rotation.state.phase(), RotationPhase::Active);
    assert_eq!(
        rotation.state.connection_history_used(),
        tunnel_protocol::rotation::MAX_CONNECTION_ID_HISTORY
    );
    let queue_budget = QueueBudget::new(actor.options.limits.max_queue_bytes);
    let _data_rx =
        install_rotation_due_session(&mut actor, &key, rotation, &old_connection_id, queue_budget);

    actor.tick().await;

    assert!(
        !actor.sessions.contains_key(&key.scope()),
        "an exhausted connection-ID history must end the session explicitly rather than \
         leaving a never-rotating data socket that looks healthy"
    );
    assert_eq!(
        actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("CONNECTION_HISTORY_EXHAUSTED")
    );
    assert!(actor.tickets.is_empty(), "no candidate ticket may survive");
}
