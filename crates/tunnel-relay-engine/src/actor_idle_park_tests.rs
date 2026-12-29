//! Opt-in idle-parked data socket: default two-socket sessions stay unchanged,
//! and a selected session parks, wakes, and fails closed.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use chrono::{Duration as ChronoDuration, Utc};
use tokio::sync::mpsc;
use tunnel_catalog::{
    AuthenticatedConsumer, Catalog, GrantSnapshot, MemoryCatalog, OidcConfig, OidcVerifier,
    PermissionSet,
};
use tunnel_protocol::{ControlMessage, Hello, Opened};
use uuid::Uuid;

use super::*;
use crate::config::RelayOptions;
use tunnel_catalog::{
    CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord, MembershipRole,
    ServiceSpec, TenantRecord, UserRecord,
};

fn hello(device_id: Uuid, message_id: &str) -> Hello {
    let mut hello = Hello::new(
        message_id,
        device_id.to_string(),
        u16::from(crate::PROTOCOL_MAJOR),
        0,
    );
    hello.features.push("echo".to_owned());
    hello
}

fn shared_device_fixture() -> (CatalogFixture, Uuid, Uuid, Uuid, String, String) {
    let tenant_a = Uuid::from_u128(1);
    let tenant_b = Uuid::from_u128(2);
    let user_a = Uuid::from_u128(11);
    let user_b = Uuid::from_u128(12);
    let device_id = Uuid::from_u128(21);
    let service_id = Uuid::from_u128(31);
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
        expires_at: Some(now + ChronoDuration::hours(1)),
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
                credential_id: Uuid::from_u128(41),
                spki_fingerprint:
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                serial: Some("a".to_owned()),
                not_before: now - ChronoDuration::seconds(1),
                expires_at: now + ChronoDuration::hours(1),
                revoked_at: None,
                active: true,
            },
            CredentialRecord {
                tenant_id: tenant_b,
                device_id,
                credential_id: Uuid::from_u128(42),
                spki_fingerprint:
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                serial: Some("b".to_owned()),
                not_before: now - ChronoDuration::seconds(1),
                expires_at: now + ChronoDuration::hours(1),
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
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
    )
}

fn oidc() -> Arc<OidcVerifier> {
    let key = tunnel_catalog::ApprovedJwk::from_ed25519_der("test", &[0_u8; 32]).expect("key");
    let oidc = OidcConfig::new("https://issuer.example", ["audience".to_owned()], vec![key])
        .expect("config");
    Arc::new(OidcVerifier::new(oidc).expect("verifier"))
}

fn m2_hello(device_id: Uuid, message_id: &str, park: bool) -> Hello {
    let mut hello = hello(device_id, message_id);
    hello
        .features
        .push(wire::ORDERED_ROTATION_FEATURE.to_owned());
    if park {
        hello
            .features
            .push(tunnel_protocol::IDLE_DATA_PARK_FEATURE.to_owned());
    }
    hello
}

fn drain_control(rx: &mut mpsc::Receiver<ControlOutbound>) -> Vec<ControlMessage> {
    let mut messages = Vec::new();
    while let Ok(item) = rx.try_recv() {
        if let ControlOutbound::Text(text) = item {
            let (text, mut charge) = text.into_parts();
            charge.release();
            messages.push(wire::parse_control(text.as_bytes()).expect("control"));
        }
    }
    messages
}

async fn wait_for_control(
    rx: &mut mpsc::Receiver<ControlOutbound>,
    mut pred: impl FnMut(&ControlMessage) -> bool,
) -> ControlMessage {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        for message in drain_control(rx) {
            if pred(&message) {
                return message;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for control message");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct SessionFixture {
    handle: RelayHandle,
    catalog: Arc<MemoryCatalog>,
    key: SessionKey,
    control_rx: mpsc::Receiver<ControlOutbound>,
    data_rx: mpsc::Receiver<DataOutbound>,
    carrier: CarrierKey,
    _ticket: String,
    tenant_id: Uuid,
    device_id: Uuid,
    user_id: Uuid,
    service_id: Uuid,
    spki: String,
}

impl SessionFixture {
    async fn start(park_seconds: u64, advertise_park: bool) -> Self {
        let (fixture, device_id, tenant_id, _, spki, _) = shared_device_fixture();
        let catalog = Arc::new(MemoryCatalog::new());
        catalog.seed_fixture(&fixture).await.expect("seed");
        let mut options = RelayOptions::new(oidc());
        options.idle_data_park_seconds = park_seconds;
        options.rotation.handshake_timeout_seconds = 1;
        let handle = RelayHandle::spawn(options, catalog.clone());
        let identity = catalog
            .resolve_device(&spki, Utc::now())
            .await
            .expect("resolve")
            .expect("identity");
        let registration = handle
            .register_forwarded_control(
                identity,
                spki.clone(),
                m2_hello(device_id, "hello-park", advertise_park),
            )
            .await
            .expect("register");
        let welcome = match wire::parse_control(registration.welcome.as_bytes()).expect("welcome") {
            ControlMessage::Welcome(welcome) => welcome,
            other => panic!("expected WELCOME, got {other:?}"),
        };
        if park_seconds > 0 && advertise_park {
            assert!(
                welcome
                    .supported_features
                    .iter()
                    .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_FEATURE)
            );
        } else {
            assert!(
                !welcome
                    .supported_features
                    .iter()
                    .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_FEATURE)
            );
        }
        let data_identity = catalog
            .resolve_device(&spki, Utc::now())
            .await
            .expect("resolve data")
            .expect("data identity");
        let data = handle
            .attach_forwarded_data(
                data_identity,
                spki.clone(),
                welcome.attachment_ticket.clone(),
            )
            .await
            .expect("attach");
        Self {
            handle,
            catalog,
            key: registration.key,
            control_rx: registration.rx,
            data_rx: data.rx,
            carrier: data.carrier,
            _ticket: welcome.attachment_ticket,
            tenant_id,
            device_id,
            user_id: Uuid::from_u128(11),
            service_id: Uuid::from_u128(31),
            spki,
        }
    }

    async fn attached_sockets(&self) -> u8 {
        self.handle
            .snapshot()
            .await
            .expect("snapshot")
            .sessions
            .iter()
            .find(|session| session.device_id == self.device_id.to_string())
            .map(|session| session.attached_sockets)
            .unwrap_or(0)
    }

    fn grant(&self) -> GrantSnapshot {
        GrantSnapshot {
            tenant_id: self.tenant_id,
            principal_id: self.user_id,
            device_id: self.device_id,
            service_id: self.service_id,
            revision: 1,
            permissions: PermissionSet {
                operations: BTreeSet::from(["echo:invoke".to_owned()]),
            },
            constraints: serde_json::json!({}),
            valid_until: Utc::now() + ChronoDuration::minutes(5),
            read_started_at: Utc::now(),
        }
    }
}

#[tokio::test]
async fn default_session_keeps_two_steady_state_sockets() {
    let mut session = SessionFixture::start(0, true).await;
    let _ = drain_control(&mut session.control_rx);
    assert_eq!(session.attached_sockets().await, 2);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(session.attached_sockets().await, 2);
    assert!(
        drain_control(&mut session.control_rx)
            .iter()
            .all(|message| !matches!(message, ControlMessage::DataPark(_)))
    );
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn opted_in_session_parks_wakes_and_parks_again() {
    let mut session = SessionFixture::start(1, true).await;
    let _ = drain_control(&mut session.control_rx);
    assert_eq!(session.attached_sockets().await, 2);

    let park = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataPark(_))
    })
    .await;
    let ControlMessage::DataPark(park) = park else {
        panic!("expected DATA_PARK");
    };
    session
        .handle
        .disconnect_data(session.carrier.clone())
        .await;
    session
        .handle
        .inbound_control(
            session.key.clone(),
            ControlMessage::DataParked(tunnel_protocol::DataParked {
                message_id: "parked-1".to_owned(),
                reply_to: park.message_id,
                session_id: session.key.session_id.clone(),
                epoch: session.key.epoch,
                generation: park.generation,
                connection_id: park.connection_id,
            }),
        )
        .await
        .expect("parked");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(session.attached_sockets().await, 1);

    let open = tokio::spawn({
        let handle = session.handle.clone();
        let grant = session.grant();
        let tenant_id = session.tenant_id;
        let user_id = session.user_id;
        let device_id = session.device_id;
        let service_id = session.service_id;
        async move {
            handle
                .open_echo_stream(
                    AuthenticatedConsumer {
                        tenant_id,
                        principal_id: user_id,
                    },
                    device_id,
                    service_id,
                    grant,
                    Utc::now() + ChronoDuration::minutes(1),
                )
                .await
        }
    });
    let wake = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataWake(_))
    })
    .await;
    let ControlMessage::DataWake(wake) = wake else {
        panic!("expected DATA_WAKE");
    };
    let data_identity = session
        .catalog
        .resolve_device(&session.spki, Utc::now())
        .await
        .expect("resolve")
        .expect("identity");
    let data = session
        .handle
        .attach_forwarded_data(data_identity, session.spki.clone(), wake.attachment_ticket)
        .await
        .expect("wake attach");
    session.data_rx = data.rx;
    session.carrier = data.carrier;
    let registration = open.await.expect("join").expect("echo admitted after wake");
    let opened = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::Open(_))
    })
    .await;
    let ControlMessage::Open(open_message) = opened else {
        panic!("expected OPEN");
    };
    session
        .handle
        .inbound_control(
            session.key.clone(),
            ControlMessage::Opened(Opened::new(
                "opened-1",
                open_message.message_id,
                session.key.session_id.clone(),
                session.key.epoch,
                open_message.stream_id,
                open_message.operation_id,
                open_message.initial_send_window,
                open_message.initial_receive_window,
            )),
        )
        .await
        .expect("opened");
    registration.claim_admission();
    session
        .handle
        .inbound_data(
            session.carrier.clone(),
            tunnel_protocol::Frame::reset(
                session.key.epoch,
                session.carrier.generation,
                registration.stream_id,
                1,
                0,
                tunnel_protocol::reset_reason::CANCELLED,
            )
            .encode()
            .expect("reset"),
        )
        .await
        .expect("connector reset");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut owner_seq = 0;
    while let Ok(item) = session.data_rx.try_recv() {
        if let DataOutbound::Binary(bytes) = item {
            let (bytes, mut charge) = bytes.into_parts();
            charge.release();
            let frame = tunnel_protocol::Frame::decode(&bytes).expect("owner frame");
            owner_seq = owner_seq.max(frame.sequence);
        }
    }
    if owner_seq > 0 {
        session
            .handle
            .inbound_data(
                session.carrier.clone(),
                tunnel_protocol::Frame::ack(
                    session.key.epoch,
                    session.carrier.generation,
                    registration.stream_id,
                    owner_seq,
                )
                .encode()
                .expect("ack"),
            )
            .await
            .expect("ack owner terminal");
    }
    let forget = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::StreamForget(_))
    })
    .await;
    assert!(matches!(forget, ControlMessage::StreamForget(_)));
    drop(registration);

    let park = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataPark(_))
    })
    .await;
    let ControlMessage::DataPark(park) = park else {
        panic!("expected second DATA_PARK");
    };
    session
        .handle
        .disconnect_data(session.carrier.clone())
        .await;
    session
        .handle
        .inbound_control(
            session.key.clone(),
            ControlMessage::DataParked(tunnel_protocol::DataParked {
                message_id: "parked-2".to_owned(),
                reply_to: park.message_id,
                session_id: session.key.session_id.clone(),
                epoch: session.key.epoch,
                generation: park.generation,
                connection_id: park.connection_id,
            }),
        )
        .await
        .expect("parked again");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(session.attached_sockets().await, 1);

    let wake = {
        let open = tokio::spawn({
            let handle = session.handle.clone();
            let grant = session.grant();
            let tenant_id = session.tenant_id;
            let user_id = session.user_id;
            let device_id = session.device_id;
            let service_id = session.service_id;
            async move {
                handle
                    .open_echo_stream(
                        AuthenticatedConsumer {
                            tenant_id,
                            principal_id: user_id,
                        },
                        device_id,
                        service_id,
                        grant,
                        Utc::now() + ChronoDuration::minutes(1),
                    )
                    .await
            }
        });
        let wake = wait_for_control(&mut session.control_rx, |message| {
            matches!(message, ControlMessage::DataWake(_))
        })
        .await;
        let ControlMessage::DataWake(wake) = wake else {
            panic!("expected second DATA_WAKE");
        };
        let data_identity = session
            .catalog
            .resolve_device(&session.spki, Utc::now())
            .await
            .expect("resolve")
            .expect("identity");
        session
            .handle
            .attach_forwarded_data(
                data_identity,
                session.spki.clone(),
                wake.attachment_ticket.clone(),
            )
            .await
            .expect("second wake attach");
        open.await.expect("join").expect("second echo admitted");
        wake
    };
    assert!(wake.generation >= 2);
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn concurrent_opens_share_one_data_wake() {
    let mut session = SessionFixture::start(1, true).await;
    let _ = drain_control(&mut session.control_rx);
    let park = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataPark(_))
    })
    .await;
    let ControlMessage::DataPark(park) = park else {
        panic!("expected DATA_PARK");
    };
    session
        .handle
        .disconnect_data(session.carrier.clone())
        .await;
    session
        .handle
        .inbound_control(
            session.key.clone(),
            ControlMessage::DataParked(tunnel_protocol::DataParked {
                message_id: "parked-c".to_owned(),
                reply_to: park.message_id,
                session_id: session.key.session_id.clone(),
                epoch: session.key.epoch,
                generation: park.generation,
                connection_id: park.connection_id,
            }),
        )
        .await
        .expect("parked");

    let first = tokio::spawn({
        let handle = session.handle.clone();
        let grant = session.grant();
        let tenant_id = session.tenant_id;
        let user_id = session.user_id;
        let device_id = session.device_id;
        let service_id = session.service_id;
        async move {
            handle
                .open_echo_stream(
                    AuthenticatedConsumer {
                        tenant_id,
                        principal_id: user_id,
                    },
                    device_id,
                    service_id,
                    grant,
                    Utc::now() + ChronoDuration::minutes(1),
                )
                .await
        }
    });
    let second = tokio::spawn({
        let handle = session.handle.clone();
        let grant = session.grant();
        let tenant_id = session.tenant_id;
        let user_id = session.user_id;
        let device_id = session.device_id;
        let service_id = session.service_id;
        async move {
            handle
                .open_echo_stream(
                    AuthenticatedConsumer {
                        tenant_id,
                        principal_id: user_id,
                    },
                    device_id,
                    service_id,
                    grant,
                    Utc::now() + ChronoDuration::minutes(1),
                )
                .await
        }
    });
    let wake = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataWake(_))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let extra = drain_control(&mut session.control_rx);
    assert!(
        extra
            .iter()
            .all(|message| !matches!(message, ControlMessage::DataWake(_))),
        "concurrent OPENs must share one DATA_WAKE: {extra:?}"
    );
    let ControlMessage::DataWake(wake) = wake else {
        panic!("expected DATA_WAKE");
    };
    let data_identity = session
        .catalog
        .resolve_device(&session.spki, Utc::now())
        .await
        .expect("resolve")
        .expect("identity");
    session
        .handle
        .attach_forwarded_data(data_identity, session.spki.clone(), wake.attachment_ticket)
        .await
        .expect("wake attach");
    first.await.expect("join").expect("first open");
    second.await.expect("join").expect("second open");
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn wake_deadline_fails_held_opens_without_leaking_slots() {
    let mut session = SessionFixture::start(1, true).await;
    let _ = drain_control(&mut session.control_rx);
    let park = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataPark(_))
    })
    .await;
    let ControlMessage::DataPark(park) = park else {
        panic!("expected DATA_PARK");
    };
    session
        .handle
        .disconnect_data(session.carrier.clone())
        .await;
    session
        .handle
        .inbound_control(
            session.key.clone(),
            ControlMessage::DataParked(tunnel_protocol::DataParked {
                message_id: "parked-d".to_owned(),
                reply_to: park.message_id,
                session_id: session.key.session_id.clone(),
                epoch: session.key.epoch,
                generation: park.generation,
                connection_id: park.connection_id,
            }),
        )
        .await
        .expect("parked");

    let open = tokio::spawn({
        let handle = session.handle.clone();
        let grant = session.grant();
        let tenant_id = session.tenant_id;
        let user_id = session.user_id;
        let device_id = session.device_id;
        let service_id = session.service_id;
        async move {
            handle
                .open_echo_stream(
                    AuthenticatedConsumer {
                        tenant_id,
                        principal_id: user_id,
                    },
                    device_id,
                    service_id,
                    grant,
                    Utc::now() + ChronoDuration::minutes(1),
                )
                .await
        }
    });
    let wake = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataWake(_))
    })
    .await;
    assert!(matches!(wake, ControlMessage::DataWake(_)));
    let result = tokio::time::timeout(Duration::from_secs(3), open)
        .await
        .expect("held open finished")
        .expect("join");
    assert!(result.is_err(), "wake deadline must fail the held OPEN");
    let snapshot = session.handle.snapshot().await.expect("snapshot");
    let live = snapshot
        .sessions
        .iter()
        .find(|item| item.device_id == session.device_id.to_string())
        .expect("session still present");
    assert_eq!(live.attached_sockets, 1);
    assert_eq!(live.streams.len(), 0);
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn physical_close_completes_park_without_data_parked() {
    let mut session = SessionFixture::start(1, true).await;
    let _ = drain_control(&mut session.control_rx);
    let park = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataPark(_))
    })
    .await;
    assert!(matches!(park, ControlMessage::DataPark(_)));
    session
        .handle
        .disconnect_data(session.carrier.clone())
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(session.attached_sockets().await, 1);
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn exit_without_park_support_keeps_two_sockets() {
    let mut session = SessionFixture::start(1, false).await;
    let _ = drain_control(&mut session.control_rx);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(session.attached_sockets().await, 2);
    assert!(
        drain_control(&mut session.control_rx)
            .iter()
            .all(|message| !matches!(message, ControlMessage::DataPark(_)))
    );
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn closing_a_waking_session_fails_held_opens() {
    let mut session = SessionFixture::start(1, true).await;
    let _ = drain_control(&mut session.control_rx);
    let park = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataPark(_))
    })
    .await;
    let ControlMessage::DataPark(park) = park else {
        panic!("expected DATA_PARK");
    };
    session
        .handle
        .disconnect_data(session.carrier.clone())
        .await;
    session
        .handle
        .inbound_control(
            session.key.clone(),
            ControlMessage::DataParked(tunnel_protocol::DataParked {
                message_id: "parked-r".to_owned(),
                reply_to: park.message_id,
                session_id: session.key.session_id.clone(),
                epoch: session.key.epoch,
                generation: park.generation,
                connection_id: park.connection_id,
            }),
        )
        .await
        .expect("parked");
    let open = tokio::spawn({
        let handle = session.handle.clone();
        let grant = session.grant();
        let tenant_id = session.tenant_id;
        let user_id = session.user_id;
        let device_id = session.device_id;
        let service_id = session.service_id;
        async move {
            handle
                .open_echo_stream(
                    AuthenticatedConsumer {
                        tenant_id,
                        principal_id: user_id,
                    },
                    device_id,
                    service_id,
                    grant,
                    Utc::now() + ChronoDuration::minutes(1),
                )
                .await
        }
    });
    let _ = wait_for_control(&mut session.control_rx, |message| {
        matches!(message, ControlMessage::DataWake(_))
    })
    .await;
    session.handle.disconnect_control(session.key.clone()).await;
    let result = open.await.expect("join");
    assert!(result.is_err());
    session.handle.shutdown().await.expect("shutdown");
}
