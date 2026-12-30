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

fn m2_hello_features(device_id: Uuid, message_id: &str, park: bool, lazy: bool) -> Hello {
    let mut hello = hello(device_id, message_id);
    hello
        .features
        .push(wire::ORDERED_ROTATION_FEATURE.to_owned());
    if park {
        hello
            .features
            .push(tunnel_protocol::IDLE_DATA_PARK_FEATURE.to_owned());
    }
    if lazy {
        hello
            .features
            .push(tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE.to_owned());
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
        Self::start_features(park_seconds, advertise_park, false).await
    }

    async fn start_lazy(park_seconds: u64) -> Self {
        Self::start_features(park_seconds, true, true).await
    }

    async fn start_features(park_seconds: u64, advertise_park: bool, advertise_lazy: bool) -> Self {
        Self::with_identity(park_seconds, advertise_park, advertise_lazy, None).await
    }

    async fn with_identity(
        park_seconds: u64,
        advertise_park: bool,
        advertise_lazy: bool,
        identity: Option<&TlsIdentity>,
    ) -> Self {
        let (mut fixture, device_id, tenant_id, _, mut spki, _) = shared_device_fixture();
        if let Some(identity) = identity {
            spki = identity.spki_sha256().to_hex();
            fixture.credentials[0].spki_fingerprint = spki.clone();
        }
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
                m2_hello_features(device_id, "hello-park", advertise_park, advertise_lazy),
            )
            .await
            .expect("register");
        let welcome = match wire::parse_control(registration.welcome.as_bytes()).expect("welcome") {
            ControlMessage::Welcome(welcome) => welcome,
            other => panic!("expected WELCOME, got {other:?}"),
        };
        ControlMessage::Welcome(welcome.clone())
            .validate()
            .expect("welcome validates");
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
        let lazy_selected = park_seconds > 0 && advertise_park && advertise_lazy;
        assert_eq!(
            welcome
                .supported_features
                .iter()
                .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE),
            lazy_selected
        );
        if lazy_selected {
            let (_data_tx, data_rx) = mpsc::channel(1);
            let key = registration.key;
            return Self {
                handle,
                catalog,
                key: key.clone(),
                control_rx: registration.rx,
                data_rx,
                carrier: CarrierKey {
                    session: key,
                    generation: 1,
                    connection_id: welcome.connection_id.clone(),
                },
                _ticket: welcome.attachment_ticket,
                tenant_id,
                device_id,
                user_id: Uuid::from_u128(11),
                service_id: Uuid::from_u128(31),
                spki,
            };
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

#[tokio::test]
async fn lazy_session_starts_parked_without_an_initial_ticket() {
    let mut session = SessionFixture::start_lazy(5).await;
    let _ = drain_control(&mut session.control_rx);
    assert_eq!(session.attached_sockets().await, 1);
    let unused = session
        .handle
        .attach_forwarded_data(
            session
                .catalog
                .resolve_device(&session.spki, Utc::now())
                .await
                .expect("resolve")
                .expect("identity"),
            session.spki.clone(),
            session._ticket.clone(),
        )
        .await;
    assert!(unused.is_err(), "lazy WELCOME ticket must not attach");
    let parked = session
        .handle
        .mutate_for_test({
            let device_id = session.device_id;
            move |actor| {
                let session = actor
                    .sessions
                    .values()
                    .find(|session| session.key.device_id == device_id)
                    .expect("session");
                (
                    session.idle_park.phase,
                    session.rotation.is_none(),
                    session.parked_rotation.is_some(),
                    session
                        .parked_rotation
                        .as_ref()
                        .map(|parked| parked.generation_high_watermark),
                    actor
                        .tickets
                        .values()
                        .any(|ticket| matches!(ticket.kind, TicketKind::Initial)),
                )
            }
        })
        .await;
    assert_eq!(parked.0, idle_park::ParkPhase::Parked);
    assert!(parked.1, "lazy start must not allocate RotationRuntime");
    assert!(parked.2);
    assert_eq!(parked.3, Some(1));
    assert!(
        !parked.4,
        "lazy start must not register TicketKind::Initial"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        drain_control(&mut session.control_rx)
            .iter()
            .all(|message| !matches!(message, ControlMessage::DataPark(_)))
    );
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn lazy_session_wakes_reparks_and_keeps_generation_watermark() {
    exercise_lazy_wake(None).await;
}

#[tokio::test]
async fn direct_wake_checks_identity_and_rejects_ticket_reuse() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::URI(
        format!("urn:agent-tunnel:device:{}", Uuid::from_u128(21))
            .try_into()
            .unwrap(),
    ));
    let cert = params.self_signed(&key).unwrap();
    let identity = tunnel_transport::leaf_identity_from_der(cert.der()).unwrap();
    exercise_lazy_wake(Some(identity)).await;
}

async fn exercise_lazy_wake(identity: Option<TlsIdentity>) {
    let mut session = SessionFixture::with_identity(1, true, true, identity.as_ref()).await;
    let _ = drain_control(&mut session.control_rx);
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
    assert!(wake.generation >= 2);
    let data = if let Some(identity) = identity {
        let data = session
            .handle
            .attach_data(
                identity.clone(),
                wake.attachment_ticket.clone(),
                DataPath::WebSocket,
            )
            .await
            .expect("direct wake");
        assert!(matches!(
            session
                .handle
                .attach_data(identity, wake.attachment_ticket, DataPath::WebSocket)
                .await,
            Err(RelayError::Unauthorized)
        ));
        data
    } else {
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
            .expect("wake attach")
    };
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
                "opened-lazy",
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
                message_id: "parked-lazy".to_owned(),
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
    let after_park = session
        .handle
        .mutate_for_test({
            let device_id = session.device_id;
            move |actor| {
                let session = actor
                    .sessions
                    .values()
                    .find(|session| session.key.device_id == device_id)
                    .expect("session");
                (
                    session.rotation.is_none(),
                    session
                        .parked_rotation
                        .as_ref()
                        .map(|parked| parked.generation_high_watermark),
                )
            }
        })
        .await;
    assert!(after_park.0, "parked session must drop RotationRuntime");
    assert_eq!(after_park.1, Some(wake.generation));
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn non_lazy_park_still_attaches_the_initial_data_socket() {
    let mut session = SessionFixture::start(1, true).await;
    let _ = drain_control(&mut session.control_rx);
    assert_eq!(session.attached_sockets().await, 2);
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn parked_wake_waits_for_owner_fence() {
    let mut session = SessionFixture::start_lazy(5).await;
    let _ = drain_control(&mut session.control_rx);
    session
        .handle
        .mutate_for_test({
            let device_id = session.device_id;
            let session_id = session.key.session_id.clone();
            let epoch = session.key.epoch;
            move |actor| {
                let session = actor
                    .sessions
                    .values_mut()
                    .find(|session| session.key.device_id == device_id)
                    .expect("session");
                session.owner_fencing = OwnerFencing::AwaitingAck {
                    fence: tunnel_protocol::OwnerFence::new(
                        "fence-lazy",
                        session_id,
                        epoch,
                        "owner",
                        "nonce-lazy-park",
                        20_000,
                    ),
                    deadline: std::time::Instant::now() + Duration::from_secs(20),
                };
            }
        })
        .await;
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
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        drain_control(&mut session.control_rx)
            .iter()
            .all(|message| !matches!(message, ControlMessage::DataWake(_))),
        "DATA_WAKE must wait until OWNER_FENCED"
    );
    let result = tokio::time::timeout(Duration::from_millis(200), open)
        .await
        .expect("admission finished")
        .expect("join");
    assert!(result.is_err());
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn lazy_wake_retry_advances_generation_after_refusal() {
    let mut session = SessionFixture::start_lazy(5).await;
    let _ = drain_control(&mut session.control_rx);
    let mut previous_generation = 1;
    for accept_attachment in [false, true] {
        let handle = session.handle.clone();
        let grant = session.grant();
        let consumer = AuthenticatedConsumer {
            tenant_id: session.tenant_id,
            principal_id: session.user_id,
        };
        let device_id = session.device_id;
        let service_id = session.service_id;
        let open = tokio::spawn(async move {
            handle
                .open_echo_stream(
                    consumer,
                    device_id,
                    service_id,
                    grant,
                    Utc::now() + ChronoDuration::minutes(1),
                )
                .await
        });
        let wake = wait_for_control(&mut session.control_rx, |message| {
            matches!(message, ControlMessage::DataWake(_))
        })
        .await;
        let ControlMessage::DataWake(wake) = wake else {
            panic!("expected DATA_WAKE");
        };
        assert!(wake.generation > previous_generation);
        previous_generation = wake.generation;
        if accept_attachment {
            let identity = session
                .catalog
                .resolve_device(&session.spki, Utc::now())
                .await
                .expect("resolve")
                .expect("identity");
            let _data = session
                .handle
                .attach_forwarded_data(identity, session.spki.clone(), wake.attachment_ticket)
                .await
                .expect("retry attached");
            assert!(open.await.expect("join").is_ok());
        } else {
            let key = session.key.clone();
            session
                .handle
                .mutate_for_test(move |actor| actor.fail_park_wake(&key, "DEVICE_OFFLINE"))
                .await;
            assert!(open.await.expect("join").is_err());
            assert_eq!(session.attached_sockets().await, 1);
        }
    }
    session.handle.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn parked_session_is_not_due_for_scheduled_rotation() {
    let session = SessionFixture::start_lazy(5).await;
    let due = session
        .handle
        .mutate_for_test({
            let device_id = session.device_id;
            move |actor| {
                actor.sessions.values().any(|session| {
                    session.key.device_id == device_id
                        && session.profile.supports_rotation()
                        && session.data_tx().is_some()
                        && !session.idle_park.parked_or_waking()
                })
            }
        })
        .await;
    assert!(!due);
    session.handle.shutdown().await.expect("shutdown");
}

#[test]
fn idle_session_layout_sizes() {
    let (control_socket_task, device_socket) = crate::http::idle_http_layout_sizes();
    eprintln!(
        "DeviceSession={} RotationRuntime={} ControlSocketTask={} ControlOutbound={} DeviceSocket={} SessionPark={}",
        std::mem::size_of::<DeviceSession>(),
        std::mem::size_of::<RotationRuntime>(),
        control_socket_task,
        std::mem::size_of::<ControlOutbound>(),
        device_socket,
        std::mem::size_of::<idle_park::SessionPark>(),
    );
}
