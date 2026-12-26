//! M6-C893: a device that closes its socket while it waits for admission is
//! not admitted. Admitting it left an owner claim and a session that turned
//! the same device away when it came back.

use std::{sync::Arc, time::Duration};

use axum::{Router, extract::WebSocketUpgrade, routing::any};
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use tokio::{net::TcpListener, sync::watch, time::timeout};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tunnel_catalog::{
    ApprovedJwk, Catalog, CatalogFixture, CredentialRecord, FixtureDevice, MembershipRecord,
    MembershipRole, MemoryCatalog, OidcConfig, OidcVerifier, TenantRecord, UserRecord,
};
use tunnel_protocol::{ControlMessage, Hello};
use uuid::Uuid;

use super::{
    ControlSocket,
    gated_catalog::{CLAIMS, DEVICES, GatedCatalog},
    handle_control, masque, wire,
};
use crate::{RelayHandle, actor::Custody, config::RelayOptions};

const BUDGET: Duration = Duration::from_secs(20);
const TENANT: Uuid = Uuid::from_u128(0x8930_0000_0000_0000_0000_0000_0000_0001);
const USER: Uuid = Uuid::from_u128(0x8930_0000_0000_0000_0000_0000_0000_0002);
const DEVICE: Uuid = Uuid::from_u128(0x8930_0000_0000_0000_0000_0000_0000_0003);

fn oidc_verifier() -> Arc<OidcVerifier> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("OIDC signing key");
    let approved = ApprovedJwk::from_ed25519_der("leaving", key.public_key_raw())
        .expect("OIDC verification key");
    let config = OidcConfig::new(
        "https://leaving-issuer.example",
        ["leaving".to_owned()],
        vec![approved],
    )
    .expect("OIDC config");
    Arc::new(OidcVerifier::new(config).expect("OIDC verifier"))
}

fn identity() -> tunnel_transport::TlsIdentity {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("synthetic key");
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
    params.subject_alt_names.push(rcgen::SanType::URI(
        format!("urn:agent-tunnel:device:{DEVICE}")
            .try_into()
            .expect("URI"),
    ));
    let certificate = params.self_signed(&key).expect("synthetic certificate");
    tunnel_transport::leaf_identity_from_der(certificate.der()).expect("device identity")
}

fn fixture(spki: &str) -> CatalogFixture {
    let now = Utc::now();
    CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id: TENANT,
            display_name: "leaving".to_owned(),
            active: true,
        }],
        users: vec![UserRecord {
            user_id: USER,
            display_name: "leaving".to_owned(),
        }],
        memberships: vec![MembershipRecord {
            tenant_id: TENANT,
            user_id: USER,
            role: MembershipRole::Member,
            active: true,
        }],
        devices: vec![FixtureDevice {
            tenant_id: TENANT,
            device_id: DEVICE,
            owner_user_id: USER,
            display_name: "leaving".to_owned(),
            active: true,
            last_seen_at: Some(now),
        }],
        credentials: vec![CredentialRecord {
            tenant_id: TENANT,
            device_id: DEVICE,
            credential_id: Uuid::from_u128(0x8930_0000_0000_0000_0000_0000_0000_0004),
            spki_fingerprint: spki.to_owned(),
            serial: Some("leaving".to_owned()),
            not_before: now - ChronoDuration::seconds(1),
            expires_at: now + ChronoDuration::minutes(5),
            revoked_at: None,
            active: true,
        }],
        ..CatalogFixture::default()
    }
}

struct Stage {
    catalog: Arc<GatedCatalog>,
    handle: RelayHandle,
    url: String,
    /// How many sockets the relay is done with.
    ended: watch::Receiver<usize>,
}

impl Stage {
    async fn start() -> Self {
        let identity = identity();
        let memory = Arc::new(MemoryCatalog::new());
        memory
            .seed_fixture(&fixture(&identity.spki_sha256().to_hex()))
            .await
            .expect("seed");
        let catalog = Arc::new(GatedCatalog::new(memory));
        let handle = RelayHandle::spawn(RelayOptions::new(oidc_verifier()), catalog.clone());
        let (ended_tx, ended) = watch::channel(0);
        let relay = handle.clone();
        let router = Router::new().route(
            "/",
            any(move |upgrade: WebSocketUpgrade| async move {
                upgrade.on_upgrade(move |socket| async move {
                    let socket = masque::DeviceSocket::WebSocket(Box::new(socket));
                    let task = handle_control(Box::new(ControlSocket {
                        socket,
                        identity,
                        handle: Arc::new(relay),
                        control_attach_barrier: None,
                        operation_timeout: BUDGET,
                    }));
                    // 20,000 exits hold 20,000 of these.
                    let size = size_of_val(&task);
                    assert!(size <= 800, "the control socket's task has {size} bytes");
                    task.await;
                    ended_tx.send_modify(|ended| *ended += 1);
                })
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("ws://{}/", listener.local_addr().expect("address"));
        tokio::spawn(async move { axum::serve(listener, router).await });
        Self {
            catalog,
            handle,
            url,
            ended,
        }
    }

    async fn hello(
        &self,
        name: &str,
    ) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>
    {
        let (mut socket, _) = connect_async(&self.url).await.expect("connect");
        let mut hello = Hello::new(
            name.to_owned(),
            DEVICE.to_string(),
            u16::from(crate::PROTOCOL_MAJOR),
            0,
        );
        hello.features = vec![
            wire::M1_PROFILE_FEATURE.to_owned(),
            wire::ORDERED_ROTATION_FEATURE.to_owned(),
            "echo".to_owned(),
        ];
        let hello = wire::encode_control_message(&ControlMessage::Hello(hello)).expect("HELLO");
        socket
            .send(Message::Text(hello.into()))
            .await
            .expect("send HELLO");
        socket
    }
}

#[tokio::test]
async fn a_device_that_leaves_while_it_waits_is_not_admitted() {
    leaves_and_returns(0).await;
}

/// What it sent before it left does not hide that it did.
#[tokio::test]
async fn a_device_that_sends_early_and_leaves_is_not_admitted() {
    leaves_and_returns(super::MOST_EARLY).await;
}

/// One message more than is kept ends the attempt, though the device stays.
#[tokio::test]
async fn a_device_that_sends_too_much_before_its_welcome_is_not_admitted() {
    let mut stage = Stage::start().await;
    stage.catalog.hold(DEVICES);
    let mut socket = stage.hello("talks").await;
    stage.catalog.until_held(1).await;
    for _ in 0..=super::MOST_EARLY {
        let text = Message::Text("early".into());
        socket.send(text).await.expect("early text");
    }
    timeout(BUDGET, stage.ended.wait_for(|ended| *ended == 1))
        .await
        .expect("the relay ends the attempt, though Redis is silent")
        .expect("stage");
    stage.catalog.release(DEVICES);
    returns(&stage).await;
}

async fn leaves_and_returns(early: usize) {
    let mut stage = Stage::start().await;
    stage.catalog.hold(DEVICES);
    let mut socket = stage.hello("leaves").await;
    stage.catalog.until_held(1).await;
    for _ in 0..early {
        let text = Message::Text("early".into());
        socket.send(text).await.expect("early text");
    }
    socket.flush().await.expect("sent");
    drop(socket);
    timeout(BUDGET, stage.ended.wait_for(|ended| *ended == 1))
        .await
        .expect("the relay sees that the device left, though Redis is silent")
        .expect("stage");
    stage.catalog.release(DEVICES);
    returns(&stage).await;
}

/// It comes back and finds nothing in its way.
async fn returns(stage: &Stage) {
    let mut back = None;
    for _ in 0..100 {
        let mut socket = stage.hello("returns").await;
        let first = timeout(BUDGET, socket.next()).await.expect("an answer");
        if let Some(Ok(Message::Text(text))) = first {
            back = Some((socket, text));
            break;
        }
        // Its first attempt is still being taken away.
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (_socket, text) = back.expect("admitted");
    assert!(matches!(
        wire::parse_control(text.as_bytes()),
        Ok(ControlMessage::Welcome(_))
    ));
    assert_eq!(
        stage.catalog.claims(),
        1,
        "only the device that stayed claimed"
    );
    let _ = stage.handle.shutdown().await;
}

#[tokio::test]
async fn what_a_device_sends_before_it_is_admitted_is_kept() {
    let stage = Stage::start().await;
    stage.catalog.hold(DEVICES);
    let mut socket = stage.hello("early").await;
    stage.catalog.until_held(1).await;
    socket
        .send(Message::Ping("are you there".into()))
        .await
        .expect("ping");
    let pong = timeout(BUDGET, socket.next()).await.expect("an answer");
    assert!(matches!(pong, Some(Ok(Message::Pong(_)))), "{pong:?}");
    // Not a control message, so the relay ends the socket once it reads it.
    socket
        .send(Message::Text("not a message".into()))
        .await
        .expect("early text");
    tokio::time::sleep(Duration::from_millis(50)).await;
    stage.catalog.release(DEVICES);
    let first = timeout(BUDGET, socket.next()).await.expect("an answer");
    assert!(
        matches!(first, Some(Ok(Message::Text(_)))),
        "the WELCOME comes first: {first:?}"
    );
    let mut ended = stage.ended.clone();
    timeout(BUDGET, ended.wait_for(|ended| *ended == 1))
        .await
        .expect("the early message is read after the WELCOME")
        .expect("stage");
    let _ = stage.handle.shutdown().await;
}

/// M7-C238: other relays can read a claim before this one has the session.
/// The device is not gone then, and nobody may wait for a later claim.
#[tokio::test]
async fn a_device_whose_claim_is_seen_first_is_on_its_way() {
    let stage = Stage::start().await;
    stage.catalog.hold(CLAIMS);
    let mut socket = stage.hello("claimed").await;
    stage.catalog.until_held(1).await;
    let claim = stage.catalog.current_owner(TENANT, DEVICE, Utc::now());
    let claim = claim.await.expect("read").expect("a claim").token;
    let custody = stage.handle.holds_session(claim.clone()).await;
    assert_eq!(custody, Custody::Coming);
    let mut other = claim.clone();
    other.device_id = USER;
    assert_eq!(stage.handle.holds_session(other).await, Custody::Gone);

    stage.catalog.release(CLAIMS);
    let first = timeout(BUDGET, socket.next()).await.expect("an answer");
    assert!(matches!(first, Some(Ok(Message::Text(_)))), "{first:?}");
    let custody = stage.handle.holds_session(claim.clone()).await;
    assert_eq!(custody, Custody::Held);
    drop(socket);
    timeout(BUDGET, async {
        while stage.handle.holds_session(claim.clone()).await != Custody::Gone {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the session ends with its socket");
    let _ = stage.handle.shutdown().await;
}
