//! Task row E1-13, remote-ingress half: the relay that holds a device data
//! socket for a session owned elsewhere keeps that socket alive with a
//! WebSocket Ping every [`DEVICE_CONTROL_PING_INTERVAL`].
//!
//! Two real relays in one process, as in `peer_refusal_route_tests.rs`: the
//! owner is the H3 fixture's relay behind the production peer handler and
//! holds the device's control session; the ingress is a second relay whose
//! real device router resolves that owner through the fixture's `PeerRuntime`
//! and forwards the data socket over authenticated HTTP/3
//! (`handle_remote_device_data`).  The device reaches the ingress on a
//! loopback socket and proves its key in protocol, which is how a test gets a
//! device identity without an mTLS listener.
//!
//! The owner-local half of the row is
//! `tests/e1_embedded_ingress.rs::an_idle_data_socket_is_pinged_and_a_pong_leaves_it_open`.
//!
//! The fixture's peer transport runs the production limits (60 s idle), not
//! the other cleanup tests' three-second ones.  A keepalive Ping and its Pong
//! stop at the ingress and never cross the peer stream; what crosses it while
//! the device is idle is the ingress's empty `Keepalive` peer record and the
//! owner's one-for-one answer, which keep each side's peer idle bound from
//! running out.  The last test holds an idle socket past twice a shortened
//! bound to show it.
//!
//! Every certificate and key is generated at test time.

use super::*;

use crate::{config::RelayLimits, http::device_router_with_key_proof};
use futures_util::{SinkExt as _, StreamExt as _};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpSocket, TcpStream};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, client_async,
    tungstenite::{Message as WsMessage, client::IntoClientRequest, http::HeaderValue},
};
use tunnel_protocol::{
    DEVICE_CONTROL_PING_INTERVAL,
    device_proof::{
        DATA_KEY_PROOF_SUBPROTOCOL, DeviceProof, DeviceProofMessage, DeviceProofRole,
        DeviceProofTranscript, decode_device_proof_message, encode_device_proof_message,
    },
};
use tunnel_transport::sign_key_proof;

const HOSTNAME: &str = "relay.example.test";
const BUDGET: Duration = Duration::from_secs(5);
const MAJOR: u16 = crate::PROTOCOL_MAJOR as u16;

type DeviceSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A device certificate for the fixture's device under a fresh authority,
/// and the key-proof configuration that trusts that authority.
struct ProvingDevice {
    der: rustls::pki_types::CertificateDer<'static>,
    key: KeyPair,
    config: crate::http::DeviceKeyProofConfig,
}

impl ProvingDevice {
    fn new() -> Self {
        let authority_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("authority key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "E1-13 device authority");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let authority = params
            .self_signed(&authority_key)
            .expect("authority certificate");

        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "E1-13 device");
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:device:{}", device_id())
                .try_into()
                .expect("role URI"),
        ));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let certificate = params
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(authority.der(), &authority_key)
                    .expect("synthetic certificate authority"),
            )
            .expect("device certificate");
        let config = crate::http::DeviceKeyProofConfig::new(authority.pem().as_bytes(), [HOSTNAME])
            .expect("key proof configuration");
        Self {
            der: certificate.der().clone(),
            key,
            config,
        }
    }

    fn spki(&self) -> String {
        spki_sha256_from_der(self.der.as_ref())
            .expect("device SPKI")
            .to_hex()
    }
}

async fn next(socket: &mut DeviceSocket) -> WsMessage {
    timeout(BUDGET, socket.next())
        .await
        .expect("the ingress answered in time")
        .expect("socket still open")
        .expect("frame")
}

/// Complete the data-role key proof bound to `ticket`.
async fn prove_data(socket: &mut DeviceSocket, device: &ProvingDevice, ticket: &str) {
    let challenge = match next(socket).await {
        WsMessage::Text(text) => match decode_device_proof_message(text.as_bytes()) {
            Ok(DeviceProofMessage::DeviceProofChallenge(challenge)) => challenge,
            other => panic!("expected a challenge, got {other:?}"),
        },
        other => panic!("expected a challenge, got {other:?}"),
    };
    let connector_id = device_id().to_string();
    let transcript = DeviceProofTranscript {
        nonce: &challenge.nonce_bytes().expect("nonce"),
        connector_id: &connector_id,
        relay_hostname: HOSTNAME,
        role: DeviceProofRole::Data,
        protocol_major: MAJOR,
        attachment_ticket: Some(ticket),
    }
    .to_bytes();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(device.key.serialize_der()));
    let (scheme, signature) = sign_key_proof(key, &transcript).expect("sign");
    let proof = DeviceProof::new(
        "proof-1",
        challenge.message_id.clone(),
        connector_id,
        HOSTNAME,
        DeviceProofRole::Data,
        MAJOR,
        &[device.der.as_ref()],
        scheme,
        &signature,
    );
    let bytes =
        encode_device_proof_message(&DeviceProofMessage::DeviceProof(proof)).expect("encode");
    socket
        .send(WsMessage::Text(
            String::from_utf8(bytes).expect("UTF-8").into(),
        ))
        .await
        .expect("send proof");
    match next(socket).await {
        WsMessage::Text(text) => match decode_device_proof_message(text.as_bytes()) {
            Ok(DeviceProofMessage::DeviceProofAccepted(accepted)) => {
                assert_eq!(accepted.reply_to, "proof-1");
            }
            other => panic!("expected DEVICE_PROOF_ACCEPTED, got {other:?}"),
        },
        other => panic!("expected DEVICE_PROOF_ACCEPTED, got {other:?}"),
    }
}

/// The owner relay with the device's control session, the ingress relay's
/// device router on loopback, and the device's data socket attached through
/// the ingress.
struct SplitIngress {
    fixture: H3PeerFixture,
    ingress: RelayHandle,
    data: DeviceSocket,
    /// The owner's session.
    key: crate::actor::SessionKey,
    /// When the ingress accepted the data socket's proof; the forwarding
    /// handler starts its keepalive schedule just after.
    attached: tokio::time::Instant,
    _control_rx: mpsc::Receiver<ControlOutbound>,
}

impl SplitIngress {
    async fn start(label: &str) -> Self {
        Self::start_with(label, PeerTransportLimits::default()).await
    }

    async fn start_with(label: &str, limits: PeerTransportLimits) -> Self {
        let fixture = H3PeerFixture::new_production(limits).await;
        let device = ProvingDevice::new();
        let now = Utc::now();
        // Only the credential: the device and its tenant are already seeded.
        fixture
            .catalog
            .seed_fixture(&CatalogFixture {
                credentials: vec![CredentialRecord {
                    tenant_id: tenant_id(),
                    device_id: device_id(),
                    credential_id: Uuid::from_u128(0xE113_0000_0000_0000_0000_0000_0000_0001),
                    spki_fingerprint: device.spki(),
                    serial: Some("e1-13-device".to_owned()),
                    not_before: now - ChronoDuration::seconds(1),
                    expires_at: now + ChronoDuration::minutes(5),
                    revoked_at: None,
                    active: true,
                }],
                ..CatalogFixture::default()
            })
            .await
            .expect("seed the proving credential");

        // The control session, and with it the owner claim, on the owner.
        let control = register_control(
            &fixture,
            &device.spki(),
            device_id(),
            &format!("{label}-hello"),
        )
        .await;

        // The ingress relay: its own actor, the shared catalog, and the
        // fixture's runtime as its peer path to the owner.
        let (oidc, _token) = oidc_fixture();
        let mut options = RelayOptions::new(oidc);
        options.node_id = SOURCE_NODE.to_owned();
        options.boot_id = SOURCE_BOOT.to_owned();
        options.deployment_incarnation = DEPLOYMENT_INCARNATION.to_owned();
        let ingress = RelayHandle::spawn(options, fixture.catalog.clone());
        let router = device_router_with_key_proof(
            ingress.clone(),
            Some(fixture.catalog.clone()),
            RelayLimits::default(),
            Some(Arc::clone(&fixture.runtime)),
            None,
            Some(device.config.clone()),
        )
        .expect("the default limits can read a key proof");
        // Small kernel buffers, so that a device that reads nothing blocks
        // the ingress after a few frames.
        const SMALL: u32 = 16 * 1024;
        let listener = TcpSocket::new_v4().expect("socket");
        listener.set_send_buffer_size(SMALL).expect("send buffer");
        listener
            .bind("127.0.0.1:0".parse().expect("address"))
            .expect("bind");
        let listener = listener.listen(16).expect("listen");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            axum::serve(listener, router.into_make_service())
                .await
                .expect("ingress device router");
        });

        let mut request = format!("ws://{address}/v1/tunnel/data")
            .into_client_request()
            .expect("request");
        request.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(DATA_KEY_PROOF_SUBPROTOCOL),
        );
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", control.ticket)).expect("ticket"),
        );
        let stream = TcpSocket::new_v4().expect("socket");
        stream.set_recv_buffer_size(SMALL).expect("receive buffer");
        let stream = stream.connect(address).await.expect("connect");
        let stream = MaybeTlsStream::Plain(stream);
        let (mut data, _response) = timeout(BUDGET, client_async(request, stream))
            .await
            .expect("upgrade answered")
            .expect("data upgrade at the ingress");
        prove_data(&mut data, &device, &control.ticket).await;
        let attached = tokio::time::Instant::now();

        // The carrier is the owner's, reached over the peer mesh: the owner's
        // session has both sockets and the ingress owns no session at all.
        wait_snapshot(&fixture.handle, |snapshot| {
            find_session(snapshot, device_id()).is_some_and(|session| {
                session.session_id == control.session_id
                    && session.epoch == control.epoch
                    && session.sockets == 2
            })
        })
        .await;
        assert!(
            ingress
                .snapshot()
                .await
                .expect("ingress snapshot")
                .sessions
                .is_empty(),
            "the ingress must forward the data socket, not own a session"
        );
        Self {
            fixture,
            ingress,
            data,
            key: crate::actor::SessionKey::new(crate::actor::SessionIdentity {
                tenant_id: tenant_id(),
                device_id: device_id(),
                session_id: control.session_id,
                epoch: control.epoch,
            }),
            attached,
            _control_rx: control.rx,
        }
    }

    async fn shutdown(self) {
        drop(self.data);
        self.ingress.shutdown().await.expect("ingress shutdown");
        self.fixture.shutdown().await;
    }
}

/// A device can land its control and data sockets on different relays.
/// A session count of zero says nothing about the latter's peer stream.
#[tokio::test]
async fn forwarded_device_drain_keeps_the_non_owner_until_the_socket_closes() {
    let mut split = SplitIngress::start("split-drain").await;
    {
        let drain = split.ingress.let_exits_go(BUDGET);
        tokio::pin!(drain);
        assert!(
            timeout(Duration::from_millis(200), &mut drain)
                .await
                .is_err(),
            "a live device data path was abandoned by the non-owner"
        );
        let nonce = b"still-forwarding".to_vec();
        split
            .data
            .send(WsMessage::Ping(nonce.clone().into()))
            .await
            .unwrap();
        assert_eq!(next(&mut split.data).await, WsMessage::Pong(nonce.into()));
        split.data.close(None).await.unwrap();
        let went = timeout(BUDGET, drain).await.unwrap().expect("drained");
        assert_eq!((went.idle, went.cut), (0, 0));
    }
    split.shutdown().await;
}

#[tokio::test]
async fn forwarded_device_drain_cannot_extend_the_owner_deadline() {
    let split = SplitIngress::start("split-timeout").await;
    let result = timeout(
        BUDGET,
        split.ingress.let_exits_go(Duration::from_millis(200)),
    )
    .await;
    assert!(result.expect("bounded drain").is_none());
    split.shutdown().await;
}

/// E1-13: an idle data socket forwarded by a non-owner relay gets a Ping from
/// that relay one interval after it attached, the device's Pong is absorbed,
/// nothing else arrives, the socket stays open, and the next Ping follows one
/// interval later.
#[tokio::test]
async fn an_idle_forwarded_data_socket_is_pinged_and_a_pong_leaves_it_open() {
    const INTERVAL: Duration = DEVICE_CONTROL_PING_INTERVAL;
    let mut split = SplitIngress::start("e1-13-idle").await;

    let mut pings = Vec::new();
    while pings.len() < 2 {
        let frame = timeout(INTERVAL * 2, split.data.next())
            .await
            .expect("a Ping from the ingress within two intervals")
            .expect("the idle forwarded data socket is still open")
            .expect("frame");
        match frame {
            WsMessage::Ping(_) => {
                pings.push(split.attached.elapsed());
                // tungstenite queued the Pong on read; send it now.
                split.data.flush().await.expect("answer the Ping");
            }
            other => panic!("an idle forwarded data socket carries only Pings, got {other:?}"),
        }
    }
    // The first Ping is one interval after the socket was admitted, not
    // sooner, and the second follows the answered first by one interval.
    let slack = Duration::from_secs(3);
    assert!(pings[0] + slack >= INTERVAL, "first Ping at {:?}", pings[0]);
    assert!(pings[0] <= INTERVAL + slack, "first Ping at {:?}", pings[0]);
    let gap = pings[1] - pings[0];
    assert!(
        gap + slack >= INTERVAL && gap <= INTERVAL + slack,
        "second Ping {gap:?} after the first"
    );

    // The answered Pings changed nothing at the owner: the same session
    // still holds both sockets, and the ingress still owns none.
    let owner = split
        .fixture
        .handle
        .snapshot()
        .await
        .expect("owner snapshot");
    assert_eq!(
        find_session(&owner, device_id())
            .expect("the owner still holds the session")
            .sockets,
        2,
        "the forwarded carrier must still be attached after two keepalives"
    );
    split.shutdown().await;
}

/// The device's Ping and Pong stop at the ingress, so an idle forwarded data
/// stream carries no device record over the peer mesh, and both relays read
/// that stream under the peer idle bound.  The ingress's `Keepalive` record
/// and the owner's answer are what keep the carrier: without the first the
/// owner times the carrier out at the bound (measured before the fix with a
/// 14 s bound: Ping at 10.0 s answered, socket reset at 14.0 s, owner
/// diagnostics `IngressReceive` / `TimedOut`), and without the second the
/// ingress does.
///
/// The bound is shortened only to keep the test short and inside the
/// fixture's 30 s membership validity; production's is up to 60 s.  The
/// socket is held idle for more than twice the bound.
#[tokio::test]
async fn an_idle_forwarded_data_socket_outlives_the_peer_idle_timeout() {
    const INTERVAL: Duration = DEVICE_CONTROL_PING_INTERVAL;
    const PEER_IDLE: Duration = Duration::from_secs(12);
    let mut split = SplitIngress::start_with(
        "e1-13-peer-idle",
        PeerTransportLimits::default()
            .with_timeouts(PEER_IDLE, Duration::from_secs(30))
            .expect("peer limits"),
    )
    .await;

    // Idle, every Ping answered, until past twice the peer idle timeout.
    let observe = PEER_IDLE * 2 + Duration::from_secs(1);
    assert!(observe > INTERVAL * 2 && observe < INTERVAL * 3);
    let mut pings = Vec::new();
    loop {
        let remaining = observe.saturating_sub(split.attached.elapsed());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, split.data.next()).await {
            Err(_) => break,
            Ok(Some(Ok(WsMessage::Ping(_)))) => {
                pings.push(split.attached.elapsed());
                split.data.flush().await.expect("answer the Ping");
            }
            Ok(ended) => panic!(
                "the idle forwarded data socket ended {:?} after attach (peer idle timeout \
                 {PEER_IDLE:?}, Pings answered at {pings:?}): {ended:?}",
                split.attached.elapsed()
            ),
        }
    }
    assert_eq!(pings.len(), 2, "one Ping per interval: {pings:?}");
    let owner = split
        .fixture
        .handle
        .snapshot()
        .await
        .expect("owner snapshot");
    assert_eq!(
        find_session(&owner, device_id())
            .expect("the owner still holds the session")
            .sockets,
        2,
        "the forwarded carrier must outlive the peer idle timeout"
    );
    split.shutdown().await;
}

/// Task row MPATH-10: while neither relay can write towards a device that does
/// not read, both still read what it sends. Two relays that stop reading while
/// they write each wait for the other, once both directions are full, until a
/// time limit ends the carrier.
#[tokio::test]
async fn mpath10_both_relays_read_a_carrier_that_they_cannot_write_to() {
    let mut split = SplitIngress::start("mpath10-full").await;
    let owner = split.fixture.handle.clone();
    let attached = |snapshot: &RelaySnapshot| {
        find_session(snapshot, device_id()).is_some_and(|session| session.attached_sockets == 2)
    };
    let snapshot = wait_snapshot(&owner, attached).await;
    let session = find_session(&snapshot, device_id()).expect("the session");
    let key = crate::actor::SessionKey::new(crate::actor::SessionIdentity {
        tenant_id: tenant_id(),
        device_id: device_id(),
        session_id: session.session_id.clone(),
        epoch: session.epoch,
    });
    // Fill the owner's queue, the stream between the relays, and the socket.
    let mut queued = 0;
    while timeout(
        Duration::from_millis(500),
        owner.queue_message_for_test(key.clone(), vec![7; 60 * 1024]),
    )
    .await
    .is_ok()
    {
        queued += 1;
        assert!(queued < 5_000, "the device's socket never fills");
    }

    // The device's next message reaches the owner, which ends the carrier
    // for it, because it is no frame.
    split
        .data
        .send(WsMessage::Binary(vec![0; 64].into()))
        .await
        .expect("the device can write");
    timeout(
        Duration::from_secs(2),
        wait_snapshot(&owner, |snapshot| !attached(snapshot)),
    )
    .await
    .expect("the owner reads the frame while nothing can be written");
    split.shutdown().await;
}

fn keepalive_record() -> Bytes {
    encode_peer_record(PeerRecordKind::Keepalive, &[])
}

/// The owner half on its own, driven by a raw peer stream: every Keepalive
/// on an admitted forwarded data stream is answered with exactly one
/// Keepalive, nothing is sent unprompted, and none of it reaches the actor
/// (an empty record delivered as device data would be a malformed frame and
/// would cost the session its carrier).
#[tokio::test]
async fn the_owner_answers_each_keepalive_once_and_the_actor_never_sees_it() {
    let fixture = H3PeerFixture::new().await;
    let control = register_control(&fixture, DEVICE_SPKI, device_id(), "keepalive-owner").await;
    let _control_rx = control.rx;
    let mut stream = open_raw(&fixture, InternalRoute::DeviceData).await;
    let owner = current_target_owner(&fixture).await;
    admit_device_data(
        &mut stream,
        &owner.token,
        &control.ticket,
        "keepalive-owner-request",
        "keepalive-owner-stream",
    )
    .await;
    let before = wait_snapshot(&fixture.handle, |snapshot| {
        find_session(snapshot, device_id()).is_some_and(|session| session.sockets == 2)
    })
    .await;
    let before = find_session(&before, device_id())
        .expect("attached session")
        .clone();
    let errors_before = fixture.returned_errors.load(Ordering::Acquire);

    // Nothing unprompted: the owner never originates a Keepalive.
    assert!(
        timeout(Duration::from_millis(300), stream.recv_chunk())
            .await
            .is_err(),
        "the owner sent a record on an idle data stream before any Keepalive"
    );

    const SENT: usize = 3;
    for _ in 0..SENT {
        stream
            .send_chunk(keepalive_record())
            .await
            .expect("send Keepalive");
    }
    let mut answered = Vec::new();
    while answered.len() < SENT * 8 {
        let chunk = timeout(Duration::from_secs(2), stream.recv_chunk())
            .await
            .expect("a Keepalive answer in time")
            .expect("answer chunk")
            .expect("the data stream stays open");
        answered.extend_from_slice(chunk.as_bytes());
    }
    assert_eq!(
        answered,
        keepalive_record().repeat(SENT),
        "one empty Keepalive per Keepalive, and nothing else"
    );
    assert!(
        timeout(Duration::from_millis(300), stream.recv_chunk())
            .await
            .is_err(),
        "the owner answered more Keepalives than it received"
    );

    let after = fixture.handle.snapshot().await.expect("owner snapshot");
    let after = find_session(&after, device_id()).expect("the session is still held");
    assert_eq!(
        (
            after.session_id.as_str(),
            after.epoch,
            after.phase.as_str(),
            after.sockets,
            after.active_generation,
            after.queue_bytes,
            after.queue_messages,
        ),
        (
            before.session_id.as_str(),
            before.epoch,
            before.phase.as_str(),
            before.sockets,
            before.active_generation,
            before.queue_bytes,
            before.queue_messages,
        ),
        "a Keepalive must not reach the session"
    );
    assert_eq!(
        fixture.returned_errors.load(Ordering::Acquire),
        errors_before,
        "a Keepalive is not a handler error on the forwarded data stream"
    );
    fixture.shutdown().await;
}

/// A Keepalive is a record of the forwarded data stream only.  On a
/// forwarded control stream it is an unexpected kind and is handled as that
/// stream handles any other: the stream ends, the registration is closed,
/// and no Keepalive comes back.
#[tokio::test]
async fn a_keepalive_on_a_forwarded_control_stream_ends_it_unanswered() {
    let fixture = H3PeerFixture::new_component_control().await;
    let mut stream = open_raw(&fixture, InternalRoute::DeviceControl).await;
    admit_component_control(
        &mut stream,
        "keepalive-control-request",
        "keepalive-control-stream",
        "keepalive-control-hello",
    )
    .await;
    wait_snapshot(&fixture.handle, |snapshot| {
        find_session(snapshot, device_id()).is_some()
    })
    .await;

    stream
        .send_chunk(keepalive_record())
        .await
        .expect("send Keepalive on the control stream");
    let mut rest = Vec::new();
    while let Ok(Some(chunk)) = timeout(Duration::from_secs(2), stream.recv_chunk())
        .await
        .expect("the control stream ends within the budget")
    {
        rest.extend_from_slice(chunk.as_bytes());
    }
    // Whatever the owner flushed before ending the stream, none of it is a
    // Keepalive: walk the records and check every kind.
    let mut offset = 0;
    while offset + 8 <= rest.len() {
        let length = u32::from_be_bytes(rest[offset..offset + 4].try_into().expect("length"));
        assert_ne!(
            rest[offset + 4],
            PeerRecordKind::Keepalive.code(),
            "a control stream answered a Keepalive"
        );
        offset += 8 + length as usize;
    }
    wait_snapshot(&fixture.handle, |snapshot| {
        find_session(snapshot, device_id()).is_none()
    })
    .await;
    fixture.shutdown().await;
}

/// Nor does a Keepalive stand in for the attachment ticket: as the first
/// record of a forwarded data stream it is refused as an unexpected record
/// before the attach is attempted, and the session is left as it was (a
/// carrier that attached and was then lost would leave it `recovering`).
#[tokio::test]
async fn a_keepalive_in_place_of_the_data_ticket_is_an_unexpected_record() {
    let fixture = H3PeerFixture::new().await;
    let control = register_control(&fixture, DEVICE_SPKI, device_id(), "keepalive-ticket").await;
    let _control_rx = control.rx;
    let mut stream = open_raw(&fixture, InternalRoute::DeviceData).await;
    let owner = current_target_owner(&fixture).await;
    let envelope = device_envelope(
        InternalRoute::DeviceData,
        "keepalive-ticket-request",
        "keepalive-ticket-stream",
        &owner.token,
    );
    let before = fixture.handle.snapshot().await.expect("owner snapshot");
    let before = find_session(&before, device_id())
        .expect("the control session")
        .clone();
    let errors_before = fixture.returned_errors.load(Ordering::Acquire);
    stream
        .send_chunk(encode_peer_record(
            PeerRecordKind::CompleteControlText,
            &envelope.encode().expect("encode data envelope"),
        ))
        .await
        .expect("send data envelope");
    stream
        .send_chunk(keepalive_record())
        .await
        .expect("send Keepalive as the first record");
    wait_handler_error(&fixture, errors_before).await;
    let after = fixture.handle.snapshot().await.expect("owner snapshot");
    let after = find_session(&after, device_id()).expect("the control session is untouched");
    assert_eq!(
        (after.phase.as_str(), after.sockets),
        (before.phase.as_str(), before.sockets),
        "a refused first record must leave the session as it was"
    );
    fixture.shutdown().await;
}

/// A forwarded data stream whose ingress reads nothing: when the exit is
/// revoked, the owner sends no frame that was still queued for it.
#[tokio::test]
async fn a_revoked_exit_behind_another_relay_gets_no_queued_frame() {
    const FRAMES: usize = 60;
    const FRAME: usize = 60 * 1024;
    let fixture = H3PeerFixture::new().await;
    let mut control = register_control(&fixture, DEVICE_SPKI, device_id(), "ended-forwarded").await;
    let mut stream = open_raw(&fixture, InternalRoute::DeviceData).await;
    let owner = current_target_owner(&fixture).await;
    admit_device_data(
        &mut stream,
        &owner.token,
        &control.ticket,
        "ended-forwarded-request",
        "ended-forwarded-stream",
    )
    .await;
    wait_snapshot(&fixture.handle, |snapshot| {
        find_session(snapshot, device_id()).is_some_and(|session| session.sockets == 2)
    })
    .await;
    let key = crate::actor::SessionKey::new(crate::actor::SessionIdentity {
        tenant_id: tenant_id(),
        device_id: device_id(),
        session_id: control.session_id.clone(),
        epoch: control.epoch,
    });
    let mut waiting = fixture
        .handle
        .queue_data_for_test(key.clone(), vec![vec![7; FRAME]; FRAMES])
        .await;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = fixture
            .handle
            .queue_data_for_test(key.clone(), Vec::new())
            .await;
        if now == waiting {
            break;
        }
        waiting = now;
    }
    assert!(waiting > FRAMES / 4, "the test needs a queue: {waiting}");
    // Another call of the same link, not answered yet.
    let mut bystander = open_raw(&fixture, InternalRoute::DeviceData).await;
    fixture
        .catalog
        .revoke_device(tenant_id(), device_id(), Utc::now())
        .await
        .expect("revoke the device");
    timeout(BUDGET, async { while control.rx.recv().await.is_some() {} })
        .await
        .expect("the owner ends the session of a revoked exit");

    // The ingress still reads nothing, so the owner's write is blocked. It
    // is broken off, and its stream reset, not finished.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut received = 0;
    let last = loop {
        match timeout(Duration::from_secs(2), stream.recv_chunk()).await {
            Ok(Ok(Some(chunk))) => received += chunk.as_bytes().len(),
            last => break last,
        }
    };
    assert!(matches!(last, Ok(Err(_))), "the stream is reset: {last:?}");
    assert!(
        received / FRAME <= FRAMES - waiting,
        "{waiting} of {FRAMES} frames were queued at the revocation, and {} arrived",
        received / FRAME
    );

    // The link and its other call are untouched: that call gets its answer.
    let envelope = device_envelope(
        InternalRoute::DeviceData,
        "ended-bystander-request",
        "ended-bystander-stream",
        &owner.token,
    );
    for record in [
        envelope.encode().expect("encode the envelope"),
        b"Bearer spent-ticket".to_vec(),
    ] {
        bystander
            .send_chunk(encode_peer_record(
                PeerRecordKind::CompleteControlText,
                &record,
            ))
            .await
            .expect("the link still carries the other call");
    }
    let answer = timeout(Duration::from_secs(3), bystander.recv_response())
        .await
        .expect("an answer in time")
        .expect("the link still answers the other call");
    assert!(!answer.status().is_success());
    fixture.shutdown().await;
}

/// A device that reads nothing, on a real ingress, while the owner still has
/// frames queued for it. Returns how many the owner had not handed over.
async fn block_the_device(split: &SplitIngress, frames: usize) -> usize {
    let key = split.key.clone();
    wait_snapshot(&split.fixture.handle, |snapshot| {
        find_session(snapshot, device_id()).is_some_and(|session| session.attached_sockets == 2)
    })
    .await;
    let mut waiting = split
        .fixture
        .handle
        .queue_data_for_test(key.clone(), vec![vec![7; 60 * 1024]; frames])
        .await;
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let now = split
            .fixture
            .handle
            .queue_data_for_test(key.clone(), Vec::new())
            .await;
        if now == waiting {
            return waiting;
        }
        waiting = now;
    }
}

async fn revoke_and_wait(split: &mut SplitIngress) {
    split
        .fixture
        .catalog
        .revoke_device(tenant_id(), device_id(), Utc::now())
        .await
        .expect("revoke the device");
    timeout(BUDGET, async {
        while split._control_rx.recv().await.is_some() {}
    })
    .await
    .expect("the owner ends the session of a revoked exit");
}

/// Read to the end of the socket. The end itself must arrive.
async fn read_to_the_end(data: &mut DeviceSocket) -> (usize, Option<WsMessage>) {
    let mut frames = 0;
    let mut last = None;
    loop {
        match timeout(BUDGET, data.next()).await.expect("the end arrives") {
            Some(Ok(WsMessage::Binary(_))) => frames += 1,
            Some(Ok(message)) => last = Some(message),
            Some(Err(_)) | None => return (frames, last),
        }
    }
}

/// The whole way: owner, the link between relays, a real ingress and a
/// blocked WebSocket. What the owner had queued at the revocation stays with
/// it, its room in the queue is given back, and the device is told.
#[tokio::test]
async fn a_revoked_exit_that_is_blocked_at_the_ingress_gets_a_close_and_no_queued_frame() {
    const FRAMES: usize = 60;
    let mut split = SplitIngress::start("ended-ingress").await;
    let budget = split
        .fixture
        .handle
        .queue_budget_for_test(split.key.clone())
        .await;
    let waiting = block_the_device(&split, FRAMES).await;
    assert!(waiting > FRAMES / 10, "the test needs a queue: {waiting}");
    assert!(budget.current() > 0);
    revoke_and_wait(&mut split).await;
    timeout(BUDGET, async {
        while budget.current() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no frame keeps its room in the queue");

    let (received, last) = read_to_the_end(&mut split.data).await;
    assert!(
        received <= FRAMES - waiting,
        "{waiting} of {FRAMES} frames were queued at the revocation, and {received} arrived"
    );
    assert!(matches!(last, Some(WsMessage::Close(_))), "{last:?}");
    split.shutdown().await;
}

/// The same device never reads again. The ingress gives its write up after
/// the idle time of the link, as the owner does, and drops the socket in the
/// middle of the frame: there is no Close behind it.
#[tokio::test]
async fn an_ingress_does_not_wait_for_ever_for_a_device_that_takes_nothing() {
    const PEER_IDLE: Duration = Duration::from_secs(3);
    let limits = PeerTransportLimits::default()
        .with_timeouts(PEER_IDLE, Duration::from_secs(30))
        .expect("peer limits");
    let mut split = SplitIngress::start_with("ended-ingress-stuck", limits).await;
    let waiting = block_the_device(&split, 60).await;
    assert!(waiting > 11, "the test needs a queue: {waiting}");
    revoke_and_wait(&mut split).await;
    tokio::time::sleep(PEER_IDLE + Duration::from_secs(1)).await;
    let (_, last) = read_to_the_end(&mut split.data).await;
    assert!(last.is_none(), "{last:?}");
    split.shutdown().await;
}

/// Stop the owner with frames queued for a blocked exit behind an ingress.
async fn stop_the_owner(split: &mut SplitIngress) -> JoinHandle<Result<(), crate::RelayError>> {
    let handle = split.fixture.handle.clone();
    let stopping = tokio::spawn(async move { handle.shutdown().await });
    timeout(BUDGET, async {
        while split._control_rx.recv().await.is_some() {}
    })
    .await
    .expect("the owner ends its sessions");
    stopping
}

/// The owner is stopping and takes nothing in any more. An ACK that comes
/// then must not cost the exit what is still queued for it.
#[tokio::test]
async fn a_late_ack_does_not_cut_a_planned_stop_short() {
    const FRAMES: usize = 60;
    let mut split = SplitIngress::start("stopping-ingress").await;
    let waiting = block_the_device(&split, FRAMES).await;
    assert!(waiting > FRAMES / 10, "the test needs a queue: {waiting}");
    let written = split
        .fixture
        .handle
        .queue_barrier_for_test(split.key.clone())
        .await;
    let stopping = stop_the_owner(&mut split).await;
    for _ in 0..3 {
        split
            .data
            .send(WsMessage::Binary(vec![1; 64].into()))
            .await
            .expect("the exit still writes");
    }
    // Long enough for the owner to have read them.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (received, last) = read_to_the_end(&mut split.data).await;
    assert_eq!(received, FRAMES, "{waiting} were queued at the stop");
    assert!(matches!(last, Some(WsMessage::Close(_))), "{last:?}");
    written.await.expect("the barrier behind the frames is met");
    stopping
        .await
        .expect("the stop is joined")
        .expect("the owner stops in good order");
    // The owner has stopped already.
    split.ingress.shutdown().await.expect("ingress shutdown");
}

/// What the other relay says during a planned stop counts for nothing: an end
/// or a wrong record from it must not cost the exit what is still queued.
#[tokio::test]
async fn a_planned_stop_sends_everything_whatever_the_ingress_says_meanwhile() {
    const FRAMES: usize = 60;
    const FRAME: usize = 60 * 1024;
    for (kind, name) in [
        (PeerRecordKind::Close, "stopping-close"),
        (PeerRecordKind::CompleteControlText, "stopping-text"),
    ] {
        let fixture = H3PeerFixture::new().await;
        let mut control = register_control(&fixture, DEVICE_SPKI, device_id(), name).await;
        let mut stream = open_raw(&fixture, InternalRoute::DeviceData).await;
        let owner = current_target_owner(&fixture).await;
        admit_device_data(&mut stream, &owner.token, &control.ticket, name, name).await;
        wait_snapshot(&fixture.handle, |snapshot| {
            find_session(snapshot, device_id()).is_some_and(|session| session.sockets == 2)
        })
        .await;
        let key = crate::actor::SessionKey::new(crate::actor::SessionIdentity {
            tenant_id: tenant_id(),
            device_id: device_id(),
            session_id: control.session_id.clone(),
            epoch: control.epoch,
        });
        let handle = &fixture.handle;
        handle
            .queue_data_for_test(key.clone(), vec![vec![7; FRAME]; FRAMES])
            .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let waiting = handle.queue_data_for_test(key.clone(), Vec::new()).await;
        assert!(waiting > FRAMES / 4, "the test needs a queue: {waiting}");
        let written = handle.queue_barrier_for_test(key).await;
        let stopping = {
            let handle = handle.clone();
            tokio::spawn(async move { handle.shutdown().await })
        };
        timeout(BUDGET, async { while control.rx.recv().await.is_some() {} })
            .await
            .expect("the owner ends its sessions");
        stream
            .send_chunk(encode_peer_record(kind, b""))
            .await
            .expect("the ingress still writes");
        // Long enough for the owner to have read it.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut received = 0;
        while let Ok(Ok(Some(chunk))) = timeout(BUDGET, stream.recv_chunk()).await {
            received += chunk.as_bytes().len();
        }
        assert_eq!(received / FRAME, FRAMES, "{kind:?}: {waiting} were queued");
        written.await.expect("the barrier behind the frames is met");
        stopping
            .await
            .expect("the stop is joined")
            .expect("the owner stops in good order");
    }
}

/// A frame of the exit waits for room in the relay's mailbox when a planned
/// stop shuts it, and is refused. The exit still gets all that is queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_refused_by_a_planned_stop_does_not_cost_the_exit_its_queue() {
    const FRAMES: usize = 60;
    const FRAME: usize = 60 * 1024;
    const NAME: &str = "stopping-refused";
    let fixture = H3PeerFixture::new().await;
    let control = register_control(&fixture, DEVICE_SPKI, device_id(), NAME).await;
    let mut stream = open_raw(&fixture, InternalRoute::DeviceData).await;
    let owner = current_target_owner(&fixture).await;
    admit_device_data(&mut stream, &owner.token, &control.ticket, NAME, NAME).await;
    wait_snapshot(&fixture.handle, |snapshot| {
        find_session(snapshot, device_id()).is_some_and(|session| session.sockets == 2)
    })
    .await;
    let key = crate::actor::SessionKey::new(crate::actor::SessionIdentity {
        tenant_id: tenant_id(),
        device_id: device_id(),
        session_id: control.session_id.clone(),
        epoch: control.epoch,
    });
    let handle = &fixture.handle;
    handle
        .queue_data_for_test(key.clone(), vec![vec![7; FRAME]; FRAMES])
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let waiting = handle.queue_data_for_test(key, Vec::new()).await;
    assert!(waiting > FRAMES / 4, "the test needs a queue: {waiting}");
    let release = handle.stop_behind_a_full_mailbox_for_test().await;
    stream
        .send_chunk(encode_peer_record(
            PeerRecordKind::CompleteDeviceData,
            &[1; 64],
        ))
        .await
        .expect("the ingress still writes");
    // Long enough for the owner to have read it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(release);
    let mut received = 0;
    while let Ok(Ok(Some(chunk))) = timeout(BUDGET, stream.recv_chunk()).await {
        received += chunk.as_bytes().len();
    }
    assert_eq!(received / FRAME, FRAMES, "{waiting} were queued");
}

/// And an exit that never reads is broken off when the stop's time is over.
#[tokio::test]
async fn a_planned_stop_breaks_off_an_exit_behind_an_ingress_that_reads_nothing() {
    let mut split = SplitIngress::start("stopping-stuck").await;
    let waiting = block_the_device(&split, 60).await;
    assert!(waiting > 6, "the test needs a queue: {waiting}");
    let budget = split
        .fixture
        .handle
        .queue_budget_for_test(split.key.clone())
        .await;
    let written = split
        .fixture
        .handle
        .queue_barrier_for_test(split.key.clone())
        .await;
    let stopping = stop_the_owner(&mut split).await;
    let met = timeout(Duration::from_secs(8), written)
        .await
        .expect("the owner's side ends in time");
    assert!(met.is_err(), "nobody is told that the frames were written");
    assert_eq!(budget.current(), 0, "no frame keeps its room");
    stopping
        .await
        .expect("the stop is joined")
        .expect("the owner stops in good order");
    let (received, _) = read_to_the_end(&mut split.data).await;
    assert!(received <= 60 - waiting, "{received}");
    // The owner has stopped already.
    split.ingress.shutdown().await.expect("ingress shutdown");
}
