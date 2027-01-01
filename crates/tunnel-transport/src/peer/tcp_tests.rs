use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::{SinkExt as _, StreamExt as _};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::super::PeerServerStream;
use super::*;
use crate::peer_probe::ApprovedPeerPins;

const REQUESTS: usize = 2_000;
const AT_ONCE: usize = 64;

#[test]
fn diagnostics_keep_closed_peers_until_a_later_registration_and_reuse_their_slots() {
    use super::super::{PeerLink, PeerServerDiagnostics};
    use tokio::sync::Semaphore;
    use tokio_util::sync::WaitForCancellationFuture;

    let (stats, mut free) = PeerServerDiagnostics::new(3);
    let mut register = |link: &TcpLink, closed: Pin<&mut WaitForCancellationFuture<'_>>| {
        let slot = DiagnosticsSlot {
            diagnostics: stats.clone(),
            index: free.try_recv().expect("free cell"),
        };
        slot.register(
            "peer",
            None,
            &PeerLink::Tcp(link.clone()),
            closed,
            Arc::new(Semaphore::new(1)),
            1,
        )
        .expect("recorded");
        slot
    };
    let visible = || {
        stats
            .snapshot()
            .connections
            .into_iter()
            .map(|row| row.connection_id)
            .collect::<Vec<_>>()
    };
    let a = TcpLink::new(Heard::new());
    let b = TcpLink::new(Heard::new());
    let c = TcpLink::new(Heard::new());
    let d = TcpLink::new(Heard::new());
    let closed_a = std::pin::pin!(a.close.cancelled());
    let closed_b = std::pin::pin!(b.close.cancelled());
    let closed_c = std::pin::pin!(c.close.cancelled());
    let closed_d = std::pin::pin!(d.close.cancelled());
    let first = register(&a, closed_a);
    let second = register(&b, closed_b);
    a.close();
    // B registered while A was open. Keep A's final drain counters.
    assert_eq!(visible(), [1, 2]);
    let third = register(&c, closed_c);
    assert_eq!(visible(), [2, 3]);
    drop(third);
    // Removing the replacement cannot make the old row reappear.
    assert_eq!(visible(), [2]);
    d.close();
    let fourth = register(&d, closed_d);
    // Even an already closed transport stays visible until replaced.
    assert_eq!(visible(), [2, 4]);
    drop(first);
    let e = TcpLink::new(Heard::new());
    let closed_e = std::pin::pin!(e.close.cancelled());
    let fifth = register(&e, closed_e);
    assert_eq!(visible(), [5, 2]);
    drop((second, fourth, fifth));
    assert!(visible().is_empty());
}

fn test_admission(limits: &PeerTransportLimits, server_name: &str) -> AdmissionReservation {
    limits
        .default_admission_directory()
        .unwrap()
        .budget_for(server_name.to_owned())
        .unwrap()
        .try_reserve(AdmissionResource::Connections, 1)
        .unwrap()
}

fn inbound_admission(
    limits: &PeerTransportLimits,
) -> (Arc<PeerAdmissionDirectory>, GlobalAdmissionReservation) {
    let directory = Arc::new(limits.default_inbound_admission_directory().unwrap());
    let connection = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    (directory, connection)
}

/// A peer that always has another request, sent before it is asked for.
struct Eager {
    unread: Vec<u8>,
    asked: usize,
    answered: Arc<AtomicUsize>,
}

impl AsyncRead for Eager {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let count = self.unread.len().min(buffer.remaining());
        if count > 0 {
            let rest = self.unread.split_off(count);
            buffer.put_slice(&self.unread);
            self.unread = rest;
            return Poll::Ready(Ok(()));
        }
        // HTTP/2 reads until nothing is left, so it has to end, and the
        // next requests are there when it comes back.
        while self.asked < REQUESTS && self.asked < self.answered.load(Ordering::SeqCst) + AT_ONCE {
            self.asked += 1;
            let stream = u32::try_from(self.asked * 2 - 1).expect("a stream id");
            // GET https://r/ in HPACK, whole.
            let head = [0x82, 0x87, 0x84, 0x01, 0x01, b'r'];
            self.unread.extend([0, 0, 6, 1, 5]);
            self.unread.extend(stream.to_be_bytes());
            self.unread.extend(head);
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for Eager {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Counts what the server says of the requests it lets go of.
struct LetGo(Arc<AtomicUsize>);

impl tracing::Subscriber for LetGo {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn event(&self, event: &tracing::Event<'_>) {
        struct Closed(bool);
        impl tracing::field::Visit for Closed {
            fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn fmt::Debug) {
                self.0 |= format!("{value:?}") == "TCP peer stream closed";
            }
        }
        let mut closed = Closed(false);
        event.record(&mut closed);
        self.0.fetch_add(usize::from(closed.0), Ordering::SeqCst);
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn peer() -> (TlsIdentity, SharedPeerPins) {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names.push(rcgen::SanType::URI(
        "urn:agent-tunnel:peer:relay-one".try_into().expect("role"),
    ));
    let certificate = params.self_signed(&key).expect("certificate");
    let identity = parse_leaf_identity(std::slice::from_ref(certificate.der())).expect("identity");
    let pin = identity.spki_sha256();
    let pins = SharedPeerPins::new(ApprovedPeerPins::new([pin]).expect("pins")).expect("pins");
    (identity, pins)
}

fn test_peer_identity() -> PeerIdentity {
    let certificate = rustls::pki_types::CertificateDer::from(vec![1]);
    PeerIdentity::from_verified_certificates(&[certificate]).expect("peer certificate")
}

fn wss_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    let certificate = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("parameters")
        .self_signed(&key)
        .expect("certificate");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.der().clone()).expect("root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions = &[&rustls::version::TLS13];
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .expect("server config");
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

#[tokio::test]
async fn wss_peer_tunnel_verifies_tls_and_checks_the_upgrade_contract() {
    use tokio_tungstenite::tungstenite::{
        Message,
        handshake::server::{ErrorResponse, Request as Upgrade, Response as Answer},
    };

    let (server_config, client_config) = wss_configs();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("tcp");
        let secured = TlsAcceptor::from(server_config)
            .accept(tcp)
            .await
            .expect("outer TLS");
        #[allow(clippy::result_large_err)]
        let check = |request: &Upgrade, mut answer: Answer| -> Result<Answer, ErrorResponse> {
            assert_eq!(request.uri().path(), TUNNEL_PATH);
            assert_eq!(
                request
                    .headers()
                    .get(http::header::SEC_WEBSOCKET_PROTOCOL)
                    .and_then(|value| value.to_str().ok()),
                Some(TUNNEL_PROTOCOL)
            );
            assert_eq!(
                request
                    .headers()
                    .get("x-agentuplink-peer-target")
                    .and_then(|value| value.to_str().ok()),
                Some("relay-target")
            );
            assert_eq!(
                request
                    .headers()
                    .get(http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok()),
                Some("Bearer synthetic-secret")
            );
            answer.headers_mut().insert(
                http::header::SEC_WEBSOCKET_PROTOCOL,
                http::HeaderValue::from_static(TUNNEL_PROTOCOL),
            );
            Ok(answer)
        };
        let mut socket = tokio_tungstenite::accept_hdr_async_with_config(
            secured,
            check,
            Some(websocket_config()),
        )
        .await
        .expect("WebSocket upgrade");
        if let Some(Ok(Message::Binary(bytes))) = socket.next().await {
            let _ = socket.send(Message::Binary(bytes)).await;
        }
    });

    let authorization = http::HeaderValue::from_static("Bearer synthetic-secret");
    let mut tunnel = connect_wss_peer_tunnel(
        "127.0.0.1",
        address.port(),
        "relay-target",
        Some(authorization),
        client_config,
        Instant::now() + Duration::from_secs(3),
    )
    .await
    .expect("verified WSS tunnel");
    tunnel
        .write_all(b"loopback tunnel bytes")
        .await
        .expect("write");
    tunnel.flush().await.expect("flush");
    let mut echoed = [0; 21];
    tokio::time::timeout(Duration::from_secs(3), tunnel.read_exact(&mut echoed))
        .await
        .expect("bounded read")
        .expect("echo");
    assert_eq!(&echoed, b"loopback tunnel bytes");
    server.await.expect("server task");
}

/// A remote GOAWAY is observable without EOF while stream 1 remains open.
/// Exercise the first-probe path and the driver's pending-poll path.
#[tokio::test]
async fn queued_h2_appears_before_or_after_a_pending_goaway() {
    tokio::time::timeout(Duration::from_secs(3), check_queued_h2_goaway())
        .await
        .expect("pending H2 GOAWAY did not complete");
}

// Pin both local places to model ordinary opens between link checkout
// and shared admission. If a classified waiter keeps the last shared
// stream, neither side can make progress before its deadline.
#[tokio::test]
async fn classified_local_wait_returns_shared_stream_to_ordinary_opens() {
    use super::super::PeerPolicyId;
    use mesh_transport::isolation::{IsolationLimits, WorkClass};
    use mesh_transport::pool::Dial;
    use tokio::sync::Semaphore;

    let (identity, pins) = peer();
    let limits = PeerTransportLimits {
        max_connections: 1,
        max_streams_per_connection: 2,
        ..PeerTransportLimits::default()
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let (near, _far) = tokio::io::duplex(8192);
    let sender = shared_h2::client_handshake(
        near,
        test_peer_identity(),
        shared_http2_limits(&limits),
        deadline,
    )
    .await
    .unwrap()
    .client;
    let dial = Dial {
        key: PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test")
            .into_key(PeerPolicyId::unique()),
        epoch: 0,
        begin_with: 0,
        peer_closes: false,
        deadline,
        permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    };
    let link = test_pool_link(dial, 1, identity, pins, sender, &limits);
    link.configure_isolation(IsolationLimits::new(1, 1))
        .unwrap();
    let budget = link.connection_admission.budget();
    let assert_usage = |active, queued| {
        let usage = budget.usage();
        for scope in [usage.peer, usage.global] {
            assert_eq!(scope.active_streams.used, active);
            assert_eq!(scope.queued_work.used, queued);
        }
    };
    let local = link
        .usage
        .streams()
        .clone()
        .try_acquire_many_owned(2)
        .unwrap();
    let ordinary = budget
        .try_reserve(AdmissionResource::ActiveStreams, 1)
        .unwrap();
    let start_bulk = || {
        Box::pin(link.open_with_class_if_current(
            http::Request::new(()),
            WorkClass::Bulk,
            deadline,
            None,
        ))
    };
    let mut wait = start_bulk();
    assert!(futures_util::poll!(&mut wait).is_pending());
    assert_usage(1, 1);
    let last = budget
        .try_reserve(AdmissionResource::ActiveStreams, 1)
        .unwrap();
    assert_usage(2, 1);
    drop(wait);
    assert_usage(2, 0);
    drop((last, ordinary));

    // A second waiter must release its local permit on cancellation
    // even when both shared places were taken before it woke.
    let mut wait = start_bulk();
    assert!(futures_util::poll!(&mut wait).is_pending());
    assert_usage(0, 1);
    let full = budget
        .try_reserve(AdmissionResource::ActiveStreams, 2)
        .unwrap();
    drop(local);
    assert!(futures_util::poll!(&mut wait).is_pending());
    assert_eq!(link.usage.streams().available_permits(), 1);
    assert_usage(2, 1);
    drop(wait);
    assert_eq!(link.usage.streams().available_permits(), 2);
    drop(full);
    assert_usage(0, 0);
}

#[tokio::test]
async fn preferred_pool_retirement_wakes_queued_open_as_pre_dispatch_goaway() {
    use super::super::{PeerAdmission, PeerPolicyId, choice};
    use mesh_transport::pool::{Dial, Pool, Request};
    use tokio::sync::Semaphore;

    let (identity, pins) = peer();
    let limits = PeerTransportLimits {
        max_streams_per_connection: 1,
        ..PeerTransportLimits::default()
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let pool = Pool::start(
        limits.pool(),
        Arc::new(Semaphore::new(limits.max_connections)),
        CancellationToken::new(),
        choice::Choices::for_carriers(vec![PeerCarrier::Http2], &limits),
    )
    .unwrap();
    let key = PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test")
        .into_key(PeerPolicyId::unique());
    let (near, _far) = tokio::io::duplex(8192);
    let sender = shared_h2::client_handshake(
        near,
        test_peer_identity(),
        shared_http2_limits(&limits),
        deadline,
    )
    .await
    .unwrap()
    .client;
    let request = Request {
        key: key.clone(),
        any_link: false,
        admission: PeerAdmission {
            pin_provider: pins.clone(),
            local_identity: None,
        },
        deadline,
    };
    let checkout = pool
        .checkout(request, |dial| {
            let mut link = test_pool_link(
                dial,
                1,
                identity.clone(),
                pins.clone(),
                sender.clone(),
                &limits,
            );
            Arc::get_mut(&mut link).unwrap().carrier = 1;
            async move { Ok::<_, PeerTransportError>(link) }
        })
        .await
        .unwrap();
    let connection = checkout.handle.link();
    let dial = Dial {
        key: key.clone(),
        epoch: 0,
        begin_with: 0,
        peer_closes: false,
        deadline,
        permit: pool.spare_permit().unwrap(),
    };
    let successor = test_pool_link(dial, 2, identity, pins, sender, &limits);
    let held = connection
        .usage
        .streams()
        .clone()
        .try_acquire_owned()
        .unwrap();
    assert!(connection.usage.try_admit_open());
    let waiting = connection.acquire_stream_permit_until(deadline);
    tokio::pin!(waiting);
    assert!(futures_util::poll!(&mut waiting).is_pending());

    assert!(pool.prefer(key, successor.clone()).await);
    assert!(matches!(waiting.await, Ok(None)));
    assert!(!connection.cancel.is_cancelled());
    assert_eq!(connection.usage.streams().available_permits(), 0);
    assert!(matches!(
        connection.acquire_stream_permit_until(deadline).await,
        Ok(None)
    ));

    // The last admitted stream leaves while an open on a checked-out
    // handle is between the initial live check and permit checkout.
    drop(held);
    tokio::time::timeout_at(deadline, connection.cancel.cancelled())
        .await
        .unwrap();
    assert_eq!(connection.usage.streams().available_permits(), 1);
    assert!(
        matches!(
            connection.acquire_stream_permit_until(deadline).await,
            Ok(None)
        ),
        "a completed pool drain cancelled an unadmitted open"
    );
    assert_eq!(connection.usage.streams().available_permits(), 1);

    // Ordinary shutdown is still cancellation.
    pool.shutdown().await.unwrap();
    assert!(matches!(
        successor.acquire_stream_permit_until(deadline).await,
        Err(PeerTransportError::Cancelled)
    ));
}

async fn check_queued_h2_goaway() {
    use super::super::{ClientConnection, PeerLink, RequestSender, observe_h2_goaway};
    use std::task::{Wake, Waker};
    use tokio::sync::Semaphore;

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Wakes {
        fn pair() -> (Arc<Self>, Waker) {
            let target = Arc::new(Self::default());
            let waker = Waker::from(target.clone());
            (target, waker)
        }

        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    for (before, retire) in [(true, false), (false, false), (true, true), (false, true)] {
        let (identity, pin_provider) = peer();
        let (near, mut far) = tokio::io::duplex(8192);
        let limits = PeerTransportLimits {
            max_streams_per_connection: 1,
            ..PeerTransportLimits::default()
        };
        let connection_admission = test_admission(&limits, "peer.test");
        let handshake = shared_h2::client_handshake(
            near,
            test_peer_identity(),
            shared_http2_limits(&limits),
            Instant::now() + Duration::from_secs(60),
        )
        .await
        .unwrap();
        let sender = handshake.client;
        let connection_permits = Arc::new(Semaphore::new(1));
        let c = ClientConnection {
            incarnation: 1,
            destination: PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test"),
            identity,
            pin_provider,
            connection: PeerLink::Tcp(TcpLink::new(Heard::new())),
            sender: RequestSender::Http2 {
                sender: sender.clone(),
            },
            tasks: Default::default(),
            usage: mesh_transport::pool::LinkUsage::new(1),
            connection_bytes: Arc::default(),
            limits,
            cancel: CancellationToken::new(),
            phase: Arc::default(),
            last_look: LastLook::default(),
            local_generation: 0,
            carrier: 0,
            runs_over: PeerCarrier::Http2,
            _connection_permit: connection_permits.clone().try_acquire_owned().unwrap(),
            connection_admission,
            isolation: std::sync::OnceLock::new(),
        };
        let probe = sender.clone();
        let phase = c.phase.clone();
        let mut driver = Box::pin(handshake.driver);
        let mut driver = Box::pin(std::future::poll_fn(move |cx| {
            let result = driver.as_mut().poll(cx);
            if result.is_pending() && phase.waiting_h2.load(Ordering::Relaxed) != 0 {
                observe_h2_goaway(&probe, &phase);
            }
            result
        }));
        let (driver_wakes, driver_waker) = Wakes::pair();
        let (first_wakes, first_waker) = Wakes::pair();
        let (follower_wakes, follower_waker) = Wakes::pair();
        let mut cx = Context::from_waker(&driver_waker);
        let mut follower_cx = Context::from_waker(&follower_waker);
        far.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        assert!(driver.as_mut().poll(&mut cx).is_pending());
        let _open = sender
            .open(Request::get("https://peer/").body(()).unwrap())
            .await
            .unwrap();
        assert!(driver.as_mut().poll(&mut cx).is_pending());
        let deadline = Instant::now() + Duration::from_secs(60);
        let held = c.usage.streams().clone().try_acquire_owned().unwrap();
        let mut follower = Box::pin(c.acquire_stream_permit_until(deadline));
        if !before {
            let mut first = Box::pin(c.acquire_stream_permit_until(deadline));
            let mut first_cx = Context::from_waker(&first_waker);
            assert!(first.as_mut().poll(&mut first_cx).is_pending());
            assert!(follower.as_mut().poll(&mut follower_cx).is_pending());
            drop(first);
            assert_eq!(c.phase.waiting_h2.load(Ordering::Relaxed), 1);
        }
        let prior_driver_wakes = driver_wakes.count();
        assert_eq!(first_wakes.count(), 0);
        assert_eq!(follower_wakes.count(), 0);
        // NO_ERROR with last stream 1. Do not finish the open request.
        far.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
            .await
            .unwrap();
        assert!(driver_wakes.count() > prior_driver_wakes);
        assert!(driver.as_mut().poll(&mut cx).is_pending());
        assert_eq!(c.phase().remote_goaway(), !before);
        // Verify delivery before the next poll could discover the flag.
        assert_eq!(first_wakes.count(), 0, "cancelled head was woken");
        assert_eq!(
            follower_wakes.count() > 0,
            !before,
            "wrong GOAWAY recipient"
        );
        if retire {
            // A preferred link replaces this one after h2 has received the
            // frame. With no waiter yet, only the sender knows about it.
            c.usage.retire();
        }
        assert!(matches!(
            follower.as_mut().poll(&mut follower_cx),
            Poll::Ready(Err(PeerTransportError::GoAway))
        ));
        drop(follower);
        assert!(c.phase().remote_goaway());
        assert_eq!(c.phase.waiting_h2.load(Ordering::Relaxed), 0);
        assert_eq!(c.usage.streams().available_permits(), 0);
        assert!(!c.cancel.is_cancelled());
        assert_eq!(Arc::strong_count(&c.phase), 2);
        drop(driver);
        assert_eq!(Arc::strong_count(&c.phase), 1);
        drop(held);
        assert_eq!(c.usage.streams().available_permits(), 1);
        drop(c);
        assert_eq!(connection_permits.available_permits(), 1);
    }
}

fn test_pool_link(
    dial: mesh_transport::pool::Dial<super::super::choice::Choices>,
    incarnation: u64,
    identity: TlsIdentity,
    pins: SharedPeerPins,
    sender: shared_h2::Client,
    limits: &PeerTransportLimits,
) -> Arc<super::super::ClientConnection> {
    use super::super::{ClientConnection, PeerLink, RequestSender};
    use mesh_transport::pool::LinkUsage;

    let destination = PeerDestination::from_key(dial.key);
    let connection_admission = test_admission(limits, &destination.server_name);
    Arc::new(ClientConnection {
        incarnation,
        destination,
        identity,
        pin_provider: pins,
        connection: PeerLink::Tcp(TcpLink::new(Heard::new())),
        sender: RequestSender::Http2 { sender },
        tasks: Default::default(),
        usage: LinkUsage::new(limits.max_streams_per_connection),
        connection_bytes: Arc::default(),
        limits: limits.clone(),
        cancel: CancellationToken::new(),
        phase: Arc::default(),
        last_look: LastLook::default(),
        local_generation: 0,
        carrier: 0,
        runs_over: PeerCarrier::Http2,
        _connection_permit: dial.permit,
        connection_admission,
        isolation: std::sync::OnceLock::new(),
    })
}

#[tokio::test]
async fn pin_replacement_before_pool_admission_refuses_the_completed_dial() {
    use super::super::{PeerAdmission, PeerPolicyId, choice};
    use mesh_transport::pool::{Pool, Request};
    use tokio::sync::{Semaphore, oneshot};

    let limits = PeerTransportLimits {
        max_connections: 1,
        max_destinations: 1,
        ..PeerTransportLimits::default()
    };
    let capacity = Arc::new(Semaphore::new(1));
    let pool = Pool::start(
        limits.pool(),
        capacity.clone(),
        CancellationToken::new(),
        choice::Choices::for_carriers(vec![PeerCarrier::Http2], &limits),
    )
    .unwrap();
    let (identity, pins) = peer();
    let (replacement, _) = peer();
    let key = PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test")
        .into_key(PeerPolicyId::unique());
    let (stream, _other) = tokio::io::duplex(4096);
    let deadline = Instant::now() + Duration::from_secs(3);
    let handshake = shared_h2::client_handshake(
        stream,
        test_peer_identity(),
        shared_http2_limits(&limits),
        deadline,
    )
    .await
    .unwrap();
    let request = Request {
        key: key.clone(),
        any_link: false,
        admission: PeerAdmission {
            pin_provider: pins.clone(),
            local_identity: None,
        },
        deadline,
    };
    let (started, dial_ready) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let dial = |dial| async {
        let link = test_pool_link(dial, 1, identity, pins.clone(), handshake.client, &limits);
        started.send(()).unwrap();
        released.await.unwrap();
        Ok::<_, PeerTransportError>(link)
    };
    let replace = async {
        dial_ready.await.unwrap();
        pins.replace([replacement.spki_sha256()]).unwrap();
        release.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(pool.checkout(request, dial), replace);
    assert!(
        result.is_err(),
        "the pool admitted a link using a superseded pin"
    );
    assert!(
        pool.get(key).await.is_none(),
        "the refused link entered the pool"
    );
    pool.shutdown().await.unwrap();
    assert_eq!(capacity.available_permits(), 1);
}

#[tokio::test]
async fn a_stream_waiting_for_a_permit_rechecks_pins_before_sending_headers() {
    use super::super::PeerPolicyId;
    use mesh_transport::pool::Dial;

    let limits = PeerTransportLimits {
        max_streams_per_connection: 1,
        ..PeerTransportLimits::default()
    };
    let (identity, pins) = peer();
    let (replacement, _) = peer();
    let destination = PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test");
    let (stream, _other) = tokio::io::duplex(4096);
    let deadline = Instant::now() + Duration::from_secs(3);
    let handshake = shared_h2::client_handshake(
        stream,
        test_peer_identity(),
        shared_http2_limits(&limits),
        deadline,
    )
    .await
    .unwrap();
    let dial = Dial {
        key: destination.into_key(PeerPolicyId::unique()),
        epoch: 0,
        begin_with: 0,
        peer_closes: false,
        deadline,
        permit: Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
    };
    let link = test_pool_link(dial, 1, identity, pins.clone(), handshake.client, &limits);
    let held = link.usage.streams().clone().try_acquire_owned().unwrap();
    let request = http::Request::builder()
        .uri("https://peer.test/echo")
        .body(())
        .unwrap();
    let mut open = std::pin::pin!(link.open_until(request, deadline));
    let mut context = Context::from_waker(std::task::Waker::noop());
    assert!(open.as_mut().poll(&mut context).is_pending());

    // The fixture has no pin watcher. The open must observe the latest
    // snapshot itself rather than relying on a separate task being polled.
    pins.replace([replacement.spki_sha256()]).unwrap();
    drop(held);
    assert!(matches!(
        open.as_mut().poll(&mut context),
        Poll::Ready(Err(PeerTransportError::Authentication(_)))
    ));
    assert_eq!(link.usage.streams().available_permits(), 1);
}

#[tokio::test]
async fn dial_pool_checks_silence_on_the_requested_link_after_primary_lookup() {
    use super::super::{PeerAdmission, PeerPolicyId, choice};
    use mesh_transport::pool::{Pool, Request};
    use tokio::sync::Semaphore;

    let limits = PeerTransportLimits {
        max_connections: 2,
        max_destinations: 2,
        max_streams_per_connection: 8,
        spread: true,
        ..PeerTransportLimits::default()
    };
    let pool = Pool::start(
        limits.pool(),
        Arc::new(Semaphore::new(limits.max_connections)),
        CancellationToken::new(),
        choice::Choices::for_carriers(vec![PeerCarrier::Http2], &limits),
    )
    .unwrap();
    let policy = PeerPolicyId::unique();
    let primary = PeerDestination::new("127.0.0.1:7".parse().unwrap(), "peer.test");
    let (identity, pins) = peer();
    let (stream, _other) = tokio::io::duplex(4096);
    let handshake = shared_h2::client_handshake(
        stream,
        test_peer_identity(),
        shared_http2_limits(&limits),
        Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
    let sender = handshake.client;
    let request = |link, any_link| Request {
        key: primary.clone().on_link(link).into_key(policy),
        any_link,
        admission: PeerAdmission {
            pin_provider: pins.clone(),
            local_identity: None,
        },
        deadline: Instant::now() + Duration::from_secs(5),
    };
    let mut pooled = Vec::new();
    for link in 0..2 {
        let dial = |dial| {
            let connection = test_pool_link(
                dial,
                1 + link as u64,
                identity.clone(),
                pins.clone(),
                sender.clone(),
                &limits,
            );
            async move { Ok::<_, PeerTransportError>(connection) }
        };
        let made = pool.checkout(request(link, false), dial).await.unwrap();
        pooled.push(made.handle.link().clone());
    }
    let pick = async |link| {
        let refuse = async |_| panic!("unexpected dial");
        match pool.checkout(request(link, true), refuse).await {
            Ok(checkout) => Some(checkout.handle.link().destination.link),
            Err(PeerTransportError::Capacity) => None,
            Err(error) => panic!("unexpected checkout error: {error}"),
        }
    };
    let (first, second) = (&pooled[0], &pooled[1]);
    // An answering secondary skips a silent primary. A silent
    // requested link still chooses the first link with room.
    first
        .last_look
        .publish(peer_silence::Heard::Silent, first.received());
    assert_eq!(pick(0).await, Some(0));
    assert_eq!(pick(1).await, Some(1));
    assert_eq!(pick(9).await, Some(1));
    second
        .last_look
        .publish(peer_silence::Heard::Silent, second.received());
    assert_eq!(pick(1).await, Some(0));
    first
        .last_look
        .publish(peer_silence::Heard::Answering, first.received());
    let held = first
        .usage
        .streams()
        // One place in sixteen stays free, and at least one.
        .try_acquire_many(limits.max_streams_per_connection as u32 - 1)
        .unwrap();
    assert_eq!(pick(0).await, None);
    assert_eq!(pick(1).await, Some(1));
    drop(held);
    assert_eq!(pick(0).await, Some(0));
    assert_eq!(first.usage.handles(), 0);
    assert_eq!(second.usage.handles(), 0);
}

/// Each ended request holds a few KiB until the connection lets go of it,
/// so it has to do that while others keep coming.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ended_requests_are_let_go_while_others_keep_coming() {
    let (identity, pins) = peer();

    let answered = Arc::new(AtomicUsize::new(0));
    let let_go = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let peer = Eager {
        unread: [
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice(),
            &[0, 0, 0, 4, 0, 0, 0, 0, 0],
        ]
        .concat(),
        asked: 0,
        answered: answered.clone(),
    };
    let handler = {
        let (answered, let_go, most) = (answered.clone(), let_go.clone(), most.clone());
        move |_: TlsIdentity, _: Request<()>, mut stream: PeerServerStream| {
            let ended = answered.fetch_add(1, Ordering::SeqCst) + 1;
            let held = ended.saturating_sub(let_go.load(Ordering::SeqCst));
            most.fetch_max(held, Ordering::SeqCst);
            async move {
                stream.cancel();
                // The only end that the connection says anything about.
                Err(PeerTransportError::PolicyRejected)
            }
        }
    };
    let cancel = CancellationToken::new();
    // With one subscriber alive, a log line that another test's thread
    // reaches first is switched off for this one too. With two it isn't.
    let _second = tracing::Dispatch::new(LetGo(Arc::default()));
    let connection = {
        let cancel = cancel.clone();
        // Of this task alone, which is the one that lets go.
        let let_go = tracing::Dispatch::new(LetGo(let_go.clone()));
        let established = Established {
            io: Watched::new(Box::new(peer)),
            identity,
            peer_identity: test_peer_identity(),
            server_name: None,
            carrier: PeerCarrier::Http2,
        };
        tokio::spawn(async move {
            let limits = PeerTransportLimits::default();
            let (admission, connection_admission) = inbound_admission(&limits);
            let serving = serve_connection(
                established,
                &pins,
                &limits,
                admission,
                connection_admission,
                Arc::new(|_: &TlsIdentity, _: &Request<()>| true),
                Arc::new(handler),
                None,
                cancel,
                PeerShutdownMode::Emergency,
                PlannedDrainSignal::new(),
                Instant::now() + Duration::from_secs(10),
            );
            tokio::pin!(serving);
            std::future::poll_fn(|context| {
                tracing::dispatcher::with_default(&let_go, || serving.as_mut().poll(context))
            })
            .await
        })
    };
    let all = async {
        while let_go.load(Ordering::SeqCst) < REQUESTS {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout_at(Instant::now() + Duration::from_secs(60), all)
        .await
        .expect("every request ends");
    cancel.cancel();
    connection.await.expect("connection").expect("served");
    let most = most.load(Ordering::SeqCst);
    assert!(most <= 2 * AT_ONCE, "{most} ended requests were held");
}
/// Many callers of a peer that leave at once, before their requests are
/// looked at, end their own streams and no other.
#[tokio::test]
async fn requests_given_up_together_leave_the_connection() {
    const GIVEN_UP: u32 = 100;
    let (identity, pins) = peer();
    let (near, mut far) = tokio::io::duplex(1 << 20);
    let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    sent.extend([0, 0, 0, 4, 0, 0, 0, 0, 0]);
    for number in 0..=GIVEN_UP {
        let stream = (2 * number + 1).to_be_bytes();
        sent.extend([0, 0, 6, 1, 5]);
        sent.extend(stream);
        sent.extend([0x82, 0x87, 0x84, 0x01, 0x01, b'r']);
        if number < GIVEN_UP {
            sent.extend([0, 0, 4, 3, 0]);
            sent.extend(stream);
            sent.extend(u32::from(h2::Reason::CANCEL).to_be_bytes());
        }
    }
    // All of it is there when the server first reads.
    far.write_all(&sent).await.expect("sent");
    let served = Arc::new(tokio::sync::Notify::new());
    let handler = {
        let served = served.clone();
        move |_: TlsIdentity, _: Request<()>, mut stream: PeerServerStream| {
            let served = served.clone();
            async move {
                stream.send_response(http::Response::new(())).await?;
                served.notify_one();
                stream.finish().await
            }
        }
    };
    let cancel = CancellationToken::new();
    let limits = PeerTransportLimits::default();
    let established = Established {
        io: Watched::new(Box::new(near)),
        identity,
        peer_identity: test_peer_identity(),
        server_name: None,
        carrier: PeerCarrier::Http2,
    };
    let (admission, connection_admission) = inbound_admission(&limits);
    let serving = serve_connection(
        established,
        &pins,
        &limits,
        admission,
        connection_admission,
        Arc::new(|_: &TlsIdentity, _: &Request<()>| true),
        Arc::new(handler),
        None,
        cancel.clone(),
        PeerShutdownMode::Emergency,
        PlannedDrainSignal::new(),
        Instant::now() + Duration::from_secs(10),
    );
    let last = async {
        let answer = tokio::time::timeout(Duration::from_secs(10), served.notified());
        answer.await.expect("the last one is answered");
        cancel.cancel();
    };
    let (ended, ()) = tokio::join!(serving, last);
    ended.expect("served to its end");
}

// A peer that can still send a last WINDOW_UPDATE after it stops reading.
// Observe an actual PING, then leave it unanswered on the open connection.
async fn pending_ping(late: Option<Duration>) {
    use tokio::io::AsyncReadExt as _;
    use tokio::time::{sleep, timeout};

    let silence = PeerSilence::default();
    let limits = PeerTransportLimits::default().noticing_silence(silence);
    let (near, mut far) = tokio::io::duplex(64 * 1024);
    let last = LastLook::default();
    let (_sender, link, driver) = start_client(
        Watched::new(Box::new(near)),
        test_peer_identity(),
        &limits,
        false,
        last.clone(),
        Instant::now() + limits.handshake_timeout,
    )
    .await
    .expect("client");
    far.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .expect("SETTINGS");
    let driver = tokio::spawn(driver);
    let ping = async {
        far.read_exact(&mut [0; 24]).await.expect("client preface");
        loop {
            let mut head = [0; 9];
            far.read_exact(&mut head).await.expect("frame header");
            let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            far.read_exact(&mut vec![0; size]).await.expect("frame");
            if head[3] == 6 {
                assert_eq!(head, [0, 0, 8, 6, 0, 0, 0, 0, 0]);
                break;
            }
        }
    };
    timeout(Duration::from_secs(8), ping).await.expect("PING");

    if let Some(delay) = late {
        sleep(delay).await;
        far.write_all(&[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            .await
            .expect("WINDOW_UPDATE");
    }
    let since = Instant::now();
    sleep(peer_silence::STEP).await;
    if late.is_some() {
        assert!(link.received() >= 2, "the last frame arrived");
    }
    assert!(!last.is_silent(link.received()), "a fresh read counts");
    let ended = timeout(silence.close + peer_silence::STEP * 6, driver)
        .await
        .expect("an unanswered PING still ends the connection")
        .expect("driver");
    assert!(matches!(ended, Err(PeerTransportError::Timeout)));
    assert!(since.elapsed() >= silence.close + peer_silence::STEP * 2);
    assert!(link.is_closed());
}

#[tokio::test(start_paused = true)]
async fn pending_ping_without_late_traffic() {
    pending_ping(None).await;
}

#[tokio::test(start_paused = true)]
async fn pending_ping_with_a_read_on_the_first_look() {
    pending_ping(Some(peer_silence::STEP / 2)).await;
}

#[tokio::test(start_paused = true)]
async fn pending_ping_with_a_read_while_silent() {
    pending_ping(Some(Duration::from_millis(1_625))).await;
}

#[tokio::test(start_paused = true)]
async fn pending_ping_with_a_read_during_the_last_answer_grace() {
    pending_ping(Some(Duration::from_millis(4_625))).await;
}

/// **M7-C240.** As over HTTP/3, a request that begins to wait just after a
/// silent peer was heard again does not fail for what the last look found.
#[tokio::test(start_paused = true)]
async fn a_peer_that_has_just_been_heard_again_is_not_silent() {
    let limits = PeerTransportLimits::default().noticing_silence(PeerSilence::default());
    let (near, far) = tokio::io::duplex(64 * 1024);
    let hangs = tokio::sync::watch::Sender::new(false);
    let mut hang = hangs.subscribe();
    let peer = tokio::spawn(async move {
        let mut peer = h2::server::handshake(far).await.expect("handshake");
        loop {
            hang.wait_for(|hangs| !*hangs).await.expect("the test runs");
            tokio::select! {
                biased;
                _ = hang.wait_for(|hangs| *hangs) => {}
                request = peer.accept() => if request.is_none() {
                    return;
                },
            }
        }
    });
    let last_look = LastLook::default();
    let (sender, link, driver) = start_client(
        Watched::new(Box::new(near)),
        test_peer_identity(),
        &limits,
        true,
        last_look.clone(),
        Instant::now() + limits.handshake_timeout,
    )
    .await
    .expect("the peer answers");
    let driver = tokio::spawn(driver);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!last_look.is_silent(link.received()));

    hangs.send_replace(true);
    let request = Request::post("https://peer/").body(()).expect("request");
    let _waits = sender.open(request).await.expect("sent");
    last_look.silence(|| link.received()).await;
    assert!(last_look.is_silent(link.received()));

    // No time passes from here, so no other look comes.
    let (before, now) = (link.received(), Instant::now());
    hangs.send_replace(false);
    while link.received() == before {
        tokio::task::yield_now().await;
    }
    assert_eq!(now.elapsed(), Duration::ZERO);
    assert!(!last_look.is_silent(link.received()));
    driver.abort();
    peer.abort();
}
