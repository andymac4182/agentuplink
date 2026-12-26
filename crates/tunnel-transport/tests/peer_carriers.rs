//! Every way one relay can reach another behaves the same: the same streams,
//! the same certificates and pins, the same drain, the same liveness.
//!
//! Each case runs real sockets on loopback. The two unencrypted carriers go
//! through a recording proxy, which shows what a network in between sees.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerCongestion, PeerDestination, PeerServer,
    PeerServerStream, PeerTcpListener, PeerTransportError, PeerTransportLimits,
    RotatingPeerIdentity, SharedPeerPins, SpkiSha256, StagedPeerIdentity, TlsIdentity,
    spki_sha256_from_der,
};

const SERVER_NAME: &str = "relay.test";
const CANARY: &[u8] = b"synthetic-canary-that-must-not-show";
const PATIENCE: Duration = Duration::from_secs(10);

const TCP: [PeerCarrier; 4] = [
    PeerCarrier::Http2,
    PeerCarrier::Http1,
    PeerCarrier::Http2Plain,
    PeerCarrier::Http1Plain,
];

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Pki {
    ca: CertifiedIssuer<'static, KeyPair>,
}

struct Leaf {
    chain: String,
    key: String,
    pin: SpkiSha256,
}

impl Pki {
    fn new() -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("CA key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "carrier test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Self {
            ca: CertifiedIssuer::self_signed(params, key).expect("CA certificate"),
        }
    }

    fn relay(&self, node: &str) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("relay key");
        let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned()]).expect("params");
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node}")
                .try_into()
                .expect("role"),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params.signed_by(&key, &self.ca).expect("relay certificate");
        Leaf {
            chain: format!("{}{}", certificate.pem(), self.ca.pem()),
            key: key.serialize_pem(),
            pin: spki_sha256_from_der(certificate.der()).expect("pin"),
        }
    }

    fn identity(&self, leaf: &Leaf) -> Arc<RotatingPeerIdentity> {
        RotatingPeerIdentity::from_pem(
            leaf.chain.as_bytes(),
            leaf.key.as_bytes(),
            self.ca.pem().as_bytes(),
        )
        .expect("identity")
    }
}

fn pins(leaves: &[&Leaf]) -> SharedPeerPins {
    SharedPeerPins::new(ApprovedPeerPins::new(leaves.iter().map(|leaf| leaf.pin)).expect("pins"))
        .expect("shared pins")
}

struct Server {
    tcp: SocketAddr,
    udp: SocketAddr,
    pins: SharedPeerPins,
    emergency: CancellationToken,
    planned: CancellationToken,
    /// How many `/hold` requests were admitted.
    held: Arc<Notify>,
    release: watch::Sender<bool>,
    task: JoinHandle<Result<(), PeerTransportError>>,
    stats: Arc<tunnel_transport::PeerServerDiagnostics>,
}

async fn echo(mut stream: PeerServerStream) -> Result<(), PeerTransportError> {
    stream.send_response(Response::new(())).await?;
    let (mut send, mut recv) = stream.split();
    while let Some(chunk) = recv.recv_chunk().await? {
        send.send_chunk(chunk.into_bytes()).await?;
    }
    send.finish().await
}

impl Server {
    async fn start(
        pki: &Pki,
        leaf: &Leaf,
        approved: SharedPeerPins,
        limits: PeerTransportLimits,
        accepts: &[PeerCarrier],
    ) -> TestResult<Self> {
        let identity = pki.identity(leaf);
        let mut quic = identity.quinn_server_config(pki.ca.pem().as_bytes())?;
        limits.apply_to_server_config(&mut quic)?;
        let endpoint = quinn::Endpoint::server(quic, "127.0.0.1:0".parse()?)?;
        let udp = endpoint.local_addr()?;
        let listener = PeerTcpListener::new(
            TcpListener::bind("127.0.0.1:0").await?,
            identity.tcp_server_config(pki.ca.pem().as_bytes())?,
            accepts,
        );
        let tcp = listener.local_addr()?;
        let held = Arc::new(Notify::new());
        let (release, released) = watch::channel(false);
        let handler_held = held.clone();
        let handler =
            move |identity: TlsIdentity, request: Request<()>, stream: PeerServerStream| {
                let held = handler_held.clone();
                let mut released = released.clone();
                async move {
                    assert_eq!(identity.role_id(), "relay-a");
                    let mut stream = stream;
                    match request.uri().path() {
                        "/hold" => {
                            held.notify_one();
                            let _ = released.wait_for(|released| *released).await;
                            echo(stream).await
                        }
                        "/refuse" => {
                            // An owner refuses before reading a body, then ends
                            // its answer without one.
                            let (mut send, mut recv) = stream.split();
                            recv.cancel();
                            let mut answer = Response::new(());
                            *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            send.send_response(answer).await?;
                            send.finish().await
                        }
                        "/cancel" => {
                            stream.cancel();
                            Ok(())
                        }
                        _ => echo(stream).await,
                    }
                }
            };
        let server = PeerServer::new_with_pin_provider(
            endpoint,
            approved.clone(),
            limits,
            |_: &TlsIdentity, request: &Request<()>| request.uri().path() != "/forbidden",
            handler,
        )?
        .with_tcp(listener);
        let stats = server.diagnostics();
        let emergency = CancellationToken::new();
        let planned = CancellationToken::new();
        let task =
            tokio::spawn(server.serve_with_planned_shutdown(emergency.clone(), planned.clone()));
        Ok(Self {
            tcp,
            udp,
            pins: approved,
            emergency,
            planned,
            held,
            release,
            task,
            stats,
        })
    }

    fn address(&self, carrier: PeerCarrier) -> SocketAddr {
        if carrier == PeerCarrier::Http3 {
            self.udp
        } else {
            self.tcp
        }
    }

    async fn stop(self) -> TestResult {
        self.emergency.cancel();
        timeout(PATIENCE, self.task).await???;
        Ok(())
    }
}

fn client(
    pki: &Pki,
    leaf: &Leaf,
    approved: SharedPeerPins,
    limits: PeerTransportLimits,
    carrier: PeerCarrier,
) -> TestResult<(PeerClient, Arc<RotatingPeerIdentity>)> {
    let identity = pki.identity(leaf);
    let mut quic = identity.quinn_client_config(pki.ca.pem().as_bytes())?;
    limits.apply_to_client_config(&mut quic)?;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(quic);
    let client = PeerClient::new_with_pin_provider(endpoint, approved, limits)?
        .with_local_identity(identity.clone())
        .with_carrier(
            carrier,
            identity.tcp_client_config(pki.ca.pem().as_bytes())?,
        )?;
    Ok((client, identity))
}

fn post(path: &str) -> Request<()> {
    Request::post(format!("https://{SERVER_NAME}{path}"))
        .body(())
        .expect("request")
}

async fn exchange(
    client: &PeerClient,
    address: SocketAddr,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>, PeerTransportError> {
    let destination = PeerDestination::new(address, SERVER_NAME);
    let stream = client.open(destination, post(path)).await?;
    let (mut send, mut recv) = stream.split();
    let sending = async {
        send.send_chunked(body).await?;
        send.finish().await
    };
    let receiving = async {
        recv.recv_response().await?;
        let mut answer = Vec::new();
        while let Some(chunk) = recv.recv_chunk().await? {
            answer.extend_from_slice(chunk.as_bytes());
        }
        Ok(answer)
    };
    // An error of either ends the other, which could otherwise wait for it.
    let ((), received) = tokio::try_join!(sending, receiving)?;
    Ok(received)
}

/// A TCP forwarder that keeps what passed and can go silent.
struct Wire {
    address: SocketAddr,
    seen: watch::Receiver<Vec<u8>>,
    cut: Arc<AtomicBool>,
}

impl Wire {
    async fn before(server: SocketAddr) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (record, seen) = watch::channel(Vec::new());
        let cut = Arc::new(AtomicBool::new(false));
        let silent = cut.clone();
        tokio::spawn(async move {
            while let Ok((near, _)) = listener.accept().await {
                let Ok(far) = TcpStream::connect(server).await else {
                    continue;
                };
                let (near_read, near_write) = near.into_split();
                let (far_read, far_write) = far.into_split();
                for (mut from, mut to) in [(near_read, far_write), (far_read, near_write)] {
                    let record = record.clone();
                    let silent = silent.clone();
                    tokio::spawn(async move {
                        let mut buffer = vec![0_u8; 64 * 1024];
                        while let Ok(length @ 1..) = from.read(&mut buffer).await {
                            if silent.load(Ordering::Acquire) {
                                continue;
                            }
                            record.send_modify(|seen| seen.extend_from_slice(&buffer[..length]));
                            if to.write_all(&buffer[..length]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        });
        Ok(Self { address, seen, cut })
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_carrier_carries_the_same_requests() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in PeerCarrier::ALL {
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);

        // More than one window, both ways at once.
        let large: Vec<u8> = (0..3_000_000_u32).map(|n| (n % 251) as u8).collect();
        let answer = timeout(PATIENCE, exchange(&client, address, "/echo", &large)).await??;
        assert!(answer == large, "{carrier}: a large body changed");

        // Many at once on the one connection.
        let mut calls = tokio::task::JoinSet::new();
        for call in 0..100_u8 {
            let client = client.clone();
            calls.spawn(async move { exchange(&client, address, "/echo", &[call; 300]).await });
        }
        while let Some(answer) = timeout(PATIENCE, calls.join_next()).await? {
            assert_eq!(answer??.len(), 300, "{carrier}");
        }
        let stats = client.pool_stats().await;
        assert_eq!(stats.pooled_connections.len(), 1, "{carrier}");

        // Two-way: the answer to each message comes before the next is sent.
        let destination = PeerDestination::new(address, SERVER_NAME);
        let stream = client.open(destination.clone(), post("/echo")).await?;
        let (mut send, mut recv) = stream.split();
        timeout(PATIENCE, recv.recv_response()).await??;
        for message in [&b"one"[..], b"two", b"three"] {
            send.send_chunk(Bytes::copy_from_slice(message)).await?;
            let answer = timeout(PATIENCE, recv.recv_chunk())
                .await??
                .expect("answer");
            assert_eq!(answer.as_bytes(), message, "{carrier}");
        }
        send.finish().await?;
        assert!(recv.recv_chunk().await?.is_none(), "{carrier}");

        // A refusal without a body costs one stream, not the connection.
        let mut refused = client.open(destination.clone(), post("/refuse")).await?;
        let answer = timeout(PATIENCE, refused.recv_response()).await??;
        assert_eq!(
            answer.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{carrier}"
        );
        // So do a cancelled stream and a forbidden one.
        for path in ["/cancel", "/forbidden"] {
            let error = timeout(PATIENCE, exchange(&client, address, path, b"x")).await?;
            assert!(
                matches!(error, Err(PeerTransportError::H3(_))),
                "{carrier} {path}: {error:?}"
            );
        }
        let answer = exchange(&client, address, "/echo", b"still here").await?;
        assert_eq!(answer, b"still here", "{carrier}");
        assert_eq!(client.pool_stats().await.pooled_connections.len(), 1);
        timeout(PATIENCE, client.shutdown()).await??;
    }
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_network_in_between_sees_http_and_never_the_contents() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in TCP {
        let wire = Wire::before(server.tcp).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let answer = exchange(&client, wire.address, "/echo", CANARY).await?;
        assert_eq!(answer, CANARY);
        let seen = wire.seen.borrow().clone();
        assert!(!contains(&seen, CANARY), "{carrier} showed the contents");
        assert!(!contains(&seen, b"/echo"), "{carrier} showed the request");
        let start: &[u8] = match carrier {
            PeerCarrier::Http1Plain => b"GET /internal/v1/peer/tunnel HTTP/1.1\r\n",
            PeerCarrier::Http2Plain => b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            _ => &[0x16, 0x03],
        };
        assert!(seen.starts_with(start), "{carrier}: {:?}", &seen[..40]);
        client.shutdown().await?;
    }
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_approved_relay_is_served_or_believed() -> TestResult {
    let pki = Pki::new();
    let (a, b, stranger) = (
        pki.relay("relay-a"),
        pki.relay("relay-b"),
        pki.relay("relay-x"),
    );
    let elsewhere = Pki::new();
    let forged = elsewhere.relay("relay-a");
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in TCP {
        // The server's key is not the approved one: nothing is sent to it.
        let (wary, _) = client(&pki, &a, pins(&[&stranger]), limits.clone(), carrier)?;
        let error = exchange(&wary, server.tcp, "/echo", CANARY).await;
        assert!(
            matches!(error, Err(PeerTransportError::Authentication(_))),
            "{carrier}: {error:?}"
        );
        // Right authority, key not approved here.
        let (unknown, _) = client(&pki, &stranger, pins(&[&b]), limits.clone(), carrier)?;
        let error = timeout(PATIENCE, exchange(&unknown, server.tcp, "/echo", CANARY)).await?;
        assert!(error.is_err(), "{carrier}: an unapproved relay was served");
        // Another authority's certificate for the same relay name.
        let (forger, _) = client(&elsewhere, &forged, pins(&[&b]), limits.clone(), carrier)?;
        let error = timeout(PATIENCE, exchange(&forger, server.tcp, "/echo", CANARY)).await?;
        assert!(error.is_err(), "{carrier}: a forged relay was served");
    }
    assert!(
        server
            .stats
            .snapshot()
            .connections
            .iter()
            .all(|connection| connection.accepted_streams == 0)
    );
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carrier_the_relay_does_not_accept_is_refused() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for accepted in TCP {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &[accepted]).await?;
        for carrier in TCP {
            let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
            let answer = timeout(PATIENCE, exchange(&client, server.tcp, "/echo", b"x")).await?;
            assert_eq!(
                answer.is_ok(),
                carrier == accepted,
                "accepting {accepted}, dialled {carrier}: {answer:?}"
            );
        }
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_traffic_on_the_port_gets_nowhere() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        handshake_timeout: Duration::from_secs(1),
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let tunnel = "GET /internal/v1/peer/tunnel HTTP/1.1\r\nHost: relay.test\r\n\
        Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    for (sent, answered) in [
        // Not the tunnel.
        (tunnel.replace("tunnel", "health") + "\r\n", "HTTP/1.1 404"),
        // The tunnel, without saying what for.
        (tunnel.to_owned() + "\r\n", "HTTP/1.1 404"),
        // The tunnel, and then a request instead of TLS.
        (
            tunnel.to_owned() + "Sec-WebSocket-Protocol: agentuplink-peer.v1\r\n\r\n",
            "HTTP/1.1 101",
        ),
        ("SSH-2.0-nobody\r\n".to_owned(), ""),
        // Nothing at all: closed when the handshake time is over.
        (String::new(), ""),
    ] {
        let mut stream = TcpStream::connect(server.tcp).await?;
        stream.write_all(sent.as_bytes()).await?;
        if answered.contains("101") {
            let mut head = [0_u8; 12];
            stream.read_exact(&mut head).await?;
            assert_eq!(&head, answered.as_bytes());
            stream.write_all(b"POST /echo HTTP/1.1\r\n\r\n").await?;
        }
        let mut answer = Vec::new();
        let _ = timeout(PATIENCE, stream.read_to_end(&mut answer)).await?;
        if !answered.contains("101") {
            assert!(answer.starts_with(answered.as_bytes()), "{sent:?}");
        }
    }
    // None of them held on to a connection a relay needs.
    let (client, _) = client(&pki, &a, pins(&[&b]), limits, PeerCarrier::Http2)?;
    assert_eq!(exchange(&client, server.tcp, "/echo", b"x").await?, b"x");
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdrawing_a_key_ends_its_streams_at_once() -> TestResult {
    let pki = Pki::new();
    let (a, b, other) = (
        pki.relay("relay-a"),
        pki.relay("relay-b"),
        pki.relay("relay-c"),
    );
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        for withdrawn_at_server in [true, false] {
            let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
            let approved = pins(&[&b]);
            let (client, _) = client(&pki, &a, approved.clone(), limits.clone(), carrier)?;
            let destination = PeerDestination::new(server.address(carrier), SERVER_NAME);
            let mut stream = client.open(destination, post("/echo")).await?;
            timeout(PATIENCE, stream.recv_response()).await??;
            if withdrawn_at_server {
                server.pins.replace([other.pin])?;
            } else {
                approved.replace([other.pin])?;
            }
            let ended = timeout(Duration::from_secs(2), stream.recv_chunk()).await?;
            assert!(ended.is_err(), "{carrier}: {ended:?}");
            server.stop().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_planned_stop_finishes_what_was_admitted() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);
        let destination = PeerDestination::new(address, SERVER_NAME);
        let mut stream = client.open(destination.clone(), post("/hold")).await?;
        stream.send_chunk(Bytes::from_static(b"admitted")).await?;
        timeout(PATIENCE, server.held.notified()).await?;
        server.planned.cancel();

        // A request that comes too late is told that nothing ran.
        let late = timeout(PATIENCE, async {
            loop {
                match exchange(&client, address, "/echo", b"late").await {
                    Err(PeerTransportError::GoAway) => break true,
                    Err(_) | Ok(_) => sleep(Duration::from_millis(5)).await,
                }
            }
        })
        .await?;
        assert!(late, "{carrier}");

        server.release.send_replace(true);
        stream.finish().await?;
        timeout(PATIENCE, stream.recv_response()).await??;
        let answer = timeout(PATIENCE, stream.recv_chunk())
            .await??
            .expect("body");
        assert_eq!(answer.as_bytes(), b"admitted", "{carrier}");
        drop(answer);
        assert!(stream.recv_chunk().await?.is_none(), "{carrier}");
        drop(stream);
        let ended = timeout(PATIENCE, server.task).await??;
        assert!(ended.is_ok(), "{carrier}: {ended:?}");
    }
    Ok(())
}

/// A relay that stops at once ends the requests it was serving, and that is
/// no fault of the network: the other relay then stops without an error.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_stops_at_once_is_not_a_failure_of_the_network() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let destination = PeerDestination::new(server.address(carrier), SERVER_NAME);
        let mut stream = client.open(destination, post("/hold")).await?;
        stream.send_chunk(Bytes::from_static(b"admitted")).await?;
        timeout(PATIENCE, server.held.notified()).await?;

        server.stop().await?;
        // The request may have run, so it must not look like one that did not.
        let ended = timeout(PATIENCE, stream.recv_response()).await?;
        assert!(
            !matches!(ended, Ok(_) | Err(PeerTransportError::GoAway)),
            "{carrier}: {ended:?}"
        );
        drop(stream);
        let stopped = timeout(PATIENCE, client.shutdown()).await?;
        assert!(stopped.is_ok(), "{carrier}: {stopped:?}");
    }
    Ok(())
}

/// Both ends may stop in the same moment, and each then writes to a connection
/// that the other is closing.
#[tokio::test(flavor = "multi_thread")]
async fn two_relays_that_stop_together_both_stop() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL.repeat(8) {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        exchange(&client, server.address(carrier), "/echo", b"before").await?;
        let (client, server) = tokio::join!(client.shutdown(), server.stop());
        assert!(client.is_ok(), "{carrier}: {client:?}");
        server?;
    }
    Ok(())
}

/// Device sockets that nobody reads must not hold back a call on the same
/// connection, in either direction, and what they may keep is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streams_that_nobody_reads_do_not_block_the_others() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    for carrier in PeerCarrier::ALL {
        let (unread, window) = if carrier == PeerCarrier::Http3 {
            // QUIC's own window.
            (20, 1_250_000)
        } else {
            (100, limits.stream_window_bytes)
        };
        let counted = || limits.unread.total().load(Ordering::Acquire);
        assert_eq!(counted(), 0, "{carrier}");
        let server =
            Server::start(&pki, &b, pins(&[&a]), limits.clone(), &PeerCarrier::ALL).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let address = server.address(carrier);
        let mut stuck = tokio::task::JoinSet::new();
        let sent = Arc::new(AtomicUsize::new(0));
        for index in 0..unread {
            // Half stop at the owner, half at the relay that asked.
            let path = if index % 2 == 0 { "/hold" } else { "/echo" };
            let destination = PeerDestination::new(address, SERVER_NAME);
            let (mut send, recv) = client.open(destination, post(path)).await?.split();
            let sent = sent.clone();
            stuck.spawn(async move {
                let _unread = recv;
                while send
                    .send_chunk(Bytes::from(vec![7; 64 * 1024]))
                    .await
                    .is_ok()
                {
                    sent.fetch_add(64 * 1024, Ordering::Relaxed);
                }
            });
        }
        sleep(Duration::from_secs(1)).await;
        let full = sent.load(Ordering::Relaxed);
        let body = vec![5; 200 * 1024];
        let answer = timeout(PATIENCE, exchange(&client, address, "/echo", &body)).await;
        assert!(
            matches!(&answer, Ok(Ok(answer)) if *answer == body),
            "{carrier:?}: {:?}",
            answer.map(|answer| answer.map(|answer| answer.len()))
        );
        // They are still there, waiting, all on the one connection, and what
        // they keep is bounded.
        assert!(stuck.try_join_next().is_none(), "{carrier}");
        assert_eq!(sent.load(Ordering::Relaxed), full, "{carrier}");
        let connections = server.stats.snapshot().connections;
        assert_eq!(connections.len(), 1, "{carrier}");
        assert!(connections[0].active_streams >= unread as u64, "{carrier}");
        // Each way: a window at the reader, and what the writer has queued.
        let most = unread * 2 * (window + 512 * 1024);
        assert!(full <= most, "{carrier}: {full} of {most}");
        // Both relays of this test count here, HTTP/3 not at all.
        let streams = if carrier == PeerCarrier::Http3 {
            0
        } else {
            2 * unread
        };
        assert_eq!(counted(), (streams * window) as u64, "{carrier}");
        stuck.abort_all();
        while stuck.join_next().await.is_some() {}
        drop(client);
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_finds_no_place_leaves_the_connection_good() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        max_streams_per_connection: 1,
        ..PeerTransportLimits::default()
    };
    for carrier in TCP {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        // The caller gives up, but the owner still works on it.
        let destination = PeerDestination::new(server.tcp, SERVER_NAME);
        let given_up = client.open(destination, post("/hold")).await?;
        timeout(PATIENCE, server.held.notified()).await?;
        drop(given_up);
        for _ in 0..3 {
            let refused = timeout(PATIENCE, exchange(&client, server.tcp, "/echo", b"x")).await?;
            assert!(
                matches!(refused, Err(PeerTransportError::Capacity)),
                "{carrier}: {refused:?}"
            );
        }
        server.release.send(true)?;
        timeout(PATIENCE, async {
            while exchange(&client, server.tcp, "/echo", b"x").await.is_err() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        // On the connection that refused, not on a new one.
        let connections = server.stats.snapshot().connections;
        assert_eq!(connections.len(), 1, "{carrier}");
        assert!(connections[0].accepted_streams >= 5, "{carrier}");
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clients_of_different_carriers_do_not_share_connections() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let (first, identity) = client(&pki, &a, pins(&[&b]), limits, TCP[0])?;
    let mut clients = vec![first.clone()];
    for carrier in &TCP[1..] {
        let tls = identity.tcp_client_config(pki.ca.pem().as_bytes())?;
        clients.push(first.clone().with_carrier(*carrier, tls)?);
    }
    for (index, client) in clients.iter().enumerate() {
        assert_eq!(exchange(client, server.tcp, "/echo", b"x").await?, b"x");
        assert_eq!(server.stats.snapshot().connections.len(), index + 1);
    }
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_with_different_chunk_sizes_understand_each_other() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let small = PeerTransportLimits {
        max_chunk_bytes: 8 * 1024,
        ..PeerTransportLimits::default()
    };
    let body: Vec<u8> = (0..200 * 1024).map(|index| (index % 251) as u8).collect();
    for (ours, theirs) in [
        (PeerTransportLimits::default(), small.clone()),
        (small, PeerTransportLimits::default()),
    ] {
        for carrier in PeerCarrier::ALL {
            let server =
                Server::start(&pki, &b, pins(&[&a]), theirs.clone(), &PeerCarrier::ALL).await?;
            let (client, _) = client(&pki, &a, pins(&[&b]), ours.clone(), carrier)?;
            let answer = exchange(&client, server.address(carrier), "/echo", &body);
            let answer = timeout(PATIENCE, answer).await?;
            assert!(
                matches!(&answer, Ok(answer) if *answer == body),
                "{carrier}: {:?}",
                answer.map(|answer| answer.len())
            );
            server.stop().await?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_never_starts_http_is_given_one_deadline() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let identity = pki.identity(&a);
    let mut tls = identity.tcp_client_config(pki.ca.pem().as_bytes())?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let limits = PeerTransportLimits {
        handshake_timeout: Duration::from_secs(2),
        ..PeerTransportLimits::default()
    };
    for ending in ["deadline", "planned", "emergency"] {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let began = Instant::now();
        let stream = TcpStream::connect(server.tcp).await?;
        // Most of the time goes by before TLS. The rest is all that is left.
        sleep(Duration::from_millis(1_500)).await;
        let mut stream = tls.connect(SERVER_NAME.try_into()?, stream).await?;
        sleep(Duration::from_millis(100)).await;
        match ending {
            "planned" => server.planned.cancel(),
            "emergency" => server.emergency.cancel(),
            _ => {}
        }
        // The server says first what it allows, then nothing more.
        let mut rest = Vec::new();
        let _ = timeout(PATIENCE, stream.read_to_end(&mut rest)).await?;
        let took = began.elapsed();
        if ending == "deadline" {
            assert!(took >= Duration::from_millis(1_900), "{took:?}");
            assert!(took < Duration::from_millis(2_900), "{took:?}");
        } else {
            assert!(took < Duration::from_millis(1_900), "{ending}: {took:?}");
        }
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_goes_silent_is_noticed() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        liveness_timeout: Duration::from_millis(1_500),
        keep_alive_interval: Duration::from_millis(500),
        ..PeerTransportLimits::default()
    };
    for carrier in TCP {
        let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
        let wire = Wire::before(server.tcp).await?;
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let destination = PeerDestination::new(wire.address, SERVER_NAME);
        let mut stream = client.open(destination, post("/echo")).await?;
        timeout(PATIENCE, stream.recv_response()).await??;
        // Quiet for two liveness timeouts, but still there.
        sleep(Duration::from_secs(3)).await;
        stream.send_chunk(Bytes::from_static(b"here")).await?;
        let answer = timeout(PATIENCE, stream.recv_chunk()).await??;
        assert_eq!(answer.expect("answer").as_bytes(), b"here", "{carrier}");

        wire.cut.store(true, Ordering::Release);
        let began = Instant::now();
        let ended = timeout(PATIENCE, stream.recv_chunk()).await?;
        assert!(ended.is_err(), "{carrier}");
        let took = began.elapsed();
        assert!(took >= Duration::from_secs(1), "{carrier}: {took:?}");
        // The limit itself, not the limit and one more keep-alive interval.
        assert!(took < Duration::from_millis(1_900), "{carrier}: {took:?}");
        // The accepting side let go as well.
        timeout(Duration::from_secs(4), async {
            while server
                .stats
                .snapshot()
                .connections
                .iter()
                .any(|connection| connection.active_streams > 0)
            {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_key_is_used_for_new_requests_while_old_ones_finish() -> TestResult {
    let pki = Pki::new();
    let (a, next, b) = (
        pki.relay("relay-a"),
        pki.relay("relay-a"),
        pki.relay("relay-b"),
    );
    let limits = PeerTransportLimits::default();
    for carrier in TCP {
        let server = Server::start(&pki, &b, pins(&[&a, &next]), limits.clone(), &TCP).await?;
        let (client, identity) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let destination = PeerDestination::new(server.tcp, SERVER_NAME);
        let mut old = client.open(destination.clone(), post("/echo")).await?;
        timeout(PATIENCE, old.recv_response()).await??;
        let generation = identity.install(StagedPeerIdentity::from_pem(
            next.chain.as_bytes(),
            next.key.as_bytes(),
            pki.ca.pem().as_bytes(),
        )?)?;
        assert_eq!(
            exchange(&client, server.tcp, "/echo", b"new").await?,
            b"new"
        );
        assert_eq!(client.draining_connection_count(), 1, "{carrier}");
        old.send_chunk(Bytes::from_static(b"old")).await?;
        let answer = timeout(PATIENCE, old.recv_chunk()).await??;
        assert_eq!(answer.expect("answer").as_bytes(), b"old", "{carrier}");
        assert_eq!(client.retire_local_generations_before(generation).await, 1);
        let ended = timeout(PATIENCE, old.recv_chunk()).await?;
        assert!(
            matches!(ended, Err(PeerTransportError::LocalIdentityRetired)),
            "{carrier}: {ended:?}"
        );
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unused_connection_is_closed() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        idle_timeout: Duration::from_millis(400),
        congestion: PeerCongestion::Bbr,
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in PeerCarrier::ALL {
        let (client, _) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        exchange(&client, server.address(carrier), "/echo", b"x").await?;
        assert!(!client.pool_stats().await.pooled_connections[0].closed);
        timeout(Duration::from_secs(2), async {
            while !client.pool_stats().await.pooled_connections[0].closed {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        // And replaced when it is needed again.
        exchange(&client, server.address(carrier), "/echo", b"x").await?;
    }
    server.stop().await
}

#[test]
fn carriers_are_named_in_configuration() {
    for carrier in PeerCarrier::ALL {
        assert_eq!(carrier.as_str().parse(), Ok(carrier));
    }
    assert!("h2c".parse::<PeerCarrier>().is_err());
    assert_eq!(PeerCarrier::default(), PeerCarrier::Http3);
}

/// Closing a peer closes the connection that is just being made to it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_peer_gets_no_late_connection() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let (client, _identity) = client(&pki, &a, pins(&[&b]), limits.clone(), PeerCarrier::Http2)?;
    let client = client.with_connections(2);
    let destination = PeerDestination::new(server.tcp, SERVER_NAME);
    for delay in 0..20 {
        // The first request also starts the second connection.
        exchange(&client, server.tcp, "/echo", b"x").await?;
        sleep(Duration::from_micros(delay * 300)).await;
        client.close_peer(&destination).await?;
        sleep(Duration::from_millis(30)).await;
        let pooled = client.pool_stats().await.pooled_connections;
        assert!(pooled.is_empty(), "round {delay}: {pooled:?}");
    }
    client.shutdown().await?;
    server.stop().await
}

/// A second connection that has ended is made again when the first is busy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_second_connection_is_replaced() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        idle_timeout: Duration::from_millis(400),
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    let (client, _identity) = client(&pki, &a, pins(&[&b]), limits, PeerCarrier::Http2)?;
    let client = client.with_connections(2);
    let destination = PeerDestination::new(server.tcp, SERVER_NAME);
    let mut stream = client.open(destination, post("/echo")).await?;
    timeout(PATIENCE, stream.recv_response()).await??;
    let open = async || {
        let pooled = client.pool_stats().await.pooled_connections;
        pooled
            .iter()
            .filter(|connection| !connection.closed)
            .count()
    };
    // The second one is made, then unused for too long, and then needed.
    for (pieces, connections) in [(1, 2), (1, 1), (32, 2)] {
        timeout(PATIENCE, async {
            while open().await != connections {
                for _ in 0..pieces {
                    stream
                        .send_chunk(Bytes::from_static(&[7; 16 * 1024]))
                        .await?;
                    stream.recv_chunk().await?;
                }
                sleep(Duration::from_millis(20)).await;
            }
            Ok::<_, PeerTransportError>(())
        })
        .await??;
    }
    drop(stream);
    client.shutdown().await?;
    server.stop().await
}

/// A transfer fills its connection, and other requests go to another one. Each
/// connection after the second is opened when those before it are busy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_beside_a_transfer_get_a_connection_of_their_own() -> TestResult {
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits::default();
    let server = Server::start(
        &pki,
        &b,
        pins(&[&a]),
        limits.clone(),
        &[
            PeerCarrier::Http3,
            PeerCarrier::Http2,
            PeerCarrier::Http1Plain,
        ],
    )
    .await?;
    for (carrier, most) in [
        (PeerCarrier::Http3, 2),
        (PeerCarrier::Http2, 3),
        (PeerCarrier::Http1Plain, 2),
        (PeerCarrier::Http2, 1),
    ] {
        let (client, _identity) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let client = client.with_connections(most);
        let address = server.address(carrier);
        let destination = PeerDestination::new(address, SERVER_NAME);
        for _ in 0..5 {
            assert_eq!(
                exchange(&client, address, "/echo", b"small").await?,
                b"small"
            );
        }
        timeout(PATIENCE, async {
            while client.pool_stats().await.pooled_connections.len() < most.min(2) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        // Small calls ask for no more than that, and stay on the first.
        assert_eq!(
            client.pool_stats().await.pooled_connections.len(),
            most.min(2)
        );

        // Two transfers that go on until they are told to stop.
        let stop = CancellationToken::new();
        let mut transfers = Vec::new();
        for _ in 0..2 {
            let stream = client.open(destination.clone(), post("/echo")).await?;
            let (mut send, mut recv) = stream.split();
            let stop = stop.clone();
            transfers.push(tokio::spawn(async move {
                let sending = async {
                    while !stop.is_cancelled() {
                        send.send_chunk(Bytes::from_static(&[7; 16 * 1024])).await?;
                    }
                    send.finish().await
                };
                let receiving = async {
                    recv.recv_response().await?;
                    while recv.recv_chunk().await?.is_some() {}
                    Ok(())
                };
                tokio::try_join!(sending, receiving).map(|_| ())
            }));
            // The next one finds the first at work.
            sleep(Duration::from_millis(200)).await;
        }
        let in_use = |stats: &tunnel_transport::PeerPoolStats| {
            let pooled = stats.pooled_connections.iter();
            pooled
                .map(|it| it.max_stream_permits - it.available_stream_permits)
                .collect::<Vec<_>>()
        };
        timeout(PATIENCE, async {
            while client.pool_stats().await.pooled_connections.len() < most {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        let held = client.open(destination.clone(), post("/hold")).await?;
        let used = in_use(&client.pool_stats().await);
        assert_eq!(used.iter().sum::<usize>(), 3, "{carrier:?}");
        let connections = used.iter().filter(|streams| **streams > 0).count();
        assert_eq!(connections > 1, most > 1, "{carrier:?}: {used:?}");
        drop(held);
        assert_eq!(
            exchange(&client, address, "/echo", b"small").await?,
            b"small"
        );
        stop.cancel();
        for transfer in transfers {
            timeout(PATIENCE, transfer).await???;
        }
        // Shutdown closes and joins all of them.
        client.shutdown().await?;
        assert!(client.pool_stats().await.pooled_connections.is_empty());
        assert_eq!(
            client.pool_stats().await.available_connection_permits,
            limits.max_connections
        );
    }
    server.stop().await
}

/// Streams that nobody reads fill one connection after the other. With room
/// left on any of them, a new one is opened there, also when many come at once
/// for the last places of a connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stuck_streams_fill_every_connection_before_one_is_refused() -> TestResult {
    use futures_util::{StreamExt as _, TryStreamExt as _};
    let pki = Pki::new();
    let (a, b) = (pki.relay("relay-a"), pki.relay("relay-b"));
    let limits = PeerTransportLimits {
        max_streams_per_connection: 16,
        stream_timeout: Duration::from_secs(2),
        ..PeerTransportLimits::default()
    };
    let server = Server::start(&pki, &b, pins(&[&a]), limits.clone(), &TCP).await?;
    for carrier in TCP {
        let (client, _identity) = client(&pki, &a, pins(&[&b]), limits.clone(), carrier)?;
        let client = client.with_connections(4);
        let destination = PeerDestination::new(server.tcp, SERVER_NAME);
        let opened = futures_util::stream::iter(0..60)
            .map(|_| client.open(destination.clone(), post("/hold")))
            .buffer_unordered(10)
            .try_collect::<Vec<_>>()
            .await;
        let stats = client.pool_stats().await;
        let opened = opened.map_err(|error| format!("{carrier}: {error}, {stats:?}"))?;
        assert_eq!(stats.pooled_connections.len(), 4, "{carrier}");
        assert_eq!(exchange(&client, server.tcp, "/echo", b"x").await?, b"x");
        drop(opened);
        client.shutdown().await?;
    }
    server.stop().await
}
