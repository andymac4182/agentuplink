//! Real TLS and wire tests. No service, fixed port, or external network
//! access is required.
#![cfg(feature = "http3")]

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType};
use std::{
    future::{Future, poll_fn},
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tunnel_identity::{
    load_client_config_from_pem, load_server_config_from_pem, parse_leaf_identity,
};
use tunnel_masque::{
    Error, Handler, Message, QuicProfile, RestartSecret, Role, Server, Socket, WindowProfile,
    connect, connect_h2, connect_h2_with_profile, connect_with_profile, serve_h2,
};
use tunnel_protocol::{MAX_CONTROL_MESSAGE_BYTES, MAX_FRAME_LEN, congestion::MasqueCongestion};

fn certificates(role: &str) -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let _ = tunnel_identity::install_process_crypto_provider();
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = params.self_signed(&key).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &key).unwrap();
    let make_leaf = |mut params: CertificateParams, usage| {
        let pair = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        params.extended_key_usages.push(usage);
        (
            params.signed_by(&pair, &issuer).unwrap().pem(),
            pair.serialize_pem(),
        )
    };
    let (server_cert, server_key) = make_leaf(
        CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()]).unwrap(),
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let mut device = CertificateParams::default();
    device.subject_alt_names.push(SanType::URI(
        format!("urn:agent-tunnel:{role}:test-device")
            .try_into()
            .unwrap(),
    ));
    let (client_cert, client_key) = make_leaf(device, ExtendedKeyUsagePurpose::ClientAuth);
    let roots = ca.pem();
    let server = load_server_config_from_pem(
        server_cert.as_bytes(),
        server_key.as_bytes(),
        Some(roots.as_bytes()),
    )
    .unwrap();
    let client = load_client_config_from_pem(
        client_cert.as_bytes(),
        client_key.as_bytes(),
        roots.as_bytes(),
    )
    .unwrap();
    (server, client)
}

#[derive(Clone, Copy, Debug)]
enum Carrier {
    H2,
    H3,
}

/// Connections either listener lets set up at once.
const PLACES: usize = 8;

struct Fixture {
    h2_port: u16,
    h3_port: u16,
    client: Arc<rustls::ClientConfig>,
    stop: CancellationToken,
    tasks: JoinSet<()>,
}

impl Fixture {
    async fn start(role: &str, handler: Handler) -> Self {
        Self::start_quic(role, handler, WindowProfile::Standard.into()).await
    }

    async fn start_quic(role: &str, handler: Handler, quic: QuicProfile) -> Self {
        let (server, client) = certificates(role);
        let stop = CancellationToken::new();
        let mut tasks = JoinSet::new();
        // Explicit dials need no shared port. A UDP port can be reserved
        // for TCP on Windows, or already in use by another test.
        let udp = Server::bind_with_profile(
            (Ipv4Addr::LOCALHOST, 0).into(),
            server.clone(),
            PLACES,
            quic,
        )
        .expect("bind UDP MASQUE test listener");
        let h3_port = udp.local_addr().port();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind TCP MASQUE test listener");
        let addr = tcp.local_addr().unwrap();
        let h3_stop = stop.clone();
        let h3_handler = handler.clone();
        tasks.spawn(async move {
            udp.serve(h3_handler, CancellationToken::new(), h3_stop)
                .await
                .unwrap()
        });
        let h2_stop = stop.clone();
        tasks.spawn(async move{
            let acceptor=TlsAcceptor::from(server);
            let places=Arc::new(Semaphore::new(PLACES));
            let mut sessions=JoinSet::new();
            loop{
                tokio::select!{
                    ()=h2_stop.cancelled()=>break,
                    Some(result)=sessions.join_next()=>result.unwrap(),
                    socket=tcp.accept()=>{
                        let (stream,_)=socket.unwrap();
                        let Ok(place)=places.clone().try_acquire_owned() else{continue};
                        let handler=handler.clone();
                        let accept=acceptor.clone();
                        sessions.spawn(async move{
                            let Ok(stream)=accept.accept(stream).await else{return};
                            assert_eq!(stream.get_ref().1.alpn_protocol(),Some(b"h2".as_slice()));
                            let identity=parse_leaf_identity(stream.get_ref().1.peer_certificates().unwrap()).unwrap();
                            let _=serve_h2(stream,identity,addr,handler,Box::new(place)).await;
                        });
                    }
                }
            }
            sessions.shutdown().await;
        });
        Self {
            h2_port: addr.port(),
            h3_port,
            client,
            stop,
            tasks,
        }
    }

    async fn dial(
        &self,
        carrier: Carrier,
        role: Role,
        ticket: Option<&str>,
    ) -> Result<Socket, Error> {
        let limit = if role == Role::Control {
            MAX_CONTROL_MESSAGE_BYTES
        } else {
            MAX_FRAME_LEN
        };
        let tls = self.client.clone();
        match carrier {
            Carrier::H3 => connect("127.0.0.1", self.h3_port, tls, role, ticket, limit).await,
            Carrier::H2 => connect_h2("127.0.0.1", self.h2_port, tls, role, ticket, limit).await,
        }
    }

    async fn shutdown(mut self) {
        self.stop.cancel();
        while let Some(result) = self.tasks.join_next().await {
            result.unwrap();
        }
    }
}

#[tokio::test]
async fn authenticated_carriers_preserve_boundaries_and_close_reasons() {
    timeout(Duration::from_secs(20), async {
        let fixture = Fixture::start(
            "device",
            Arc::new(|incoming| {
                Box::pin(async move {
                    let limit = match incoming.role() {
                        Role::Control => {
                            assert!(incoming.ticket().is_none());
                            MAX_CONTROL_MESSAGE_BYTES
                        }
                        Role::Data => {
                            assert_eq!(incoming.ticket(), Some("fixture"));
                            MAX_FRAME_LEN
                        }
                    };
                    let Ok(mut socket) = incoming.accept(limit).await else {
                        return;
                    };
                    while let Some(Ok(message)) = socket.next().await {
                        let done = matches!(message, Message::Close(_));
                        socket.send(message).await.expect("server send");
                        if done {
                            break;
                        }
                    }
                })
            }),
        )
        .await;
        for carrier in [Carrier::H3, Carrier::H2] {
            for role in [Role::Control, Role::Data] {
                let mut socket = fixture
                    .dial(carrier, role, (role == Role::Data).then_some("fixture"))
                    .await
                    .unwrap_or_else(|e| panic!("{carrier:?} {role:?} handshake failed: {e}"));
                let large = match role {
                    Role::Control => Message::Text("a".repeat(MAX_CONTROL_MESSAGE_BYTES)),
                    Role::Data => Message::Binary(vec![0xa5; MAX_FRAME_LEN].into()),
                };
                for message in [
                    large.clone(),
                    Message::Ping(Bytes::from_static(b"hello")),
                    large,
                    Message::Close(Some((4001, "AUTH_EXPIRED".into()))),
                ] {
                    socket.send(message.clone()).await.unwrap();
                    assert_eq!(
                        socket
                            .next()
                            .await
                            .unwrap_or_else(|| panic!(
                                "{carrier:?} {role:?} unexpected EOF waiting for {message:?}"
                            ))
                            .unwrap(),
                        message
                    );
                }
                assert!(socket.next().await.is_none());
            }
        }
        fixture.shutdown().await;
    })
    .await
    .expect("wire exchanges timed out");
}

/// A device stays for days. It must not keep the place it was set up in, or a
/// listener could never serve more devices than it lets connect at once.
#[tokio::test]
async fn an_accepted_association_leaves_its_place_to_the_next() {
    timeout(Duration::from_secs(30), async {
        let fixture = Fixture::start(
            "device",
            Arc::new(|incoming| {
                Box::pin(async move {
                    if incoming.ticket() == Some("wait") {
                        return std::future::pending().await;
                    }
                    let mut socket = incoming.accept(MAX_FRAME_LEN).await.expect("accept");
                    while let Some(Ok(message)) = socket.next().await {
                        if socket.send(message).await.is_err() {
                            break;
                        }
                    }
                })
            }),
        )
        .await;
        for carrier in [Carrier::H3, Carrier::H2] {
            let mut open = Vec::new();
            for index in 0..PLACES * 2 {
                let socket = fixture.dial(carrier, Role::Data, Some("stay")).await;
                open.push(socket.unwrap_or_else(|e| panic!("{carrier:?} {index}: {e}")));
            }
            for (index, socket) in open.iter_mut().enumerate() {
                let sent = Message::Binary(vec![index as u8; 16].into());
                socket.send(sent.clone()).await.unwrap();
                assert_eq!(socket.next().await.unwrap().unwrap(), sent, "{carrier:?}");
            }
            // One that nobody has accepted does keep its place.
            // Over HTTP/3 one address has five eighths of them.
            let places = match carrier {
                Carrier::H3 => PLACES - PLACES / 4 - PLACES / 8,
                Carrier::H2 => PLACES,
            };
            let waiting: Vec<_> = (0..places)
                .map(|_| {
                    let (h2, h3, tls) = (fixture.h2_port, fixture.h3_port, fixture.client.clone());
                    tokio::spawn(async move {
                        let (role, ticket) = (Role::Data, Some("wait"));
                        let _ = match carrier {
                            Carrier::H3 => {
                                connect("127.0.0.1", h3, tls, role, ticket, MAX_FRAME_LEN).await
                            }
                            Carrier::H2 => {
                                connect_h2("127.0.0.1", h2, tls, role, ticket, MAX_FRAME_LEN).await
                            }
                        };
                    })
                })
                .collect();
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut late = Box::pin(fixture.dial(carrier, Role::Data, Some("stay")));
            let first = timeout(Duration::from_millis(500), &mut late).await;
            match carrier {
                Carrier::H2 => assert!(matches!(first, Ok(Err(_))), "no place is free"),
                // It asks again, and has the first place that comes back.
                Carrier::H3 => assert!(first.is_err(), "no place is free"),
            }
            for task in waiting {
                task.abort();
            }
            if matches!(carrier, Carrier::H3) {
                late.await.expect("a place is free again");
            }
        }
        fixture.shutdown().await;
    })
    .await
    .expect("associations timed out");
}

/// A device's second connection does not wait behind those that anyone can
/// open, or it would lose the session that it is being given.
#[tokio::test]
async fn a_device_finds_a_place_for_its_second_connection() {
    let handler: Handler = Arc::new(|incoming| {
        Box::pin(async move {
            if incoming.ticket() != Some("second") {
                return std::future::pending().await;
            }
            let _socket = incoming.accept(MAX_FRAME_LEN).await.expect("accept");
            std::future::pending::<()>().await;
        })
    });
    let fixture = Fixture::start("device", handler).await;
    let dial = |role, ticket| {
        let (port, tls) = (fixture.h3_port, fixture.client.clone());
        let limit = if role == Role::Control {
            MAX_CONTROL_MESSAGE_BYTES
        } else {
            MAX_FRAME_LEN
        };
        async move { connect("127.0.0.1", port, tls, role, ticket, limit).await }
    };
    // All that one address can have, and the last is a device's first one.
    let mut waiting = JoinSet::new();
    for _ in 1..PLACES - PLACES / 4 - PLACES / 8 {
        waiting.spawn(dial(Role::Data, Some("wait")));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    waiting.spawn(dial(Role::Control, None));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let soon = || timeout(Duration::from_millis(500), dial(Role::Data, Some("second")));
    let _second = soon().await.expect("a place").expect("accepted");
    assert!(soon().await.is_err(), "there was one second connection");
    waiting.shutdown().await;
    fixture.shutdown().await;
}

/// What still has a connection counts: a refused one until it is closed, and
/// after a session whatever the application gave for it.
#[tokio::test]
async fn a_connection_counts_until_it_is_closed() {
    timeout(Duration::from_secs(20), async {
        let admitted = Arc::new(Semaphore::new(1));
        let sessions = admitted.clone();
        let fixture = Fixture::start(
            "device",
            Arc::new(move |incoming| {
                let sessions = sessions.clone();
                Box::pin(async move {
                    if incoming.ticket() == Some("refuse") {
                        let _ = incoming.reject(429).await;
                        return;
                    }
                    let permit = sessions.try_acquire_owned().expect("one session");
                    let incoming = incoming.hold(Box::new(permit));
                    let mut socket = incoming.accept(MAX_FRAME_LEN).await.expect("accept");
                    let _ = socket.next().await;
                })
            }),
        )
        .await;
        let mut socket = fixture
            .dial(Carrier::H3, Role::Data, Some("stay"))
            .await
            .expect("dial");
        assert_eq!(admitted.available_permits(), 0);
        // The handler ends on this message, and the client stays.
        socket.send(Message::Binary(vec![1].into())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(admitted.available_permits(), 0, "the connection is open");
        drop(socket);
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert_eq!(admitted.available_permits(), 1);
        fixture.shutdown().await;
    })
    .await
    .expect("counting timed out");
}

/// Send many small messages, then read as many from the peer. Neither side
/// reads until everything has arrived.
async fn exchange_unread_burst(socket: &mut Socket, count: u32) -> Result<u32, Error> {
    let body = |index: u32| {
        let mut body = vec![0; 40];
        body[..4].copy_from_slice(&index.to_be_bytes());
        Message::Binary(body.into())
    };
    for index in 0..count {
        socket.send(body(index)).await?;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for index in 0..count {
        match socket.next().await {
            Some(message) => assert_eq!(message?, body(index)),
            None => return Ok(index),
        }
    }
    Ok(count)
}

/// Both ends choose their own sender, so a BBR pair must carry the same bytes
/// in the same order as the default.
#[tokio::test]
async fn h3_carries_bulk_messages_with_bbr_on_both_ends() {
    const COUNT: usize = 64;
    let bbr = QuicProfile {
        windows: WindowProfile::Large,
        congestion: MasqueCongestion::Bbr,
        follow_network: false,
    };
    timeout(Duration::from_secs(20), async {
        let fixture = Fixture::start_quic(
            "device",
            Arc::new(|incoming| {
                Box::pin(async move {
                    let mut socket = incoming
                        .accept_with_profile(MAX_FRAME_LEN, WindowProfile::Large)
                        .await
                        .expect("accept");
                    while let Some(Ok(message)) = socket.next().await {
                        if !matches!(message, Message::Binary(_))
                            || socket.send(message).await.is_err()
                        {
                            break;
                        }
                    }
                })
            }),
            bbr,
        )
        .await;
        let mut socket = connect_with_profile(
            "127.0.0.1",
            fixture.h3_port,
            fixture.client.clone(),
            Role::Data,
            Some("fixture"),
            MAX_FRAME_LEN,
            bbr,
        )
        .await
        .expect("dial");
        for index in 0..COUNT {
            let sent = Bytes::from(vec![index as u8; 60_000]);
            socket.send(Message::Binary(sent.clone())).await.unwrap();
            let received = socket.next().await.expect("open").expect("echo");
            assert_eq!(received, Message::Binary(sent));
        }
        drop(socket);
        fixture.shutdown().await;
    })
    .await
    .expect("BBR echo timed out");
}

/// Forward datagrams to `server` and back. Each message on `moves` changes
/// the address the server sees, as when a client changes network.
async fn moving_path(server: u16, mut moves: mpsc::Receiver<()>) -> u16 {
    let bind = || tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
    let near = bind().await.unwrap();
    let mut far = bind().await.unwrap();
    far.connect((Ipv4Addr::LOCALHOST, server)).await.unwrap();
    let port = near.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut client = None;
        let (mut out, mut back) = (vec![0; 65_535], vec![0; 65_535]);
        loop {
            tokio::select! {
                received = near.recv_from(&mut out) => {
                    let (len, from) = received.unwrap();
                    client = Some(from);
                    let _ = far.send(&out[..len]).await;
                }
                received = far.recv(&mut back) => {
                    if let (Ok(len), Some(client)) = (received, client) {
                        near.send_to(&back[..len], client).await.unwrap();
                    }
                }
                moved = moves.recv() => {
                    if moved.is_none() {
                        return;
                    }
                    // The old address is gone, with whatever was on its way.
                    far = bind().await.unwrap();
                    far.connect((Ipv4Addr::LOCALHOST, server)).await.unwrap();
                }
            }
        }
    });
    port
}

/// A device keeps its HTTP/3 connection when its address changes, if the
/// relay allows it. Without that the relay ignores the new address.
#[tokio::test]
async fn h3_moves_to_another_address_only_where_the_relay_allows_it() {
    timeout(Duration::from_secs(30), async {
        for follow_network in [true, false] {
            let quic = QuicProfile {
                follow_network,
                ..WindowProfile::Standard.into()
            };
            let fixture = Fixture::start_quic(
                "device",
                Arc::new(|incoming| {
                    Box::pin(async move {
                        let mut socket = incoming.accept(MAX_FRAME_LEN).await.expect("accept");
                        while let Some(Ok(message)) = socket.next().await {
                            if socket.send(message).await.is_err() {
                                break;
                            }
                        }
                    })
                }),
                quic,
            )
            .await;
            let (moves, moved) = mpsc::channel(1);
            let port = moving_path(fixture.h3_port, moved).await;
            let mut socket = connect_with_profile(
                "127.0.0.1",
                port,
                fixture.client.clone(),
                Role::Data,
                Some("fixture"),
                MAX_FRAME_LEN,
                quic,
            )
            .await
            .expect("dial");
            for index in 0..3u8 {
                let sent = Message::Binary(Bytes::from(vec![index; 60_000]));
                socket.send(sent.clone()).await.unwrap();
                let echo = timeout(Duration::from_secs(5), socket.next()).await;
                if index == 0 || follow_network {
                    let received = echo.expect("still connected").expect("open");
                    assert_eq!(received.expect("echo"), sent);
                } else {
                    assert!(echo.is_err(), "the relay answers only the first address");
                    break;
                }
                moves.send(()).await.unwrap();
            }
            // Its peer may never hear of the close, so do not wait for it.
            drop(socket);
            if follow_network {
                fixture.shutdown().await;
            }
        }
    })
    .await
    .expect("moving echo timed out");
}

/// Busy tunnels carry many acknowledgements and credit updates. On a distant
/// link they arrive together, so the HTTP/2 allowance for small frames has to
/// follow the negotiated window. A standard connection keeps its small one.
#[tokio::test]
async fn h2_small_message_allowance_follows_the_negotiated_window() {
    const BURST: u32 = 4_000;
    timeout(Duration::from_secs(20), async {
        for profile in [WindowProfile::Large, WindowProfile::Standard] {
            let (result, mut results) = mpsc::channel(1);
            let fixture = Fixture::start(
                "device",
                Arc::new(move |incoming| {
                    let result = result.clone();
                    Box::pin(async move {
                        let mut socket = incoming
                            .accept_with_profile(MAX_FRAME_LEN, profile)
                            .await
                            .expect("accept");
                        // Data flows only once both ends have their window.
                        socket.next().await.expect("open").expect("ready");
                        let _ = result
                            .send(exchange_unread_burst(&mut socket, BURST).await)
                            .await;
                        // Keep the stream until the client has read its burst.
                        let _ = socket.next().await;
                    })
                }),
            )
            .await;
            let mut socket = connect_h2_with_profile(
                "127.0.0.1",
                fixture.h2_port,
                fixture.client.clone(),
                Role::Data,
                Some("fixture"),
                MAX_FRAME_LEN,
                profile,
            )
            .await
            .expect("dial");
            let ready = Message::Binary(Bytes::from_static(b"ready"));
            socket.send(ready).await.expect("ready");
            let client = exchange_unread_burst(&mut socket, BURST).await;
            if profile == WindowProfile::Large {
                assert_eq!(client.expect("client keeps the connection"), BURST);
                let server = results.recv().await.expect("server result");
                assert_eq!(server.expect("server keeps the connection"), BURST);
            } else {
                assert!(
                    !matches!(client, Ok(BURST)),
                    "the small bound still applies"
                );
            }
            drop(socket);
            fixture.shutdown().await;
        }
    })
    .await
    .expect("burst timed out");
}

#[tokio::test]
async fn wrong_certificate_role_never_reaches_device_admission() {
    timeout(Duration::from_secs(15), async {
        let admitted = Arc::new(AtomicUsize::new(0));
        let count = admitted.clone();
        let fixture = Fixture::start(
            "peer",
            Arc::new(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {})
            }),
        )
        .await;
        for carrier in [Carrier::H3, Carrier::H2] {
            let result = fixture.dial(carrier, Role::Control, None).await;
            assert!(result.is_err() && !matches!(result, Err(Error::Unavailable)));
        }
        fixture.shutdown().await;
        assert_eq!(admitted.load(Ordering::SeqCst), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn refusal_is_explicit_and_retains_retry_hint_on_each_carrier() {
    timeout(Duration::from_secs(15), async {
        let fixture = Fixture::start(
            "device",
            Arc::new(|incoming| {
                Box::pin(async move {
                    incoming.reject(429).await.unwrap();
                })
            }),
        )
        .await;
        for carrier in [Carrier::H3, Carrier::H2] {
            let result = fixture.dial(carrier, Role::Data, Some("fixture")).await;
            match result {
                Err(Error::Refused {
                    status: 429,
                    retry_after_ms: Some(1000),
                }) => {}
                Err(err) => panic!("{carrier:?} returned {err:?}"),
                Ok(_) => panic!("refused association accepted"),
            }
        }
        fixture.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn closing_the_sink_sends_one_terminal_message() {
    timeout(Duration::from_secs(12), async {
        let fixture = Fixture::start(
            "device",
            Arc::new(|incoming| {
                Box::pin(async move {
                    let mut socket = incoming.accept(MAX_CONTROL_MESSAGE_BYTES).await.unwrap();
                    assert_eq!(socket.next().await.unwrap().unwrap(), Message::Close(None));
                    assert!(socket.next().await.is_none());
                    socket.close().await.unwrap();
                })
            }),
        )
        .await;
        for carrier in [Carrier::H3, Carrier::H2] {
            let mut socket = fixture.dial(carrier, Role::Control, None).await.unwrap();
            socket.close().await.unwrap();
            socket.close().await.unwrap();
            assert!(socket.send(Message::Text(String::new())).await.is_err());
            assert_eq!(socket.next().await.unwrap().unwrap(), Message::Close(None));
            assert!(socket.next().await.is_none());
        }
        fixture.shutdown().await;
    })
    .await
    .expect("close timed out");
}

const SATURATED_PACKET_BYTES: usize = 64 * 1024;
const TAIL_PACKET_TAG: u8 = 0xee;

fn saturated_packet(tag: u8) -> Message {
    Message::Binary(Bytes::from(vec![tag; SATURATED_PACKET_BYTES]))
}

#[tokio::test]
async fn split_auto_pong_survives_a_stalled_data_write_on_both_carriers() {
    for carrier in [Carrier::H2, Carrier::H3] {
        timeout(Duration::from_secs(12), async {
            // Let the handler hand the accepted socket to this test. The
            // server side deliberately does not poll it until the client has
            // observed a real Pending send below.
            let (accepted_tx, mut accepted_rx) = mpsc::channel::<(Socket, oneshot::Sender<()>)>(1);
            let handler: Handler = Arc::new(move |incoming| {
                let accepted_tx = accepted_tx.clone();
                Box::pin(async move {
                    let (done_tx, done_rx) = oneshot::channel();
                    let socket = incoming.accept(MAX_FRAME_LEN).await.unwrap();
                    accepted_tx.send((socket, done_tx)).await.unwrap();
                    // H2 closes the carrier when its handler returns.
                    done_rx.await.unwrap();
                })
            });
            let fixture = Fixture::start("device", handler).await;
            let (stalled_tx, stalled_rx) = oneshot::channel::<()>();
            let (resume_tx, resume_rx) = oneshot::channel::<()>();
            let mut client = fixture
                .dial(carrier, Role::Data, Some("fixture"))
                .await
                .unwrap_or_else(|error| panic!("{carrier:?} handshake failed: {error}"));
            let (mut server, done_tx) = timeout(Duration::from_secs(2), accepted_rx.recv())
                .await
                .expect("server admission timed out")
                .expect("server admission channel closed");

            client.enable_auto_pong();
            let (mut writer, mut reader) = client.split();
            let ping = Bytes::from_static(b"overlap");
            let reader_ping = ping.clone();

            let mut reader_task = tokio::spawn(async move {
                assert_eq!(
                    reader.next().await.unwrap().unwrap(),
                    Message::Ping(reader_ping)
                );
                reader
            });

            let writer_task = tokio::spawn(async move {
                for tag in 1..=3 {
                    writer.send(saturated_packet(tag)).await.unwrap();
                }
                // Four 64 KiB payloads plus framing exceed the 256 KiB
                // stream window. Observe Pending without a timer that
                // might itself wake a writer stranded by a missing signal.
                {
                    let mut fourth = std::pin::pin!(writer.send(saturated_packet(4)));
                    let initial = poll_fn(|cx| Poll::Ready(fourth.as_mut().poll(cx))).await;
                    assert!(initial.is_pending());
                    stalled_tx.send(()).unwrap();
                    fourth.await.unwrap();
                }

                // The server releases this tail only after seeing the Pong.
                resume_rx.await.unwrap();
                writer
                    .send(saturated_packet(TAIL_PACKET_TAG))
                    .await
                    .unwrap();
                writer.send(Message::Close(None)).await.unwrap();
            });

            stalled_rx.await.unwrap();
            server.send(Message::Ping(ping.clone())).await.unwrap();
            // The stream reports the Ping only after its Pong has flushed.
            // Time the join handle, so neither socket task inherits a timer.
            assert!(
                timeout(Duration::from_millis(50), &mut reader_task)
                    .await
                    .is_err(),
                "Ping completed while both the data and Pong were still blocked"
            );
            for tag in 1..=4 {
                assert_eq!(server.next().await.unwrap().unwrap(), saturated_packet(tag));
            }
            assert_eq!(server.next().await.unwrap().unwrap(), Message::Pong(ping));
            resume_tx.send(()).unwrap();
            assert_eq!(
                server.next().await.unwrap().unwrap(),
                saturated_packet(TAIL_PACKET_TAG)
            );
            assert_eq!(server.next().await.unwrap().unwrap(), Message::Close(None));
            server.send(Message::Close(None)).await.unwrap();
            writer_task.await.unwrap();
            let mut reader = reader_task.await.unwrap();
            assert_eq!(reader.next().await.unwrap().unwrap(), Message::Close(None));
            done_tx.send(()).unwrap();
            fixture.shutdown().await;
        })
        .await
        .unwrap_or_else(|_| panic!("{carrier:?} split auto-Pong case timed out"));
    }
}

#[tokio::test]
async fn automatic_pongs_keep_the_original_ping_visible_to_silence_detection() {
    timeout(Duration::from_secs(12), async {
        let fixture = Fixture::start(
            "device",
            Arc::new(|incoming| {
                Box::pin(async move {
                    let mut socket = incoming.accept(MAX_CONTROL_MESSAGE_BYTES).await.unwrap();
                    let bytes = Bytes::from_static(b"fixture");
                    for _ in 0..3 {
                        socket.send(Message::Ping(bytes.clone())).await.unwrap();
                        assert_eq!(
                            socket.next().await.unwrap().unwrap(),
                            Message::Pong(bytes.clone())
                        );
                    }
                    socket.close().await.unwrap();
                })
            }),
        )
        .await;
        for carrier in [Carrier::H3, Carrier::H2] {
            let mut socket = fixture.dial(carrier, Role::Control, None).await.unwrap();
            socket.enable_auto_pong();
            let (_writer, mut reader) = socket.split();
            for _ in 0..3 {
                assert_eq!(
                    reader.next().await.unwrap().unwrap(),
                    Message::Ping(Bytes::from_static(b"fixture"))
                );
            }
            assert_eq!(reader.next().await.unwrap().unwrap(), Message::Close(None));
        }
        fixture.shutdown().await;
    })
    .await
    .expect("automatic pong timed out");
}

/// Nothing tells a device over HTTP/3 that its relay's process has gone.  The
/// next process at that address does, once the device sends something, if it
/// has the secret of the first.
#[tokio::test]
async fn a_restarted_listener_ends_the_connections_of_the_one_before() {
    timeout(Duration::from_secs(30), async {
        assert!(hears_of_the_restart(b"the listener's key").await);
        assert!(!hears_of_the_restart(b"another key").await);
    })
    .await
    .expect("a device hears of the restart or not");
}

async fn hears_of_the_restart(successor: &[u8]) -> bool {
    let (tls, client) = certificates("device");
    let handler: Handler = Arc::new(|incoming| {
        Box::pin(async move {
            let Ok(mut socket) = incoming.accept(MAX_CONTROL_MESSAGE_BYTES).await else {
                return;
            };
            while let Some(Ok(message)) = socket.next().await {
                socket.send(message).await.expect("echo");
            }
        })
    });
    let stop = CancellationToken::new();
    let mut tasks = JoinSet::new();
    let mut listen = |key: &[u8]| {
        let server = Server::bind_after_restart(
            (Ipv4Addr::LOCALHOST, 0).into(),
            tls.clone(),
            PLACES,
            WindowProfile::Standard,
            Some(&RestartSecret::derive(key, b"relay")),
        )
        .expect("bind");
        let address = server.local_addr();
        tasks.spawn(server.serve(handler.clone(), CancellationToken::new(), stop.clone()));
        address
    };
    // Packets go to the first listener, and to its successor from one moment
    // on, as when a process is killed and another takes its port.
    let (first, second) = (listen(b"the listener's key"), listen(successor));
    let front = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let back = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = front.local_addr().unwrap().port();
    let (switch, mut to) = watch::channel(first);
    let path = tokio::spawn(async move {
        let (mut out, mut home) = ([0; 2048], [0; 2048]);
        let mut device = None;
        loop {
            tokio::select! {
                Ok((length, from)) = front.recv_from(&mut out) => {
                    device = Some(from);
                    let to = *to.borrow_and_update();
                    back.send_to(&out[..length], to).await.unwrap();
                }
                Ok((length, from)) = back.recv_from(&mut home) => {
                    if from == *to.borrow() && let Some(device) = device {
                        front.send_to(&home[..length], device).await.unwrap();
                    }
                }
            }
        }
    });

    let limit = MAX_CONTROL_MESSAGE_BYTES;
    let mut socket = connect("127.0.0.1", port, client, Role::Control, None, limit)
        .await
        .expect("connect");
    let ping = Message::Ping(Bytes::from_static(b"still there?"));
    socket.send(ping.clone()).await.unwrap();
    assert_eq!(socket.next().await.unwrap().unwrap(), ping);

    switch.send_replace(second);
    let _ = socket.send(ping).await;
    let heard = match timeout(Duration::from_secs(3), socket.next()).await {
        Err(_) => false,
        Ok(None | Some(Err(_))) => true,
        Ok(Some(Ok(message))) => panic!("the successor answered {message:?}"),
    };
    path.abort();
    stop.cancel();
    tasks.shutdown().await;
    heard
}

/// A busy relay may need longer for a handshake than a device waits for a
/// silent one.  Once the relay has answered, the device stays.
#[tokio::test]
async fn a_device_waits_for_a_relay_that_has_answered() {
    timeout(Duration::from_secs(20), async {
        // The answer arrives, and what the device says to it for 3 s does not.
        let started = std::time::Instant::now();
        assert!(joins_over_a_path_that_stalls(Duration::from_secs(3)).await);
        assert!(started.elapsed() >= Duration::from_secs(3));
    })
    .await
    .expect("the device joins");
}

/// The path carries the first packets both ways, then nothing towards the
/// relay for `stall`.
async fn joins_over_a_path_that_stalls(stall: Duration) -> bool {
    let (tls, client) = certificates("device");
    let handler: Handler = Arc::new(|incoming| {
        Box::pin(async move {
            if let Ok(mut socket) = incoming.accept(MAX_CONTROL_MESSAGE_BYTES).await {
                while let Some(Ok(_)) = socket.next().await {}
            }
        })
    });
    let stop = CancellationToken::new();
    let server = Server::bind_with_profile(
        (Ipv4Addr::LOCALHOST, 0).into(),
        tls,
        PLACES,
        WindowProfile::Standard,
    )
    .expect("bind");
    let relay = server.local_addr();
    let mut tasks = JoinSet::new();
    tasks.spawn(server.serve(handler, CancellationToken::new(), stop.clone()));
    let front = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let back = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = front.local_addr().unwrap().port();
    let path = tokio::spawn(async move {
        let (mut out, mut home) = ([0; 2048], [0; 2048]);
        let mut device = None;
        let mut answered = None;
        loop {
            tokio::select! {
                Ok((length, from)) = front.recv_from(&mut out) => {
                    device = Some(from);
                    let stalled = answered
                        .is_some_and(|since: std::time::Instant| since.elapsed() < stall);
                    if !stalled {
                        back.send_to(&out[..length], relay).await.unwrap();
                    }
                }
                Ok((length, _)) = back.recv_from(&mut home) => {
                    answered.get_or_insert_with(std::time::Instant::now);
                    front.send_to(&home[..length], device.unwrap()).await.unwrap();
                }
            }
        }
    });
    let limit = MAX_CONTROL_MESSAGE_BYTES;
    let joined = connect("127.0.0.1", port, client, Role::Control, None, limit).await;
    path.abort();
    stop.cancel();
    tasks.shutdown().await;
    joined.is_ok()
}
