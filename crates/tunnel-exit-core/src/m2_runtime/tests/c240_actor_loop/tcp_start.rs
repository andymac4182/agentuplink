//! M6-C846: `connection.tcp_slow_start` through the real connect path over
//! mTLS and loopback sockets.
use super::http_body_zstd::answer_hello;
use super::*;
use tunnel_tcp_start::Mode;

const WITHIN: Duration = Duration::from_secs(30);

/// How many sockets got a decision.
fn decided(config: &SessionConfig) -> Option<u64> {
    config.connection.tcp_start_counts().map(|counts| {
        // With `--nocapture` this shows which decision it was.
        println!("{counts:?}");
        counts.reno
            + counts.short_rtt
            + counts.not_cubic
            + counts.finite_ssthresh
            + counts.no_rtt
            + counts.unsupported
            + counts.lookup_failed
            + counts.set_failed
    })
}

/// The control socket and every data socket get one decision, in counters
/// that outlive the session. With the default there are no counters.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_start_default_leaves_the_session_sockets_alone() {
    connect_with(Mode::System).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_start_opt_in_reaches_every_session_socket() {
    connect_with(Mode::UntilLoss).await;
}

async fn connect_with(mode: Mode) {
    let script = Script {
        // The refused data dial ends the attempt.
        steps: vec![Step::Refuse {
            status: 503,
            retry_after_seconds: None,
        }],
        ..Script::default()
    };
    let mut config = SessionConfig::default();
    config.connection.tcp_slow_start = mode;
    let (listener, router, tls, transport, candidate) =
        Candidate::prepare(&mut config, Arc::new(script))
            .await
            .expect("listener");
    let (offered, _) = watch::channel(None);
    let control = move |ws: axum::extract::ws::WebSocketUpgrade| {
        let offered = offered.clone();
        async move {
            ws.protocols([crate::CONTROL_SUBPROTOCOL])
                .on_upgrade(move |socket| answer_hello(socket, 0, offered))
        }
    };
    let router = router.route("/v1/device/control", axum::routing::get(control));
    let mut candidate = candidate.serve(listener, router, tls);
    let options = crate::SessionConnectOptions::new(config.clone(), transport);
    timeout(
        WITHIN,
        connect_m2(
            options,
            Box::new(ServiceHandlers::default()),
            Box::new(DefaultStatusProjection::default()),
            &AtomicBool::new(false),
        ),
    )
    .await
    .expect("connect is bounded")
    .expect_err("the data socket is refused");
    let dials = candidate.script.dials.load(Ordering::SeqCst) as u64;
    assert!(dials > 0);
    let expected = (mode == Mode::UntilLoss).then_some(1 + dials);
    assert_eq!(decided(&config), expected);
    candidate.finish().await.expect("listener stops");
}

/// The same for HTTP/2 MASQUE.
#[cfg(feature = "masque")]
#[tokio::test]
async fn tcp_start_default_leaves_the_http2_masque_socket_alone() {
    masque_h2_with(Mode::System).await;
}

#[cfg(feature = "masque")]
#[tokio::test]
async fn tcp_start_opt_in_reaches_the_http2_masque_socket() {
    masque_h2_with(Mode::UntilLoss).await;
}

#[cfg(feature = "masque")]
async fn masque_h2_with(mode: Mode) {
    use tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES;
    let mut config = SessionConfig::default();
    config.connection.tcp_slow_start = mode;
    config.connection.transport = crate::ConnectionTransport::MasqueH2;
    let (listener, _, tls, transport, _candidate) =
        Candidate::prepare(&mut config, Arc::new(Script::default()))
            .await
            .expect("listener");
    let address = listener.local_addr().expect("address");
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let relay = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
            .accept(stream)
            .await
            .expect("TLS");
        let chain = stream.get_ref().1.peer_certificates().expect("a chain");
        let identity = tunnel_identity::parse_leaf_identity(chain).expect("identity");
        let echo: tunnel_masque::Handler = Arc::new(|incoming| {
            Box::pin(async move {
                let accepted = incoming.accept(MAX_CONTROL_MESSAGE_BYTES).await;
                let mut socket = accepted.expect("accept");
                while let Some(Ok(message)) = socket.next().await {
                    if socket.send(message).await.is_err() {
                        break;
                    }
                }
            })
        });
        let _ = tunnel_masque::serve_h2(stream, identity, address, echo, Box::new(())).await;
    });
    let url = Url::parse(&config.relay_url).expect("url");
    let mut socket = timeout(
        WITHIN,
        crate::open_socket(
            &url,
            transport,
            None,
            crate::CONTROL_SUBPROTOCOL,
            MAX_CONTROL_MESSAGE_BYTES,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("bounded")
    .expect("MASQUE over HTTP/2");
    let sent = Message::text("x".repeat(1000));
    socket.send(sent.clone()).await.expect("send");
    assert_eq!(socket.next().await.expect("open").expect("echo"), sent);
    assert_eq!(decided(&config), (mode == Mode::UntilLoss).then_some(1));
    drop(socket);
    timeout(WITHIN, relay)
        .await
        .expect("bounded")
        .expect("relay");
}
