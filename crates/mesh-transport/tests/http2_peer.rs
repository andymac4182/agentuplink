#![cfg(feature = "http2")]

use std::{
    error::Error as StdError,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use mesh_transport::http2::{self, ClientTls, Error, Limits, PeerIdentity, ServerTls};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::Instant,
};
use tokio_rustls::TlsAcceptor;

type TestResult<T = ()> = Result<T, Box<dyn StdError + Send + Sync>>;

const SERVER_NAME: &str = "peer.example.test";

struct Pki {
    root: Certificate,
    server: Certificate,
    server_key: KeyPair,
    client: Certificate,
    client_key: KeyPair,
}

impl Pki {
    fn new() -> Self {
        let root_key = KeyPair::generate().expect("root key");
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params
            .self_signed(&root_key)
            .expect("root certificate");
        let issuer = rcgen::Issuer::from_params(&root_params, root_key);
        let issue = |name: &str, usage| {
            let key = KeyPair::generate().expect("leaf key");
            let mut params = CertificateParams::new(vec![name.to_owned()]).expect("leaf params");
            params.extended_key_usages = vec![usage];
            let certificate = params.signed_by(&key, &issuer).expect("leaf certificate");
            (certificate, key)
        };
        let (server, server_key) = issue(SERVER_NAME, ExtendedKeyUsagePurpose::ServerAuth);
        let (client, client_key) =
            issue("client.example.test", ExtendedKeyUsagePurpose::ClientAuth);
        Self {
            root,
            server,
            server_key,
            client,
            client_key,
        }
    }

    fn server_config(&self) -> ServerConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.root.der().clone()).expect("client root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .expect("client verifier");
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.server.der().clone()], key_der(&self.server_key))
            .expect("server config")
    }

    fn client_config(&self, trust: &Certificate, with_identity: bool) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(trust.der().clone()).expect("server root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots);
        if with_identity {
            builder
                .with_client_auth_cert(vec![self.client.der().clone()], key_der(&self.client_key))
                .expect("client config")
        } else {
            builder.with_no_client_auth()
        }
    }
}

fn key_der(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
}

fn server_name(name: &str) -> ServerName<'static> {
    ServerName::try_from(name.to_owned()).expect("server name")
}

fn short_limits() -> Limits {
    Limits {
        max_concurrent_streams: 16,
        max_header_list_bytes: 8 * 1024,
        stream_window_bytes: 16 * 1024,
        connection_window_bytes: 64 * 1024,
        max_send_buffer_bytes: 16 * 1024,
        max_chunk_bytes: 4 * 1024,
        stream_idle_timeout: Duration::from_secs(3),
    }
}

async fn client_tls_error(
    client_config: ClientConfig,
    server_config: ServerConfig,
    name: &str,
) -> Option<Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("listener address");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let tls = ServerTls::new(Arc::new(server_config));
        let _ = tls
            .accept(socket, Instant::now() + Duration::from_secs(3))
            .await;
    });
    let socket = TcpStream::connect(address).await.expect("connect");
    let tls = ClientTls::new(Arc::new(client_config), server_name(name));
    let result = tls
        .connect(socket, Instant::now() + Duration::from_secs(3))
        .await;
    let _ = server.await;
    result.err()
}

async fn server_tls_error(
    client_config: ClientConfig,
    server_config: ServerConfig,
    name: &str,
) -> Option<Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("listener address");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        ServerTls::new(Arc::new(server_config))
            .accept(socket, Instant::now() + Duration::from_secs(3))
            .await
            .map(|_| ())
            .err()
    });
    let socket = TcpStream::connect(address).await.expect("connect");
    let tls = ClientTls::new(Arc::new(client_config), server_name(name));
    let _ = tls
        .connect(socket, Instant::now() + Duration::from_secs(3))
        .await;
    server.await.expect("server task")
}

async fn authenticated_pair(
    pki: &Pki,
    limits: Limits,
) -> TestResult<(
    http2::Client,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
    http2::ServerConnection<tokio_rustls::server::TlsStream<TcpStream>>,
    PeerIdentity,
    PeerIdentity,
)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server_tls = ServerTls::new(Arc::new(pki.server_config()));
    let server_task = tokio::spawn(async move {
        let (socket, _) = listener
            .accept()
            .await
            .map_err(|error| Error::Transport(error.to_string()))?;
        let (peer, tls) = server_tls
            .accept(socket, Instant::now() + Duration::from_secs(3))
            .await?;
        http2::server_handshake(tls, peer, limits, Instant::now() + Duration::from_secs(3)).await
    });

    let socket = TcpStream::connect(address).await?;
    let client_tls = ClientTls::new(
        Arc::new(pki.client_config(&pki.root, true)),
        server_name(SERVER_NAME),
    );
    let (client_peer, tls) = client_tls
        .connect(socket, Instant::now() + Duration::from_secs(3))
        .await?;
    let client = http2::client_handshake(
        tls,
        client_peer.clone(),
        limits,
        Instant::now() + Duration::from_secs(3),
    )
    .await?;
    let client_driver = tokio::spawn(client.driver);
    let server = server_task.await??;
    Ok((
        client.client,
        client_driver,
        server,
        client.peer_identity,
        client_peer,
    ))
}

#[tokio::test]
async fn tls_uses_independent_caller_configs_and_rejects_invalid_authentication() {
    let first = Pki::new();
    let second = Pki::new();
    let valid = tokio::join!(
        client_tls_error(
            first.client_config(&first.root, true),
            first.server_config(),
            SERVER_NAME,
        ),
        client_tls_error(
            second.client_config(&second.root, true),
            second.server_config(),
            SERVER_NAME,
        )
    );
    assert!(valid.0.is_none());
    assert!(valid.1.is_none());

    assert!(matches!(
        server_tls_error(
            first.client_config(&first.root, false),
            first.server_config(),
            SERVER_NAME,
        )
        .await,
        Some(Error::Authentication(_))
    ));

    assert!(matches!(
        client_tls_error(
            first.client_config(&second.root, true),
            first.server_config(),
            SERVER_NAME,
        )
        .await,
        Some(Error::Authentication(_))
    ));

    assert!(matches!(
        client_tls_error(
            first.client_config(&first.root, true),
            first.server_config(),
            "wrong.example.test",
        )
        .await,
        Some(Error::Authentication(_))
    ));

    let mut incompatible = first.server_config();
    incompatible.alpn_protocols = vec![b"h3".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("listener address");
    let acceptor = TlsAcceptor::from(Arc::new(incompatible));
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let _ = acceptor.accept(socket).await;
    });
    let socket = TcpStream::connect(address).await.expect("connect");
    let client = ClientTls::new(
        Arc::new(first.client_config(&first.root, true)),
        server_name(SERVER_NAME),
    );
    let incompatible_result = client
        .connect(socket, Instant::now() + Duration::from_secs(3))
        .await;
    let _ = server.await;
    assert!(matches!(incompatible_result, Err(Error::Alpn)));

    let client_debug = format!(
        "{:?}",
        ClientTls::new(
            Arc::new(first.client_config(&first.root, true)),
            server_name(SERVER_NAME),
        )
    );
    let server_debug = format!("{:?}", ServerTls::new(Arc::new(first.server_config())));
    assert!(!client_debug.contains("PRIVATE KEY"));
    assert!(!server_debug.contains("PRIVATE KEY"));
}

#[tokio::test]
async fn authenticated_http2_multiplexes_with_backpressure_refusal_and_goaway() -> TestResult {
    let pki = Pki::new();
    let limits = short_limits();
    let (client, driver_task, mut server, _, client_peer) = authenticated_pair(&pki, limits)
        .await
        .map_err(|error| format!("authenticated pair: {error}"))?;

    assert_eq!(client_peer.leaf().as_ref(), pki.server.der().as_ref());
    assert!(
        !format!("{client_peer:?}").contains("PRIVATE KEY"),
        "identity diagnostics must not contain key material"
    );
    assert_eq!(
        server.peer_identity().leaf().as_ref(),
        pki.client.der().as_ref()
    );

    let mut refused = client
        .open(Request::builder().uri("/refuse").body(())?)
        .await
        .map_err(|error| format!("open refused request: {error}"))?;
    let mut capacity = client
        .open(Request::builder().uri("/capacity").body(())?)
        .await
        .map_err(|error| format!("open capacity request: {error}"))?;
    let mut bulk = client
        .open(Request::builder().uri("/bulk").body(())?)
        .await
        .map_err(|error| format!("open bulk request: {error}"))?;
    let mut sibling = client
        .open(Request::builder().uri("/sibling").body(())?)
        .await
        .map_err(|error| format!("open sibling request: {error}"))?;
    refused
        .finish()
        .await
        .map_err(|error| format!("finish refused request: {error}"))?;
    capacity
        .finish()
        .await
        .map_err(|error| format!("finish capacity request: {error}"))?;
    bulk.finish()
        .await
        .map_err(|error| format!("finish bulk request: {error}"))?;
    sibling
        .finish()
        .await
        .map_err(|error| format!("finish sibling request: {error}"))?;

    let sent_bulk = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();
    let mut admitted = 0;
    let mut refused_once = false;
    let mut capacity_refused = false;
    while admitted < 2 || !refused_once || !capacity_refused {
        let pending = server
            .accept()
            .await
            .map_err(|error| format!("accept request: {error}"))?
            .expect("connection remains open");
        assert_eq!(
            pending.peer_identity().leaf().as_ref(),
            pki.client.der().as_ref(),
            "caller policy can inspect the authenticated peer before admission"
        );
        match pending.request().uri().path() {
            "/refuse" => {
                pending.refuse();
                refused_once = true;
            }
            "/capacity" => {
                pending.refuse_capacity();
                capacity_refused = true;
            }
            "/bulk" => {
                let (_, stream) = pending.admit();
                let progress = sent_bulk.clone();
                tasks.spawn(async move {
                    let (mut send, mut recv) = stream.split();
                    send.send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("response"),
                    )
                    .await?;
                    while recv.recv_chunk().await?.is_some() {}
                    for _ in 0..64 {
                        send.send_chunk(Bytes::from(vec![b'x'; limits.max_chunk_bytes]))
                            .await?;
                        progress.fetch_add(1, Ordering::Release);
                    }
                    send.finish().await
                });
                admitted += 1;
            }
            "/sibling" => {
                let (_, stream) = pending.admit();
                tasks.spawn(async move {
                    let (mut send, mut recv) = stream.split();
                    send.send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("response"),
                    )
                    .await?;
                    while recv.recv_chunk().await?.is_some() {}
                    send.send_chunk(Bytes::from_static(b"healthy sibling"))
                        .await?;
                    send.finish().await
                });
                admitted += 1;
            }
            path => panic!("unexpected request path {path}"),
        }
        if admitted == 2 && refused_once && capacity_refused {
            server.graceful_shutdown();
            break;
        }
    }
    let server_driver = tokio::spawn(async move {
        while let Some(pending) = server.accept().await? {
            pending.refuse();
        }
        Ok::<(), Error>(())
    });

    assert!(matches!(refused.recv_response().await, Err(Error::Refused)));
    assert!(matches!(
        capacity.recv_response().await,
        Err(Error::Capacity)
    ));
    assert_eq!(
        bulk.recv_response()
            .await
            .map_err(|error| format!("bulk response head: {error}"))?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        sibling
            .recv_response()
            .await
            .map_err(|error| format!("sibling response head: {error}"))?
            .status(),
        StatusCode::OK
    );

    let mut sibling_body = Vec::new();
    while let Some(chunk) = sibling
        .recv_chunk()
        .await
        .map_err(|error| format!("sibling response body: {error}"))?
    {
        sibling_body.extend_from_slice(&chunk);
    }
    assert_eq!(sibling_body, b"healthy sibling");

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        sent_bulk.load(Ordering::Acquire) < 64,
        "the stalled reader should hold response DATA behind the receive window"
    );

    let late = client.open(Request::builder().uri("/late").body(())?).await;
    assert!(matches!(late, Err(Error::GoAway)));

    let mut received = 0_usize;
    while let Some(chunk) = bulk
        .recv_chunk()
        .await
        .map_err(|error| format!("bulk response body: {error}"))?
    {
        received += chunk.len();
    }
    assert_eq!(received, limits.max_chunk_bytes * 64);
    while let Some(result) = tasks.join_next().await {
        result
            .map_err(|error| format!("server stream task join: {error}"))?
            .map_err(|error| format!("server stream task: {error}"))?;
    }
    server_driver.await??;
    driver_task.abort();
    Ok(())
}

#[tokio::test]
async fn reset_cancels_request_and_response_halves() -> TestResult {
    let pki = Pki::new();
    let (client, client_driver, mut server, _, _) =
        authenticated_pair(&pki, short_limits()).await?;
    let stream = client
        .open(Request::builder().uri("/cancel").body(())?)
        .await?;
    let (mut client_send, mut client_recv) = stream.split();
    let pending = server.accept().await?.expect("connection remains open");
    let (_, stream) = pending.admit();
    let (mut server_send, mut server_recv) = stream.split();
    let server_driver = tokio::spawn(async move {
        while let Some(pending) = server.accept().await? {
            pending.refuse();
        }
        Ok::<(), Error>(())
    });

    server_send.send_response(Response::new(())).await?;
    client_recv.recv_response().await?;
    client_send.cancel();

    assert!(matches!(
        client_recv.recv_chunk().await,
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        server_recv.recv_chunk().await,
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        server_send
            .send_chunk(Bytes::from_static(b"after reset"))
            .await,
        Err(Error::Cancelled | Error::Interrupted | Error::StreamEnded)
    ));

    server_driver.abort();
    client_driver.abort();
    Ok(())
}

#[tokio::test]
async fn cancelling_after_request_end_still_resets_the_response() -> TestResult {
    let pki = Pki::new();
    let (client, client_driver, mut server, _, _) =
        authenticated_pair(&pki, short_limits()).await?;
    let stream = client
        .open(Request::builder().uri("/cancel-after-end").body(())?)
        .await?;
    let (mut client_send, mut client_recv) = stream.split();
    let pending = server.accept().await?.expect("connection remains open");
    let (_, stream) = pending.admit();
    let (mut server_send, mut server_recv) = stream.split();
    let server_driver = tokio::spawn(async move {
        while let Some(pending) = server.accept().await? {
            pending.refuse();
        }
        Ok::<(), Error>(())
    });

    server_send.send_response(Response::new(())).await?;
    client_recv.recv_response().await?;
    client_send.finish().await?;
    assert!(server_recv.recv_chunk().await?.is_none());
    client_send.cancel();

    assert!(matches!(
        client_recv.recv_chunk().await,
        Err(Error::Cancelled | Error::Interrupted)
    ));
    let reset = tokio::time::timeout(
        Duration::from_secs(1),
        std::future::poll_fn(|context| server_send.poll_reset(context)),
    )
    .await?;
    assert_eq!(reset, Error::Cancelled);
    assert!(matches!(
        server_send
            .send_chunk(Bytes::from_static(b"after request end"))
            .await,
        Err(Error::Cancelled | Error::Interrupted | Error::StreamEnded)
    ));

    server_driver.abort();
    client_driver.abort();
    Ok(())
}

#[tokio::test]
async fn caller_deadline_can_extend_one_body_operation() -> TestResult {
    let pki = Pki::new();
    let limits = Limits {
        stream_idle_timeout: Duration::from_millis(50),
        ..short_limits()
    };
    let (client, client_driver, mut server, _, _) = authenticated_pair(&pki, limits).await?;
    let mut request = client
        .open(Request::builder().uri("/caller-deadline").body(())?)
        .await?;
    request.finish().await?;

    let pending = server.accept().await?.expect("connection remains open");
    let (_, stream) = pending.admit();
    let (mut send, mut recv) = stream.split();
    let server_driver = tokio::spawn(async move {
        while let Some(pending) = server.accept().await? {
            pending.refuse();
        }
        Ok::<(), Error>(())
    });
    let response_task = tokio::spawn(async move {
        send.send_response(Response::new(())).await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        send.send_chunk_until(
            Bytes::from_static(b"within caller deadline"),
            Instant::now() + Duration::from_millis(500),
        )
        .await?;
        send.finish().await?;
        while recv.recv_chunk().await?.is_some() {}
        Ok::<(), Error>(())
    });

    request.recv_response().await?;
    let chunk = request
        .recv_chunk_until(Instant::now() + Duration::from_millis(500))
        .await?
        .expect("response body chunk");
    assert_eq!(chunk, Bytes::from_static(b"within caller deadline"));
    assert!(request.recv_chunk().await?.is_none());

    response_task.await??;
    server_driver.abort();
    client_driver.abort();
    Ok(())
}

fn drive_siblings(
    mut server: http2::ServerConnection<tokio_rustls::server::TlsStream<TcpStream>>,
) -> (
    mpsc::Receiver<http2::PendingRequest>,
    JoinHandle<Result<(), Error>>,
) {
    let (send, receive) = mpsc::channel(1);
    let driver = tokio::spawn(async move {
        while let Some(pending) = server.accept().await? {
            if let Err(error) = send.try_send(pending) {
                error.into_inner().refuse();
            }
        }
        Ok(())
    });
    (receive, driver)
}

async fn next_sibling(
    siblings: &mut mpsc::Receiver<http2::PendingRequest>,
) -> TestResult<http2::PendingRequest> {
    Ok(
        tokio::time::timeout(Duration::from_secs(3), siblings.recv())
            .await?
            .ok_or("HTTP/2 ended before admitting the sibling request")?,
    )
}

#[tokio::test]
async fn queued_headers_and_repeated_cancel_leave_a_live_sibling() -> TestResult {
    let pki = Pki::new();
    let limits = Limits {
        max_concurrent_streams: 1,
        ..short_limits()
    };
    let (client, client_driver, mut server, _, _) = authenticated_pair(&pki, limits).await?;
    let active = client
        .open(Request::builder().uri("/header-cancel").body(())?)
        .await?;
    let (mut active_send, mut active_recv) = active.split();
    let pending = server.accept().await?.expect("connection remains open");
    let (_, active_stream) = pending.admit();
    let (mut active_server_send, mut active_server_recv) = active_stream.split();
    let (mut siblings, server_driver) = drive_siblings(server);

    let mut waiting = client
        .open(Request::builder().uri("/waiting").body(())?)
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), siblings.recv())
            .await
            .is_err(),
        "the peer must not admit queued headers until the active stream retires"
    );
    waiting.cancel();
    waiting.cancel();
    drop(waiting);

    active_send.cancel();
    active_send.cancel();
    assert!(matches!(
        active_recv.recv_response().await,
        Err(Error::Cancelled | Error::Interrupted)
    ));
    assert!(matches!(
        active_server_recv.recv_chunk().await,
        Err(Error::Cancelled | Error::Interrupted)
    ));
    active_server_send.cancel();

    let sibling = client
        .open(
            Request::builder()
                .uri("/same-connection-sibling")
                .body(())?,
        )
        .await?;
    let (mut sibling_send, mut sibling_recv) = sibling.split();
    let mut pending = next_sibling(&mut siblings).await?;
    if pending.request().uri().path() == "/waiting" {
        // h2 may serialize the queued headers before the reset so that the
        // reset is not the first frame on an idle stream. Never admit them.
        tokio::time::timeout(
            Duration::from_secs(3),
            std::future::poll_fn(|context| pending.poll_reset(context)),
        )
        .await?;
        pending = next_sibling(&mut siblings).await?;
    }
    assert_eq!(pending.request().uri().path(), "/same-connection-sibling");
    let (_, sibling_stream) = pending.admit();
    let (mut sibling_server_send, mut sibling_server_recv) = sibling_stream.split();
    sibling_send.finish().await?;
    sibling_server_send.send_response(Response::new(())).await?;
    sibling_server_send.finish().await?;
    assert!(sibling_recv.recv_response().await?.status().is_success());
    assert!(sibling_recv.recv_chunk().await?.is_none());
    assert!(sibling_server_recv.recv_chunk().await?.is_none());

    server_driver.abort();
    client_driver.abort();
    Ok(())
}

#[tokio::test]
async fn dropping_a_partial_request_write_resets_only_that_stream() -> TestResult {
    let pki = Pki::new();
    let limits = Limits {
        max_concurrent_streams: 4,
        stream_window_bytes: 1024,
        connection_window_bytes: 16 * 1024,
        max_send_buffer_bytes: 16 * 1024,
        max_chunk_bytes: 4 * 1024,
        ..short_limits()
    };
    let (client, client_driver, mut server, _, _) = authenticated_pair(&pki, limits).await?;
    let request = client
        .open(Request::builder().uri("/partial-write").body(())?)
        .await?;
    let (mut send, _) = request.split();
    let pending = server.accept().await?.expect("connection remains open");
    let (_, stream) = pending.admit();
    let (_server_send, mut recv) = stream.split();
    let (mut siblings, server_driver) = drive_siblings(server);

    send.send_chunk_until(
        Bytes::from_static(b"prefix"),
        Instant::now() + Duration::from_secs(3),
    )
    .await?;
    let mut partial = Box::pin(send.send_chunk_until(
        Bytes::from(vec![b'x'; limits.max_chunk_bytes]),
        Instant::now() + Duration::from_secs(3),
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut partial)
            .await
            .is_err(),
        "the second write should wait after exhausting the small receive window"
    );
    drop(partial);
    assert!(matches!(
        send.finish().await,
        Err(Error::StreamEnded | Error::Cancelled | Error::Interrupted)
    ));
    send.cancel();
    send.cancel();

    let mut body = Vec::new();
    loop {
        match recv
            .recv_chunk_until(Instant::now() + Duration::from_secs(3))
            .await
        {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => panic!("a dropped partial write ended the request cleanly"),
            Err(Error::Cancelled | Error::Interrupted | Error::StreamEnded) => break,
            Err(error) => return Err(error.into()),
        }
    }
    if !body.is_empty() {
        assert!(body.starts_with(b"prefix"));
    }

    let sibling = client
        .open(Request::builder().uri("/after-partial-cancel").body(())?)
        .await?;
    let (mut sibling_send, mut sibling_recv) = sibling.split();
    let pending = next_sibling(&mut siblings).await?;
    let (_, sibling_stream) = pending.admit();
    let (mut sibling_server_send, mut sibling_server_recv) = sibling_stream.split();
    sibling_send.finish().await?;
    sibling_server_send.send_response(Response::new(())).await?;
    sibling_server_send.finish().await?;
    assert!(sibling_recv.recv_response().await?.status().is_success());
    assert!(sibling_recv.recv_chunk().await?.is_none());
    assert!(sibling_server_recv.recv_chunk().await?.is_none());

    server_driver.abort();
    client_driver.abort();
    Ok(())
}

#[tokio::test]
async fn cancelling_a_stalled_response_reader_keeps_a_sibling_usable() -> TestResult {
    let pki = Pki::new();
    let limits = Limits {
        max_concurrent_streams: 4,
        stream_window_bytes: 4 * 1024,
        connection_window_bytes: 16 * 1024,
        max_send_buffer_bytes: 4 * 1024,
        max_chunk_bytes: 1024,
        ..short_limits()
    };
    let (client, client_driver, mut server, _, _) = authenticated_pair(&pki, limits).await?;
    let request = client
        .open(Request::builder().uri("/stalled-reader").body(())?)
        .await?;
    let (mut send, mut recv) = request.split();
    let pending = server.accept().await?.expect("connection remains open");
    let (_, stream) = pending.admit();
    let (mut server_send, mut server_recv) = stream.split();
    let (mut siblings, server_driver) = drive_siblings(server);
    let sent = Arc::new(AtomicUsize::new(0));
    let progress = Arc::clone(&sent);
    let server_task = tokio::spawn(async move {
        server_send.send_response(Response::new(())).await?;
        while server_recv.recv_chunk().await?.is_some() {}
        for _ in 0..64 {
            server_send
                .send_chunk(Bytes::from(vec![b'r'; limits.max_chunk_bytes]))
                .await?;
            progress.fetch_add(1, Ordering::Release);
        }
        server_send.finish().await
    });

    send.finish().await?;
    assert!(recv.recv_response().await?.status().is_success());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        sent.load(Ordering::Acquire) > 0,
        "the response should have made progress before reaching flow control"
    );
    assert!(
        sent.load(Ordering::Acquire) < 64,
        "a response that is not read should stop at HTTP/2 flow control"
    );
    send.cancel();
    send.cancel();
    loop {
        match recv.recv_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => panic!("cancelling a stalled response ended it cleanly"),
            Err(Error::Cancelled | Error::Interrupted) => break,
            Err(error) => return Err(error.into()),
        }
    }
    assert!(matches!(
        server_task.await?,
        Err(Error::Cancelled | Error::Interrupted | Error::StreamEnded)
    ));

    let sibling = client
        .open(Request::builder().uri("/after-stalled-reader").body(())?)
        .await?;
    let (mut sibling_send, mut sibling_recv) = sibling.split();
    let pending = next_sibling(&mut siblings).await?;
    let (_, sibling_stream) = pending.admit();
    let (mut sibling_server_send, mut sibling_server_recv) = sibling_stream.split();
    sibling_send.finish().await?;
    sibling_server_send.send_response(Response::new(())).await?;
    sibling_server_send.finish().await?;
    assert!(sibling_recv.recv_response().await?.status().is_success());
    assert!(sibling_recv.recv_chunk().await?.is_none());
    assert!(sibling_server_recv.recv_chunk().await?.is_none());

    server_driver.abort();
    client_driver.abort();
    Ok(())
}
