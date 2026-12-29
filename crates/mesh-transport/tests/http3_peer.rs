//! Synthetic authenticated loopback checks for the shared HTTP/3 peer adapter.

#![cfg(feature = "http3")]

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use mesh_transport::http3::{
    self, ClientTls, Error, Limits, PeerClient as MeshPeerClient, ServerTls,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use tokio::{
    sync::{Notify, oneshot},
    time::{Instant, sleep, timeout},
};

const SERVER_NAME: &str = "relay.test";
const CASE_TIMEOUT: Duration = Duration::from_secs(3);

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Leaf {
    certificate_der: rustls::pki_types::CertificateDer<'static>,
    private_key_der: Vec<u8>,
}

struct Pki {
    ca: Certificate,
    issuer: Issuer<'static, KeyPair>,
}

impl Pki {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("peer test CA key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "mesh HTTP/3 test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params
            .self_signed(&ca_key)
            .expect("mesh HTTP/3 test CA certificate");
        let issuer = Issuer::new(params, ca_key);
        Self { ca, issuer }
    }

    fn peer(&self, name: &str) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("peer test leaf key");
        let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned()]).expect("peer params");
        params
            .distinguished_name
            .push(DnType::CommonName, format!("peer/{name}"));
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{name}")
                .try_into()
                .expect("peer role URI"),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params
            .signed_by(&key, &self.issuer)
            .expect("peer test leaf certificate");
        Leaf {
            certificate_der: certificate.der().clone(),
            private_key_der: key.serialize_der(),
        }
    }
}

fn post(path: &str) -> Request<()> {
    Request::post(format!("https://{SERVER_NAME}{path}"))
        .body(())
        .expect("test request")
}

fn server_endpoint(pki: &Pki, leaf: &Leaf, limits: Limits) -> TestResult<quinn::Endpoint> {
    let tls = ServerTls::new(Arc::new(server_rustls_config(pki, leaf)?));
    let tls = tls.server_config(quinn::TransportConfig::default(), limits)?;
    Ok(quinn::Endpoint::server(
        tls,
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )?)
}

fn client_tls(pki: &Pki, leaf: &Leaf) -> TestResult<ClientTls> {
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.der().clone())?;
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_auth_cert(
        vec![leaf.certificate_der.clone(), pki.ca.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.private_key_der.clone())),
    )?;
    let server_name = ServerName::try_from(SERVER_NAME.to_owned())?;
    Ok(ClientTls::new(Arc::new(config), server_name))
}

fn server_rustls_config(pki: &Pki, leaf: &Leaf) -> TestResult<ServerConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.der().clone())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![leaf.certificate_der.clone(), pki.ca.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.private_key_der.clone())),
        )?;
    Ok(config)
}

async fn authenticated_adapter_pair(
    pki: &Pki,
    limits: Limits,
) -> TestResult<(
    MeshPeerClient,
    http3::ServerConnection,
    quinn::Endpoint,
    quinn::Endpoint,
)> {
    let client_leaf = pki.peer("adapter-client");
    let server_leaf = pki.peer("adapter-server");
    let endpoint = server_endpoint(pki, &server_leaf, limits)?;
    let address = endpoint.local_addr()?;
    let (server_tx, server_rx) = oneshot::channel();
    let accepting_endpoint = endpoint.clone();
    let expected_client_certificate = client_leaf.certificate_der.clone();
    let server_task = tokio::spawn(async move {
        let result: TestResult<http3::ServerConnection> = async {
            let incoming = timeout(CASE_TIMEOUT, accepting_endpoint.accept())
                .await?
                .ok_or("server endpoint stopped before the adapter connected")?;
            let connection = timeout(CASE_TIMEOUT, incoming).await??;
            let peer = http3::verified_peer_identity(&connection)?;
            if peer.leaf().as_ref() != expected_client_certificate.as_ref() {
                return Err("server observed an unexpected client certificate".into());
            }
            Ok(
                http3::ServerConnection::new(connection, limits, Instant::now() + CASE_TIMEOUT)
                    .await?,
            )
        }
        .await;
        let _ = server_tx.send(result);
    });

    let client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let peer = MeshPeerClient::connect(
        &client_endpoint,
        address,
        client_tls(pki, &client_leaf)?,
        quinn::TransportConfig::default(),
        limits,
        Instant::now() + CASE_TIMEOUT,
    )
    .await?;
    let server = timeout(CASE_TIMEOUT, server_rx).await??;
    timeout(CASE_TIMEOUT, server_task).await??;
    Ok((peer, server?, client_endpoint, endpoint))
}

#[tokio::test]
async fn waiting_admission_and_cancelled_response_headers_leave_a_live_sibling() -> TestResult {
    let pki = Pki::new();
    let limits = Limits {
        stream_body_bytes: 1024,
        connection_body_bytes: 1024,
        streams: 1,
        chunk_bytes: 1024,
        header_bytes: 32 * 1024,
    };
    let (peer, mut server, _client_endpoint, _server_endpoint) =
        authenticated_adapter_pair(&pki, limits).await?;
    let deadline = Instant::now() + CASE_TIMEOUT;
    let (mut send, mut recv) = peer.open_request(post("/header-cancel"), deadline).await?;
    let pending = server
        .accept_until(deadline)
        .await?
        .expect("connection remains open");
    let (_, stream) = pending.admit();
    let (mut server_send, mut server_recv) = stream.split();

    let mut waiting = Box::pin(peer.open_request(post("/waiting"), deadline));
    assert!(
        timeout(Duration::from_millis(50), &mut waiting)
            .await
            .is_err(),
        "the first stream should hold the client's only admission place"
    );
    drop(waiting);

    let response = Response::builder()
        .header("x-fill", "z".repeat(16 * 1024))
        .body(())?;
    let mut header_write = Box::pin(server_send.send_response_until(response, deadline));
    assert!(
        timeout(Duration::from_millis(50), &mut header_write)
            .await
            .is_err(),
        "the unread response header should block behind the small QUIC stream window"
    );

    send.cancel();
    send.cancel();
    recv.cancel();
    recv.cancel();
    let header_result = timeout(CASE_TIMEOUT, &mut header_write).await?;
    assert!(
        matches!(
            header_result,
            Err(Error::Cancelled | Error::Interrupted | Error::Transport(_))
        ),
        "cancelled header write should fail its stream: {header_result:?}"
    );
    drop(header_write);
    assert!(matches!(
        server_recv
            .recv_chunk_until(Instant::now() + CASE_TIMEOUT)
            .await,
        Err(Error::Cancelled | Error::Interrupted | Error::Transport(_))
    ));

    let sibling_deadline = Instant::now() + CASE_TIMEOUT;
    let (mut sibling_send, mut sibling_recv) = peer
        .open_request(post("/same-connection-sibling"), sibling_deadline)
        .await?;
    let pending = server
        .accept_until(sibling_deadline)
        .await?
        .expect("sibling request is admitted");
    let (_, sibling_stream) = pending.admit();
    let (mut sibling_server_send, mut sibling_server_recv) = sibling_stream.split();
    sibling_send.finish_until(sibling_deadline).await?;
    sibling_server_send
        .send_response_until(Response::new(()), sibling_deadline)
        .await?;
    sibling_server_send.finish_until(sibling_deadline).await?;
    assert!(
        sibling_recv
            .recv_response_until(sibling_deadline)
            .await?
            .status()
            .is_success()
    );
    assert!(
        sibling_recv
            .recv_chunk_until(sibling_deadline)
            .await?
            .is_none()
    );
    assert!(
        sibling_server_recv
            .recv_chunk_until(sibling_deadline)
            .await?
            .is_none()
    );
    peer.close();
    Ok(())
}

#[tokio::test]
async fn held_received_bytes_are_reclaimed_after_the_last_buffer_drops() -> TestResult {
    let pki = Pki::new();
    let limits = Limits {
        stream_body_bytes: 8,
        connection_body_bytes: 8,
        streams: 2,
        chunk_bytes: 8,
        header_bytes: 32 * 1024,
    };
    let (peer, mut server, _client_endpoint, _server_endpoint) =
        authenticated_adapter_pair(&pki, limits).await?;
    let deadline = Instant::now() + CASE_TIMEOUT;
    let (mut first_send, mut first_recv) =
        peer.open_request(post("/charge-first"), deadline).await?;
    let pending = server
        .accept_until(deadline)
        .await?
        .expect("connection remains open");
    let (_, first_stream) = pending.admit();
    let (mut first_server_send, mut first_server_recv) = first_stream.split();
    first_send.finish_until(deadline).await?;
    first_server_send
        .send_response_until(Response::new(()), deadline)
        .await?;
    first_server_send
        .send_chunk_until(Bytes::from_static(b"12345678"), deadline)
        .await?;
    first_server_send.finish_until(deadline).await?;
    assert!(
        first_recv
            .recv_response_until(deadline)
            .await?
            .status()
            .is_success()
    );
    let held = first_recv
        .recv_owned_chunk_until(deadline)
        .await?
        .expect("charged response body");
    assert_eq!(held.as_ref(), b"12345678");
    assert!(first_recv.recv_owned_chunk_until(deadline).await?.is_none());
    assert!(
        first_server_recv
            .recv_chunk_until(deadline)
            .await?
            .is_none()
    );

    let second_deadline = Instant::now() + CASE_TIMEOUT;
    let (mut second_send, mut second_recv) = peer
        .open_request(post("/charge-blocked"), second_deadline)
        .await?;
    let pending = server
        .accept_until(second_deadline)
        .await?
        .expect("second request is admitted");
    let (_, second_stream) = pending.admit();
    let (mut second_server_send, mut second_server_recv) = second_stream.split();
    second_send.finish_until(second_deadline).await?;
    second_server_send
        .send_response_until(Response::new(()), second_deadline)
        .await?;
    second_server_send
        .send_chunk_until(Bytes::from_static(b"x"), second_deadline)
        .await?;
    second_server_send.finish_until(second_deadline).await?;
    assert!(
        second_recv
            .recv_response_until(second_deadline)
            .await?
            .status()
            .is_success()
    );
    assert!(matches!(
        second_recv.recv_owned_chunk_until(second_deadline).await,
        Err(Error::Body(_))
    ));
    second_send.cancel();
    second_recv.cancel();
    assert!(
        second_server_recv
            .recv_chunk_until(second_deadline)
            .await?
            .is_none()
    );

    drop(held);
    let third_deadline = Instant::now() + CASE_TIMEOUT;
    let (mut third_send, mut third_recv) = peer
        .open_request(post("/charge-reclaimed"), third_deadline)
        .await?;
    let pending = server
        .accept_until(third_deadline)
        .await?
        .expect("third request is admitted");
    let (_, third_stream) = pending.admit();
    let (mut third_server_send, mut third_server_recv) = third_stream.split();
    third_send.finish_until(third_deadline).await?;
    third_server_send
        .send_response_until(Response::new(()), third_deadline)
        .await?;
    third_server_send
        .send_chunk_until(Bytes::from_static(b"x"), third_deadline)
        .await?;
    third_server_send.finish_until(third_deadline).await?;
    assert!(
        third_recv
            .recv_response_until(third_deadline)
            .await?
            .status()
            .is_success()
    );
    assert_eq!(
        third_recv
            .recv_owned_chunk_until(third_deadline)
            .await?
            .expect("reclaimed body budget")
            .as_ref(),
        b"x"
    );
    assert!(
        third_recv
            .recv_owned_chunk_until(third_deadline)
            .await?
            .is_none()
    );
    assert!(
        third_server_recv
            .recv_chunk_until(third_deadline)
            .await?
            .is_none()
    );
    peer.close();
    Ok(())
}

/// A completed QUIC handshake alone must not return an HTTP/3-ready adapter.
#[tokio::test]
async fn setup_deadline_covers_peer_http3_settings() -> TestResult {
    let pki = Pki::new();
    let client_leaf = pki.peer("client");
    let server_leaf = pki.peer("server");
    let limits = Limits::default();
    let endpoint = server_endpoint(&pki, &server_leaf, limits)?;
    let address = endpoint.local_addr()?;
    let (quic_ready, quic_ready_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let incoming = endpoint
            .accept()
            .await
            .expect("authenticated client connection");
        let connection = incoming.await.expect("QUIC handshake");
        let _ = quic_ready.send(());
        connection.closed().await;
    });

    let client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let began = Instant::now();
    let setup_deadline = began + Duration::from_secs(2);
    let connecting_endpoint = client_endpoint.clone();
    let client_tls = client_tls(&pki, &client_leaf)?;
    let connecting = tokio::spawn(async move {
        MeshPeerClient::connect(
            &connecting_endpoint,
            address,
            client_tls,
            quinn::TransportConfig::default(),
            limits,
            setup_deadline,
        )
        .await
    });
    timeout(CASE_TIMEOUT, quic_ready_rx).await??;
    let result = timeout(CASE_TIMEOUT, connecting).await??;
    assert!(matches!(result, Err(Error::Timeout)));
    assert!(began.elapsed() >= Duration::from_millis(1_500));
    assert!(began.elapsed() < CASE_TIMEOUT);
    client_endpoint.close(quinn::VarInt::from_u32(0), b"readiness test done");
    timeout(CASE_TIMEOUT, server).await??;
    Ok(())
}

/// A completed QUIC handshake alone must not make the server H3-ready.
#[tokio::test]
async fn server_setup_deadline_covers_peer_http3_settings() -> TestResult {
    let pki = Pki::new();
    let client_leaf = pki.peer("client");
    let server_leaf = pki.peer("server");
    let limits = Limits::default();
    let endpoint = server_endpoint(&pki, &server_leaf, limits)?;
    let address = endpoint.local_addr()?;
    let server = tokio::spawn(async move {
        let incoming = timeout(CASE_TIMEOUT, endpoint.accept())
            .await?
            .ok_or("loopback endpoint stopped before accepting the peer")?;
        let connection = timeout(CASE_TIMEOUT, incoming).await??;
        let began = Instant::now();
        let result =
            http3::ServerConnection::new(connection, limits, began + Duration::from_millis(150))
                .await;
        assert!(matches!(result, Err(Error::Timeout)));
        assert!(began.elapsed() >= Duration::from_millis(100));
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });

    let client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let client_tls = client_tls(&pki, &client_leaf)?;
    let client_config = client_tls.client_config(quinn::TransportConfig::default(), limits)?;
    let connection = client_endpoint
        .connect_with(client_config, address, SERVER_NAME)?
        .await?;
    let joined = timeout(CASE_TIMEOUT, server).await?;
    joined??;
    connection.close(quinn::VarInt::from_u32(0), b"settings deadline test done");
    client_endpoint.close(quinn::VarInt::from_u32(0), b"settings deadline test done");
    Ok(())
}

/// QUIC rejects a server without HTTP/3 ALPN before request dispatch.
#[tokio::test]
async fn rejects_a_connection_without_http3_alpn() -> TestResult {
    let pki = Pki::new();
    let client_leaf = pki.peer("client");
    let server_leaf = pki.peer("server");
    let server_tls = server_rustls_config(&pki, &server_leaf)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls))?;
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )?;
    let address = endpoint.local_addr()?;
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("ALPN-control connection");
        let error = incoming.await.expect_err("QUIC requires server ALPN");
        assert!(
            matches!(error, quinn::ConnectionError::TransportError(error)
            if error.code == quinn::TransportErrorCode::crypto(
                u8::from(rustls::AlertDescription::NoApplicationProtocol),
            ))
        );
    });

    let client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let began = Instant::now();
    let connecting_endpoint = client_endpoint.clone();
    let client_tls = client_tls(&pki, &client_leaf)?;
    let connecting = tokio::spawn(async move {
        MeshPeerClient::connect(
            &connecting_endpoint,
            address,
            client_tls,
            quinn::TransportConfig::default(),
            Limits::default(),
            began + CASE_TIMEOUT,
        )
        .await
    });
    let result = timeout(CASE_TIMEOUT, connecting).await??;
    let error = result
        .err()
        .expect("missing ALPN must prevent H3 readiness");
    assert!(matches!(error, Error::Alpn), "{error:?}");
    client_endpoint.close(quinn::VarInt::from_u32(0), b"ALPN control done");
    timeout(CASE_TIMEOUT, server).await??;
    Ok(())
}

/// Real TLS-authenticated loopback coverage for body directionality, typed
/// refusal, cancellation, GOAWAY and a blocked stream with a live sibling.
#[tokio::test]
async fn authenticated_http3_peer_contract() -> TestResult {
    let pki = Pki::new();
    let client_leaf = pki.peer("client");
    let server_leaf = pki.peer("server");
    let limits = Limits::default();
    let endpoint = server_endpoint(&pki, &server_leaf, limits)?;
    let address = endpoint.local_addr()?;
    let goaway = Arc::new(Notify::new());
    let goaway_sent = Arc::new(Notify::new());
    let hold_started = Arc::new(Notify::new());
    let hold_release = Arc::new(Notify::new());
    let incomplete_seen = Arc::new(Notify::new());
    let stalled_started = Arc::new(Notify::new());
    let stalled_sent = Arc::new(AtomicUsize::new(0));
    let stop_server = Arc::new(Notify::new());
    let expected_client_certificate = client_leaf.certificate_der.clone();
    let server = tokio::spawn(serve_contract(
        endpoint,
        limits,
        expected_client_certificate,
        Arc::clone(&goaway),
        Arc::clone(&goaway_sent),
        Arc::clone(&hold_started),
        Arc::clone(&hold_release),
        Arc::clone(&incomplete_seen),
        Arc::clone(&stalled_started),
        Arc::clone(&stalled_sent),
        Arc::clone(&stop_server),
    ));

    let client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let peer = MeshPeerClient::connect(
        &client_endpoint,
        address,
        client_tls(&pki, &client_leaf)?,
        quinn::TransportConfig::default(),
        limits,
        Instant::now() + CASE_TIMEOUT,
    )
    .await?;
    assert_eq!(
        peer.peer_identity().leaf().as_ref(),
        server_leaf.certificate_der.as_ref(),
        "caller policy can inspect the verified server chain before opening a request"
    );

    // The response head and first bytes arrive before the request body ends.
    let deadline = Instant::now() + CASE_TIMEOUT;
    let (mut send, mut recv) = peer.open_request(post("/duplex"), deadline).await?;
    assert_eq!(
        recv.recv_response_until(deadline).await?.status(),
        StatusCode::OK
    );
    assert_eq!(
        recv.recv_chunk_until(deadline)
            .await?
            .expect("early response DATA")
            .as_ref(),
        b"early:"
    );
    send.send_chunk_until(Bytes::from_static(b"request"), deadline)
        .await?;
    send.finish_until(deadline).await?;
    assert_eq!(
        recv.recv_chunk_until(deadline)
            .await?
            .expect("echoed request DATA")
            .as_ref(),
        b"request"
    );
    assert!(recv.recv_chunk_until(deadline).await?.is_none());

    // A refusal carries a typed pre-dispatch outcome and never opens a body.
    let refusal_deadline = Instant::now() + CASE_TIMEOUT;
    let refusal = match peer.open_request(post("/refuse"), refusal_deadline).await {
        Err(error) => Err(error),
        Ok((mut send, mut recv)) => match send.finish_until(refusal_deadline).await {
            Err(error) => Err(error),
            Ok(()) => recv.recv_response_until(refusal_deadline).await.map(|_| ()),
        },
    };
    assert!(
        matches!(&refusal, Err(Error::Refused | Error::GoAway)),
        "{refusal:?}"
    );

    // Cancelling a partial request body is a stream error, not a clean FIN.
    let incomplete_deadline = Instant::now() + CASE_TIMEOUT;
    let (mut send, mut recv) = peer
        .open_request(post("/incomplete"), incomplete_deadline)
        .await?;
    assert_eq!(
        recv.recv_response_until(incomplete_deadline)
            .await?
            .status(),
        StatusCode::OK
    );
    send.send_chunk_until(Bytes::from_static(b"partial"), incomplete_deadline)
        .await?;
    send.cancel();
    let interrupted = recv.recv_chunk_until(incomplete_deadline).await;
    assert!(
        matches!(&interrupted, Err(Error::Interrupted | Error::Cancelled)),
        "{interrupted:?}"
    );
    send.cancel();
    send.cancel();
    recv.cancel();
    recv.cancel();
    timeout(CASE_TIMEOUT, incomplete_seen.notified()).await?;

    // Hold one admitted stream with no response DATA, and complete a sibling.
    let hold_deadline = Instant::now() + CASE_TIMEOUT;
    let (mut hold_send, mut hold_recv) = peer.open_request(post("/hold"), hold_deadline).await?;
    hold_send.finish_until(hold_deadline).await?;
    assert_eq!(
        hold_recv.recv_response_until(hold_deadline).await?.status(),
        StatusCode::OK
    );
    timeout(CASE_TIMEOUT, hold_started.notified()).await?;
    let mut held_reader = tokio::spawn(async move {
        let mut body = Vec::new();
        while let Some(chunk) = hold_recv
            .recv_chunk_until(Instant::now() + CASE_TIMEOUT)
            .await?
        {
            body.extend_from_slice(chunk.as_ref());
        }
        Ok::<_, Error>(body)
    });
    assert!(
        timeout(Duration::from_millis(50), &mut held_reader)
            .await
            .is_err(),
        "held stream unexpectedly completed"
    );

    let sibling_deadline = Instant::now() + CASE_TIMEOUT;
    let (mut sibling_send, mut sibling_recv) =
        peer.open_request(post("/echo"), sibling_deadline).await?;
    sibling_send
        .send_chunk_until(Bytes::from_static(b"sibling"), sibling_deadline)
        .await?;
    sibling_send.finish_until(sibling_deadline).await?;
    assert_eq!(
        sibling_recv
            .recv_response_until(sibling_deadline)
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        sibling_recv
            .recv_chunk_until(sibling_deadline)
            .await?
            .expect("live sibling response")
            .as_ref(),
        b"sibling"
    );
    assert!(
        sibling_recv
            .recv_chunk_until(sibling_deadline)
            .await?
            .is_none()
    );
    assert!(!held_reader.is_finished());

    // Leave the response unread until the QUIC stream window fills, cancel
    // both halves repeatedly, then prove the same connection still works.
    let stalled_deadline = Instant::now() + CASE_TIMEOUT;
    let (mut stalled_send, mut stalled_recv) = peer
        .open_request(post("/stalled"), stalled_deadline)
        .await?;
    stalled_send.finish_until(stalled_deadline).await?;
    assert_eq!(
        stalled_recv
            .recv_response_until(stalled_deadline)
            .await?
            .status(),
        StatusCode::OK
    );
    timeout(CASE_TIMEOUT, stalled_started.notified()).await?;
    sleep(Duration::from_millis(50)).await;
    let stalled_progress = stalled_sent.load(Ordering::Acquire);
    assert!(stalled_progress > 0, "the response should start sending");
    assert!(
        stalled_progress < 64,
        "the response should stop at the unread stream window"
    );
    stalled_send.cancel();
    stalled_send.cancel();
    stalled_recv.cancel();
    stalled_recv.cancel();

    let after_stall_deadline = Instant::now() + CASE_TIMEOUT;
    let (mut after_stall_send, mut after_stall_recv) = peer
        .open_request(post("/echo"), after_stall_deadline)
        .await?;
    after_stall_send
        .send_chunk_until(Bytes::from_static(b"after stall"), after_stall_deadline)
        .await?;
    after_stall_send.finish_until(after_stall_deadline).await?;
    assert_eq!(
        after_stall_recv
            .recv_response_until(after_stall_deadline)
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        after_stall_recv
            .recv_chunk_until(after_stall_deadline)
            .await?
            .expect("same-connection sibling body")
            .as_ref(),
        b"after stall"
    );
    assert!(
        after_stall_recv
            .recv_chunk_until(after_stall_deadline)
            .await?
            .is_none()
    );

    goaway.notify_one();
    timeout(CASE_TIMEOUT, goaway_sent.notified()).await?;
    sleep(Duration::from_millis(20)).await;
    let goaway_result = peer
        .open_request(post("/echo"), Instant::now() + CASE_TIMEOUT)
        .await;
    assert!(matches!(goaway_result, Err(Error::GoAway | Error::Refused)));

    hold_release.notify_one();
    let held = timeout(CASE_TIMEOUT, &mut held_reader).await??;
    assert_eq!(held?, b"released");
    peer.close();
    stop_server.notify_one();
    let joined = timeout(CASE_TIMEOUT, server).await?;
    joined??;
    Ok(())
}

/// The server can refuse a body after inspecting its head, while another
/// admitted request continues over the same authenticated connection.
#[tokio::test]
async fn server_refuses_pending_request_without_body_access_and_keeps_live_sibling() -> TestResult {
    let pki = Pki::new();
    let client_leaf = pki.peer("client");
    let server_leaf = pki.peer("server");
    let limits = Limits::default();
    let endpoint = server_endpoint(&pki, &server_leaf, limits)?;
    let address = endpoint.local_addr()?;
    let (pending_head_tx, pending_head_rx) = oneshot::channel();
    let (refuse_tx, refuse_rx) = oneshot::channel();
    let (sibling_done, sibling_done_rx) = oneshot::channel();
    let dispatches = Arc::new(AtomicUsize::new(0));
    let body_reads = Arc::new(AtomicUsize::new(0));
    let server_dispatches = Arc::clone(&dispatches);
    let server_body_reads = Arc::clone(&body_reads);
    let expected_client_certificate = client_leaf.certificate_der.clone();
    let server = tokio::spawn(async move {
        let incoming = timeout(CASE_TIMEOUT, endpoint.accept())
            .await?
            .ok_or("loopback endpoint stopped before accepting the peer")?;
        let connection = timeout(CASE_TIMEOUT, incoming).await??;
        let mut server =
            http3::ServerConnection::new(connection, limits, Instant::now() + CASE_TIMEOUT).await?;
        assert_eq!(
            server.peer_identity().leaf().as_ref(),
            expected_client_certificate.as_ref(),
            "server policy sees the authenticated client before request admission"
        );

        let pending = server
            .accept_until(Instant::now() + CASE_TIMEOUT)
            .await?
            .ok_or("server stopped before the refusal request")?;
        assert_eq!(pending.request().uri().path(), "/refuse-before-body");
        assert_eq!(
            pending.peer_identity().leaf().as_ref(),
            expected_client_certificate.as_ref(),
            "each pending request carries the authenticated connection identity"
        );
        pending_head_tx
            .send(())
            .map_err(|_| std::io::Error::other("test client left before seeing the head"))?;
        refuse_rx.await?;
        assert_eq!(server_dispatches.load(Ordering::SeqCst), 0);
        assert_eq!(server_body_reads.load(Ordering::SeqCst), 0);
        pending.refuse();

        let pending = server
            .accept_until(Instant::now() + CASE_TIMEOUT)
            .await?
            .ok_or("server stopped before the sibling request")?;
        assert_eq!(pending.request().uri().path(), "/live-sibling");
        let (_, stream) = pending.admit();
        server_dispatches.fetch_add(1, Ordering::SeqCst);
        let (mut send, mut recv) = stream.split();
        let deadline = Instant::now() + CASE_TIMEOUT;
        send.send_response_until(Response::new(()), deadline)
            .await?;
        let mut request_body = Vec::new();
        while let Some(chunk) = recv.recv_chunk_until(deadline).await? {
            server_body_reads.fetch_add(1, Ordering::SeqCst);
            request_body.extend_from_slice(chunk.as_ref());
        }
        assert_eq!(request_body, b"live request");
        send.send_chunk_until(Bytes::from_static(b"live sibling"), deadline)
            .await?;
        send.finish_until(deadline).await?;
        timeout(CASE_TIMEOUT, sibling_done_rx).await??;
        server.close();
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });

    let client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let peer = MeshPeerClient::connect(
        &client_endpoint,
        address,
        client_tls(&pki, &client_leaf)?,
        quinn::TransportConfig::default(),
        limits,
        Instant::now() + CASE_TIMEOUT,
    )
    .await?;

    let refusal_deadline = Instant::now() + CASE_TIMEOUT;
    let mut refused = peer
        .open(post("/refuse-before-body"), refusal_deadline)
        .await?;
    timeout(CASE_TIMEOUT, pending_head_rx).await??;
    refused
        .send_chunk_until(
            Bytes::from_static(b"body must stay unread"),
            refusal_deadline,
        )
        .await?;
    refused.finish_until(refusal_deadline).await?;
    assert_eq!(dispatches.load(Ordering::SeqCst), 0);
    assert_eq!(body_reads.load(Ordering::SeqCst), 0);
    refuse_tx
        .send(())
        .map_err(|_| std::io::Error::other("server left before refusing the request"))?;
    let refusal = refused.recv_response_until(refusal_deadline).await;
    assert!(
        matches!(&refusal, Err(Error::Refused | Error::Cancelled)),
        "request refusal should be typed and happen before dispatch: {refusal:?}"
    );

    let sibling_deadline = Instant::now() + CASE_TIMEOUT;
    let mut sibling = peer.open(post("/live-sibling"), sibling_deadline).await?;
    sibling
        .send_chunk_until(Bytes::from_static(b"live request"), sibling_deadline)
        .await?;
    sibling.finish_until(sibling_deadline).await?;
    assert_eq!(
        sibling
            .recv_response_until(sibling_deadline)
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        sibling
            .recv_chunk_until(sibling_deadline)
            .await?
            .ok_or("live sibling response was empty")?
            .as_ref(),
        b"live sibling"
    );
    assert!(sibling.recv_chunk_until(sibling_deadline).await?.is_none());
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);
    assert!(body_reads.load(Ordering::SeqCst) > 0);

    sibling_done
        .send(())
        .map_err(|_| std::io::Error::other("server closed before sibling completion"))?;
    let joined = timeout(CASE_TIMEOUT, server).await?;
    joined??;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve_contract(
    endpoint: quinn::Endpoint,
    limits: Limits,
    expected_client_certificate: rustls::pki_types::CertificateDer<'static>,
    goaway: Arc<Notify>,
    goaway_sent: Arc<Notify>,
    hold_started: Arc<Notify>,
    hold_release: Arc<Notify>,
    incomplete_seen: Arc<Notify>,
    stalled_started: Arc<Notify>,
    stalled_sent: Arc<AtomicUsize>,
    stop_server: Arc<Notify>,
) -> TestResult {
    let incoming = timeout(CASE_TIMEOUT, endpoint.accept())
        .await?
        .ok_or("loopback server endpoint stopped before accept")?;
    let connection = timeout(CASE_TIMEOUT, incoming).await??;
    let peer_identity = http3::verified_peer_identity(&connection)?;
    assert_eq!(
        peer_identity.leaf().as_ref(),
        expected_client_certificate.as_ref(),
        "server caller policy sees the authenticated client before H3 dispatch"
    );
    http3::apply_live_windows(&connection, limits)?;
    let quic = h3_quinn::Connection::new(connection.clone());
    let mut http = timeout(CASE_TIMEOUT, h3::server::builder().build::<_, Bytes>(quic)).await??;
    let mut goaway_sent_once = false;

    loop {
        tokio::select! {
            _ = stop_server.notified() => break,
            _ = goaway.notified(), if !goaway_sent_once => {
                http.shutdown(0).await?;
                goaway_sent_once = true;
                goaway_sent.notify_one();
            }
            accepted = http.accept() => match accepted? {
                Some(resolver) => {
                    let (request, mut stream) = resolver.resolve_request().await?;
                    if request.uri().path() == "/refuse" {
                        // The header is known but no application handler was
                        // dispatched, so the peer may safely retry elsewhere.
                        stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                        stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                        continue;
                    }
                    drop(tokio::spawn(handle_request(
                        request.uri().path().to_owned(),
                        stream,
                        Arc::clone(&hold_started),
                        Arc::clone(&hold_release),
                        Arc::clone(&incomplete_seen),
                        Arc::clone(&stalled_started),
                        Arc::clone(&stalled_sent),
                        Arc::clone(&stop_server),
                    )));
                }
                None => break,
            }
        }
    }
    connection.close(quinn::VarInt::from_u32(0), b"loopback test complete");
    endpoint.close(quinn::VarInt::from_u32(0), b"loopback test complete");
    Ok(())
}

async fn handle_request(
    path: String,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    hold_started: Arc<Notify>,
    hold_release: Arc<Notify>,
    incomplete_seen: Arc<Notify>,
    stalled_started: Arc<Notify>,
    stalled_sent: Arc<AtomicUsize>,
    stop_server: Arc<Notify>,
) -> TestResult {
    stream
        .send_response(Response::builder().status(StatusCode::OK).body(())?)
        .await?;
    match path.as_str() {
        "/duplex" => {
            stream.send_data(Bytes::from_static(b"early:")).await?;
            while let Some(mut chunk) = stream.recv_data().await? {
                stream
                    .send_data(chunk.copy_to_bytes(chunk.remaining()))
                    .await?;
            }
            stream.finish().await?;
        }
        "/incomplete" => {
            loop {
                match stream.recv_data().await {
                    Err(_) => {
                        incomplete_seen.notify_one();
                        break;
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => return Err("partial request body ended cleanly".into()),
                }
            }
            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
        "/hold" => {
            hold_started.notify_one();
            tokio::select! {
                _ = stop_server.notified() => return Ok(()),
                _ = hold_release.notified() => {}
            }
            stream.send_data(Bytes::from_static(b"released")).await?;
            stream.finish().await?;
        }
        "/stalled" => {
            stalled_started.notify_one();
            for _ in 0..64 {
                if stream
                    .send_data(Bytes::from(vec![b's'; 64 * 1024]))
                    .await
                    .is_err()
                {
                    break;
                }
                stalled_sent.fetch_add(1, Ordering::Release);
            }
        }
        "/echo" => {
            while let Some(mut chunk) = stream.recv_data().await? {
                stream
                    .send_data(chunk.copy_to_bytes(chunk.remaining()))
                    .await?;
            }
            stream.finish().await?;
        }
        other => return Err(format!("unexpected test request path {other}").into()),
    }
    Ok(())
}
