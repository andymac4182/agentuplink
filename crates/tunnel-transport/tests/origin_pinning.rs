//! Pinned generic-origin mTLS listener coverage.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{Extension, Router, routing::get};
use futures_util::FutureExt;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    AcceptedSocketOptions, DeviceTlsAcceptor, Http2RequestWindow, SpkiSha256, TlsIdentity,
    VerifiedConsumerProxy, VerifiedOrigin, load_server_config_from_pem_with_alpn,
    require_root_certificates, serve_with_pinned_consumer_proxy, serve_with_pinned_origin,
    spki_sha256_from_der,
};

const SERVER_NAME: &str = "localhost";
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Pki {
    ca_pem: String,
    server_pem: String,
    server_key_pem: String,
    client_chain: Vec<CertificateDer<'static>>,
    client_key_pem: String,
    wrong_client_chain: Vec<CertificateDer<'static>>,
    wrong_client_key_pem: String,
    client_pin: SpkiSha256,
    wrong_client_pin: SpkiSha256,
}

fn pki() -> TestResult<Pki> {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "synthetic CloudFront origin CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key)?;

    let server_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut server_params = CertificateParams::default();
    server_params
        .distinguished_name
        .push(DnType::CommonName, "synthetic origin listener");
    server_params
        .subject_alt_names
        .push(SanType::DnsName(SERVER_NAME.try_into()?));
    let server = server_params.signed_by(&server_key, &issuer)?;

    let client_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut client_params = CertificateParams::default();
    client_params
        .distinguished_name
        .push(DnType::CommonName, "generic edge certificate");
    let client = client_params.signed_by(&client_key, &issuer)?;

    let wrong_client_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut wrong_client_params = CertificateParams::default();
    wrong_client_params
        .distinguished_name
        .push(DnType::CommonName, "another generic edge certificate");
    let wrong_client = wrong_client_params.signed_by(&wrong_client_key, &issuer)?;

    Ok(Pki {
        ca_pem: ca.pem(),
        server_pem: server.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_chain: vec![client.der().clone()],
        client_key_pem: client_key.serialize_pem(),
        wrong_client_chain: vec![wrong_client.der().clone()],
        wrong_client_key_pem: wrong_client_key.serialize_pem(),
        client_pin: spki_sha256_from_der(client.der().as_ref())?,
        wrong_client_pin: spki_sha256_from_der(wrong_client.der().as_ref())?,
    })
}

fn client_config(
    pki: &Pki,
    wrong: bool,
    with_certificate: bool,
) -> TestResult<Arc<rustls::ClientConfig>> {
    let roots = require_root_certificates(pki.ca_pem.as_bytes())?;
    let builder = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots);
    let mut config = if !with_certificate {
        builder.with_no_client_auth()
    } else if wrong {
        builder.with_client_auth_cert(
            pki.wrong_client_chain.clone(),
            PrivateKeyDer::from_pem_slice(pki.wrong_client_key_pem.as_bytes())?,
        )?
    } else {
        builder.with_client_auth_cert(
            pki.client_chain.clone(),
            PrivateKeyDer::from_pem_slice(pki.client_key_pem.as_bytes())?,
        )?
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn origin_router() -> Router {
    Router::new().route(
        "/origin",
        get(
            |Extension(_origin): Extension<VerifiedOrigin>,
             identity: Option<Extension<TlsIdentity>>| async move {
                if identity.is_some() {
                    "identity-present"
                } else {
                    "origin-ok"
                }
            },
        ),
    )
}

struct Fixture {
    address: SocketAddr,
    cancel: CancellationToken,
    server: tokio::task::JoinHandle<Result<(), tunnel_transport::TransportError>>,
}

impl Fixture {
    async fn start(pki: &Pki, pins: Arc<[SpkiSha256]>, quiet: bool) -> TestResult<Self> {
        let config = load_server_config_from_pem_with_alpn(
            pki.server_pem.as_bytes(),
            pki.server_key_pem.as_bytes(),
            Some(pki.ca_pem.as_bytes()),
            &[b"http/1.1"],
        )?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let options = AcceptedSocketOptions::default();
        let server = if quiet {
            tokio::spawn(
                DeviceTlsAcceptor::new(config, true).serve_with_pinned_origin(
                    listener,
                    origin_router(),
                    cancel.clone(),
                    options,
                    pins,
                ),
            )
        } else {
            tokio::spawn(serve_with_pinned_origin(
                listener,
                origin_router(),
                config,
                cancel.clone(),
                options,
                pins,
            ))
        };
        Ok(Self {
            address,
            cancel,
            server,
        })
    }

    async fn shutdown(self) -> TestResult {
        self.cancel.cancel();
        let result = timeout(Duration::from_secs(5), self.server)
            .await
            .map_err(|_| "origin listener did not stop")??;
        result?;
        Ok(())
    }
}

async fn connect(
    address: SocketAddr,
    config: Arc<rustls::ClientConfig>,
) -> TestResult<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(address).await?;
    Ok(TlsConnector::from(config)
        .connect(SERVER_NAME.try_into()?, tcp)
        .await?)
}

async fn request(address: SocketAddr, config: Arc<rustls::ClientConfig>) -> TestResult<Vec<u8>> {
    let mut tls = connect(address, config).await?;
    tls.write_all(b"GET /origin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), tls.read_to_end(&mut response)).await??;
    Ok(response)
}

async fn assert_not_routed(address: SocketAddr, config: Arc<rustls::ClientConfig>) -> TestResult {
    let Ok(mut tls) = connect(address, config).await else {
        return Ok(());
    };
    let _ = tls
        .write_all(b"GET /origin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;
    let mut bytes = [0_u8; 256];
    let read = timeout(Duration::from_secs(5), tls.read(&mut bytes)).await?;
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "origin certificate reached the router"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consumer_proxy_requires_its_own_pin_and_cannot_act_as_an_origin_or_device() -> TestResult {
    let pki = pki()?;
    let expected = pki.client_pin;
    let router = Router::new().route(
        "/origin",
        get(
            move |Extension(proxy): Extension<VerifiedConsumerProxy>,
                  origin: Option<Extension<VerifiedOrigin>>,
                  identity: Option<Extension<TlsIdentity>>| async move {
                assert!(origin.is_none() && identity.is_none());
                assert_eq!(proxy.spki_sha256(), expected);
                assert!(proxy.certificate_not_before() < proxy.certificate_expires_at());
                "consumer-proxy-ok"
            },
        ),
    );
    let config = load_server_config_from_pem_with_alpn(
        pki.server_pem.as_bytes(),
        pki.server_key_pem.as_bytes(),
        Some(pki.ca_pem.as_bytes()),
        &[b"h2", b"http/1.1"],
    )?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let server = tokio::spawn(serve_with_pinned_consumer_proxy(
        listener,
        router,
        config,
        cancel.clone(),
        AcceptedSocketOptions::default(),
        Http2RequestWindow::Full,
        Arc::from([SpkiSha256::from_bytes([0; 32]), expected]),
    ));
    let fixture = Fixture {
        address,
        cancel,
        server,
    };
    assert_not_routed(address, client_config(&pki, false, false)?).await?;
    assert_not_routed(address, client_config(&pki, true, true)?).await?;
    let reply = request(address, client_config(&pki, false, true)?).await?;
    assert!(reply.ends_with(b"consumer-proxy-ok"));
    fixture.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generic_pinned_origin_gets_marker_without_tls_identity() -> TestResult {
    let pki = pki()?;
    for quiet in [false, true] {
        let fixture = Fixture::start(
            &pki,
            Arc::<[SpkiSha256]>::from(vec![pki.client_pin, pki.wrong_client_pin]),
            quiet,
        )
        .await?;
        let response = request(fixture.address, client_config(&pki, false, true)?).await?;
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("origin-ok"), "{response}");
        assert!(!response.contains("identity-present"), "{response}");
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_or_missing_origin_certificates_never_reach_router() -> TestResult {
    let pki = pki()?;
    let fixture =
        Fixture::start(&pki, Arc::<[SpkiSha256]>::from(vec![pki.client_pin]), false).await?;

    assert_not_routed(fixture.address, client_config(&pki, true, true)?).await?;

    let missing = client_config(&pki, false, false)?;
    assert_not_routed(fixture.address, missing).await?;
    fixture.shutdown().await
}

#[tokio::test]
async fn origin_pin_count_is_rejected_before_accepting() -> TestResult {
    let pki = pki()?;
    let config = load_server_config_from_pem_with_alpn(
        pki.server_pem.as_bytes(),
        pki.server_key_pem.as_bytes(),
        Some(pki.ca_pem.as_bytes()),
        &[b"http/1.1"],
    )?;
    for count in [0, 3] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let error = serve_with_pinned_origin(
            listener,
            Router::new(),
            config.clone(),
            CancellationToken::new(),
            AcceptedSocketOptions::default(),
            vec![pki.client_pin; count].into(),
        )
        .now_or_never()
        .expect("invalid pins must fail before waiting for a connection")
        .expect_err("expected one or two origin pins");
        assert!(matches!(
            error,
            tunnel_transport::TransportError::InvalidOriginPins { count: n } if n == count
        ));
        // Check release directly. A connection to a closed port can take
        // several seconds to report refusal on Windows.
        let _rebound = TcpListener::bind(address).await?;
    }
    Ok(())
}
