//! M6-C946: a full listener for devices has room for one with a certificate.

use std::{sync::Arc, time::Duration};

use axum::{Router, routing::get};
use mesh_test_support::http1::{closed_within, get_http1};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    time::{Instant, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    AcceptedSocketOptions, ListenerCapacity, ListenerTimeouts, require_root_certificates,
    serve_with_listener_options,
};

const PLACES: usize = 3;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Three connections that never finish the handshake hold all places of a
/// listener without turnover. Devices still join, one after another, and none
/// of them has to leave for the next or for a stranger, though none has sent a
/// request yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_shows_who_a_device_is() -> TestResult {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_pem = ca.self_signed(&ca_key)?.pem();
    let issuer = Issuer::from_params(&ca, &ca_key);
    let issued = |name: &str| -> TestResult<_> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::new(vec![name.to_owned()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        let role = format!("urn:agent-tunnel:device:{name}");
        params
            .subject_alt_names
            .push(SanType::URI(role.try_into()?));
        Ok((params.signed_by(&key, &issuer)?, key.serialize_pem()))
    };
    let (server, server_key) = issued("localhost")?;
    let (device, device_key) = issued("device")?;
    let tls = tunnel_transport::load_server_config_from_pem(
        server.pem().as_bytes(),
        server_key.as_bytes(),
        Some(ca_pem.as_bytes()),
    )?;
    let mut client = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(require_root_certificates(ca_pem.as_bytes())?)
    .with_client_auth_cert(
        vec![device.der().clone()],
        PrivateKeyDer::from_pem_slice(device_key.as_bytes())?,
    )?;
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client));

    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let long = Duration::from_secs(60);
    let served = tokio::spawn(serve_with_listener_options(
        listener,
        Router::new().route("/", get(|| async { "here" })),
        tls,
        cancel.clone(),
        AcceptedSocketOptions {
            listener: Some("device-room"),
            capacity: ListenerCapacity {
                max_connections: PLACES,
                refusal_margin: 1,
                ..ListenerCapacity::default()
            },
            strangers_make_room: true,
            ..AcceptedSocketOptions::default()
        },
        ListenerTimeouts {
            handshake_timeout: long,
            pre_request_timeout: long,
            http1_header_read_timeout: long,
        },
    ));

    let mut strangers = Vec::new();
    for _ in 0..PLACES {
        let mut stranger = TcpStream::connect(address).await?;
        // The start of a hello that never ends.
        stranger.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00]).await?;
        strangers.push(stranger);
    }
    let mut devices = Vec::new();
    for _ in 0..PLACES {
        let began = Instant::now();
        let stream = TcpStream::connect(address).await?;
        let join = connector.connect("localhost".try_into()?, stream);
        devices.push(timeout(Duration::from_secs(5), join).await??);
        assert!(began.elapsed() < Duration::from_secs(3));
    }
    for stranger in &mut strangers {
        assert!(closed_within(stranger, Duration::from_secs(1)).await);
    }
    // Longer than a stranger has. One more finds no place now.
    let mut late = TcpStream::connect(address).await?;
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    late.shutdown().await?;
    for device in &mut devices {
        assert_eq!(get_http1(device, "/").await?.status, 200);
    }
    drop(devices);
    cancel.cancel();
    timeout(Duration::from_secs(10), served).await???;
    Ok(())
}
