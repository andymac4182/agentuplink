//! Task row M6-C846: `device_tcp_slow_start` from a parsed configuration to
//! `/metrics`, with real TLS connections to both public listeners. No Redis.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose, SanType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tunnel_catalog::{ApprovedJwk, MemoryCatalog, OidcConfig, OidcVerifier};
use tunnel_relay::{RelayOptions, ServeConfig};

const SERVER_NAME: &str = "localhost";
const BUDGET: Duration = Duration::from_secs(10);

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The serving configuration: only `setting` differs from the
/// defaults.  The paths are never opened; the test supplies the listeners and
/// TLS configurations `serve` would have built from them.
fn serve_config(setting: &str) -> ServeConfig {
    ServeConfig::parse(&format!(
        r#"
{setting}
oidc_issuer = "https://issuer.example.test/"
oidc_audience = ["agent-tunnel"]
oidc_jwks_path = "oidc-jwks.json"
redis_url = "rediss://redis.example.test:6379/0"
redis_namespace = "agent-tunnel-test"
deployment_incarnation = "m6-c846-incarnation"
device_tls_cert_chain = "device-cert.pem"
device_tls_private_key = "device-key.pem"
device_tls_client_ca = "device-ca.pem"
consumer_tls_cert_chain = "consumer-cert.pem"
consumer_tls_private_key = "consumer-key.pem"
"#
    ))
    .expect("serving configuration")
}

fn oidc() -> Arc<OidcVerifier> {
    let jwk = ApprovedJwk::from_ed25519_der("m6-c846", &[0_u8; 32]).expect("test OIDC key");
    let config = OidcConfig::new(
        "https://issuer.example.test/",
        ["agent-tunnel".to_owned()],
        vec![jwk],
    )
    .expect("test OIDC config");
    Arc::new(OidcVerifier::new(config).expect("verifier"))
}

/// A self-signed server certificate for `localhost`: `(certificate, key)` PEM.
fn server_identity(common_name: &str) -> TestResult<(String, String)> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params
        .subject_alt_names
        .push(SanType::DnsName(SERVER_NAME.try_into()?));
    Ok((params.self_signed(&key)?.pem(), key.serialize_pem()))
}

/// The device authority, and a client certificate from it:
/// `(authority, certificate, key)` PEM.
fn device_identity() -> TestResult<(String, String, String)> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "M6-C846 device authority");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let authority = params.self_signed(&key)?;
    let issuer = rcgen::Issuer::from_ca_cert_der(authority.der(), &key)?;
    let device_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut params = CertificateParams::default();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    params.subject_alt_names.push(SanType::URI(
        "urn:agent-tunnel:device:m6-c846-device".try_into()?,
    ));
    let device = params.signed_by(&device_key, &issuer)?;
    Ok((authority.pem(), device.pem(), device_key.serialize_pem()))
}

async fn handshake(
    address: SocketAddr,
    config: Arc<rustls::ClientConfig>,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(address).await?;
    TlsConnector::from(config)
        .connect(SERVER_NAME.try_into().expect("fixture server name"), tcp)
        .await
}

/// One plain-HTTP scrape of the private metrics listener.
async fn scrape(address: SocketAddr) -> TestResult<String> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: metrics\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = String::new();
    timeout(BUDGET, stream.read_to_string(&mut response))
        .await
        .map_err(|_| "the metrics scrape was not answered")??;
    if !response.starts_with("HTTP/1.1 200") {
        return Err(format!("metrics scrape failed: {response}").into());
    }
    Ok(response)
}

/// The `tunnel_relay_tcp_start` samples: how many there are, and the sum of the
/// first decisions.
fn tcp_start_samples(metrics: &str) -> (usize, u64) {
    let samples = metrics
        .lines()
        .filter(|line| line.starts_with("tunnel_relay_tcp_start"));
    let decided = samples
        .clone()
        .filter(|line| line.starts_with("tunnel_relay_tcp_start_total{"))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .sum();
    // With `--nocapture` this shows which decision it was.
    for line in samples.clone().filter(|line| !line.ends_with(" 0")) {
        println!("{line}");
    }
    (samples.count(), decided)
}

/// With the opt-in, each device connection is counted once and a consumer
/// connection never is, over HTTP/1.1 and over HTTP/2 with MASQUE on. With the
/// default there is no such series at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_start_opt_in_counts_only_device_sockets() -> TestResult {
    let on = "device_tcp_slow_start = \"until-loss\"";
    serve_and_scrape(on, "http/1.1", (16, 1)).await?;
    serve_and_scrape(&format!("device_masque = true\n{on}"), "h2", (16, 1)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_start_default_leaves_the_relay_sockets_alone() -> TestResult {
    serve_and_scrape("", "http/1.1", (0, 0)).await?;
    serve_and_scrape("device_tcp_slow_start = \"system\"", "http/1.1", (0, 0)).await?;
    serve_and_scrape("device_masque = true", "h2", (0, 0)).await
}

async fn serve_and_scrape(setting: &str, alpn: &str, expected: (usize, u64)) -> TestResult {
    let (server_cert, server_key) = server_identity("M6-C846 listener")?;
    let (device_ca, device_cert, device_key) = device_identity()?;
    let consumer_tls = tunnel_transport::load_consumer_server_config_from_pem(
        server_cert.as_bytes(),
        server_key.as_bytes(),
        None,
    )?;
    let client = tunnel_transport::load_client_config_from_pem(
        device_cert.as_bytes(),
        device_key.as_bytes(),
        server_cert.as_bytes(),
    )?;
    let device_tls = tunnel_transport::load_server_config_from_pem(
        server_cert.as_bytes(),
        server_key.as_bytes(),
        Some(device_ca.as_bytes()),
    )?;
    let consumer_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let consumer = consumer_listener.local_addr()?;
    let device_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let device = device_listener.local_addr()?;
    let metrics_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let metrics = metrics_listener.local_addr()?;
    let running = serve_config(setting)
        .start(
            RelayOptions::new(oidc()),
            Arc::new(MemoryCatalog::new()),
            consumer_listener,
            device_listener,
            consumer_tls.clone(),
            device_tls,
        )
        .await?;
    let metrics_task = running.serve_metrics(metrics_listener);
    for (address, alpn) in [(consumer, "http/1.1"), (device, alpn)] {
        let mut config = (*client).clone();
        config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        let mut stream = timeout(BUDGET, handshake(address, Arc::new(config))).await??;
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(alpn.as_bytes()));
        let request: &[u8] = if alpn == "h2" {
            // The preface and an empty SETTINGS frame.
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0"
        } else {
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
        };
        stream.write_all(request).await?;
        let read = timeout(BUDGET, stream.read(&mut [0; 1024])).await??;
        assert!(read > 0, "no answer over {alpn}");
    }
    assert_eq!(
        tcp_start_samples(&scrape(metrics).await?),
        expected,
        "{setting}"
    );
    timeout(BUDGET, running.shutdown()).await??;
    timeout(BUDGET, metrics_task).await???;
    Ok(())
}
