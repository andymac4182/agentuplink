//! Task row M6-C154: the consumer listener's over-capacity refusals reach
//! `/metrics` from a real over-limit connection.
//!
//! The render of `tunnel_relay_listener_capacity_refusals_total{listener}` is
//! tested from a synthetic snapshot in `src/metrics_tests.rs`.  This test
//! closes the other half: a relay started the way `serve` starts it
//! ([`ServeConfig::start`], so the listener limit comes from
//! `listener_max_connections` in a parsed configuration), real TCP sockets and
//! TLS 1.3 handshakes on its public consumer listener, and a scrape of the
//! private metrics listener ([`RunningRelay::serve_metrics`]) over plain HTTP.
//!
//! The counter behind the series is process-wide and keyed by listener name.
//! Isolation: this file is its own test binary, so its own process, and it
//! holds exactly one test, so nothing else in the process serves a listener
//! named `consumer` or `device`.  The assertion is still a before/after
//! delta, not an absolute value, so a second test added here later would have
//! to share the listener to disturb it.
//!
//! Every certificate and key is generated at test time; no Redis is used.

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
/// The configured `listener_max_connections`.
const LIMIT: usize = 2;
/// Connections opened over the limit; each must be refused and counted once.
const OVER_LIMIT: u64 = 3;
const REFUSALS: &str = "tunnel_relay_listener_capacity_refusals_total";

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The serving configuration: only the listener limit differs from the
/// defaults.  The paths are never opened; the test supplies the listeners and
/// TLS configurations `serve` would have built from them.
fn serve_config() -> ServeConfig {
    ServeConfig::parse(&format!(
        r#"
listener_max_connections = {LIMIT}
oidc_issuer = "https://issuer.example.test/"
oidc_audience = ["agent-tunnel"]
oidc_jwks_path = "oidc-jwks.json"
redis_url = "rediss://redis.example.test:6379/0"
redis_namespace = "agent-tunnel-test"
deployment_incarnation = "m6-c154-incarnation"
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
    let jwk = ApprovedJwk::from_ed25519_der("m6-c154", &[0_u8; 32]).expect("test OIDC key");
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

/// A certificate authority the device listener can name as its client CA.
fn device_client_ca() -> TestResult<String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "M6-C154 device authority");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(params.self_signed(&key)?.pem())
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

/// The scraped value of the refusal counter for one listener.  The sample
/// must be present: a relay with public listeners always renders both.
fn refusals(metrics: &str, listener: &str) -> TestResult<u64> {
    let prefix = format!("{REFUSALS}{{listener=\"{listener}\"}} ");
    let line = metrics
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .ok_or_else(|| format!("no {REFUSALS} sample for listener {listener}:\n{metrics}"))?;
    Ok(line.trim().parse()?)
}

/// `LIMIT` handshaken connections hold every consumer permit; each of
/// `OVER_LIMIT` further connections is answered `503 CONNECTION_LIMIT`, and
/// the scraped consumer counter rises by exactly `OVER_LIMIT` while the
/// device counter does not move.
///
/// Red with the increment removed from
/// `tunnel_transport::fairness::ListenerPressure::record_refusal`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_limit_consumer_connections_are_counted_in_the_scraped_series() -> TestResult {
    let (consumer_cert, consumer_key) = server_identity("M6-C154 consumer listener")?;
    let (device_cert, device_key) = server_identity("M6-C154 device listener")?;
    let device_ca = device_client_ca()?;
    // As `serve` builds them (`src/main.rs`).
    let consumer_tls = tunnel_transport::load_consumer_server_config_from_pem(
        consumer_cert.as_bytes(),
        consumer_key.as_bytes(),
        None,
    )?;
    let device_tls = tunnel_transport::load_server_config_from_pem(
        device_cert.as_bytes(),
        device_key.as_bytes(),
        Some(device_ca.as_bytes()),
    )?;
    let mut client_config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(tunnel_transport::require_root_certificates(
        consumer_cert.as_bytes(),
    )?)
    .with_no_client_auth();
    client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let client_config = Arc::new(client_config);

    let consumer_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let consumer = consumer_listener.local_addr()?;
    let device_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let metrics_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let metrics = metrics_listener.local_addr()?;

    let config = serve_config();
    assert_eq!(
        config.listener_options()?.consumer.capacity.max_connections,
        LIMIT
    );
    let running = config
        .start(
            RelayOptions::new(oidc()),
            Arc::new(MemoryCatalog::new()),
            consumer_listener,
            device_listener,
            consumer_tls,
            device_tls,
        )
        .await?;
    let metrics_task = running.serve_metrics(metrics_listener);

    // A listener has its series once its task has started, which can be after
    // the first scrape.
    let (consumer_before, device_before) = timeout(BUDGET, async {
        loop {
            let before = scrape(metrics).await?;
            if let (Ok(consumer), Ok(device)) =
                (refusals(&before, "consumer"), refusals(&before, "device"))
            {
                return TestResult::Ok((consumer, device));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| "the listeners' series never appeared")??;

    // A permit is taken at accept and held through the handshake and the
    // wait for a first request (15 s by default), so a handshaken connection
    // that sends nothing holds its permit for the whole test.
    let mut held = Vec::new();
    for _ in 0..LIMIT {
        held.push(
            timeout(BUDGET, handshake(consumer, client_config.clone()))
                .await
                .map_err(|_| "a connection within the limit was not served")??,
        );
    }

    for index in 0..OVER_LIMIT {
        let mut stream = timeout(BUDGET, handshake(consumer, client_config.clone()))
            .await
            .map_err(|_| "an over-limit connection was not answered")?
            .map_err(|error| format!("over-limit connection {index} was dropped: {error:?}"))?;
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut response = String::new();
        timeout(BUDGET, stream.read_to_string(&mut response))
            .await
            .map_err(|_| "an over-limit connection was not closed")??;
        assert!(
            response.starts_with("HTTP/1.1 503") && response.contains("\"CONNECTION_LIMIT\""),
            "over-limit connection {index} was not refused: {response}"
        );
    }

    let after = scrape(metrics).await?;
    assert_eq!(
        refusals(&after, "consumer")? - consumer_before,
        OVER_LIMIT,
        "the scraped consumer refusal counter must rise by the refusals observed"
    );
    assert_eq!(
        refusals(&after, "device")?,
        device_before,
        "consumer refusals must not be counted against the device listener"
    );

    drop(held);
    timeout(BUDGET, running.shutdown())
        .await
        .map_err(|_| "the relay did not shut down")??;
    timeout(BUDGET, metrics_task)
        .await
        .map_err(|_| "the metrics listener did not stop with the relay")???;
    Ok(())
}
