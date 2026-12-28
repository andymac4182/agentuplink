//! Task row M6-C154: the consumer listener's over-capacity refusals reach
//! `/metrics` from a real over-limit connection. DEP-25 also checks that
//! TLS refusals on both listeners reach only the opt-in series.
//!
//! Start through the same ServeFile path as the CLI, once with the setting
//! omitted and once with quiet device TLS enabled. Consumer TLS stays buffered.
//! Both listeners use real loopback sockets and a private HTTP scrape.
//!
//! The counters are process-wide. Keep both runs in this one test binary's
//! only test and carry the expected counts across relay shutdown.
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
use tunnel_relay::{RelayOptions, ServeFile};

const SERVER_NAME: &str = "localhost";
const BUDGET: Duration = Duration::from_secs(10);
/// The configured `listener_max_connections`.
const LIMIT: usize = 2;
/// Connections opened over the limit; each must be refused and counted once.
const OVER_LIMIT: u64 = 3;
const REFUSALS: &str = "tunnel_relay_listener_capacity_refusals_total";

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The paths are never opened. The fixture supplies the sockets and TLS configs.
fn serve_file(quiet: bool) -> ServeFile {
    let setting = if quiet { "device_quiet_tls = true" } else { "" };
    ServeFile::parse(&format!(
        r#"
{setting}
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

/// The verifier, and a token that it accepts.
fn oidc() -> (Arc<OidcVerifier>, String) {
    let signing = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("token key");
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
    header.kid = Some("m6-c154".to_owned());
    let claims = serde_json::json!({
        "iss": "https://issuer.example.test/",
        "sub": "caller",
        "aud": "agent-tunnel",
        "exp": chrono::Utc::now().timestamp() + 60,
    });
    let key = jsonwebtoken::EncodingKey::from_ed_der(signing.serialized_der());
    let token = jsonwebtoken::encode(&header, &claims, &key).expect("test token");
    let jwk =
        ApprovedJwk::from_ed25519_der("m6-c154", signing.public_key_raw()).expect("test OIDC key");
    let config = OidcConfig::new(
        "https://issuer.example.test/",
        ["agent-tunnel".to_owned()],
        vec![jwk],
    )
    .expect("test OIDC config");
    let verifier = OidcVerifier::new(config).expect("verifier");
    (Arc::new(verifier), token)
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

/// `LIMIT` connections of a known caller hold every consumer permit; each of
/// `OVER_LIMIT` further connections is answered `503 CONNECTION_LIMIT`, and
/// the scraped consumer counter rises by exactly `OVER_LIMIT` while the
/// device counter does not move.
///
/// Red with the increment removed from
/// `tunnel_transport::fairness::ListenerPressure::record_refusal`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_limit_consumer_connections_are_counted_in_the_scraped_series() -> TestResult {
    let mut expected = TlsCounts::default();
    for quiet in [false, true] {
        check_listener_mode(quiet, &mut expected).await?;
    }
    Ok(())
}

async fn check_listener_mode(quiet: bool, expected: &mut TlsCounts) -> TestResult {
    let (consumer_cert, consumer_key) = server_identity("M6-C154 consumer listener")?;
    let (device_cert, device_key) = server_identity("M6-C154 device listener")?;
    let device_ca = device_client_ca()?;
    // As `serve` builds them (`src/main.rs`).
    let consumer_tls = tunnel_transport::load_consumer_server_config_from_pem(
        consumer_cert.as_bytes(),
        consumer_key.as_bytes(),
        None,
    )?;
    let device_tls = tunnel_transport::load_direct_device_server_config_from_pem(
        device_cert.as_bytes(),
        device_key.as_bytes(),
        device_ca.as_bytes(),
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
    let device = device_listener.local_addr()?;
    let metrics_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let metrics = metrics_listener.local_addr()?;

    let (verifier, token) = oidc();
    let file = serve_file(quiet);
    assert_eq!(file.device_quiet_tls(), quiet);
    assert_eq!(
        file.config
            .listener_options()?
            .consumer
            .capacity
            .max_connections,
        LIMIT
    );
    let running = file
        .start(
            RelayOptions::new(verifier),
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
                assert!(expected.matches(&before));
                return TestResult::Ok((consumer, device));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| "the listeners' series never appeared")??;

    // With permits available the certificate alert adds only a TLS refusal.
    let rejected = incompatible_client(&device_cert)?;
    let normal = expected
        .reject_consumer(consumer, rejected.clone(), metrics)
        .await?;
    assert_eq!(refusals(&normal, "consumer")?, consumer_before);
    assert_eq!(refusals(&normal, "device")?, device_before);

    // A connection whose request carried a good token keeps its permit for
    // `listener_turnover_max_age_seconds` (10 s by default) without another
    // request. One that didn't would give it to the next connection.
    let mut held = Vec::new();
    for _ in 0..LIMIT {
        let mut stream = timeout(BUDGET, handshake(consumer, client_config.clone()))
            .await
            .map_err(|_| "a connection within the limit was not served")??;
        let ask = format!(
            "GET /v1/devices HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        stream.write_all(ask.as_bytes()).await?;
        // The catalog doesn't know this caller, but its token is good.
        let mut status = [0; 12];
        timeout(BUDGET, stream.read_exact(&mut status)).await??;
        assert_eq!(&status, b"HTTP/1.1 401");
        held.push(stream);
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

    // All three 503 responses followed successful TLS handshakes.
    assert!(expected.matches(&after));

    // Hold the permits until the failed handshake has been observed. The
    // capacity counter advances on admission to the refusal path, before TLS.
    let full = expected
        .reject_consumer(consumer, rejected.clone(), metrics)
        .await?;
    assert_eq!(
        refusals(&full, "consumer")?,
        consumer_before + OVER_LIMIT + 1
    );
    assert_eq!(refusals(&full, "device")?, device_before);
    drop(held);

    // Cross the log burst on the direct device listener in each mode.
    let attempts = tunnel_transport::log_limit::DEFAULT_REFUSAL_LOG_BURST + 2;
    timeout(BUDGET, async {
        for _ in 0..attempts {
            assert!(handshake(device, rejected.clone()).await.is_err());
        }
    })
    .await?;
    expected.device += attempts;
    let final_scrape = expected.wait_for_scrape(metrics).await?;
    assert_eq!(
        refusals(&final_scrape, "consumer")?,
        consumer_before + OVER_LIMIT + 1
    );
    timeout(BUDGET, running.shutdown())
        .await
        .map_err(|_| "the relay did not shut down")??;
    timeout(BUDGET, metrics_task)
        .await
        .map_err(|_| "the metrics listener did not stop with the relay")???;
    Ok(())
}

const TLS_REFUSALS: &str = "tunnel_relay_tls_handshakes_refused_total";

/// This client trusts only the device certificate. It sends the consumer
/// an unknown-CA alert, but cannot negotiate a group with the device listener.
fn incompatible_client(certificate: &str) -> TestResult<Arc<rustls::ClientConfig>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(tunnel_transport::require_root_certificates(
                certificate.as_bytes(),
            )?)
            .with_no_client_auth(),
    ))
}

#[derive(Debug, Default)]
struct TlsCounts {
    consumer: u32,
    device: u32,
}

impl TlsCounts {
    fn matches(&self, text: &str) -> bool {
        if !cfg!(feature = "tls-refusal-diagnostics") {
            assert!(!text.contains(TLS_REFUSALS));
            return true;
        }
        assert!(text.contains(&format!("# TYPE {TLS_REFUSALS} counter")));
        let mut expected = Vec::new();
        if self.consumer > 0 {
            expected.push(format!(
                r#"{TLS_REFUSALS}{{listener="consumer",reason="peer_refused_server_certificate_unknown_ca"}} {}"#,
                self.consumer
            ));
        }
        if self.device > 0 {
            expected.push(format!(
                r#"{TLS_REFUSALS}{{listener="device",reason="no_common_key_exchange"}} {}"#,
                self.device
            ));
        }
        let mut samples: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with(TLS_REFUSALS))
            .collect();
        samples.sort_unstable();
        samples.into_iter().eq(expected.iter().map(String::as_str))
    }

    async fn reject_consumer(
        &mut self,
        consumer: SocketAddr,
        client: Arc<rustls::ClientConfig>,
        metrics: SocketAddr,
    ) -> TestResult<String> {
        let Err(error) = timeout(BUDGET, handshake(consumer, client)).await? else {
            return Err("client trusted the unrelated consumer certificate".into());
        };
        // A TCP reset must not stand in for a certificate rejection when
        // the default build has no TLS series to check.
        assert!(matches!(
            error
                .get_ref()
                .and_then(|source| source.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ));
        self.consumer += 1;
        self.wait_for_scrape(metrics).await
    }

    async fn wait_for_scrape(&self, metrics: SocketAddr) -> TestResult<String> {
        // A peer can finish before the relay has processed its alert.
        timeout(Duration::from_secs(4), async {
            loop {
                let text = scrape(metrics).await?;
                if self.matches(&text) {
                    return TestResult::Ok(text);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| format!("private scrape did not reach {self:?}"))?
    }
}
