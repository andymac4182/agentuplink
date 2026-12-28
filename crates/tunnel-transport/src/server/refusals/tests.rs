use std::{
    io,
    sync::{Arc, mpsc},
    time::Duration,
};

use rustls::{AlertDescription as Alert, Error, PeerIncompatible as Peer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use super::*;

fn tls(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[test]
fn local_reasons_and_peer_alerts_are_distinct() {
    for (error, expected) in [
        (Peer::NoKxGroupsInCommon, "no_common_key_exchange"),
        (
            Peer::NoSignatureSchemesInCommon,
            "no_common_signature_scheme",
        ),
        (Peer::NoCipherSuitesInCommon, "no_common_cipher_suite"),
        (Peer::Tls12NotOffered, "no_common_tls_version"),
        (Peer::Tls12NotOfferedOrEnabled, "no_common_tls_version"),
        (
            Peer::SupportedVersionsExtensionRequired,
            "required_extension_missing",
        ),
        (
            Peer::SignatureAlgorithmsExtensionRequired,
            "required_extension_missing",
        ),
        (
            Peer::KeyShareExtensionRequired,
            "required_extension_missing",
        ),
    ] {
        assert_eq!(
            negotiation_label(&tls(Error::PeerIncompatible(error))),
            Some(expected)
        );
    }
    for alert in [
        Alert::HandshakeFailure,
        Alert::InsufficientSecurity,
        Alert::IllegalParameter,
        Alert::MissingExtension,
    ] {
        assert_eq!(
            negotiation_label(&tls(Error::AlertReceived(alert))),
            Some("peer_handshake_alert")
        );
    }
    assert_eq!(
        negotiation_label(&tls(Error::AlertReceived(Alert::ProtocolVersion))),
        Some("peer_protocol_version_alert")
    );
    for error in [
        tls(Error::PeerIncompatible(Peer::NullCompressionRequired)),
        tls(Error::General(
            "certificate policy violation: synthetic".into(),
        )),
        tls(Error::AlertReceived(Alert::CloseNotify)),
        tls(Error::DecryptError),
        io::Error::from(io::ErrorKind::UnexpectedEof),
    ] {
        assert_eq!(negotiation_label(&error), None);
    }
}

#[test]
fn concurrent_refusals_count_once_even_when_every_line_is_suppressed() {
    let counts = Counts::new();
    let limiter = RefusalLogLimiter::new(0, Duration::from_secs(60));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..250 {
                    for listener in LISTENERS {
                        observe(
                            &counts,
                            &limiter,
                            listener,
                            &tls(Error::NoCertificatesPresented),
                        );
                    }
                }
            });
        }
    });
    assert_eq!(
        snapshot(&counts),
        [
            ("consumer", "client_certificate_missing", 1_000),
            ("device", "client_certificate_missing", 1_000),
        ]
    );
}

// Capture the actual emitted fields, including unclassified debug events.
struct Capture(mpsc::SyncSender<(tracing::Level, String)>);

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                use std::fmt::Write;
                write!(&mut fields, "{}={value:?} ", field.name()).expect("fields");
            },
        );
        self.0
            .try_send((*event.metadata().level(), fields))
            .expect("bounded log");
    }
}

#[test]
fn logs_and_metrics_never_echo_error_text_or_custom_names() {
    const CANARY: &str = "private-listener-canary";
    let counts = Counts::new();
    let limiter = RefusalLogLimiter::new(1, Duration::from_secs(60));
    let (sender, received) = mpsc::sync_channel(4);
    tracing::subscriber::with_default(Capture(sender), || {
        for _ in 0..500 {
            observe(
                &counts,
                &limiter,
                CANARY,
                &tls(Error::General(format!("certificate policy: {CANARY}"))),
            );
            observe(&counts, &limiter, CANARY, &io::Error::other(CANARY));
            observe(
                &counts,
                &limiter,
                CANARY,
                &tls(Error::NoCertificatesPresented),
            );
            observe(
                &counts,
                &limiter,
                "device",
                &tls(Error::AlertReceived(Alert::HandshakeFailure)),
            );
        }
    });
    let events: Vec<_> = received.try_iter().collect();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].0, tracing::Level::DEBUG);
    assert_eq!(events[1].0, tracing::Level::INFO);
    assert!(events[1].1.contains("client_certificate_missing"));
    assert!(events[1].1.contains("unnamed"));
    assert_eq!(events[2].0, tracing::Level::INFO);
    assert!(events[2].1.contains("peer_handshake_alert"));
    assert!(events.iter().all(|(_, fields)| !fields.contains(CANARY)));
    assert_eq!(snapshot(&counts), [("device", "peer_handshake_alert", 500)]);
}

fn server_identity(name: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("server key");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("parameters");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let certificate = params.self_signed(&key).expect("certificate");
    (certificate.pem(), key.serialize_pem())
}

// The client offers a group supported by the consumer, but not the direct
// device listener. Each fixture chooses the one root trusted by the client.
fn connector(certificate: &str) -> TlsConnector {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(
            crate::require_root_certificates(certificate.as_bytes()).expect("root"),
        )
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

#[tokio::test]
async fn loopback_key_exchange_mismatch_counts_served_and_over_capacity_once_each() {
    let (certificate, key) = server_identity("device");
    let server = crate::load_direct_device_server_config_from_pem(
        certificate.as_bytes(),
        key.as_bytes(),
        certificate.as_bytes(),
    )
    .expect("direct listener");
    check_paths(
        "device",
        "no_common_key_exchange",
        server,
        connector(&certificate),
    )
    .await;
}

#[tokio::test]
async fn loopback_consumer_alert_counts_served_and_over_capacity_once_each() {
    let (certificate, key) = server_identity("consumer");
    let server =
        crate::load_consumer_server_config_from_pem(certificate.as_bytes(), key.as_bytes(), None)
            .expect("consumer listener");
    let (unrelated, _) = server_identity("unrelated");
    check_paths(
        "consumer",
        "peer_refused_server_certificate_unknown_ca",
        server,
        connector(&unrelated),
    )
    .await;
}

// Exercise both implementations of the shared helpers. Only the device
// listener can opt in to quiet TLS through the relay configuration.
async fn check_paths(
    name: &'static str,
    reason: &'static str,
    server: Arc<rustls::ServerConfig>,
    connector: TlsConnector,
) {
    use super::super::{ListenerTimeouts, accept_tls, refuse_connection};
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("address");
    // These counters are process-wide. Check both listeners for this
    // fixture's reason, leaving other concurrently tested reasons alone.
    let counts = || {
        tls_refusals()
            .into_iter()
            .filter_map(|(listener, label, total)| (label == reason).then_some((listener, total)))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    for (quiet, over_capacity) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut expected = counts();
        *expected.entry(name).or_default() += 1;
        let client = async {
            let tcp = TcpStream::connect(address).await.expect("connect");
            assert!(
                connector
                    .connect("localhost".try_into().expect("name"), tcp)
                    .await
                    .is_err()
            );
        };
        let relay = async {
            let (tcp, _) = listener.accept().await.expect("accept");
            let acceptor = crate::DeviceTlsAcceptor::new(server.clone(), quiet);
            let cancel = CancellationToken::new();
            let timeouts = ListenerTimeouts::default();
            if over_capacity {
                let limiter = RefusalLogLimiter::new(1, Duration::from_secs(60));
                refuse_connection(
                    tcp,
                    acceptor,
                    cancel,
                    Duration::from_secs(5),
                    timeouts,
                    name,
                    &limiter,
                )
                .await;
                assert_eq!(limiter.admit(reason), None);
            } else {
                assert!(
                    accept_tls(tcp, acceptor, &cancel, timeouts, name)
                        .await
                        .is_none()
                );
            }
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(relay, client)
        })
        .await
        .expect("handshakes finished");
        assert_eq!(
            counts(),
            expected,
            "{name}, quiet={quiet}, over_capacity={over_capacity}"
        );
    }
}
