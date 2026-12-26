//! What one HTTP/2 caller connection may open on a `small-256` relay (task
//! row M6-C829). A whole relay runs with its own TLS listeners, and the
//! caller is a real HTTP/2 client on a loopback socket. No exit is connected.
//! All data is synthetic.

use std::{sync::Arc, time::Duration};

use http_body_util::{BodyExt, Empty};
use hyper::{
    body::Bytes,
    client::conn::http2::{self, SendRequest},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{CertificateParams, KeyPair};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tunnel_catalog::MemoryCatalog;
use uuid::Uuid;

use super::{
    exit_wait_tests::{SUBJECT, identity, seed},
    gated_catalog::GatedCatalog,
};
use crate::{
    HttpForwardServeConfig, HttpOpenProfile, ListenerSocketOptions, Relay, RunningRelay,
    config::{RelayLimits, RelayOptions},
};

const BUDGET: Duration = Duration::from_secs(20);

fn small_256(permits: usize) -> RelayLimits {
    RelayLimits {
        http_open_profile: HttpOpenProfile::Small256,
        http_open_reservations: true,
        http_window_kib: tunnel_protocol::HttpWindow::MiB1,
        http_window_large_pool: true,
        max_streams_per_device: crate::HTTP_OPEN_SMALL_256_STREAMS,
        max_pending_operations: permits,
        max_pending_operations_per_owner: crate::HTTP_OPEN_SMALL_256_PENDING_PER_OWNER,
        max_queue_messages: 512,
        max_queue_bytes: tunnel_protocol::HttpWindow::RELAY_QUEUE_BYTES,
        ..RelayLimits::default()
    }
}

struct Stage {
    relay: RunningRelay,
    catalog: Arc<GatedCatalog>,
    caller: SendRequest<Empty<Bytes>>,
    /// The stream limit that the relay advertised.
    streams: usize,
    authorization: String,
    tenant: Uuid,
    device: Uuid,
    service: Uuid,
}

impl Stage {
    async fn start(limits: RelayLimits, proxy: bool) -> Self {
        let [tenant, user, device, service] = std::array::from_fn(|_| Uuid::new_v4());
        let memory = Arc::new(MemoryCatalog::new());
        seed(&memory, SUBJECT, tenant, user, device, service).await;
        let catalog = Arc::new(GatedCatalog::new(memory));
        let (oidc, authorization) = identity();
        let mut options = RelayOptions::new(oidc);
        options.limits = limits;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("TLS key");
        let certificate = CertificateParams::new(vec!["localhost".to_owned()])
            .and_then(|params| params.self_signed(&key))
            .expect("TLS certificate");
        let tls = tunnel_transport::load_server_config_from_pem(
            certificate.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            None,
        )
        .expect("server TLS");
        let http_forward = proxy.then(|| {
            HttpForwardServeConfig {
                profiles: vec![tunnel_http_forward::proxy::PROFILE_ID.to_owned()],
                request_body_bytes: None,
                response_body_bytes: None,
                deadline_seconds: Some(60),
                public_url: None,
            }
            .exports()
            .expect("the proxy profile")
        });
        let bind = || TcpListener::bind("127.0.0.1:0");
        let relay = Relay::start_with_listener_options(
            options,
            catalog.clone(),
            bind().await.expect("consumer listener"),
            bind().await.expect("device listener"),
            tls.clone(),
            tls,
            ListenerSocketOptions {
                http_forward,
                ..ListenerSocketOptions::default()
            },
        )
        .await
        .expect("start the relay");
        let (caller, streams) = connect(relay.consumer_addr, certificate.der().clone()).await;
        Self {
            relay,
            catalog,
            caller,
            streams,
            authorization,
            tenant,
            device,
            service,
        }
    }

    fn call(&self) -> http::Request<Empty<Bytes>> {
        http::Request::get("https://localhost/caller-streams")
            .header("authorization", &self.authorization)
            .header("x-exit-node-id", self.device.to_string())
            .header("x-service-id", self.service.to_string())
            .body(Empty::new())
            .expect("request")
    }
}

/// Connect and wait for the relay's stream limit.
async fn connect(
    address: std::net::SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
) -> (SendRequest<Empty<Bytes>>, usize) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust the test certificate");
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let socket = TcpStream::connect(address).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let socket = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(name, socket)
        .await
        .expect("TLS");
    // Hyper starts with a guess, so make it one that no test expects.
    let (caller, mut connection) = http2::Builder::new(TokioExecutor::new())
        .initial_max_send_streams(1)
        .handshake(TokioIo::new(socket))
        .await
        .expect("HTTP/2");
    timeout(BUDGET, async {
        while connection.current_max_send_streams() == 1 {
            let _ = timeout(Duration::from_millis(1), &mut connection).await;
        }
    })
    .await
    .expect("the relay's HTTP/2 settings");
    let streams = connection.current_max_send_streams();
    tokio::spawn(connection);
    (caller, streams)
}

#[tokio::test]
async fn the_relay_advertises_no_more_streams_than_it_admits() {
    for (permits, proxy, streams) in [(512, true, 512), (1_024, true, 1_024), (512, false, 256)] {
        let stage = Stage::start(small_256(permits), proxy).await;
        assert_eq!(stage.streams, streams, "{permits} permits, proxy {proxy}");
        stage.relay.shutdown().await.expect("shut down");
    }
}

/// Every call holds a relay-wide permit while its grant is read. The calls
/// beyond those permits must wait at the caller and not get a 429.
#[tokio::test]
async fn a_burst_on_one_connection_is_never_refused_for_the_relays_permits() {
    const PERMITS: usize = 512;
    const CALLS: usize = 1_024;
    let stage = Stage::start(small_256(PERMITS), true).await;
    stage.catalog.hold(stage.tenant);
    let mut calls = JoinSet::new();
    for _ in 0..CALLS {
        let mut caller = stage.caller.clone();
        let request = stage.call();
        calls.spawn(async move {
            let response = caller.send_request(request).await.expect("an answer");
            let status = response.status().as_u16();
            let body = response.into_body().collect().await.expect("a body");
            (status, body.to_bytes())
        });
    }
    stage.catalog.until_held(PERMITS).await;
    // Leave time for a refusal of any further call to arrive.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(calls.try_join_next().is_none(), "no call has an answer yet");
    stage.catalog.release(stage.tenant);
    let answers = timeout(BUDGET, calls.join_all()).await.expect("answers");
    assert_eq!(answers.len(), CALLS);
    for (status, body) in answers {
        // Each call got a slot and then found that its exit is not there.
        assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
    }
    stage.relay.shutdown().await.expect("shut down");
}
