//! A CONNECT shows who its caller is, as a request does (M6-C946 with
//! docs/connect.md): on a full listener its connection keeps its place.

use super::*;

use rustls::pki_types::{CertificateDer, pem::PemObject};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{AcceptedSocketOptions, ListenerCapacity, ListenerTimeouts};

/// Longer than a connection has to show who it is, and time to be closed.
const TIME_TO_SHOW: Duration = Duration::from_millis(3_000);

/// Serve `router` on a listener with one place. Returns its address and what
/// a client needs for TLS.
async fn one_place(router: axum::Router, cancel: CancellationToken) -> (SocketAddr, TlsConnector) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("a key");
    let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("a name");
    let certificate = params.self_signed(&key).expect("a certificate").pem();
    let private = key.serialize_pem();
    let tls = tunnel_transport::load_server_config_from_pem(
        certificate.as_bytes(),
        private.as_bytes(),
        None,
    )
    .expect("TLS of the listener");
    let mut roots = rustls::RootCertStore::empty();
    let own = CertificateDer::from_pem_slice(certificate.as_bytes()).expect("PEM");
    roots.add(own).expect("a root");
    let client = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let options = AcceptedSocketOptions {
        listener: Some("connect-standing"),
        capacity: ListenerCapacity {
            max_connections: 1,
            refusal_margin: 1,
            ..ListenerCapacity::default()
        },
        strangers_make_room: true,
        ..AcceptedSocketOptions::default()
    };
    let long = Duration::from_secs(60);
    let timeouts = ListenerTimeouts {
        handshake_timeout: long,
        pre_request_timeout: long,
        http1_header_read_timeout: long,
    };
    tokio::spawn(tunnel_transport::serve_with_listener_options(
        listener, router, tls, cancel, options, timeouts,
    ));
    (address, TlsConnector::from(Arc::new(client)))
}

/// Whether a call that waits for its exit keeps its connection while another
/// one wants the listener's only place.
async fn stays(ingress: &mut ProxyIngress, connects: bool) -> bool {
    let cancel = CancellationToken::new();
    let (address, tls) = one_place(ingress.router.clone(), cancel.clone()).await;
    let socket = TcpStream::connect(address).await.expect("connect");
    let name = "localhost".try_into().expect("a name");
    let mut caller: TlsStream<_> = tls.connect(name, socket).await.expect("TLS");
    let (path, connection) = if connects {
        let upgrade = "Connection: Upgrade\r\nUpgrade: connect-tcp";
        ("/.well-known/masque/tcp/localhost/5900/", upgrade)
    } else {
        ("/a-request", "Connection: close")
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\n{connection}\r\n\
         Authorization: Bearer {}\r\n{}\r\nx-service-id: {}\r\n\r\n",
        ingress.relays.token,
        selector(),
        proxy_service_id(),
    );
    caller.write_all(request.as_bytes()).await.expect("write");
    // The exit has it, so the token was good.
    let open = ingress.relays.next_open().await;
    let next = TcpStream::connect(address).await.expect("connect");
    let ended = timeout(TIME_TO_SHOW, caller.read_u8()).await;
    drop(next);
    let refusal = tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
    ingress.relays.refuse(&open, refusal).await;
    let mut answer = String::new();
    let stays = ended.is_err()
        && timeout(BUDGET, caller.read_to_string(&mut answer))
            .await
            .is_ok_and(|read| read.is_ok())
        && answer.starts_with("HTTP/1.1 503");
    cancel.cancel();
    stays
}

#[tokio::test]
async fn a_connect_keeps_its_connection_on_a_full_listener() {
    let limits = crate::RelayLimits::default();
    let label = "connect-standing";
    let mut ingress = ProxyIngress::build(label, Duration::from_secs(5), 1, limits).await;
    ingress.slots.clear();
    let operations = [crate::HTTP_FORWARD_OPERATION, crate::HTTP_CONNECT_OPERATION];
    let catalog = &ingress.relays.fixture.catalog;
    catalog
        .seed_fixture(&CatalogFixture {
            services: vec![ServiceSpec {
                tenant_id: tenant_id(),
                device_id: device_id(),
                service_id: proxy_service_id(),
                service_type: crate::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
                display_name: "connect standing".to_owned(),
                capabilities: serde_json::json!({
                    "operations": operations,
                    (crate::HTTP_FORWARD_PROFILE_CAPABILITY):
                        tunnel_http_forward::proxy::PROFILE_ID,
                    (crate::service_capabilities::PROXY_OPTIONS_CAPABILITY): { "connect": true },
                }),
                version: 2,
                active: true,
            }],
            grants: vec![GrantSpec {
                permissions: PermissionSet {
                    operations: operations.iter().map(|&it| it.to_owned()).collect(),
                },
                ..proxy_grant(device_id())
            }],
            ..CatalogFixture::default()
        })
        .await
        .expect("seed a service that takes connections");
    ingress.relays.token = ingress.relays.token_naming(SUBJECT, &operations);
    assert!(stays(&mut ingress, false).await, "a request");
    assert!(stays(&mut ingress, true).await, "a CONNECT");
    ingress.relays.shutdown().await;
}
