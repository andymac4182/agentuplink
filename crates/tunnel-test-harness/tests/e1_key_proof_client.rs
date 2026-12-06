//! Task row E1-06: the client library against a relay behind a TLS
//! terminator.
//!
//! The deployment under test is the embedded one in miniature.  A TLS
//! listener with **no** client authentication stands where the load balancer
//! does; it hands each decrypted connection to the relay's
//! `EmbeddedIngress::serve_io`, as the host web server does.  No client
//! certificate can reach the relay, so the real `tunnel_client::connect`
//! must prove the device key in the protocol, on the control socket and on
//! the data socket, before the session reaches ready.
//!
//! One relay, the memory catalog, no peer listener: this is the client's
//! half.  Sockets landing on different instances are the three-instance
//! harness's (E1-10).
//!
//! Every certificate and key is generated at test time.

// The fixtures this drives are Unix-only, like the rest of this crate.
#![cfg(unix)]

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tunnel_catalog::{ApprovedJwk, Catalog, MemoryCatalog, OidcConfig, OidcVerifier};
use tunnel_client::{
    ClientError, ConnectConfig, ConnectOptions, ConnectionConfig, CredentialConfig, DeviceAuth,
    LocalExport, LocalExportKind,
    credentials::{CredentialError, PinnedCredentials},
};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedIngress, EmbeddedOptions, ListenerSocketOptions, Relay,
    RelayOptions, RunningRelay,
};
use tunnel_test_harness::{DeviceFixture, FixturePki, FixtureTopology, OidcFixture};

const BUDGET: Duration = Duration::from_secs(20);
const CANARY: &str = "e1-06-canary:";
const PREFIX: &str = "/tunnel";

struct Deployment {
    running: RunningRelay,
    ingress: EmbeddedIngress,
    /// The TLS terminator's address: what a device dials.
    terminator: SocketAddr,
    catalog: Arc<MemoryCatalog>,
    pki: FixturePki,
    topology: FixtureTopology,
    oidc: OidcFixture,
}

/// Start an embedded relay that accepts key proofs bound to `hostnames`,
/// behind a TLS terminator on loopback.
async fn deploy(hostnames: &[&str]) -> Deployment {
    let pki = FixturePki::new().expect("PKI");
    let topology = FixtureTopology::new(&pki).expect("topology");
    let oidc = OidcFixture::new("https://issuer.e1.test/", "agent-tunnel-e1").expect("OIDC");
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&topology.catalog_fixture(&oidc).expect("catalog fixture"))
        .await
        .expect("seed catalog");
    let verifier = Arc::new(
        OidcVerifier::new(
            OidcConfig::new(
                oidc.issuer.clone(),
                [oidc.audience.clone()],
                vec![
                    ApprovedJwk::from_rsa_pem(
                        oidc.key_id.clone(),
                        oidc.public_key_pem().as_bytes(),
                    )
                    .expect("approved key"),
                ],
            )
            .expect("OIDC config"),
        )
        .expect("verifier"),
    );
    let running = Relay::start_embedded(
        RelayOptions::new(verifier),
        catalog.clone(),
        None,
        ListenerSocketOptions::default(),
        EmbeddedOptions {
            device_key_proof: DeviceKeyProofConfig::new(
                pki.device_ca.certificate_pem.as_bytes(),
                hostnames,
            )
            .expect("key proof configuration"),
            path_prefix: Some(PREFIX.to_owned()),
            max_connections: 64,
        },
    )
    .await
    .expect("embedded relay");
    let ingress = running.embedded().expect("ingress").clone();

    // The TLS terminator: a server certificate, and no client authentication
    // at all -- a client certificate offered here goes nowhere.
    let server = pki.issue_server("localhost").expect("server certificate");
    let tls = tunnel_transport::load_server_config_from_pem(
        server.certificate_pem.as_bytes(),
        server.private_key_pem.as_bytes(),
        None,
    )
    .expect("terminator TLS");
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let terminator = listener.local_addr().expect("address");
    let handed = ingress.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let ingress = handed.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    assert!(
                        stream.get_ref().1.peer_certificates().is_none(),
                        "the terminator must not have received a client certificate"
                    );
                    let _ = ingress.serve_io(stream).await;
                }
            });
        }
    });
    Deployment {
        running,
        ingress,
        terminator,
        catalog,
        pki,
        topology,
        oidc,
    }
}

impl Deployment {
    fn device(&self) -> &DeviceFixture {
        &self.topology.devices_a[0]
    }

    fn service(&self) -> uuid::Uuid {
        self.topology.service_ids[&self.device().id]
    }

    /// A client profile whose credentials exist only in memory.
    fn client(&self, connection: ConnectionConfig) -> ConnectConfig {
        let device = self.device();
        let pinned = PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            self.pki.server_ca.certificate_pem.as_bytes(),
        )
        .expect("in-memory credentials");
        let config = ConnectConfig {
            device_id: device.id.to_string(),
            relay_url: format!(
                "wss://localhost:{}{PREFIX}/v1/tunnel/control",
                self.terminator.port()
            ),
            credentials: CredentialConfig {
                pinned: Some(pinned),
                // Paths that name nothing: a pinned profile reads no file.
                client_certificate: "/nonexistent/e1-06/device-cert.pem".into(),
                client_key: "/nonexistent/e1-06/device-key.pem".into(),
                server_ca: "/nonexistent/e1-06/server-ca.pem".into(),
            },
            exports: [(
                self.service().to_string(),
                LocalExport {
                    kind: LocalExportKind::Echo,
                    device_canary: Some(CANARY.to_owned()),
                    mcp: None,
                    acp: None,
                    cua: None,
                    fs: None,
                },
            )]
            .into_iter()
            .collect(),
            connection,
            ..ConnectConfig::default()
        };
        config.validate().expect("valid client profile");
        config
    }

    /// One consumer echo through the relay's router, as the host forwards a
    /// plain request.  Returns the status and body.
    async fn echo(&self, body: &'static [u8]) -> (StatusCode, Vec<u8>) {
        let token = self
            .oidc
            .issue(&self.topology.consumers_a[0].name)
            .expect("consumer token");
        let request = Request::builder()
            .method("POST")
            .uri(format!(
                "{PREFIX}/v1/devices/{}/services/{}/echo",
                self.device().id,
                self.service()
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .expect("request");
        let response = timeout(BUDGET, self.ingress.router().oneshot(request))
            .await
            .expect("echo answered in time")
            .expect("the router is infallible");
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        (status, body)
    }
}

fn key_proof() -> ConnectionConfig {
    ConnectionConfig {
        device_auth: DeviceAuth::KeyProof,
        proxy: None,
    }
}

fn expected_echo(body: &[u8]) -> Vec<u8> {
    let mut expected = CANARY.as_bytes().to_vec();
    expected.extend_from_slice(body);
    expected
}

#[tokio::test]
async fn the_client_reaches_ready_by_key_proof_and_serves_an_echo() {
    let deployment = deploy(&["localhost"]).await;
    let mut handle = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("connect in time")
    .expect("the key-proof profile connects through a TLS terminator");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    // Ready means both sockets attached: the echo crosses the data socket,
    // which was admitted by a second proof bound to its attachment ticket.
    let (status, body) = deployment.echo(b"through the terminator").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, expected_echo(b"through the terminator"));

    handle.shutdown().await.expect("client shutdown");
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[tokio::test]
async fn the_mtls_profile_cannot_attach_through_a_tls_terminator() {
    let deployment = deploy(&["localhost"]).await;
    // The same credentials, offered as a client certificate the terminator
    // does not ask for and cannot forward.
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(
            deployment.client(ConnectionConfig::default()),
        )),
    )
    .await
    .expect("refused in time")
    .expect_err("no TLS identity reaches the relay, so the mTLS profile is refused");
    assert!(
        !matches!(error, ClientError::Cancelled),
        "unexpected {error:?}"
    );
    let (status, _) = deployment.echo(b"nobody home").await;
    assert_ne!(status, StatusCode::OK, "no device may have attached");
}

#[tokio::test]
async fn a_proof_for_a_host_the_relay_is_not_configured_for_is_terminal() {
    // The relay answers to another name; the device dials `localhost` and
    // binds its proof to that.
    let deployment = deploy(&["relay.example.test"]).await;
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("refused in time")
    .expect_err("a wrong-host proof is refused");
    assert!(
        matches!(
            error,
            ClientError::Credential(CredentialError::RelayRefusedKeyProof)
        ),
        "unexpected {error:?}"
    );
    assert!(!error.retryable(), "a refused proof must not be retried");
    assert_eq!(error.code(), "CREDENTIAL_ERROR");
}

#[tokio::test]
async fn a_revoked_device_is_refused_on_its_next_proof() {
    let deployment = deploy(&["localhost"]).await;
    let device = deployment.device();
    deployment
        .catalog
        .revoke_device(device.tenant_id, device.id, chrono::Utc::now())
        .await
        .expect("revoke device");
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("refused in time")
    .expect_err("a revoked device does not attach");
    // The key still signs and the certificate still chains, so the proof is
    // accepted; the catalog then refuses the device, typed and terminal.
    assert!(
        matches!(
            error,
            ClientError::Credential(CredentialError::RelayRefusedIdentity)
        ),
        "unexpected {error:?}"
    );
    assert!(!error.retryable());
}

/// A minimal HTTP proxy: answers one `CONNECT` per connection with `status`
/// and, for a 200, pipes bytes both ways.  Reports each `CONNECT` target.
async fn proxy(status: u16) -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    let (targets, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let targets = targets.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match client.read_u8().await {
                        Ok(byte) => head.push(byte),
                        Err(_) => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let mut request_line = head.lines().next().unwrap_or_default().split(' ');
                let (Some("CONNECT"), Some(target)) = (request_line.next(), request_line.next())
                else {
                    return;
                };
                let _ = targets.send(target.to_owned());
                if status != 200 {
                    let _ = client
                        .write_all(format!("HTTP/1.1 {status} Refused\r\n\r\n").as_bytes())
                        .await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (address, seen)
}

#[tokio::test]
async fn the_client_dials_through_a_connect_proxy_when_one_is_configured() {
    let deployment = deploy(&["localhost"]).await;
    let (proxy_address, mut seen) = proxy(200).await;
    let mut handle = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(ConnectionConfig {
            device_auth: DeviceAuth::KeyProof,
            proxy: Some(format!("http://{proxy_address}")),
        }))),
    )
    .await
    .expect("connect in time")
    .expect("connect through the proxy");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    // Both device sockets went through the proxy, each as a CONNECT naming
    // the relay's host and port and nothing else.
    let relay_authority = format!("localhost:{}", deployment.terminator.port());
    for socket in ["control", "data"] {
        let target = timeout(BUDGET, seen.recv())
            .await
            .expect("the proxy saw a CONNECT")
            .expect("proxy alive");
        assert_eq!(target, relay_authority, "{socket} socket");
    }
    let (status, body) = deployment.echo(b"through the proxy").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, expected_echo(b"through the proxy"));
    handle.shutdown().await.expect("client shutdown");
}

#[tokio::test]
async fn a_proxy_that_refuses_connect_is_a_retryable_transport_error() {
    let deployment = deploy(&["localhost"]).await;
    let (proxy_address, mut seen) = proxy(403).await;
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(ConnectionConfig {
            device_auth: DeviceAuth::KeyProof,
            proxy: Some(format!("http://{proxy_address}")),
        }))),
    )
    .await
    .expect("refused in time")
    .expect_err("the proxy refused");
    assert!(
        matches!(
            error,
            ClientError::Transport {
                scope: "proxy connect",
                ..
            }
        ),
        "unexpected {error:?}"
    );
    assert!(error.retryable());
    assert!(seen.recv().await.is_some(), "the proxy was asked");
    // Nothing was dialled directly behind the proxy's back.
    let (status, _) = deployment.echo(b"nobody home").await;
    assert_ne!(status, StatusCode::OK);
}

#[test]
fn in_memory_credentials_are_checked_when_pinned() {
    let pki = FixturePki::new().expect("PKI");
    let topology = FixtureTopology::new(&pki).expect("topology");
    let device = &topology.devices_a[0];
    let other = &topology.devices_a[1];
    let ca = pki.server_ca.certificate_pem.as_bytes();
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            ca,
        )
        .is_ok()
    );
    // Another device's key is not this certificate's.
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            other.certificate.private_key_pem.as_bytes(),
            ca,
        )
        .is_err()
    );
    assert!(PinnedCredentials::from_pem(b"", b"", ca).is_err());
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            b"not a bundle",
        )
        .is_err()
    );
    // The key never appears in debug output.
    let pinned = PinnedCredentials::from_pem(
        device.certificate.certificate_pem.as_bytes(),
        device.certificate.private_key_pem.as_bytes(),
        ca,
    )
    .expect("pinned");
    assert!(format!("{pinned:?}").contains("<redacted>"));
}
