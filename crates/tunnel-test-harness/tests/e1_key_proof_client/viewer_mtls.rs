//! Real loopback coverage for a P-256 viewer identity at the TLS edge and an
//! independent ML-DSA key proof at the embedded relay.

use std::{
    fs::OpenOptions, io::Write, net::SocketAddr, os::unix::fs::OpenOptionsExt, path::PathBuf,
    time::Duration,
};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tunnel_exit_node::{ConnectConfig, ConnectOptions, ViewerMtlsConfig};
use tunnel_relay::EmbeddedIngress;

use super::{BUDGET, Deployment, PREFIX, Seen, Tapped, Wire, expected_echo, key_proof};

#[path = "viewer_cli.rs"]
mod cli;

const P256: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P256_SHA256;

struct ViewerFiles {
    _directory: tempfile::TempDir,
    root_pem: String,
    certificate_path: PathBuf,
    key_path: PathBuf,
    leaf_der: Vec<u8>,
}

impl ViewerFiles {
    fn issue(name: &str) -> Self {
        let mut root_params = CertificateParams::default();
        root_params
            .distinguished_name
            .push(DnType::CommonName, format!("{name} viewer root"));
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_key = KeyPair::generate_for(P256).expect("P-256 viewer root key");
        let root = root_params
            .self_signed(&root_key)
            .expect("P-256 viewer root certificate");
        let root_issuer =
            Issuer::from_ca_cert_der(root.der(), &root_key).expect("P-256 viewer root issuer");

        let mut intermediate_params = CertificateParams::default();
        intermediate_params
            .distinguished_name
            .push(DnType::CommonName, format!("{name} viewer intermediate"));
        intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        intermediate_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let intermediate_key = KeyPair::generate_for(P256).expect("P-256 viewer intermediate key");
        let intermediate = intermediate_params
            .signed_by(&intermediate_key, &root_issuer)
            .expect("P-256 viewer intermediate certificate");
        let intermediate_issuer = Issuer::from_ca_cert_der(intermediate.der(), &intermediate_key)
            .expect("P-256 viewer intermediate issuer");

        let mut leaf_params = CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, format!("{name} viewer"));
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_key = KeyPair::generate_for(P256).expect("P-256 viewer leaf key");
        let leaf = leaf_params
            .signed_by(&leaf_key, &intermediate_issuer)
            .expect("P-256 viewer leaf certificate");

        let directory = tempfile::tempdir().expect("private viewer credential directory");
        let certificate_path = directory.path().join("viewer-chain.pem");
        let key_path = directory.path().join("viewer-key.pem");
        write_private_file(
            &certificate_path,
            &format!("{}{}", leaf.pem(), intermediate.pem()),
        );
        write_private_file(&key_path, &leaf_key.serialize_pem());

        Self {
            _directory: directory,
            root_pem: root.pem(),
            certificate_path,
            key_path,
            leaf_der: leaf.der().as_ref().to_vec(),
        }
    }

    fn config(&self) -> ViewerMtlsConfig {
        ViewerMtlsConfig {
            client_certificate: self.certificate_path.clone(),
            client_key: self.key_path.clone(),
        }
    }
}

fn write_private_file(path: &std::path::Path, contents: &str) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("create synthetic viewer credential file");
    file.write_all(contents.as_bytes())
        .expect("write synthetic viewer credential file");
}

#[derive(Debug)]
struct TlsObservation {
    connection: usize,
    accepted: bool,
    sni_is_localhost: bool,
    leaf_matches: bool,
    chain_len: usize,
}

#[derive(Clone)]
enum Behavior {
    Relay(EmbeddedIngress),
    Broker(EmbeddedIngress, super::GatewayProxyState),
    Redirect(String),
}

struct ViewerTerminator {
    address: SocketAddr,
    tls: mpsc::UnboundedReceiver<TlsObservation>,
    wire: mpsc::UnboundedReceiver<Seen>,
    stopping: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl ViewerTerminator {
    async fn open(deployment: &Deployment, viewer: &ViewerFiles, behavior: Behavior) -> Self {
        let server = deployment
            .pki
            .issue_server("localhost")
            .expect("synthetic loopback server certificate");
        let tls = tunnel_transport::load_server_config_from_pem(
            server.certificate_pem.as_bytes(),
            server.private_key_pem.as_bytes(),
            Some(viewer.root_pem.as_bytes()),
        )
        .expect("terminator requires the separate P-256 viewer CA");
        let acceptor = TlsAcceptor::from(tls);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind viewer edge");
        let address = listener.local_addr().expect("viewer edge address");
        let expected_leaf = viewer.leaf_der.clone();
        let (tls_sender, tls) = mpsc::unbounded_channel();
        let (wire_sender, wire) = mpsc::unbounded_channel();
        let (stopping, mut stop) = watch::channel(false);
        let accept_task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            let mut connection = 0_usize;
            loop {
                let accepted = tokio::select! {
                    joined = connections.join_next(), if !connections.is_empty() => {
                        joined.unwrap().expect("viewer edge connection");
                        continue;
                    }
                    accepted = listener.accept() => accepted,
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
                        }
                        continue;
                    }
                };
                let Ok((socket, _)) = accepted else {
                    return;
                };
                connection += 1;
                let connection_id = connection;
                let acceptor = acceptor.clone();
                let expected_leaf = expected_leaf.clone();
                let tls_sender = tls_sender.clone();
                let wire_sender = wire_sender.clone();
                let behavior = behavior.clone();
                connections.spawn(async move {
                    let accepted = timeout(BUDGET, acceptor.accept(socket)).await;
                    let Ok(Ok(mut stream)) = accepted else {
                        let _ = tls_sender.send(TlsObservation {
                            connection: connection_id,
                            accepted: false,
                            sni_is_localhost: false,
                            leaf_matches: false,
                            chain_len: 0,
                        });
                        return;
                    };
                    let chain = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .expect("mandatory viewer mTLS returns a verified chain");
                    let observation = TlsObservation {
                        connection: connection_id,
                        accepted: true,
                        sni_is_localhost: stream
                            .get_ref()
                            .1
                            .server_name()
                            .is_some_and(|name| name == "localhost"),
                        leaf_matches: chain
                            .first()
                            .is_some_and(|leaf| leaf.as_ref() == expected_leaf.as_slice()),
                        chain_len: chain.len(),
                    };
                    let _ = tls_sender.send(observation);

                    match behavior {
                        Behavior::Broker(ingress, gateway) => {
                            super::serve_gateway_proxy(
                                stream,
                                ingress,
                                connection_id,
                                Some(wire_sender),
                                gateway,
                            )
                            .await;
                        }
                        Behavior::Relay(ingress) => {
                            let _ = ingress
                                .serve_io(Tapped::new(stream, connection_id, wire_sender))
                                .await;
                        }
                        Behavior::Redirect(location) => {
                            if let Ok(Ok(head)) = timeout(BUDGET, super::read_gateway_head(&mut stream)).await
                            {
                                let _ = wire_sender.send(redacted_head(connection_id, &head));
                                let response = format!(
                                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                                );
                                let _ = stream.write_all(response.as_bytes()).await;
                            }
                        }
                    }
                });
            }
        });
        Self {
            address,
            tls,
            wire,
            stopping,
            accept_task: Some(accept_task),
        }
    }

    async fn next_tls(&mut self) -> TlsObservation {
        timeout(BUDGET, self.tls.recv())
            .await
            .expect("viewer TLS result in time")
            .expect("viewer TLS observer remains open")
    }

    async fn device_heads(&mut self, count: usize) -> Vec<Seen> {
        let mut heads = Vec::with_capacity(count);
        while heads.len() < count {
            let seen = timeout(BUDGET, self.wire.recv())
                .await
                .expect("device request head in time")
                .expect("viewer wire observer remains open");
            if seen.from_device && matches!(&seen.wire, Wire::Head { .. }) {
                heads.push(seen);
            }
        }
        heads
    }

    async fn stop(&mut self) {
        self.stopping.send_replace(true);
        if let Some(task) = self.accept_task.take() {
            timeout(BUDGET, task)
                .await
                .expect("viewer TLS listener stops in time")
                .expect("viewer TLS listener does not panic");
        }
    }
}

fn redacted_head(connection: usize, head: &[u8]) -> Seen {
    Seen {
        connection,
        from_device: true,
        wire: super::WireParser::default()
            .push(head)
            .pop()
            .expect("complete HTTP request head"),
    }
}

fn client_at(
    deployment: &Deployment,
    address: SocketAddr,
    viewer: Option<&ViewerFiles>,
) -> ConnectConfig {
    let mut config = deployment.client(key_proof());
    config.relay_url = format!(
        "wss://localhost:{}{PREFIX}/v1/tunnel/control",
        address.port()
    );
    config.viewer_mtls = viewer.map(ViewerFiles::config);
    config
}

fn assert_verified_viewer(observation: &TlsObservation) {
    assert!(
        observation.accepted,
        "the viewer mTLS handshake must succeed"
    );
    assert!(
        observation.sni_is_localhost,
        "the client must verify and send localhost SNI"
    );
    assert!(
        observation.leaf_matches,
        "the exact configured viewer leaf must be pinned on every socket"
    );
    assert_eq!(
        observation.chain_len, 2,
        "the P-256 leaf and intermediate chain must reach the TLS terminator"
    );
}

fn assert_tls_matches_requests(observations: &[TlsObservation], heads: &[Seen]) {
    let mut tls_connections: Vec<_> = observations
        .iter()
        .map(|observation| observation.connection)
        .collect();
    let mut request_connections: Vec<_> = heads.iter().map(|seen| seen.connection).collect();
    tls_connections.sort_unstable();
    request_connections.sort_unstable();
    assert_eq!(
        tls_connections, request_connections,
        "each pinned TLS identity must be paired with its own device socket request"
    );
}

fn assert_device_heads_have_no_gateway_credential(heads: &[Seen]) {
    for seen in heads {
        let Wire::Head {
            request_line,
            gateway_header_count,
            authorization_header_count,
        } = &seen.wire
        else {
            unreachable!("device_heads returns only request heads");
        };
        assert_eq!(
            *gateway_header_count, 0,
            "viewer mTLS must not add a gateway credential header"
        );
        let is_data = request_line.contains("/v1/tunnel/data");
        assert_eq!(
            *authorization_header_count,
            if is_data { 1 } else { 0 },
            "only the data socket may carry its relay attachment ticket"
        );
    }
}

fn assert_has_control_and_data(heads: &[Seen]) {
    assert!(heads.iter().any(|seen| matches!(
        &seen.wire,
        Wire::Head { request_line, .. } if request_line.contains("/v1/tunnel/control")
    )));
    assert!(heads.iter().any(|seen| matches!(
        &seen.wire,
        Wire::Head { request_line, .. } if request_line.contains("/v1/tunnel/data")
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_mtls_pins_the_same_p256_identity_for_keyproof_rotation_and_reconnect() {
    let deployment = super::deploy_configured(&["localhost"], None, None, |options| {
        options.rotation.interval_seconds = 6;
        options.rotation.handshake_timeout_seconds = 4;
        options.rotation.overlap_seconds = 5;
    })
    .await;
    let viewer = ViewerFiles::issue("e1-411-valid");
    let mut edge = ViewerTerminator::open(
        &deployment,
        &viewer,
        Behavior::Relay(deployment.ingress.clone()),
    )
    .await;
    let relay_config = client_at(&deployment, edge.address, Some(&viewer));

    let mut handle = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(relay_config.clone())),
    )
    .await
    .expect("viewer mTLS connection in time")
    .expect("viewer mTLS and independent device key proof authenticate");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("first key-proof session becomes ready")
        .expect("ready");

    let (status, body) = deployment.echo(b"viewer mTLS initial echo").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, expected_echo(b"viewer mTLS initial echo"));
    let initial_tls = vec![edge.next_tls().await, edge.next_tls().await];
    for observation in &initial_tls {
        assert_verified_viewer(observation);
    }
    let initial_heads = edge.device_heads(2).await;
    assert_tls_matches_requests(&initial_tls, &initial_heads);
    assert_has_control_and_data(&initial_heads);
    assert_device_heads_have_no_gateway_credential(&initial_heads);

    timeout(BUDGET, async {
        while handle.status_snapshot().rotations_completed == 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("replacement data socket rotates in");
    let replacement_tls = edge.next_tls().await;
    assert_verified_viewer(&replacement_tls);
    let replacement_heads = edge.device_heads(1).await;
    assert_tls_matches_requests(std::slice::from_ref(&replacement_tls), &replacement_heads);
    assert!(matches!(
        &replacement_heads[0].wire,
        Wire::Head { request_line, .. } if request_line.contains("/v1/tunnel/data")
    ));
    assert_device_heads_have_no_gateway_credential(&replacement_heads);
    let (status, body) = deployment.echo(b"viewer mTLS after replacement").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, expected_echo(b"viewer mTLS after replacement"));

    handle.shutdown().await.expect("first client shutdown");
    let mut reconnected = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(relay_config)),
    )
    .await
    .expect("viewer mTLS reconnect in time")
    .expect("reconnect presents the same viewer identity and key proof");
    timeout(BUDGET, reconnected.wait_ready())
        .await
        .expect("reconnected session becomes ready")
        .expect("ready");
    let reconnect_tls = vec![edge.next_tls().await, edge.next_tls().await];
    for observation in &reconnect_tls {
        assert_verified_viewer(observation);
    }
    let reconnect_heads = edge.device_heads(2).await;
    assert_tls_matches_requests(&reconnect_tls, &reconnect_heads);
    assert_has_control_and_data(&reconnect_heads);
    assert_device_heads_have_no_gateway_credential(&reconnect_heads);
    let (status, body) = deployment.echo(b"viewer mTLS after reconnect").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(body, expected_echo(b"viewer mTLS after reconnect"));

    reconnected
        .shutdown()
        .await
        .expect("reconnected client shutdown");
    edge.stop().await;
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_mtls_stays_pinned_while_a_broker_refreshes_on_supervised_reconnect() {
    use tunnel_exit_node::supervisor::{self, TokenStop};
    let deployment = super::deploy(&["localhost"]).await;
    let viewer = ViewerFiles::issue("e1-411-pinned");
    let (requests, mut observed) = mpsc::unbounded_channel();
    let (cuts, _) = watch::channel(0);
    let gateway = super::GatewayProxyState {
        requests,
        cuts: cuts.clone(),
        denied: Default::default(),
    };
    let mut edge = ViewerTerminator::open(
        &deployment,
        &viewer,
        Behavior::Broker(deployment.ingress.clone(), gateway),
    )
    .await;
    let config = client_at(&deployment, edge.address, Some(&viewer));
    let (provider, _issued) = super::SyntheticGatewayProvider::new(None, false, false);
    let cancel = tokio_util::sync::CancellationToken::new();
    let mut stop = TokenStop::new(cancel.clone());
    let (events, mut ready) = watch::channel(None);
    let mut sessions = super::Sessions(events);
    let supervisor = supervisor::run_with_gateway_credential_provider(
        super::supervised_options(config),
        provider.clone(),
        &mut stop,
        &mut sessions,
    );
    tokio::pin!(supervisor);

    let exercise = async {
        let mut previous = None;
        let mut seen = 0;
        for payload in [b"viewer before cut".as_slice(), b"viewer after cut"] {
            let current = ready
                .wait_for(|id| id.is_some() && *id != previous)
                .await
                .unwrap()
                .clone();
            assert_eq!(
                deployment.echo(payload).await,
                (axum::http::StatusCode::OK, expected_echo(payload))
            );
            let count = provider.calls() - seen;
            assert!(count >= 2);
            let mut tls = Vec::with_capacity(count);
            for _ in 0..count {
                let observation = edge.next_tls().await;
                assert_verified_viewer(&observation);
                tls.push(observation);
                let request = observed.recv().await.expect("broker request");
                assert_eq!(request.credential_serial, Some(seen as u64));
                assert_eq!(request.credential_count, 1);
                assert!(request.authorized && request.keyproof_subprotocol);
                seen += 1;
            }
            let heads = edge.device_heads(count).await;
            assert_tls_matches_requests(&tls, &heads);
            assert_has_control_and_data(&heads);
            assert_device_heads_have_no_gateway_credential(&heads);
            if previous.is_none() {
                previous = current;
                // An operator staging renewal can remove both original files.
                // The running supervisor must keep its validated pair.
                std::fs::remove_file(&viewer.key_path).unwrap();
                std::fs::remove_file(&viewer.certificate_path).unwrap();
                cuts.send_modify(|generation| *generation += 1);
            }
        }
    };
    tokio::select! {
        result = timeout(BUDGET * 3, exercise) => result.expect("supervised viewer reconnect in time"),
        result = &mut supervisor => panic!("early supervisor exit: {result:?}"),
    }
    cancel.cancel();
    timeout(BUDGET, supervisor)
        .await
        .unwrap()
        .expect("ordered stop");
    edge.stop().await;
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_mtls_never_uses_the_client_issuer_as_a_server_root() {
    let deployment = super::deploy(&["localhost"]).await;
    let viewer = ViewerFiles::issue("e1-411-independent-roots");
    let mut edge = ViewerTerminator::open(
        &deployment,
        &viewer,
        Behavior::Relay(deployment.ingress.clone()),
    )
    .await;
    let mut config = client_at(&deployment, edge.address, Some(&viewer));
    let device = &deployment.device().certificate;
    config.credentials.pinned = Some(
        tunnel_exit_node::credentials::PinnedCredentials::from_pem(
            device.certificate_pem.as_bytes(),
            device.private_key_pem.as_bytes(),
            viewer.root_pem.as_bytes(),
        )
        .expect("valid but unrelated server root"),
    );
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(config)),
    )
    .await
    .unwrap()
    .expect_err("WSS server is not trusted");
    assert!(
        matches!(error, tunnel_exit_node::ClientError::RelayUntrusted(_)),
        "{error:?}"
    );
    assert!(!edge.next_tls().await.accepted);
    assert!(matches!(
        edge.wire.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    edge.stop().await;
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_mtls_rejects_a_missing_or_wrong_client_chain() {
    let deployment = super::deploy(&["localhost"]).await;
    let trusted_viewer = ViewerFiles::issue("e1-411-trusted");
    let wrong_viewer = ViewerFiles::issue("e1-411-untrusted");
    let mut edge = ViewerTerminator::open(
        &deployment,
        &trusted_viewer,
        Behavior::Relay(deployment.ingress.clone()),
    )
    .await;

    let missing_error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(client_at(
            &deployment,
            edge.address,
            None,
        ))),
    )
    .await
    .expect("missing viewer refusal in time")
    .expect_err("the TLS terminator requires a viewer certificate");
    assert!(!matches!(
        missing_error,
        tunnel_exit_node::ClientError::Cancelled
    ));
    let missing = edge.next_tls().await;
    assert!(!missing.accepted, "a missing viewer certificate is refused");

    let wrong_error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(client_at(
            &deployment,
            edge.address,
            Some(&wrong_viewer),
        ))),
    )
    .await
    .expect("untrusted viewer refusal in time")
    .expect_err("a viewer chain from another P-256 CA is refused");
    assert!(!matches!(
        wrong_error,
        tunnel_exit_node::ClientError::Cancelled
    ));
    let wrong = edge.next_tls().await;
    assert!(!wrong.accepted, "an untrusted viewer chain is refused");
    assert_eq!(wrong.chain_len, 0, "untrusted identity is not admitted");
    assert!(
        matches!(edge.wire.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "refused TLS handshakes must not reach the relay as HTTP"
    );
    let (status, _) = deployment.echo(b"viewer refusal leaves no device").await;
    assert_ne!(status, axum::http::StatusCode::OK);

    edge.stop().await;
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_mtls_does_not_replace_the_relay_device_key_proof() {
    let deployment = super::deploy(&["relay.example.test"]).await;
    let viewer = ViewerFiles::issue("e1-411-valid-viewer-invalid-device");
    let mut edge = ViewerTerminator::open(
        &deployment,
        &viewer,
        Behavior::Relay(deployment.ingress.clone()),
    )
    .await;
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(client_at(
            &deployment,
            edge.address,
            Some(&viewer),
        ))),
    )
    .await
    .expect("invalid device proof refusal in time")
    .expect_err("valid viewer mTLS cannot replace the relay's key proof");
    assert!(
        matches!(
            error,
            tunnel_exit_node::ClientError::Credential(
                tunnel_exit_node::credentials::CredentialError::RelayRefusedKeyProof
            )
        ),
        "a mismatched host-bound device proof must be refused"
    );
    let viewer_tls = edge.next_tls().await;
    assert_verified_viewer(&viewer_tls);
    let request = edge.device_heads(1).await;
    assert_tls_matches_requests(std::slice::from_ref(&viewer_tls), &request);
    assert_device_heads_have_no_gateway_credential(&request);
    assert!(matches!(
        &request[0].wire,
        Wire::Head { request_line, .. } if request_line.contains("/v1/tunnel/control")
    ));
    let (status, _) = deployment
        .echo(b"invalid device proof stays unattached")
        .await;
    assert_ne!(status, axum::http::StatusCode::OK);

    edge.stop().await;
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_mtls_identity_is_not_sent_to_a_cross_origin_redirect() {
    let deployment = super::deploy(&["localhost"]).await;
    let viewer = ViewerFiles::issue("e1-411-redirect");
    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!(
        "wss://localhost:{}{PREFIX}/v1/tunnel/control",
        decoy.local_addr().unwrap().port()
    );
    let mut edge = ViewerTerminator::open(&deployment, &viewer, Behavior::Redirect(location)).await;
    let error = timeout(
        BUDGET,
        tunnel_exit_node::connect(ConnectOptions::new(client_at(
            &deployment,
            edge.address,
            Some(&viewer),
        ))),
    )
    .await
    .expect("redirect refusal in time")
    .expect_err("the client does not follow a WSS redirect with viewer credentials");
    assert!(!matches!(error, tunnel_exit_node::ClientError::Cancelled));
    let redirect_tls = edge.next_tls().await;
    assert_verified_viewer(&redirect_tls);
    let redirected = edge.device_heads(1).await;
    assert_tls_matches_requests(std::slice::from_ref(&redirect_tls), &redirected);
    assert_device_heads_have_no_gateway_credential(&redirected);
    timeout(Duration::from_millis(300), decoy.accept())
        .await
        .expect_err("no second-origin TCP connection is attempted");
    let (status, _) = deployment.echo(b"redirect never reached the relay").await;
    assert_ne!(status, axum::http::StatusCode::OK);

    edge.stop().await;
    deployment.running.shutdown().await.expect("relay shutdown");
}
