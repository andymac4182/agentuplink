//! Task row E1-07: the supervisor loop as a library, driven the way an
//! embedding host drives it.
//!
//! The host has no CLI and no profile directory: its credentials exist only
//! in memory, it takes no profile lock and binds no supervisor socket, it
//! installs no signal handler, and it learns what happens from events.  The
//! loop under test is `tunnel_exit_node::supervisor::run`, the same one
//! `tunnel-exit-node connect` calls.
//!
//! The deployment is `e1_key_proof_client.rs`'s: one embedded relay behind a
//! TLS terminator with no client authentication, so the device proves its
//! key in the protocol.  The terminator here also has a kill switch that
//! drops every live device connection, which is what a relay restart or a
//! network change looks like from the device.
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
    net::TcpListener,
    sync::{mpsc, watch},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tunnel_catalog::{ApprovedJwk, Catalog, MemoryCatalog, OidcConfig, OidcVerifier};
use tunnel_exit_node::{
    ClientExtensions, ConnectCancellation, ConnectConfig, ConnectionConfig, CredentialConfig,
    DeviceAuth, GatewayHandshakeRole, LocalExport, LocalExportKind, ReconnectConfig,
    credentials::PinnedCredentials,
    supervisor::{
        self, Cause, Event, Observer, OfflineStop, StopChannel, StopHandle, StopRequest,
        SupervisorError, SupervisorIpcMode, SupervisorOptions, TokenStop,
    },
    supervisor_ipc::SupervisorStatus,
};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedIngress, EmbeddedOptions, ListenerSocketOptions, Relay,
    RelayOptions, RunningRelay,
};
use tunnel_test_harness::{DeviceFixture, FixturePki, FixtureTopology, OidcFixture};

const BUDGET: Duration = Duration::from_secs(30);
const CANARY: &str = "e1-07-canary:";
const PREFIX: &str = "/tunnel";

struct Deployment {
    running: RunningRelay,
    ingress: EmbeddedIngress,
    /// The TLS terminator's address: what a device dials.
    terminator: SocketAddr,
    /// The terminator's kill switch: each change drops every connection
    /// that was live when it changed.  Later connections are unaffected.
    kill: watch::Sender<u64>,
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
        catalog,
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
            drop_request_headers: Vec::new(),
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
    let (kill, killed) = watch::channel(0u64);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let ingress = handed.clone();
            // Subscribed at accept: only a kill after this connection began
            // ends it.
            let mut killed = killed.clone();
            killed.borrow_and_update();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                assert!(
                    stream.get_ref().1.peer_certificates().is_none(),
                    "the terminator must not have received a client certificate"
                );
                // `serve_io` returns when a stream's HTTP phase is over: an
                // upgraded device socket lives on inside the relay, which
                // then owns whatever it was handed.  So the relay is handed
                // one end of an in-process pipe, and this task keeps the
                // TLS stream and copies between the two -- the terminator
                // owns the connection, and can drop it.
                let (mut near, far) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let _ = ingress.serve_io(far).await;
                });
                // Dropping the copy drops the TLS stream without a close
                // handshake, as a vanished path does, and ends the pipe.
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut stream, &mut near) => {}
                    _ = killed.changed() => {}
                }
            });
        }
    });
    Deployment {
        running,
        ingress,
        terminator,
        kill,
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

    /// Drop every device connection that is live now.
    fn drop_device_connections(&self) {
        self.kill.send_modify(|generation| *generation += 1);
    }

    /// An embedder's profile: key proof, credentials only in memory, and a
    /// short reconnect delay so a reconnect is quick to observe.
    fn client(&self) -> ConnectConfig {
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
                // Paths that name nothing: were the supervisor to pin again
                // from files, it would fail here instead of connecting.
                client_certificate: "/nonexistent/e1-07/device-cert.pem".into(),
                client_key: "/nonexistent/e1-07/device-key.pem".into(),
                server_ca: "/nonexistent/e1-07/server-ca.pem".into(),
                key_policy: Default::default(),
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
                    proxy: None,
                },
            )]
            .into_iter()
            .collect(),
            connection: ConnectionConfig {
                masque_congestion: Default::default(),
                tcp_congestion: Default::default(),
                follow_network: false,
                tcp_slow_start: Default::default(),
                tcp_start_state: Default::default(),
                transport: Default::default(),
                device_auth: DeviceAuth::KeyProof,
                proxy: None,
                tls_client_certificate: None,
                tls_client_key: None,
                attachment_ticket_header: None,
            },
            reconnect: ReconnectConfig {
                enabled: true,
                initial_delay_ms: 100,
                max_delay_ms: 200,
                max_attempts: 0,
            },
            ..ConnectConfig::default()
        };
        config.validate().expect("valid client profile");
        config
    }

    fn options(&self) -> SupervisorOptions {
        SupervisorOptions {
            config: self.client(),
            reconnect: true,
            cua_opt_in: false,
            // No profile directory: no lock, no socket.
            ipc: SupervisorIpcMode::Disabled,
            // The host's stop is an ordered stop in any phase.
            offline_stop: OfflineStop::Ordered,
            owner_busy_startup_grace: true,
            reconnect_now: tunnel_exit_node::supervisor::ReconnectNow::default(),
            resilience: tunnel_exit_node::supervisor::Resilience::Unattended,
        }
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

    async fn expect_echo(&self, body: &'static [u8]) {
        let (status, answered) = self.echo(body).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&answered)
        );
        let mut expected = CANARY.as_bytes().to_vec();
        expected.extend_from_slice(body);
        assert_eq!(answered, expected);
    }
}

/// What the embedder saw, owned: the shape a native addon would forward.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Seen {
    Ready {
        session_id: String,
    },
    Status,
    Disconnected {
        attempt: u32,
        sessions: u64,
        session_id: Option<String>,
        code: &'static str,
    },
    Backoff {
        attempt: u32,
        sessions: u64,
        delay_ms: u64,
    },
    Reconnecting {
        attempt: u32,
        sessions: u64,
    },
    Reconnected {
        sessions: u64,
        session_id: Option<String>,
    },
    Stopped {
        request: StopRequest,
    },
    /// An event no case here expects: a renewal recovery, a socket that
    /// could not be bound, unreaped children.
    Unexpected(String),
}

/// An observer that forwards every event, and the status channel, out of
/// the supervisor's task.
struct Forward {
    events: mpsc::UnboundedSender<Seen>,
    status: mpsc::UnboundedSender<watch::Receiver<SupervisorStatus>>,
}

impl Observer for Forward {
    fn event(&mut self, event: Event<'_>) {
        let seen = match event {
            Event::Ready { session_id, .. } => Seen::Ready {
                session_id: session_id.to_owned(),
            },
            Event::Status(_) => Seen::Status,
            Event::Disconnected {
                attempt,
                sessions,
                session_id,
                code,
                ..
            } => Seen::Disconnected {
                attempt,
                sessions,
                session_id: session_id.map(str::to_owned),
                code,
            },
            Event::Backoff {
                attempt,
                sessions,
                delay_ms,
                ..
            } => Seen::Backoff {
                attempt,
                sessions,
                delay_ms,
            },
            Event::Reconnecting { attempt, sessions } => Seen::Reconnecting { attempt, sessions },
            Event::Reconnected {
                sessions,
                session_id,
                ..
            } => Seen::Reconnected {
                sessions,
                session_id: session_id.map(str::to_owned),
            },
            Event::Stopped { request, .. } => Seen::Stopped { request },
            other @ (Event::RenewalRecovered { .. }
            | Event::IpcUnavailable { .. }
            | Event::ChildrenUnreaped { .. }) => Seen::Unexpected(format!("{other:?}")),
        };
        let _ = self.events.send(seen);
    }

    fn status_channel(&mut self, status: watch::Receiver<SupervisorStatus>) {
        let _ = self.status.send(status);
    }
}

/// A supervisor running on its own task, as an addon would run it.
struct Embedded {
    task: JoinHandle<Result<(), SupervisorError>>,
    events: mpsc::UnboundedReceiver<Seen>,
    status: watch::Receiver<SupervisorStatus>,
    /// Every event taken from `events` so far, in order.
    seen: Vec<Seen>,
}

impl Embedded {
    /// Spawn the library supervisor.  `tokio::spawn` is part of the test:
    /// the loop's future must be `Send` for a host to run it this way.
    async fn start<S>(options: SupervisorOptions, stop: S) -> Self
    where
        S: supervisor::StopSource + Send + 'static,
    {
        Self::start_with(options, stop, None).await
    }

    async fn start_with<S>(
        options: SupervisorOptions,
        mut stop: S,
        extensions: Option<ClientExtensions>,
    ) -> Self
    where
        S: supervisor::StopSource + Send + 'static,
    {
        let (events_tx, events) = mpsc::unbounded_channel();
        let (status_tx, mut status_rx) = mpsc::unbounded_channel();
        let mut observer = Forward {
            events: events_tx,
            status: status_tx,
        };
        let task = tokio::spawn(async move {
            match extensions {
                Some(extensions) => {
                    supervisor::run_with_extensions(options, extensions, &mut stop, &mut observer)
                        .await
                }
                None => supervisor::run(options, &mut stop, &mut observer).await,
            }
        });
        let status = timeout(BUDGET, status_rx.recv())
            .await
            .expect("the status channel is handed over before anything else")
            .expect("supervisor alive");
        Self {
            task,
            events,
            status,
            seen: Vec::new(),
        }
    }

    /// The next event that is not a status snapshot, recorded.
    async fn next(&mut self) -> Seen {
        loop {
            let event = timeout(BUDGET, self.events.recv())
                .await
                .unwrap_or_else(|_| panic!("no event within {BUDGET:?}; seen {:?}", self.seen))
                .unwrap_or_else(|| panic!("the supervisor ended; seen {:?}", self.seen));
            self.seen.push(event.clone());
            if event != Seen::Status {
                return event;
            }
        }
    }

    /// Wait for a ready session and return its id.
    async fn ready(&mut self) -> String {
        match self.next().await {
            Seen::Ready { session_id } => session_id,
            other => panic!("expected ready, saw {other:?}; all {:?}", self.seen),
        }
    }

    /// Wait until the published status snapshot satisfies `accept`.
    async fn status_where(
        &mut self,
        accept: impl Fn(&SupervisorStatus) -> bool,
    ) -> SupervisorStatus {
        timeout(BUDGET, self.status.wait_for(|status| accept(status)))
            .await
            .expect("the status snapshot arrives in time")
            .expect("the status channel is open")
            .clone()
    }

    /// Join the supervisor and return its result with every event seen.
    async fn join(mut self) -> (Result<(), SupervisorError>, Vec<Seen>) {
        let result = timeout(BUDGET, &mut self.task)
            .await
            .expect("the supervisor ends in time")
            .expect("the supervisor task did not panic");
        while let Ok(event) = self.events.try_recv() {
            self.seen.push(event);
        }
        (result, self.seen)
    }
}

fn embedder_stop() -> (StopHandle, StopChannel) {
    StopChannel::new()
}

/// Case 1: in-memory credentials, no profile lock or socket, an echo, and
/// an orderly stop the embedder asks for.
#[tokio::test]
async fn the_library_supervisor_serves_with_pinned_credentials_and_stops_in_order() {
    let deployment = deploy(&["localhost"]).await;
    let (stop, source) = embedder_stop();
    let mut embedded = Embedded::start(deployment.options(), source).await;

    // Ready at all proves pinning did not re-read the three paths, which
    // name nothing: a second pin from files is a credential error.
    let session_id = embedded.ready().await;
    assert!(!session_id.is_empty());
    let status = embedded
        .status_where(|status| status.state == "ready" && status.session.is_some())
        .await;
    assert_eq!(status.sessions, 1);
    assert_eq!(status.device_id, deployment.device().id.to_string());
    assert_eq!(
        status
            .session
            .as_ref()
            .and_then(|session| session.session_id.clone()),
        Some(session_id)
    );

    deployment
        .expect_echo(b"through the library supervisor")
        .await;

    stop.request();
    let (result, seen) = embedded.join().await;
    result.expect("an embedder's stop request ends the supervisor in order");
    assert_eq!(
        seen.last(),
        Some(&Seen::Stopped {
            request: StopRequest::Embedder
        }),
        "the stopped event is the last one: {seen:?}"
    );
    assert!(
        !seen.iter().any(|event| matches!(
            event,
            Seen::Disconnected { .. } | Seen::Backoff { .. } | Seen::Unexpected(_)
        )),
        "{seen:?}"
    );
    assert!(
        seen.contains(&Seen::Status),
        "the ready session's first status snapshot is an event: {seen:?}"
    );
    deployment.running.shutdown().await.expect("relay shutdown");
}

/// Case 2: the device's connections vanish; the loop reports the end,
/// backs off, reconnects as a second session, serves again, and stops.
#[tokio::test]
async fn the_library_supervisor_reconnects_after_its_connections_are_dropped() {
    let deployment = deploy(&["localhost"]).await;
    let (stop, source) = embedder_stop();
    use std::sync::atomic::{AtomicUsize, Ordering};
    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let observed = counts.clone();
    let extensions =
        ClientExtensions::default().with_gateway_credential_callback(Arc::new(move |_, role| {
            let index = match role {
                GatewayHandshakeRole::Control => 0,
                GatewayHandshakeRole::Data => 1,
            };
            let attempt = observed[index].fetch_add(1, Ordering::SeqCst);
            Some((
                "x-example-gateway".into(),
                format!("fixture-{index}-{attempt}"),
            ))
        }));
    let mut embedded = Embedded::start_with(deployment.options(), source, Some(extensions)).await;

    let first = embedded.ready().await;
    deployment.expect_echo(b"before the drop").await;
    let before = counts.each_ref().map(|count| count.load(Ordering::SeqCst));
    assert!(before.into_iter().all(|count| count > 0));

    deployment.drop_device_connections();

    // The first three events after the drop, in order.
    let disconnected = embedded.next().await;
    let Seen::Disconnected {
        attempt: 1,
        sessions: 1,
        session_id: Some(ended),
        code,
    } = &disconnected
    else {
        panic!("expected the first session's end, saw {disconnected:?}");
    };
    assert_eq!(ended, &first, "the session that ended is the ready one");
    assert!(
        matches!(*code, "TRANSPORT_ERROR" | "SESSION_CLOSED"),
        "a dropped connection is a retryable transport end, not {code}"
    );
    let backoff = embedded.next().await;
    let Seen::Backoff {
        attempt: 1,
        sessions: 1,
        delay_ms,
    } = backoff
    else {
        panic!("expected backoff after the end, saw {backoff:?}");
    };
    // An unattended host's first retry is drawn from zero up to
    // `FIRST_RETRY_SPREAD`, capped at the profile's 200 ms maximum.
    assert!(
        delay_ms <= 200,
        "the first delay is spread within the profile's 200 ms maximum: {delay_ms}"
    );
    let status = embedded
        .status_where(|status| status.last_error_code.is_some())
        .await;
    assert_eq!(status.last_error_code.as_deref(), Some(*code));
    assert_eq!(
        embedded.next().await,
        Seen::Reconnecting {
            attempt: 1,
            sessions: 1
        }
    );

    // The retry reaches ready -- at once, or after further retryable
    // refusals while the relay releases the first session's owner slot;
    // either way every step in between is a reconnect step.
    let second = loop {
        match embedded.next().await {
            Seen::Reconnected {
                sessions,
                session_id,
            } => {
                assert_eq!(
                    sessions, 2,
                    "the reconnect is this process's second session"
                );
                break session_id.expect("a reconnected session has an id");
            }
            Seen::Disconnected { sessions: 1, .. }
            | Seen::Backoff { sessions: 1, .. }
            | Seen::Reconnecting { sessions: 1, .. } => {}
            other => panic!(
                "unexpected {other:?} while reconnecting; {:?}",
                embedded.seen
            ),
        }
    };
    assert_ne!(second, first, "a reconnect is a fresh session");
    assert_eq!(embedded.ready().await, second);
    let status = embedded
        .status_where(|status| status.state == "ready" && status.sessions == 2)
        .await;
    assert!(status.attempt.is_some(), "the session follows a retry");

    deployment.expect_echo(b"after the reconnect").await;
    for (count, first) in counts.iter().zip(before) {
        assert!(count.load(Ordering::SeqCst) > first);
    }

    stop.request();
    let (result, seen) = embedded.join().await;
    result.expect("an orderly stop after a reconnect");
    assert_eq!(
        seen.last(),
        Some(&Seen::Stopped {
            request: StopRequest::Embedder
        }),
        "{seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|event| matches!(event, Seen::Unexpected(_))),
        "{seen:?}"
    );
    deployment.running.shutdown().await.expect("relay shutdown");
}

/// Case 3: a terminal cause is returned at once, with reconnect on and no
/// backoff: the relay answers to another name, so the proof is refused.
#[tokio::test]
async fn the_library_supervisor_does_not_retry_a_terminal_cause() {
    let deployment = deploy(&["relay.example.test"]).await;
    // A token nobody cancels: the supervisor must end by itself.
    let token = ConnectCancellation::new();
    let options = deployment.options();
    assert!(options.reconnect && options.config.reconnect.enabled);
    let embedded = Embedded::start(options, TokenStop::new(token.clone())).await;

    let started = std::time::Instant::now();
    let (result, seen) = embedded.join().await;
    let error = result.expect_err("a wrong-host proof is refused");
    assert_eq!(error.cause, Cause::CredentialError, "{error:?}");
    assert_eq!(error.code(), "CREDENTIAL_ERROR");
    assert_eq!(error.exit_code(), 3);
    assert!(!error.retryable, "a refused proof must not be retried");
    // The relay's refusal, not a local one: a supervisor that tried to read
    // the profile's nonexistent credential files would also report a
    // credential error, and must not pass for this.
    assert!(
        error.message.contains("DEVICE_PROOF_REJECTED"),
        "{}",
        error.message
    );
    assert_eq!(
        seen,
        Vec::<Seen>::new(),
        "nothing was ready and nothing was retried"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "a terminal cause is returned promptly, not after a retry loop: {:?}",
        started.elapsed()
    );
    assert!(!token.is_cancelled());
}

/// Options for a supervisor whose relay is `127.0.0.1:port`, where no relay
/// is: only the address and the reconnect delay differ from an embedder's
/// ordinary profile.
fn offline_options(
    deployment: &Deployment,
    port: u16,
    reconnect_delay_ms: u64,
    offline_stop: OfflineStop,
) -> SupervisorOptions {
    let mut options = deployment.options();
    options.config.relay_url = format!("wss://localhost:{port}{PREFIX}/v1/tunnel/control");
    options.config.reconnect.initial_delay_ms = reconnect_delay_ms;
    options.config.reconnect.max_delay_ms = reconnect_delay_ms;
    // The published delays: the first wait is at least half the delay, so a
    // stop request sent "during the backoff" finds one.  An unattended
    // host's first retry is spread from zero and could already be over.
    options.resilience = tunnel_exit_node::supervisor::Resilience::Published;
    options.config.validate().expect("valid offline profile");
    options.offline_stop = offline_stop;
    options
}

/// Case 4: a stop request during a connect attempt -- the "relay" accepts
/// the connection and never answers, so the attempt hangs in the TLS
/// handshake.  For an embedder that is the stop it asked for: a `stopped`
/// event and `Ok(())`.  Under the CLI's rule it stays `CANCELLED`, exit 130,
/// with no `stopped` event.
#[tokio::test]
async fn a_stop_request_during_a_connect_attempt_ends_as_the_host_selected() {
    let deployment = deploy(&["localhost"]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });

    for offline_stop in [OfflineStop::Ordered, OfflineStop::Cancelled] {
        let (stop, source) = embedder_stop();
        let options = offline_options(&deployment, port, 100, offline_stop);
        let mut embedded = Embedded::start(options, source).await;
        embedded
            .status_where(|status| status.state == "connecting")
            .await;
        // Long enough for the attempt to be inside the handshake.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = std::time::Instant::now();
        stop.request();
        let (result, seen) = embedded.join().await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{offline_stop:?}: the stop is prompt: {:?}",
            started.elapsed()
        );
        match offline_stop {
            OfflineStop::Ordered => {
                result.expect("an embedder's stop before ready is an ordered stop");
                assert_eq!(
                    seen,
                    vec![Seen::Stopped {
                        request: StopRequest::Embedder
                    }],
                    "exactly the final stopped event"
                );
            }
            OfflineStop::Cancelled => {
                let error = result.expect_err("the CLI's rule: nothing was established");
                assert_eq!(error.cause, Cause::Cancelled, "{error:?}");
                assert_eq!(error.exit_code(), 130);
                assert!(
                    error.message.contains("before the session was ready"),
                    "{}",
                    error.message
                );
                assert_eq!(seen, Vec::<Seen>::new(), "no stopped event");
            }
        }
    }
    silent.abort();
    deployment.running.shutdown().await.expect("relay shutdown");
}

/// Case 4b (E1-65): `abandon()` during a connect attempt ends `CANCELLED`
/// with no `stopped` event, even for a host whose single stop request is an
/// ordered stop.  It is one message, so it does not depend on the second of
/// two requests arriving before the supervisor has finished with the first:
/// case 4 shows the supervisor ends in order as soon as it has the first.
#[tokio::test]
async fn abandon_during_a_connect_attempt_ends_cancelled() {
    let deployment = deploy(&["localhost"]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });

    let (stop, source) = embedder_stop();
    let options = offline_options(&deployment, port, 100, OfflineStop::Ordered);
    let mut embedded = Embedded::start(options, source).await;
    embedded
        .status_where(|status| status.state == "connecting")
        .await;
    // Long enough for the attempt to be inside the handshake.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = std::time::Instant::now();
    stop.abandon();
    let (result, seen) = embedded.join().await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "abandoning is prompt: {:?}",
        started.elapsed()
    );
    let error = result.expect_err("an abandoned connect attempt is not an ordered stop");
    assert_eq!(error.cause, Cause::Cancelled, "{error:?}");
    assert!(
        error
            .message
            .contains("the cancelled connect attempt to unwind"),
        "{}",
        error.message
    );
    assert_eq!(seen, Vec::<Seen>::new(), "no stopped event");

    silent.abort();
    deployment.running.shutdown().await.expect("relay shutdown");
}

/// Case 5: a stop request during the wait to reconnect -- nothing listens,
/// so the first attempt is refused and the supervisor backs off for a
/// minute.  The same two endings as case 4.
#[tokio::test]
async fn a_stop_request_during_backoff_ends_as_the_host_selected() {
    let deployment = deploy(&["localhost"]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    drop(listener);

    for offline_stop in [OfflineStop::Ordered, OfflineStop::Cancelled] {
        let (stop, source) = embedder_stop();
        let options = offline_options(&deployment, port, 60_000, offline_stop);
        let mut embedded = Embedded::start(options, source).await;
        let disconnected = embedded.next().await;
        assert!(
            matches!(
                disconnected,
                Seen::Disconnected {
                    attempt: 1,
                    sessions: 0,
                    session_id: None,
                    code: "TRANSPORT_ERROR",
                }
            ),
            "{disconnected:?}"
        );
        let backoff = embedded.next().await;
        assert!(
            matches!(backoff, Seen::Backoff { attempt: 1, delay_ms, .. } if delay_ms >= 30_000),
            "{backoff:?}"
        );
        embedded
            .status_where(|status| status.state == "backoff")
            .await;
        let started = std::time::Instant::now();
        stop.request();
        let (result, seen) = embedded.join().await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{offline_stop:?}: the stop ends the wait at once: {:?}",
            started.elapsed()
        );
        match offline_stop {
            OfflineStop::Ordered => {
                result.expect("an embedder's stop during backoff is an ordered stop");
                assert_eq!(
                    seen.last(),
                    Some(&Seen::Stopped {
                        request: StopRequest::Embedder
                    }),
                    "{seen:?}"
                );
                assert_eq!(seen.len(), 3, "disconnected, backoff, stopped: {seen:?}");
            }
            OfflineStop::Cancelled => {
                let error = result.expect_err("the CLI's rule: no session was live");
                assert_eq!(error.cause, Cause::Cancelled, "{error:?}");
                assert_eq!(error.exit_code(), 130);
                assert!(
                    error.message.contains("while waiting to reconnect"),
                    "{}",
                    error.message
                );
                assert_eq!(seen.len(), 2, "no stopped event: {seen:?}");
            }
        }
    }
    deployment.running.shutdown().await.expect("relay shutdown");
}
