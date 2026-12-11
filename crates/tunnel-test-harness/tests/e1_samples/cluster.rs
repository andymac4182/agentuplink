//! The cluster half of `e1_samples.rs`: both sample servers embedding a real
//! relay, as two instances of one deployment, and the Electron sample's
//! device connected through them.  See the top of `e1_samples.rs`.

use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use chrono::Utc;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tunnel_catalog::{Catalog, RedisCatalog};
use tunnel_test_harness::{
    ClusterFixture, FixturePki, FixtureTopology, ManagedProcess, OidcFixture, ProcessSpec,
    RsaFixtureKey,
};
use tunnel_transport::load_server_config_from_pem;
use uuid::Uuid;

use super::{
    CANARY, Electron, Gate, PANIC_MARKER, PREFIX, STEP, client_profile, fail,
    installed_electron_app, installed_sample, require, resolved,
};

#[path = "../common/m7_deployment.rs"]
mod common;
use common::{
    FixtureFiles, ProcessConfigFixture, RedisTlsProxy, base64_url, free_tcp_addr,
    parse_plaintext_upstream, relay_binary_path, send_sigterm, toml_path, toml_string,
    wait_for_exit,
};

/// The two sample servers, one relay instance each.
const SERVERS: [&str; 2] = ["server.js", "server-express.js"];
const INCARNATION: &str = "e1-samples-incarnation-a";
const PROCESS_BOUND: Duration = Duration::from_secs(15);
/// A restarted relay waits for the authority's next membership round (20 s);
/// a first start is quicker, and this bounds either.
const READY_BOUND: Duration = Duration::from_secs(90);
const SCENARIO_BOUND: Duration = Duration::from_secs(300);

/// A built executable beside the test executable's `deps` directory.
fn built(name: &str) -> Gate<PathBuf> {
    let executable = env::current_exe().map_err(|error| error.to_string())?;
    let profile = executable
        .parent()
        .and_then(Path::parent)
        .ok_or("test target directory")?;
    let path = profile.join(name);
    if path.is_file() {
        Ok(path)
    } else {
        fail(format!(
            "{} is not built: run `cargo build --locked -p tunnel-relay -p tunnel-authority` first",
            path.display()
        ))
    }
}

async fn run(binary: &Path, args: &[String]) -> Gate {
    let mut spec = ProcessSpec::new(binary);
    for arg in args {
        spec = spec.arg(arg);
    }
    let mut process = ManagedProcess::spawn("e1-samples-command", spec)
        .await
        .map_err(|error| error.to_string())?;
    let status = wait_for_exit(&mut process, PROCESS_BOUND)
        .await
        .map_err(|error| error.to_string())?;
    let stderr = String::from_utf8_lossy(&process.stderr()).into_owned();
    let _ = process.shutdown(Duration::from_millis(100)).await;
    require(
        status.success(),
        format!("{} {:?} failed: {stderr}", binary.display(), args.first()),
    )
}

/// One sample server and the relay it embeds.
struct Server {
    script: &'static str,
    port: u16,
    process: ManagedProcess,
}

struct Deployment {
    _files: FixtureFiles,
    pki: FixturePki,
    topology: FixtureTopology,
    servers: Vec<Server>,
    authority: ManagedProcess,
    proxy: Option<RedisTlsProxy>,
    /// What the device dials: the stand-in for the load balancer.
    terminator_port: u16,
    /// Connections the terminator sent to each server.
    balanced: Arc<[AtomicUsize; 2]>,
}

/// A TLS terminator with no client authentication that sends each
/// connection, in turn, to one of `backends` as plain TCP: what a load
/// balancer in front of the Node servers does.
async fn terminator(
    pki: &FixturePki,
    backends: [u16; 2],
    balanced: Arc<[AtomicUsize; 2]>,
) -> Gate<u16> {
    let leaf = pki
        .issue_server("localhost")
        .map_err(|error| error.to_string())?;
    let tls = load_server_config_from_pem(
        leaf.certificate_pem.as_bytes(),
        leaf.private_key_pem.as_bytes(),
        None,
    )
    .map_err(|error| error.to_string())?;
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    tokio::spawn(async move {
        let mut next = 0_usize;
        while let Ok((stream, _)) = listener.accept().await {
            let index = next % backends.len();
            next += 1;
            let acceptor = acceptor.clone();
            let balanced = balanced.clone();
            tokio::spawn(async move {
                let Ok(mut client) = acceptor.accept(stream).await else {
                    return;
                };
                let Ok(mut server) = TcpStream::connect(("127.0.0.1", backends[index])).await
                else {
                    return;
                };
                balanced[index].fetch_add(1, Ordering::Relaxed);
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    Ok(port)
}

#[allow(clippy::too_many_lines)]
async fn deploy(
    node_server: &Path,
    upstream: std::net::SocketAddr,
    namespace: &str,
    username: &str,
    password: &str,
    catalog: &RedisCatalog,
) -> Gate<Deployment> {
    let text = |error: tunnel_test_harness::HarnessError| error.to_string();
    let authority_binary = built("tunnel-authority")?;
    let relay_binary = relay_binary_path().map_err(text)?;
    let node = env::var("NODE_BIN").unwrap_or_else(|_| "node".to_owned());
    let files = FixtureFiles::new().map_err(text)?;
    let pki = FixturePki::new().map_err(text)?;
    let suffix = Uuid::new_v4().simple().to_string();
    let deployment = format!("e1-samples-{suffix}");
    let mut cluster =
        ClusterFixture::with_deployment(&pki, &deployment, INCARNATION).map_err(text)?;
    // Two instances: one per sample server.
    cluster.nodes.truncate(SERVERS.len());
    let ports = cluster
        .nodes
        .iter()
        .map(|node| node.addresses.udp.port().to_string())
        .collect::<Vec<_>>()
        .join(", ");

    // The membership authority: its own signing key, an approved inventory
    // of the two relays, then the real `serve`.
    let state = files.state_path().map_err(text)?;
    let signing = state.with_file_name("membership-signing.der");
    let trust = state.with_file_name("membership-trust.json");
    run(
        &authority_binary,
        &[
            "generate-key".into(),
            "--key-id".into(),
            "e1-samples-authority".into(),
            "--private-key".into(),
            signing.display().to_string(),
            "--public-keys".into(),
            trust.display().to_string(),
            "--purpose".into(),
            "membership".into(),
        ],
    )
    .await?;
    let trust_document: Value =
        serde_json::from_slice(&fs::read(&trust).map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
    let public = trust_document["keys"][0]["public_key"]
        .as_str()
        .ok_or("emitted membership public key")?
        .to_owned();
    let now = Utc::now();
    let mut nodes = Vec::new();
    for node in &cluster.nodes {
        let spki = node.peer_spki_fingerprint().map_err(text)?;
        nodes.push(json!({
            "node_id": node.node_id, "peer_endpoint": node.addresses.udp.to_string(),
            "server_name": "localhost",
            "keys": [{"key_id": format!("{}-key", node.node_id), "spki_sha256": spki,
                "not_before": now - chrono::Duration::minutes(1),
                "expires_at": now + chrono::Duration::hours(2), "revoked": false}],
            "checkpoint_client_spkis": [spki],
        }));
    }
    let inventory = json!({"schema_version": 1, "deployment_id": deployment,
        "redis_namespace": namespace, "deployment_incarnation": INCARNATION, "revision": 1,
        "publisher_key_id": "e1-samples-authority", "publisher_public_key": public,
        "nodes": nodes});

    let redis_leaf = pki.issue_server("e1-samples-redis").map_err(text)?;
    let redis_tls = load_server_config_from_pem(
        redis_leaf.certificate_pem.as_bytes(),
        redis_leaf.private_key_pem.as_bytes(),
        None,
    )
    .map_err(|error| error.to_string())?;
    let proxy = RedisTlsProxy::bind(upstream, redis_tls)
        .await
        .map_err(text)?;
    let relay_redis = proxy.url();
    let authority_redis =
        relay_redis.replacen("rediss://", &format!("rediss://{username}:{password}@"), 1);
    let write = |name: &str, contents: &[u8]| files.write(name, contents).map_err(text);
    let redis_url = write("redis-url.txt", authority_redis.as_bytes())?;
    let ca = write("server-ca.pem", pki.server_ca.certificate_pem.as_bytes())?;
    let peer_ca = write("peer-ca.pem", pki.peer_ca.certificate_pem.as_bytes())?;
    let device_ca = write("device-ca.pem", pki.device_ca.certificate_pem.as_bytes())?;
    let authority_leaf = pki.issue_server("e1-samples-authority").map_err(text)?;
    let authority_cert = write("authority.pem", authority_leaf.certificate_pem.as_bytes())?;
    let authority_key = write("authority.key", authority_leaf.private_key_pem.as_bytes())?;
    let authority_bind = free_tcp_addr();
    let endpoint = format!("https://localhost:{}/v1/checkpoint", authority_bind.port());
    let authority_config = write(
        "authority.toml",
        format!(
            "schema_version = 1\nbind = {}\nstate_path = {}\nsigning_key_path = {}\nredis_url_path = {}\nredis_ca_path = {}\ntls_cert_chain = {}\ntls_private_key = {}\ntls_client_ca = {}\n[endpoint_policy]\nallowed_hosts = [\"127.0.0.1\"]\nallowed_server_names = [\"localhost\"]\nallowed_ports = [{ports}]\n",
            toml_string(&authority_bind.to_string()),
            toml_path(&state),
            toml_path(&signing),
            toml_path(&redis_url),
            toml_path(&ca),
            toml_path(&authority_cert),
            toml_path(&authority_key),
            toml_path(&peer_ca)
        )
        .as_bytes(),
    )?;
    let inventory_path = write(
        "inventory.json",
        &serde_json::to_vec(&inventory).map_err(|error| error.to_string())?,
    )?;
    run(
        &authority_binary,
        &[
            "initialize-membership".into(),
            "--config".into(),
            authority_config.display().to_string(),
            "--inventory".into(),
            inventory_path.display().to_string(),
            "--expected-redis-run-id".into(),
            catalog.bound_redis_run_id(),
        ],
    )
    .await?;

    // The host application's own signing key: the sample servers mint the
    // consumer tokens, and the relays trust only the public half.
    let oidc =
        OidcFixture::new("https://host-app.e1-samples.invalid", "agent-tunnel").map_err(text)?;
    let jwt_key = RsaFixtureKey::generate().map_err(text)?;
    let jwt_key_path = write("host-jwt-key.pem", jwt_key.private_key_pem.as_bytes())?;
    let jwt_kid = "host-app-1";
    let jwks = write(
        "jwks.json",
        json!({"keys": [{"kid": jwt_kid, "kty": "RSA", "alg": "RS256",
            "n": base64_url(&jwt_key.modulus),
            "e": base64_url(&jwt_key.exponent)}]})
        .to_string()
        .as_bytes(),
    )?;

    let topology = FixtureTopology::new(&pki).map_err(text)?;
    catalog
        .seed_fixture(&topology.catalog_fixture(&oidc).map_err(text)?)
        .await
        .map_err(|error| format!("seed catalog: {error}"))?;
    let consumer = topology.consumers_a.first().ok_or("consumer fixture")?;
    // The sample's stub login.  `mallory` is the same catalog user with a
    // scope the echo route does not accept.
    let users = json!({
        "alice": {"sub": consumer.name, "tenant_id": consumer.tenant_id, "scope": "echo:invoke"},
        "mallory": {"sub": consumer.name, "tenant_id": consumer.tenant_id, "scope": "nothing:invoke"},
    });

    // Unused by an embedded relay, required by the configuration renderer.
    let placeholder = write("unused.pem", b"unused")?;
    let mut servers = Vec::new();
    for (index, node_fixture) in cluster.nodes.iter_mut().enumerate() {
        let peer_cert = write(
            &format!("{}-peer.pem", node_fixture.node_id),
            node_fixture.peer_certificate_chain_pem().as_bytes(),
        )?;
        let peer_key = write(
            &format!("{}-peer.key", node_fixture.node_id),
            node_fixture.peer_certificate.private_key_pem.as_bytes(),
        )?;
        let relay_state = state.with_file_name(format!("{}-versions.json", node_fixture.node_id));
        let rendered = ProcessConfigFixture {
            consumer_bind: node_fixture.addresses.tcp,
            device_bind: node_fixture.addresses.tcp,
            peer_bind: node_fixture.addresses.udp,
            redis_url: &relay_redis,
            namespace,
            deployment_id: &deployment,
            deployment_incarnation: INCARNATION,
            oidc: &oidc,
            oidc_jwks_path: &jwks,
            server_chain_path: &placeholder,
            server_key_path: &placeholder,
            server_ca_path: &ca,
            device_ca_path: &device_ca,
            peer_chain_path: &peer_cert,
            peer_key_path: &peer_key,
            peer_ca_path: &peer_ca,
            signer_trust_path: &trust,
            state_path: &relay_state,
            checkpoint_endpoint: &endpoint,
            node_id: &node_fixture.node_id,
        }
        .render()
        .replace(
            "[cluster.endpoint_policy]",
            &format!(
                "checkpoint_authority_client_cert_chain = {}\ncheckpoint_authority_client_private_key = {}\n\n[cluster.endpoint_policy]",
                toml_path(&peer_cert),
                toml_path(&peer_key)
            ),
        )
        .replace(
            &format!("allowed_ports = [{}]", node_fixture.addresses.udp.port()),
            &format!("allowed_ports = [{ports}]"),
        );
        // An embedded relay opens no public listener and holds no listener
        // TLS material: TLS ended at the load balancer.
        let embedded: String = rendered
            .lines()
            .filter(|line| {
                ![
                    "device_tls_cert_chain",
                    "device_tls_private_key",
                    "consumer_tls_",
                ]
                .iter()
                .any(|listener| line.starts_with(listener))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let config = write(
            &format!("{}.toml", node_fixture.node_id),
            format!(
                "{embedded}\n\n[embedded]\nrelay_hostnames = [\"localhost\"]\npath_prefix = \"{PREFIX}\"\n"
            )
            .as_bytes(),
        )?;
        node_fixture.release_ports();
        run(
            &relay_binary,
            &[
                "initialize".into(),
                "--config".into(),
                config.display().to_string(),
            ],
        )
        .await?;
        let port = free_tcp_addr().port();
        // The sample, as its README starts it: the script in its installed
        // directory, configured by the documented environment variables.
        let spec = ProcessSpec::new(&node)
            .arg(node_server.join(SERVERS[index]).display().to_string())
            .current_dir(node_server)
            .env("PORT", port.to_string())
            .env("RELAY_CONFIG", config.display().to_string())
            .env("CONSUMER_JWT_KEY", jwt_key_path.display().to_string())
            .env("CONSUMER_JWT_KID", jwt_kid)
            .env("CONSUMER_JWT_ISSUER", oidc.issuer.clone())
            .env("CONSUMER_JWT_AUDIENCE", oidc.audience.clone())
            .env("DEMO_USERS", users.to_string())
            .env("RELAY_LOGS", "1")
            .env(
                "RUST_LOG",
                env::var("E1_HOST_LOG").unwrap_or_else(|_| "info".to_owned()),
            );
        servers.push((SERVERS[index], port, spec));
    }

    let authority = ManagedProcess::spawn(
        "e1-samples-authority",
        ProcessSpec::new(&authority_binary)
            .arg("serve")
            .arg("--config")
            .arg(authority_config.display().to_string()),
    )
    .await
    .map_err(text)?;
    let mut deployment = Deployment {
        _files: files,
        pki,
        topology,
        servers: Vec::new(),
        authority,
        proxy: Some(proxy),
        terminator_port: 0,
        balanced: Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]),
    };
    // The authority first: a relay's start asks it for a checkpoint.
    let deadline = Instant::now() + PROCESS_BOUND;
    while !String::from_utf8_lossy(&deployment.authority.stderr()).contains("authority_started") {
        if deployment
            .authority
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
            || Instant::now() > deadline
        {
            return fail(format!(
                "the authority did not start: {}",
                tail(&deployment.authority.stderr())
            ));
        }
        sleep(Duration::from_millis(50)).await;
    }
    let mut ports = [0_u16; 2];
    for (index, (script, port, spec)) in servers.into_iter().enumerate() {
        ports[index] = port;
        deployment.servers.push(Server {
            script,
            port,
            process: ManagedProcess::spawn(format!("e1-samples-{script}"), spec)
                .await
                .map_err(text)?,
        });
    }
    deployment.terminator_port =
        terminator(&deployment.pki, ports, deployment.balanced.clone()).await?;
    Ok(deployment)
}

fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let start = text.len().saturating_sub(3000);
    let start = (start..text.len())
        .find(|index| text.is_char_boundary(*index))
        .unwrap_or(text.len());
    text[start..].to_owned()
}

/// One plain HTTP request to a sample server, as the load balancer would
/// forward it.  `user` is the stub login's header.
async fn request(
    port: u16,
    method: &str,
    path: &str,
    user: Option<&str>,
    body: &[u8],
) -> Gate<(u16, Vec<u8>)> {
    let exchange = async {
        let stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|error| format!("connect: {error}"))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| error.to_string())?;
        let connection = tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost");
        if let Some(user) = user {
            request = request.header("x-demo-user", user);
        }
        let request = request
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|error| error.to_string())?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| format!("request: {error}"))?;
        let status = response.status().as_u16();
        let body = Limited::new(response.into_body(), 1 << 20)
            .collect()
            .await
            .map_err(|error| format!("response body: {error}"))?
            .to_bytes()
            .to_vec();
        connection.abort();
        Ok((status, body))
    };
    timeout(Duration::from_secs(20), exchange)
        .await
        .map_err(|_| format!("{method} {path} on port {port}: deadline"))?
}

impl Deployment {
    fn echo_path(&self) -> String {
        let device = &self.topology.devices_a[0];
        format!(
            "{PREFIX}/v1/devices/{}/services/{}/echo",
            device.id, self.topology.service_ids[&device.id]
        )
    }

    /// Wait until `server` logs `listening`, answers its own liveness route
    /// at once, and then reports its relay ready.
    async fn wait_ready(&mut self, index: usize) -> Gate {
        let started = Instant::now();
        let mut alive = false;
        loop {
            let server = &mut self.servers[index];
            if let Some(status) = server
                .process
                .try_wait()
                .map_err(|error| error.to_string())?
            {
                return fail(format!(
                    "{} exited {status}: {}{}",
                    server.script,
                    tail(&server.process.stdout()),
                    tail(&server.process.stderr())
                ));
            }
            let listening = String::from_utf8_lossy(&server.process.stdout())
                .contains("\"event\":\"listening\"");
            if listening {
                if !alive {
                    // Liveness does not wait for the relay.
                    let (status, _) = request(server.port, "GET", "/healthz", None, b"").await?;
                    require(
                        status == 200,
                        format!("{} /healthz: {status}", server.script),
                    )?;
                    alive = true;
                }
                let (status, body) = request(server.port, "GET", "/readyz", None, b"").await?;
                match (status, body.as_slice()) {
                    (200, b"ready\n") => {
                        eprintln!(
                            "e1-samples: {} ready after {:?}",
                            server.script,
                            started.elapsed()
                        );
                        return Ok(());
                    }
                    (503, b"starting\n") => {}
                    _ => {
                        return fail(format!(
                            "{} /readyz: {status} {:?}",
                            server.script,
                            String::from_utf8_lossy(&body)
                        ));
                    }
                }
            }
            if started.elapsed() > READY_BOUND {
                let server = &self.servers[index];
                return fail(format!(
                    "{} was not ready within {READY_BOUND:?}: {}{}",
                    server.script,
                    tail(&server.process.stdout()),
                    tail(&server.process.stderr())
                ));
            }
            sleep(Duration::from_millis(250)).await;
        }
    }

    /// A consumer echo through `server` as the logged-in user `alice`,
    /// retried until it is answered 200; the bytes must be the device's.
    async fn wait_echo(&self, index: usize) -> Gate {
        let server = &self.servers[index];
        let body = format!("through {} {}", server.script, Uuid::new_v4().simple());
        let deadline = Instant::now() + STEP;
        let mut last = String::new();
        while Instant::now() < deadline {
            match request(
                server.port,
                "POST",
                &self.echo_path(),
                Some("alice"),
                body.as_bytes(),
            )
            .await
            {
                Ok((200, answer)) => {
                    return require(
                        answer == format!("{CANARY}{body}").as_bytes(),
                        format!("the echo through {} returned other bytes", server.script),
                    );
                }
                Ok((status, answer)) => {
                    last = format!("{status} {}", String::from_utf8_lossy(&answer));
                }
                Err(error) => last = error,
            }
            sleep(Duration::from_millis(500)).await;
        }
        fail(format!(
            "no echo through {} within {STEP:?}: {last}",
            server.script
        ))
    }

    /// `SIGTERM` to `server`: it must log `stopped` with the reason the relay
    /// itself gave for ending (`shutdown`), no failed shutdown, and exit 0.
    async fn stop_server(&mut self, index: usize) -> Gate {
        let server = &mut self.servers[index];
        let pid = server.process.id().ok_or("the server's process id")?;
        send_sigterm(pid).map_err(|error| error.to_string())?;
        let status = wait_for_exit(&mut server.process, PROCESS_BOUND)
            .await
            .map_err(|error| format!("{} after SIGTERM: {error}", server.script))?;
        let stdout = String::from_utf8_lossy(&server.process.stdout()).into_owned();
        require(
            status.success()
                // What `relay.stopped` resolved with, as the sample logs it.
                && stdout.contains("\"event\":\"stopped\",\"relay\":\"shutdown\"")
                && !stdout.contains("\"event\":\"relay_shutdown_failed\""),
            format!(
                "{} did not shut down in order: {status}: {}",
                server.script,
                tail(stdout.as_bytes())
            ),
        )
    }

    fn no_native_panic(&self) -> Gate {
        let mut found = Vec::new();
        let streams = self
            .servers
            .iter()
            .map(|server| (server.script, &server.process))
            .chain([("authority", &self.authority)]);
        for (name, process) in streams {
            for bytes in [process.stderr(), process.stderr_overflow_tail()] {
                for line in String::from_utf8_lossy(&bytes).lines() {
                    if line.contains(PANIC_MARKER) && found.len() < 8 {
                        let line: String = line.chars().take(300).collect();
                        found.push(format!("{name}: {line}"));
                    }
                }
            }
        }
        require(
            found.is_empty(),
            format!("a native panic was printed: {}", found.join("; ")),
        )
    }

    async fn cleanup(mut self) {
        for server in self.servers.drain(..) {
            let _ = server.process.shutdown(Duration::from_millis(100)).await;
        }
        let _ = self.authority.request_stop().await;
        let _ = self.authority.shutdown(PROCESS_BOUND).await;
        if let Some(proxy) = self.proxy.take() {
            let _ = proxy.shutdown_allow_unused().await;
        }
    }
}

async fn scenario(deployment: &mut Deployment, electron_app: &Path) -> Gate {
    for index in 0..SERVERS.len() {
        deployment.wait_ready(index).await?;
    }
    let echo = deployment.echo_path();
    for server in &deployment.servers {
        // The host application is still an application: its own route
        // answers, and the tunnel is closed to a caller it has not logged in.
        let (status, body) = request(server.port, "GET", "/", None, b"").await?;
        require(
            status == 200 && body == b"the host application\n",
            format!("{}: its own route answered {status}", server.script),
        )?;
        let (status, body) = request(server.port, "POST", &echo, None, b"anonymous").await?;
        // The host's own refusal, by its body: the relay never saw the call.
        require(
            status == 401 && body == b"log in first\n",
            format!(
                "{}: an anonymous caller was answered {status} {:?}, not the host's own 401",
                server.script,
                String::from_utf8_lossy(&body)
            ),
        )?;
        // Logged in, but no device yet: the relay answers, and not with an
        // echo.  The 200 below is therefore the device's.
        let (status, _) = request(server.port, "POST", &echo, Some("alice"), b"early").await?;
        require(
            status != 200 && status != 401,
            format!(
                "{}: an echo with no device was answered {status}",
                server.script
            ),
        )?;
    }

    let device = deployment.topology.devices_a[0].clone();
    let work = tempfile::tempdir().map_err(|error| error.to_string())?;
    let work_path = resolved(work.path())?;
    let profile = client_profile(
        deployment.terminator_port,
        &device,
        deployment.topology.service_ids[&device.id],
    );
    let mut electron = Electron::start(
        electron_app,
        &work_path,
        &profile,
        &device,
        &deployment.pki.server_ca.certificate_pem,
    )?;
    let ready = electron.wait("ready").await?;
    require(
        ready["sessionId"].is_string(),
        format!("the ready event names no session: {ready}"),
    )?;
    // The device's two sockets went to different servers, so each sample's
    // `upgrade` handler carried one and the relays joined them.
    let balanced: Vec<usize> = deployment
        .balanced
        .iter()
        .map(|count| count.load(Ordering::Relaxed))
        .collect();
    require(
        balanced.iter().all(|count| *count >= 1),
        format!("device sockets per server: {balanced:?}; each must have carried one"),
    )?;
    for index in 0..SERVERS.len() {
        deployment.wait_echo(index).await?;
    }
    eprintln!(
        "e1-samples: echo answered through both servers (device sockets per server: {balanced:?})"
    );
    // The relay checks the token the sample minted: the same user with a
    // scope the route does not accept is refused by the relay, not the host.
    let (status, _) = request(
        deployment.servers[0].port,
        "POST",
        &echo,
        Some("mallory"),
        b"wrong scope",
    )
    .await?;
    require(
        status == 403,
        format!("a token without the route's scope was answered {status}"),
    )?;

    electron.quit_in_order().await?;
    for index in 0..SERVERS.len() {
        deployment.stop_server(index).await?;
    }
    eprintln!("e1-samples: both servers shut down in order on SIGTERM");
    deployment.no_native_panic()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run by scripts/napi-samples-verify.sh: needs SAMPLES_NODE_SERVER_DIR and SAMPLES_ELECTRON_APP_DIR (the examples with the packages installed), TEST_REDIS_URL, node, and built tunnel-relay and tunnel-authority"]
async fn the_samples_run_from_their_installed_packages() {
    let node_server = installed_sample(
        "SAMPLES_NODE_SERVER_DIR",
        "node-server",
        &SERVERS,
        "relay-napi",
    )
    .expect("the installed Node sample");
    let electron_app = installed_electron_app().expect("the installed Electron sample");
    let upstream_url = env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL is required");
    let upstream = parse_plaintext_upstream(&upstream_url).expect("disposable loopback Redis");
    let suffix = Uuid::new_v4().simple().to_string();
    let namespace = format!("test-e1-samples-{suffix}");
    let username = format!("e1-samples-authority-{suffix}");
    let password = Uuid::new_v4().simple().to_string();
    let mut admin = redis::Client::open(upstream_url.as_str())
        .expect("admin Redis client")
        .get_multiplexed_async_connection()
        .await
        .expect("admin Redis connection");
    redis::cmd("ACL")
        .arg("SETUSER")
        .arg(&username)
        .arg("reset")
        .arg("on")
        .arg(format!(">{password}"))
        .arg(format!("~tunnel-catalog:{namespace}:membership:operator:*"))
        .arg(&[
            "+ping", "+info", "+eval", "+hget", "+hlen", "+hset", "+expire",
        ])
        .query_async::<()>(&mut admin)
        .await
        .expect("create the publisher ACL user");
    let outcome: Gate = async {
        let catalog = RedisCatalog::connect_for_recovery(&upstream_url, &namespace, INCARNATION)
            .await
            .map_err(|error| format!("fixture catalog: {error}"))?;
        catalog
            .activate_deployment_incarnation()
            .await
            .map_err(|error| format!("activate incarnation: {error}"))?;
        let result = match deploy(
            &node_server,
            upstream,
            &namespace,
            &username,
            &password,
            &catalog,
        )
        .await
        {
            Ok(mut deployment) => {
                let result = timeout(SCENARIO_BOUND, scenario(&mut deployment, &electron_app))
                    .await
                    .map_err(|_| "the scenario exceeded its deadline".to_owned())
                    .and_then(|result| result);
                if let Err(error) = &result {
                    eprintln!("e1-samples: FAILED: {error}");
                    for server in &deployment.servers {
                        eprintln!(
                            "e1-samples: {} stdout tail: {}",
                            server.script,
                            tail(&server.process.stdout())
                        );
                    }
                }
                deployment.cleanup().await;
                result
            }
            Err(error) => Err(error),
        };
        let _ = catalog.cleanup_fixture_namespace().await;
        result
    }
    .await;
    let _: redis::RedisResult<i64> = redis::cmd("ACL")
        .arg("DELUSER")
        .arg(&username)
        .query_async(&mut admin)
        .await;
    outcome.expect("the samples, from their installed packages");
    eprintln!("e1-samples: ok cluster");
}
