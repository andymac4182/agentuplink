//! The cluster half of `e1_samples.rs`: both sample servers embedding a real
//! relay, as two instances of one deployment, and the Electron sample's
//! device connected through them.  See the top of `e1_samples.rs`.

use redis_transport::Request as RedisRequest;
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tunnel_test_harness::redis_fixture;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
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
#[path = "replacement.rs"]
mod replacement;
#[path = "services.rs"]
mod services;
use common::{
    FixtureFiles, ProcessConfigFixture, RedisTlsProxy, base64_url, free_tcp_addr,
    parse_plaintext_upstream, relay_binary_path, send_sigterm, toml_path, toml_string,
    wait_for_exit,
};

/// The two sample servers behind the load balancer, one relay instance each.
const SERVERS: [&str; 2] = ["server.js", "server-express.js"];
/// Every instance of the deployment: the two above, and a third (`server.js`
/// again, behind no balancer) whose only part is to be killed, which is what
/// makes the other two not ready for a while.
const INSTANCES: [&str; 3] = [SERVERS[0], SERVERS[1], "server.js"];
/// The instance that is killed.
const BYSTANDER: usize = 2;
const INCARNATION: &str = "e1-samples-incarnation-a";
const PROCESS_BOUND: Duration = Duration::from_secs(15);
/// A restarted relay waits for the authority's next membership round (20 s);
/// a first start is quicker, and this bounds either.
const READY_BOUND: Duration = Duration::from_secs(90);
/// In this strict fixture the survivors stop being ready once their probe
/// of it fails, and are ready again once its liveness beacon (15 s) has
/// lapsed and been confirmed.  Measured on two runs when this check was
/// added (macOS arm64, 2026-12-11): not ready 6 s after the kill, ready
/// again 21 s and 16 s after it.  They must be seen not ready within the first bound and
/// ready again within the second.
const UNREADY_BOUND: Duration = Duration::from_secs(30);
const RECOVERY_BOUND: Duration = Duration::from_secs(90);
const SCENARIO_BOUND: Duration = Duration::from_secs(420);
/// `server.js` and `server-express.js` mint consumer JWTs for sixty seconds.
/// A stream must be closed by the relay shortly after that deadline, while a
/// fresh request through the host application gets a new token.
const CONSUMER_TOKEN_TTL: Duration = Duration::from_secs(60);
const CONSUMER_EXPIRY_BOUND: Duration = Duration::from_secs(75);
const ECHO_STREAM_SUBPROTOCOL: &str = "agent-tunnel.echo.v1";

fn host_log_filter(base: &str) -> String {
    format!("{base},{}=debug", tunnel_relay::FS_PUMP_LOG_TARGET)
}

#[test]
fn sample_hosts_capture_the_owner_close_without_enabling_all_debug_logs() {
    let filter = tracing_subscriber::EnvFilter::try_new(host_log_filter("info")).unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        assert!(tracing::enabled!(target: tunnel_relay::FS_PUMP_LOG_TARGET, tracing::Level::DEBUG));
        assert!(
            !tracing::enabled!(target: tunnel_relay::FS_PUMP_LOG_TARGET, tracing::Level::TRACE)
        );
        assert!(!tracing::enabled!(target: "tunnel_relay_engine::actor", tracing::Level::DEBUG));
    });
}

/// A built executable in Cargo's active profile directory.
pub(super) fn built(name: &str) -> Gate<PathBuf> {
    common::built_binary_path(name).map_err(|error| error.to_string())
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
    /// The loopback port the sample serves the relay's metrics on.
    metrics_port: u16,
    h2_port: u16,
    process: ManagedProcess,
}

struct Deployment {
    _files: FixtureFiles,
    pki: FixturePki,
    /// Classical server identities for the external Node/Electron and Redis
    /// compatibility edges. Device and peer identities use `pki`'s ML-DSA
    /// default.
    server_pki: FixturePki,
    topology: FixtureTopology,
    services: services::Services,
    replacement: replacement::Replacement,
    servers: Vec<Server>,
    authority: ManagedProcess,
    proxy: Option<RedisTlsProxy>,
    /// What the device dials: the stand-in for the load balancer.
    terminator_port: u16,
    /// Connections the terminator sent to each server.
    balanced: Arc<[AtomicUsize; 2]>,
    next_backend: Arc<AtomicUsize>,
}

/// A TLS terminator with no client authentication that sends each
/// connection, in turn, to one of `backends` as plain TCP: what a load
/// balancer in front of the Node servers does.
async fn terminator(
    pki: &FixturePki,
    backends: [u16; 2],
    balanced: Arc<[AtomicUsize; 2]>,
    next_backend: Arc<AtomicUsize>,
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
        while let Ok((stream, _)) = listener.accept().await {
            let index = next_backend.fetch_add(1, Ordering::Relaxed) % backends.len();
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
    let server_pki = FixturePki::new_classical().map_err(text)?;
    let suffix = Uuid::new_v4().simple().to_string();
    let deployment = format!("e1-samples-{suffix}");
    let mut cluster =
        ClusterFixture::with_deployment(&pki, &deployment, INCARNATION).map_err(text)?;
    // One instance per sample server, and the bystander.
    cluster.nodes.truncate(INSTANCES.len());
    require(
        cluster.nodes.len() == INSTANCES.len(),
        "the cluster fixture has fewer nodes than the gate starts",
    )?;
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

    let redis_leaf = server_pki.issue_server("e1-samples-redis").map_err(text)?;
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
    let ca = write(
        "server-ca.pem",
        server_pki.server_ca.certificate_pem.as_bytes(),
    )?;
    let authority_ca = write("authority-ca.pem", pki.server_ca.certificate_pem.as_bytes())?;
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
    let mut records = topology.catalog_fixture(&oidc).map_err(text)?;
    let services = services::Services::add(&topology, &mut records)?;
    let replacement = replacement::Replacement::prepare(&records, &topology, &files)?;
    catalog
        .seed_fixture(&records)
        .await
        .map_err(|error| format!("seed catalog: {error}"))?;
    let consumer = topology.consumers_a.first().ok_or("consumer fixture")?;
    // The sample's stub login.  `mallory` is the same catalog user with a
    // scope the echo route does not accept.
    let users = json!({
        "alice": {"sub": consumer.name, "tenant_id": consumer.tenant_id, "scope": "echo:invoke http:invoke fs:connect"},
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
        // This gate checks the transition to unready and back on both
        // survivors. The normal three-relay policy keeps serving when
        // one peer is lost and the other is reachable (M7-C243).
        .render_strict()
        .replace(
            &format!(
                "checkpoint_authority_trust_path = {}",
                toml_path(&ca)
            ),
            &format!(
                "checkpoint_authority_trust_path = {}",
                toml_path(&authority_ca)
            ),
        )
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
                "{embedded}\n\n[http_forward]\nprofiles = [\"mcp-2025-11-25\", \"acp-http-v1\"]\npublic_url = \"https://localhost\"\n\n[embedded]\nrelay_hostnames = [\"localhost\"]\npath_prefix = \"{PREFIX}\"\n"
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
        let metrics_port = free_tcp_addr().port();
        let h2_port = free_tcp_addr().port();
        // Use both installed hosts with an async application login. Also
        // start a stock command-line sample as the third instance.
        let mut spec = ProcessSpec::new(&node);
        if index != BYSTANDER {
            let wrapper =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e1_samples/node-host.cjs");
            spec = spec.arg(wrapper.display().to_string());
        }
        spec = spec.arg(node_server.join(INSTANCES[index]).display().to_string());
        if index == 0 {
            spec = spec.arg(replacement.trigger.display().to_string());
        }
        let spec = spec
            .env("ACP_HTTP2_PORT", h2_port.to_string())
            .current_dir(node_server)
            .env("PORT", port.to_string())
            .env("METRICS_PORT", metrics_port.to_string())
            .env("RELAY_CONFIG", config.display().to_string())
            .env("CONSUMER_JWT_KEY", jwt_key_path.display().to_string())
            .env("CONSUMER_JWT_KID", jwt_kid)
            .env("CONSUMER_JWT_ISSUER", oidc.issuer.clone())
            .env("CONSUMER_AUTH_PUBLIC_ORIGIN", "https://localhost")
            .env("CONSUMER_JWT_AUDIENCE", oidc.audience.clone())
            .env(
                "CONSUMER_JWT_LIFETIME_SECONDS",
                CONSUMER_TOKEN_TTL.as_secs().to_string(),
            )
            .env("DEMO_USERS", users.to_string())
            .env("RELAY_LOGS", "1")
            .env(
                "RUST_LOG",
                host_log_filter(&env::var("E1_HOST_LOG").unwrap_or_else(|_| "info".to_owned())),
            );
        servers.push((INSTANCES[index], port, metrics_port, h2_port, spec));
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
        server_pki,
        topology,
        services,
        replacement,
        servers: Vec::new(),
        authority,
        proxy: Some(proxy),
        terminator_port: 0,
        balanced: Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]),
        next_backend: Arc::new(AtomicUsize::new(0)),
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
    for (index, (script, port, metrics_port, h2_port, spec)) in servers.into_iter().enumerate() {
        // Only the two sample servers are behind the load balancer.
        if let Some(balanced) = ports.get_mut(index) {
            *balanced = port;
        }
        deployment.servers.push(Server {
            script,
            port,
            metrics_port,
            h2_port,
            process: ManagedProcess::spawn(format!("e1-samples-{index}-{script}"), spec)
                .await
                .map_err(text)?,
        });
    }
    deployment.terminator_port = terminator(
        &deployment.server_pki,
        ports,
        deployment.balanced.clone(),
        deployment.next_backend.clone(),
    )
    .await?;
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

type ConsumerStream = WebSocketStream<TcpStream>;

/// Open the sample's consumer echo WebSocket through one of its host
/// implementations.  The sample authenticates `x-demo-user` and swaps it
/// for the relay's short-lived bearer token before handing the raw upgrade to
/// the embedded relay.
async fn open_consumer_stream(port: u16, path: &str, user: &str) -> Gate<ConsumerStream> {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| format!("consumer WebSocket connect: {error}"))?;
    let mut request = format!("ws://localhost:{port}{path}")
        .into_client_request()
        .map_err(|error| format!("consumer WebSocket request: {error}"))?;
    request
        .headers_mut()
        .insert("host", HeaderValue::from_static("localhost"));
    request.headers_mut().insert(
        "x-demo-user",
        HeaderValue::from_str(user)
            .map_err(|error| format!("consumer WebSocket user header: {error}"))?,
    );
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(ECHO_STREAM_SUBPROTOCOL),
    );
    let (stream, response) = timeout(Duration::from_secs(20), client_async(request, stream))
        .await
        .map_err(|_| "consumer WebSocket upgrade deadline".to_owned())?
        .map_err(|error| format!("consumer WebSocket upgrade: {error}"))?;
    require(
        response.status().as_u16() == 101,
        format!("consumer WebSocket upgrade answered {}", response.status()),
    )?;
    Ok(stream)
}

/// Send one length-prefixed echo record and collect exactly one complete
/// response record.  The framing is the public echo WebSocket contract, not a
/// test-only shortcut.
async fn consumer_round_trip(stream: &mut ConsumerStream, body: &[u8]) -> Gate<Vec<u8>> {
    let length = u32::try_from(body.len()).map_err(|_| "consumer record too large".to_owned())?;
    let mut record = length.to_be_bytes().to_vec();
    record.extend_from_slice(body);
    stream
        .send(Message::Binary(record.into()))
        .await
        .map_err(|error| format!("consumer WebSocket send: {error}"))?;

    let answer = timeout(STEP, async {
        let mut answer = Vec::new();
        loop {
            let message = stream
                .next()
                .await
                .ok_or_else(|| "consumer WebSocket ended before its echo".to_owned())?
                .map_err(|error| format!("consumer WebSocket read: {error}"))?;
            match message {
                Message::Binary(bytes) => {
                    answer.extend_from_slice(&bytes);
                    if answer.len() < 4 {
                        continue;
                    }
                    let declared =
                        u32::from_be_bytes([answer[0], answer[1], answer[2], answer[3]]) as usize;
                    if answer.len() - 4 < declared {
                        continue;
                    }
                    require(
                        answer.len() - 4 == declared,
                        "consumer WebSocket returned more than one record",
                    )?;
                    return Ok(answer.split_off(4));
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(frame) => {
                    return fail(format!(
                        "consumer WebSocket closed before its echo: {frame:?}"
                    ));
                }
                Message::Text(_) => {
                    return fail("consumer WebSocket returned a text frame");
                }
                Message::Frame(_) => {
                    return fail("consumer WebSocket returned an undecoded frame");
                }
            }
        }
    })
    .await
    .map_err(|_| "consumer WebSocket echo deadline".to_owned())??;
    Ok(answer)
}

/// Wait for the relay to close a consumer stream when the sample's 60-second
/// JWT expires.  The relay deliberately sends a codeless close for ordinary
/// authorization expiry; the fresh stream below is the proof that the host
/// minted a new credential rather than reusing the expired one.
async fn wait_consumer_expiry(stream: &mut ConsumerStream, label: &str) -> Gate<Duration> {
    let started = Instant::now();
    let close = timeout(CONSUMER_EXPIRY_BOUND, async {
        loop {
            let message = stream
                .next()
                .await
                .ok_or_else(|| format!("{label} consumer WebSocket ended without a close"))?
                .map_err(|error| format!("{label} consumer WebSocket expiry read: {error}"))?;
            match message {
                Message::Close(frame) => return Ok(frame),
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Binary(_) | Message::Text(_) | Message::Frame(_) => {
                    return fail(format!(
                        "{label} consumer WebSocket carried data after its token should expire"
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| {
        format!("{label} consumer WebSocket did not expire within {CONSUMER_EXPIRY_BOUND:?}")
    })??;
    require(
        close.is_none(),
        format!("{label} consumer WebSocket expired with a coded close: {close:?}"),
    )?;
    let elapsed = started.elapsed();
    require(
        elapsed >= CONSUMER_TOKEN_TTL.saturating_sub(Duration::from_secs(2)),
        format!("{label} consumer WebSocket expired too early after {elapsed:?}"),
    )?;
    Ok(elapsed)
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
                    // Not started yet, or started and (briefly, until its
                    // first pass over the other instances) not ready.
                    (503, b"starting\n" | b"unready\n") => {}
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

    /// The sample's `/readyz` is its own state and then the relay's own
    /// readiness (`relay.ready()`): whenever it settles on an answer, the
    /// relay's own `<prefix>/readyz`, asked through the sample's login, and
    /// the `tunnel_relay_ready` series of the sample's metrics listener say
    /// the same.  Waits until the sample says `want` (`ready` or `unready`)
    /// with the relay agreeing; a reading that changed while the three were
    /// taken is taken again.
    async fn wait_readiness(&self, index: usize, want: &str, bound: Duration) -> Gate<Duration> {
        let server = &self.servers[index];
        let started = Instant::now();
        let mut last = String::new();
        while started.elapsed() < bound {
            let before = request(server.port, "GET", "/readyz", None, b"").await?;
            let relay = request(
                server.port,
                "GET",
                &format!("{PREFIX}/readyz"),
                Some("alice"),
                b"",
            )
            .await?;
            let metrics = request(server.metrics_port, "GET", "/metrics", None, b"").await?;
            let after = request(server.port, "GET", "/readyz", None, b"").await?;
            let said = String::from_utf8_lossy(&before.1).trim().to_owned();
            last = format!(
                "sample {} {said:?}, relay {} {:?}",
                before.0,
                relay.0,
                String::from_utf8_lossy(&relay.1)
            );
            if before == after && said == want {
                let (status, body, series) = if want == "ready" {
                    (200, r#"{"status":"ready"}"#, "\ntunnel_relay_ready 1\n")
                } else {
                    (503, r#"{"status":"unready"}"#, "\ntunnel_relay_ready 0\n")
                };
                require(
                    before.0 == status,
                    format!(
                        "{}: /readyz said {said:?} with status {}",
                        server.script, before.0
                    ),
                )?;
                require(
                    relay.0 == status && relay.1 == body.as_bytes(),
                    format!(
                        "{}: /readyz said {said:?} while the relay's own {PREFIX}/readyz answered {} {:?}",
                        server.script,
                        relay.0,
                        String::from_utf8_lossy(&relay.1)
                    ),
                )?;
                require(
                    metrics.0 == 200 && String::from_utf8_lossy(&metrics.1).contains(series),
                    format!(
                        "{}: /readyz said {said:?} while the scrape ({}) did not carry {series:?}",
                        server.script, metrics.0
                    ),
                )?;
                return Ok(started.elapsed());
            }
            sleep(Duration::from_millis(100)).await;
        }
        fail(format!(
            "{} did not report {want:?} within {bound:?}; last: {last}",
            server.script
        ))
    }

    /// The relay's metrics are on the sample's loopback listener, as
    /// Prometheus text, and nowhere on its public one.
    async fn metrics_are_private(&self, index: usize) -> Gate {
        let server = &self.servers[index];
        let scrape = async {
            let stream = TcpStream::connect(("127.0.0.1", server.metrics_port))
                .await
                .map_err(|error| format!("connect: {error}"))?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|error| error.to_string())?;
            let connection = tokio::spawn(connection);
            let request = Request::builder()
                .uri("/metrics")
                .header("host", "localhost")
                .body(Full::new(Bytes::new()))
                .map_err(|error| error.to_string())?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|error| format!("request: {error}"))?;
            let status = response.status().as_u16();
            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let body = Limited::new(response.into_body(), 1 << 20)
                .collect()
                .await
                .map_err(|error| format!("body: {error}"))?
                .to_bytes();
            connection.abort();
            Ok::<_, String>((
                status,
                content_type,
                String::from_utf8_lossy(&body).into_owned(),
            ))
        };
        let (status, content_type, text) = timeout(Duration::from_secs(20), scrape)
            .await
            .map_err(|_| format!("{}: the scrape was not answered", server.script))??;
        require(
            status == 200
                && content_type == "text/plain; version=0.0.4; charset=utf-8"
                && text.contains("# TYPE tunnel_relay_build_info gauge\n")
                && text.contains("# TYPE tunnel_relay_ready gauge\n"),
            format!(
                "{}: the metrics listener answered {status} {content_type:?}, {} bytes, not the relay's Prometheus text",
                server.script,
                text.len()
            ),
        )?;
        // Anything else on that listener is nothing.
        let (status, _) = request(server.metrics_port, "GET", "/", None, b"").await?;
        require(
            status == 404,
            format!(
                "{}: the metrics listener answered / with {status}",
                server.script
            ),
        )?;
        // The public listener has no such route: not its own, and not the
        // relay's under the prefix.
        for (path, user) in [
            ("/metrics".to_owned(), None),
            (format!("{PREFIX}/metrics"), Some("alice")),
        ] {
            let (status, body) = request(server.port, "GET", &path, user, b"").await?;
            require(
                status == 404 && !String::from_utf8_lossy(&body).contains("tunnel_relay_"),
                format!(
                    "{}: the public listener answered {path} with {status}",
                    server.script
                ),
            )?;
        }
        // Loopback only: the same port on another address of this machine
        // (when it has one) accepts nothing.
        let outward = std::net::UdpSocket::bind("0.0.0.0:0")
            .and_then(|socket| {
                socket.connect("192.0.2.1:9")?;
                socket.local_addr()
            })
            .map(|address| address.ip())
            .ok()
            .filter(|address| !address.is_loopback() && !address.is_unspecified());
        match outward {
            Some(address) => {
                let reached = timeout(
                    Duration::from_secs(3),
                    TcpStream::connect((address, server.metrics_port)),
                )
                .await;
                require(
                    !matches!(reached, Ok(Ok(_))),
                    format!(
                        "{}: the metrics listener accepted a connection on a non-loopback address",
                        server.script
                    ),
                )?;
                eprintln!(
                    "e1-samples: {} metrics are on loopback only (a non-loopback address refused the port)",
                    server.script
                );
            }
            None => eprintln!(
                "e1-samples: {} metrics: this machine has no non-loopback address; the loopback-only bind was NOT checked",
                server.script
            ),
        }
        Ok(())
    }

    /// Kill the bystander instance (no shutdown, as a crash): the two sample
    /// servers must each report not ready, with their relays, and then ready
    /// again once the dead instance is excused.
    async fn readiness_follows_a_killed_instance(&mut self) -> Gate {
        let pid = self.servers[BYSTANDER]
            .process
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .and_then(rustix::process::Pid::from_raw)
            .ok_or("the bystander's process id")?;
        rustix::process::kill_process(pid, rustix::process::Signal::KILL)
            .map_err(|error| format!("kill the bystander: {error}"))?;
        let killed = Instant::now();
        let (first, second) = tokio::join!(
            self.wait_readiness(0, "unready", UNREADY_BOUND),
            self.wait_readiness(1, "unready", UNREADY_BOUND)
        );
        let unready = [first?, second?];
        let (first, second) = tokio::join!(
            self.wait_readiness(0, "ready", RECOVERY_BOUND),
            self.wait_readiness(1, "ready", RECOVERY_BOUND)
        );
        first?;
        second?;
        eprintln!(
            "e1-samples: after an instance was killed both servers reported unready (after {unready:?}) with their relays, and ready again {:?} after the kill",
            killed.elapsed()
        );
        Ok(())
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

async fn scenario(
    deployment: &mut Deployment,
    electron_app: &Path,
    catalog: &RedisCatalog,
) -> Gate {
    for index in 0..INSTANCES.len() {
        deployment.wait_ready(index).await?;
    }
    for index in 0..SERVERS.len() {
        // Ready means what the relay means by it, and its metrics are served
        // where the sample says and nowhere public.
        deployment
            .wait_readiness(index, "ready", READY_BOUND)
            .await?;
        deployment.metrics_are_private(index).await?;
    }
    eprintln!("e1-samples: both servers' /readyz agree with their relays; metrics are private");
    let echo = deployment.echo_path();
    for server in &deployment.servers[..SERVERS.len()] {
        // The host application is still an application: its own route
        // answers, and the tunnel is closed to a caller it has not logged in.
        let (status, body) = request(server.port, "GET", "/", None, b"").await?;
        require(
            status == 200 && body == b"the host application\n",
            format!("{}: its own route answered {status}", server.script),
        )?;
        // The relay's bounded liveness/readiness probes are deliberately
        // public. They are still under the configured prefix, so exercise
        // the host dispatcher rather than talking to the relay directly.
        for (path, expected_status, expected_body) in [
            (format!("{PREFIX}/livez"), 200, r#"{"status":"live"}"#),
            (format!("{PREFIX}/readyz"), 200, r#"{"status":"ready"}"#),
        ] {
            let (status, body) = request(server.port, "GET", &path, None, b"").await?;
            require(
                status == expected_status && body == expected_body.as_bytes(),
                format!(
                    "{}: anonymous {path} answered {status} {:?}",
                    server.script,
                    String::from_utf8_lossy(&body)
                ),
            )?;
        }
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
    let mut profile = client_profile(
        deployment.terminator_port,
        &device,
        deployment.topology.service_ids[&device.id],
    );
    profile.push_str(&deployment.services.exports(&work_path)?);
    let mut electron = Electron::start_with_switch(
        electron_app,
        &work_path,
        &profile,
        &device,
        &deployment.server_pki.server_ca.certificate_pem,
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
    let ports: Vec<_> = deployment.servers[..SERVERS.len()]
        .iter()
        .map(|server| (server.port, server.h2_port))
        .collect();
    deployment
        .services
        .verify(&ports, 0, None, &deployment.servers[0].process)
        .await?;
    // The relay checks the token the sample minted: the same user with a
    // scope the route does not accept is refused by the relay, not the host.
    // Drive both implementations so Express cannot accidentally bypass the
    // credential replacement or scope check that node:http performs.
    for server in &deployment.servers[..SERVERS.len()] {
        let (status, _) =
            request(server.port, "POST", &echo, Some("mallory"), b"wrong scope").await?;
        require(
            status == 403,
            format!(
                "{}: a token without the route's scope was answered {status}",
                server.script
            ),
        )?;
    }

    // The samples mint a deliberately short-lived (60 s) consumer token for
    // every request and upgrade.  Keep one authenticated WebSocket open on
    // each host until its token expires, then make a fresh attempt through
    // each implementation.  This proves both the relay's long-lived-stream
    // expiry and the host's per-upgrade credential refresh without exposing a
    // bearer token to the fixture.
    let mut node_stream = open_consumer_stream(
        deployment.servers[0].port,
        &echo.replace("/echo", "/stream"),
        "alice",
    )
    .await?;
    let mut express_stream = open_consumer_stream(
        deployment.servers[1].port,
        &echo.replace("/echo", "/stream"),
        "alice",
    )
    .await?;
    for (stream, server) in [
        (&mut node_stream, deployment.servers[0].script),
        (&mut express_stream, deployment.servers[1].script),
    ] {
        let body = format!("{server} consumer before expiry");
        let answer = consumer_round_trip(stream, body.as_bytes()).await?;
        require(
            answer == format!("{CANARY}{body}").as_bytes(),
            format!("{server}: consumer WebSocket returned the wrong bytes before expiry"),
        )?;
    }
    let (node_expiry, express_expiry) = tokio::join!(
        wait_consumer_expiry(&mut node_stream, "node:http"),
        wait_consumer_expiry(&mut express_stream, "Express"),
    );
    let node_expiry = node_expiry?;
    let express_expiry = express_expiry?;
    eprintln!(
        "e1-samples: consumer WebSockets expired and closed after {node_expiry:?} (node:http) and {express_expiry:?} (Express)"
    );
    for server in deployment.servers[..SERVERS.len()].iter() {
        let stream_path = echo.replace("/echo", "/stream");
        let mut fresh = open_consumer_stream(server.port, &stream_path, "alice").await?;
        let body = format!("{} fresh consumer", server.script);
        let answer = consumer_round_trip(&mut fresh, body.as_bytes()).await?;
        require(
            answer == format!("{CANARY}{body}").as_bytes(),
            format!(
                "{}: a fresh consumer WebSocket attempt returned the wrong bytes",
                server.script
            ),
        )?;
        timeout(Duration::from_secs(2), fresh.close(None))
            .await
            .map_err(|_| {
                format!(
                    "{}: closing fresh consumer WebSocket timed out",
                    server.script
                )
            })?
            .map_err(|error| {
                format!("{}: close fresh consumer WebSocket: {error}", server.script)
            })?;
    }

    deployment
        .verify_replacement(catalog, &mut electron, &work_path, &ready)
        .await?;
    // The same service now belongs to the other host. Change the grant
    // revision and require both ingress paths to reject the stale revision.
    let changed = catalog
        .upsert_grant(&deployment.services.fs_grant)
        .await
        .map_err(|e| e.to_string())?;
    deployment
        .services
        .verify(
            &ports,
            1,
            Some(changed.revision),
            &deployment.servers[1].process,
        )
        .await?;
    electron.quit_in_order().await?;
    deployment.readiness_follows_a_killed_instance().await?;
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
        &[
            "server.js",
            "server-express.js",
            "host.js",
            "consumer-auth.js",
        ],
        "relay-napi",
    )
    .expect("the installed Node sample");
    let electron_app = installed_electron_app().expect("the installed Electron sample");
    Electron::verify_launches(&electron_app)
        .await
        .expect("Electron startup");
    let upstream_url = env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL is required");
    let upstream = parse_plaintext_upstream(&upstream_url).expect("disposable loopback Redis");
    let suffix = Uuid::new_v4().simple().to_string();
    let namespace = format!("test-e1-samples-{suffix}");
    let username = format!("e1-samples-authority-{suffix}");
    let password = Uuid::new_v4().simple().to_string();
    let mut admin = redis_fixture::Client::open(upstream_url.as_str())
        .expect("admin Redis client")
        .connect()
        .await
        .expect("admin Redis connection");
    admin
        .query::<()>(
            RedisRequest::new("ACL")
                .arg("SETUSER")
                .arg(&username)
                .arg("reset")
                .arg("on")
                .arg(format!(">{password}"))
                .arg(format!("~tunnel-catalog:{namespace}:membership:operator:*"))
                .args([
                    "+ping", "+info", "+eval", "+hget", "+hlen", "+hset", "+expire",
                ]),
        )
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
                let result = timeout(
                    SCENARIO_BOUND,
                    scenario(&mut deployment, &electron_app, &catalog),
                )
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
    let _: std::result::Result<i64, redis_transport::Error> = admin
        .query(RedisRequest::new("ACL").arg("DELUSER").arg(&username))
        .await;
    outcome.expect("the samples, from their installed packages");
    eprintln!("e1-samples: ok cluster");
}
