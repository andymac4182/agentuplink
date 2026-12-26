//! Task row M6-C23: `tunnel-exit-node connect` reconnects after losing its relay,
//! proved with the shipped binaries against a real Redis.
//!
//! The deployment is brought up exactly as `m6_provisioning_process.rs` does
//! it: device key and ML-DSA CSR, an rcgen-issued device certificate,
//! `activate-first-incarnation`, `provision-catalog`, `serve`.  The ML-DSA
//! fixture issuer is shared with the other M6 process gates; the remaining
//! process setup stays local to this gate so its evidence remains independent.
//! Then the relay is taken away underneath a running `connect`:
//!
//! * `m6c23_connect_reconnects_after_the_relay_is_killed_and_after_it_is_stopped`
//!   -- a ready session, one echo; the relay is **SIGKILLed**, stays down long
//!   enough for the client to back off at least twice, and is restarted: the
//!   client must reconnect to a new session and serve an echo again, within
//!   `RESTART_IN_PLACE_BOUND` of the restart and so well inside the dead
//!   process's owner lease (task row M6-C40: the restarted relay holds its
//!   node's boot fence and takes its earlier boot's owner record over). Then the
//!   relay is stopped **in order (SIGTERM)** and restarted, and the same must
//!   hold. Finally the client is stopped with SIGTERM and must exit `0`.
//! * `m6c40_a_second_relay_of_the_node_takes_the_device_and_the_first_fails_closed`
//!   -- task row M6-C40, two live processes sharing one `node_id` (an
//!   operator mistake, or a predecessor that was not killed): the process
//!   started last takes the device from the first one's live owner record at
//!   once; the first one learns it is fenced, logs it, ends its session,
//!   answers `/readyz` `503`, admits neither the device nor an echo, and
//!   never takes the device back while the second holds the fence; once the
//!   second stops in order (within one check), or is killed (once its fence
//!   has lapsed), the first serves the device again.
//! * `m6c23_connect_started_before_its_relay_backs_off_until_the_relay_appears`
//!   -- the client starts while nothing listens, backs off at least twice with
//!   `TRANSPORT_ERROR`, and connects once `serve` starts.
//! * `m6c23_a_device_certificate_not_yet_valid_is_retried_until_it_is` --
//!   clock skew: a device certificate re-issued with `notBefore` 20 s ahead is
//!   refused by `serve`'s TLS verifier with `certificate_expired`, retried,
//!   and accepted once valid.
//! * `m6c23_an_expired_device_certificate_exits_three_without_retrying` -- the
//!   same alert for a certificate past `notAfter` on the client's clock too:
//!   exit `3`, no backoff.
//! * `m6c23_a_rogue_device_ca_and_a_wrong_server_ca_exit_three_without_retrying`
//!   -- M6-C54's two issuer cases against a real relay: a device certificate
//!   from a CA the relay does not trust, and a profile whose `server_ca` did
//!   not sign the relay's certificate; each exits `3` after one attempt.
//! * `m6c23_an_identity_mismatch_exits_three_without_retrying` -- the
//!   integration with M6-C32: a `device_id` that is not the certificate's
//!   device draws `1008 DEVICE_IDENTITY_REJECTED`, and the loop exits `3`
//!   after one attempt instead of backing off.
//!
//! * `m6c38_a_hello_on_another_protocol_major_is_closed_typed` -- task row
//!   M6-C38, the relay half against the real `serve`: a device, holding the
//!   provisioned certificate, sends a HELLO naming protocol major 2 and must
//!   be answered with the typed `1002 PROTOCOL_UNSUPPORTED` close (the client
//!   half, the real `tunnel-exit-node` exiting `1` on that close without a
//!   backoff, is `crates/tunnel-exit-node/tests/reconnect_cli.rs`), and the
//!   relay must log one payload-free refusal line for it (M6-C52).  The
//!   identity-mismatch case above also requires its refusal line.
//!
//! * `m6c68_a_relay_evicts_a_device_whose_path_vanished_and_admits_its_reconnect`
//!   -- task row M6-C68, the M6-C23 reviewer's cut path: the client reaches
//!   the relay through a TCP proxy. A healthy session is first left idle for
//!   longer than the relay's idle timeout and must survive (the relay's Pings
//!   are answered). Then the proxy drops the client's half of every
//!   connection while holding the relay's half open and silent, as a laptop
//!   changing networks or a NAT rebinding does. The client is refused
//!   `OWNER_BUSY` while the relay still holds the dead session, and must see
//!   a second `ready` within the relay's stated bound
//!   (`DEVICE_CONTROL_IDLE_TIMEOUT` plus the disconnect hand-off), inside the
//!   client's 60 s `OWNER_BUSY` window.
//!
//! * `m6c105_a_forget_proof_starved_of_its_ack_reconnects_instead_of_exiting`
//!   -- task row M6-C105: a proxy holds the relay-to-device direction of the
//!   data socket from the device's answer to an echo onward, so the owner's
//!   `STREAM_FORGET` arrives and its final ACK does not -- what a stalled or
//!   lossy device produced live. The session must end `TRANSPORT_ERROR` and
//!   reconnect (before M6-C105 the client exited `1` `PROTOCOL_ERROR`), and
//!   an echo in flight meanwhile must be answered `503` with
//!   `execution: unknown`.
//!
//! Every step asserts on the client's `--json` events and on a real echo
//! through the relay, and each run prints `m6c23-reconnect ok ...` only after
//! all of it held, so a filtered or skipped run cannot be read as a pass.
//! Ignored in the ordinary workspace run (Redis); `scripts/m6-reconnect-verify.sh`
//! builds both binaries and runs it.

use std::{
    env, fs,
    io::{BufRead, BufReader},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use serde_json::Value;
use tokio::net::{TcpListener as TokioTcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tunnel_protocol::{DEVICE_CONTROL_IDLE_TIMEOUT, DEVICE_CONTROL_PING_INTERVAL};
use uuid::Uuid;

#[path = "common/m6_device_certificate.rs"]
mod m6_device_certificate;
use m6_device_certificate::{issue_mldsa_device_certificate, write_mldsa_device_ca};

const ISSUER: &str = "https://issuer.m6c23.invalid/";
const AUDIENCE: &str = "agent-tunnel";
const CANARY: &str = "m1-device-a-synthetic";
const STEP_DEADLINE: Duration = Duration::from_secs(30);

/// The owner lease these relays run with: the default, which the example
/// configuration does not override.
const OWNER_LEASE: Duration = Duration::from_secs(30);

/// Task row M6-C40.  Bound on the reconnect after a SIGKILLed relay is
/// restarted in place, measured from the restarted relay's `listening` line:
/// the client's largest backoff step in these runs (1 s), one connect, and
/// scheduling slack.  Before the node boot fence the dead process's owner
/// record refused the client `OWNER_BUSY` until its lease lapsed, 21-24 s
/// after the restart in this test.  A third of the lease, so a run that
/// waited the lease out cannot pass.
const RESTART_IN_PLACE_BOUND: Duration = Duration::from_secs(10);
const _: () = assert!(RESTART_IN_PLACE_BOUND.as_secs() * 3 <= OWNER_LEASE.as_secs());

/// Task row M6-C40.  Bound on a running relay noticing that a newer process
/// of its node holds the fence and failing closed: its fence refresh period
/// (5 s; a lease renewal, due every third of the lease, can tell it sooner),
/// the refresh's own deadline (2 s), two maintenance ticks, and slack.
const FENCED_NOTICE_BOUND: Duration = Duration::from_secs(15);
const _: () = assert!(FENCED_NOTICE_BOUND.as_secs() < OWNER_LEASE.as_secs());

/// Task row M6-C40.  Bound on a fenced relay serving again after the
/// process that fenced it was killed: that process's fence lapses 60 s
/// (`NODE_FENCE_TTL`) after its last refresh, the fenced relay checks every
/// 5 s with a 2 s deadline, the client's backoff adds up to 1 s, and slack.
const FENCE_LAPSE_BOUND: Duration = Duration::from_secs(80);

/// The client's reconnect policy in these runs: small, so the gate is quick,
/// and a cap well under the step deadline.
const RECONNECT: &str = "\n[reconnect]\ninitial_delay_ms = 200\nmax_delay_ms = 1000\n";
fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind a free port")
        .local_addr()
        .expect("free port address")
}

struct Workdir(PathBuf);

impl Drop for Workdir {
    fn drop(&mut self) {
        if env::var_os("M6C23_KEEP_WORKDIR").is_none() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

/// Run one step to completion; a non-zero exit fails the gate naming it.
fn step(name: &str, command: &mut Command) -> Output {
    let output = command.output().unwrap_or_else(|error| {
        panic!("step {name}: could not start: {error}");
    });
    if !output.status.success() {
        panic!(
            "step {name}: exited {:?}\nstdout: {}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    output
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Replace a top-level `key = value` line of a shipped example.
fn set_key(document: &str, key: &str, value: &str) -> String {
    let prefix = format!("{key} = ");
    let mut found = false;
    let lines: Vec<String> = document
        .lines()
        .map(|line| {
            if line.starts_with(&prefix) {
                found = true;
                format!("{key} = {value}")
            } else {
                line.to_owned()
            }
        })
        .collect();
    assert!(found, "the shipped example has no `{key}` line to replace");
    lines.join("\n") + "\n"
}

fn toml_string(value: &Path) -> String {
    format!("\"{}\"", value.display())
}

/// Synthetic server PKI for the relay's two listeners and the Redis TLS
/// endpoint.  One leaf serves all three: the gate is about provisioning, not
/// about listener identity separation.
struct ServerPki {
    ca_pem: String,
    chain_pem: String,
    key_pem: String,
}

fn server_pki() -> ServerPki {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("server CA key");
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "M6-C23 synthetic server CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = ca_params.self_signed(&ca_key).expect("server CA");
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("server leaf key");
    let mut leaf_params =
        CertificateParams::new(vec!["localhost".to_owned()]).expect("server leaf params");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "M6-C23 synthetic relay");
    leaf_params.subject_alt_names.push(SanType::IpAddress(
        "127.0.0.1".parse().expect("loopback SAN"),
    ));
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).expect("server CA issuer");
    let leaf = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("server leaf");
    ServerPki {
        ca_pem: ca.pem(),
        chain_pem: format!("{}{}", leaf.pem(), ca.pem()),
        key_pem: leaf_key.serialize_pem(),
    }
}

/// A TLS terminator in front of the plaintext test Redis.  It stands in for a
/// `rediss://` Redis; it neither reads nor alters the RESP stream.
async fn redis_tls_forwarder(upstream: SocketAddr, pki: &ServerPki) -> SocketAddr {
    let server_config = tunnel_transport::load_server_config_from_pem(
        pki.chain_pem.as_bytes(),
        pki.key_pem.as_bytes(),
        None,
    )
    .expect("Redis forwarder TLS config");
    let acceptor = TlsAcceptor::from(server_config);
    let listener = TokioTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind Redis forwarder");
    let address = listener.local_addr().expect("forwarder address");
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let Ok(mut plain) = TcpStream::connect(upstream).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut plain).await;
            });
        }
    });
    address
}

fn parse_plaintext_redis(url: &str) -> (SocketAddr, u32) {
    let rest = url
        .strip_prefix("redis://")
        .expect("TEST_REDIS_URL must be a plaintext redis:// URL");
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let address = authority
        .parse::<SocketAddr>()
        .expect("TEST_REDIS_URL must name an IP:port");
    let database = path.trim_matches('/').parse().unwrap_or(0);
    (address, database)
}

/// Minimal blocking RESP client used only to delete this run's keys, so the
/// cleanup can also run from `Drop` when a step panics.
fn redis_command(upstream: SocketAddr, database: u32, parts: &[&str]) -> Vec<u8> {
    use std::io::{Read, Write};
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&upstream, Duration::from_secs(2))
    else {
        return Vec::new();
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut request = Vec::new();
    let select = ["SELECT".to_owned(), database.to_string()];
    let command: Vec<String> = parts.iter().map(|part| (*part).to_owned()).collect();
    for command in [&select[..], &command[..]] {
        request.extend_from_slice(format!("*{}\r\n", command.len()).as_bytes());
        for part in command {
            request.extend_from_slice(format!("${}\r\n{part}\r\n", part.len()).as_bytes());
        }
    }
    if stream.write_all(&request).is_err() {
        return Vec::new();
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    reply
}

/// Delete every key of this run's namespace; returns how many there were.
fn delete_namespace(upstream: SocketAddr, database: u32, namespace: &str) -> usize {
    let reply = redis_command(
        upstream,
        database,
        &["KEYS", &format!("tunnel-catalog:{namespace}:*")],
    );
    let text = String::from_utf8_lossy(&reply);
    let keys: Vec<&str> = text
        .split("\r\n")
        .filter(|line| line.starts_with("tunnel-catalog:"))
        .collect();
    if !keys.is_empty() {
        let mut command = vec!["DEL"];
        command.extend(keys.iter().copied());
        redis_command(upstream, database, &command);
    }
    keys.len()
}

/// Removes the run's namespace however the test ends.
struct NamespaceGuard {
    upstream: SocketAddr,
    database: u32,
    namespace: String,
}

impl Drop for NamespaceGuard {
    fn drop(&mut self) {
        delete_namespace(self.upstream, self.database, &self.namespace);
    }
}

/// The identity issuer stand-in: an RSA key from `openssl genpkey`, published
/// to the relay as a one-key JWKS. This remains a deliberate classical RS256
/// compatibility fixture; transport and device certificates use ML-DSA-65.
fn oidc_issuer(dir: &Path) -> (jsonwebtoken::EncodingKey, PathBuf) {
    let key = dir.join("oidc-key.pem");
    step(
        "issuer key (openssl genpkey)",
        Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
            ])
            .arg(&key),
    );
    let modulus = stdout(&step(
        "issuer modulus (openssl rsa)",
        Command::new("openssl")
            .args(["rsa", "-noout", "-modulus", "-in"])
            .arg(&key),
    ));
    let hex = modulus
        .trim()
        .strip_prefix("Modulus=")
        .expect("openssl prints Modulus=HEX");
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("modulus hex"))
        .collect();
    let jwks = dir.join("oidc-jwks.json");
    fs::write(
        &jwks,
        serde_json::json!({"keys": [{
            "kid": "m6c23-issuer", "kty": "RSA", "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(bytes), "e": "AQAB"
        }]})
        .to_string(),
    )
    .expect("write JWKS");
    let pem = fs::read(&key).expect("read issuer key");
    (
        jsonwebtoken::EncodingKey::from_rsa_pem(&pem).expect("issuer signing key"),
        jwks,
    )
}

fn access_token(key: &jsonwebtoken::EncodingKey, subject: &str) -> String {
    let now = chrono::Utc::now().timestamp();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("m6c23-issuer".to_owned());
    jsonwebtoken::encode(
        &header,
        &serde_json::json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": subject,
            "iat": now, "exp": now + 300, "scope": "echo:invoke"
        }),
        key,
    )
    .expect("sign access token")
}

/// One HTTPS POST to the relay's consumer listener.
async fn consumer_post(
    consumer: SocketAddr,
    server_ca_pem: &str,
    path: &str,
    token: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    consumer_request(
        hyper::Method::POST,
        consumer,
        server_ca_pem,
        path,
        Some(token),
        body,
    )
    .await
}

/// The status of an unauthenticated `GET path` on a relay's public listener.
async fn consumer_get_status(
    consumer: SocketAddr,
    server_ca_pem: &str,
    path: &str,
) -> Result<u16, String> {
    consumer_request(hyper::Method::GET, consumer, server_ca_pem, path, None, &[])
        .await
        .map(|(status, _)| status)
}

async fn consumer_request(
    method: hyper::Method,
    consumer: SocketAddr,
    server_ca_pem: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in tunnel_transport::pem::certs(&mut server_ca_pem.as_bytes()) {
        roots
            .add(certificate.map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| error.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(consumer)
        .await
        .map_err(|error| format!("consumer connect: {error}"))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(
            rustls::pki_types::ServerName::try_from("127.0.0.1").expect("IP server name"),
            tcp,
        )
        .await
        .map_err(|error| format!("consumer TLS: {error}"))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|error| format!("consumer HTTP: {error}"))?;
    tokio::spawn(connection);
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", consumer.to_string());
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request
        .header("content-type", "application/octet-stream")
        .body(Full::new(bytes::Bytes::copy_from_slice(body)))
        .map_err(|error| error.to_string())?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|error| format!("consumer request: {error}"))?;
    let status = response.status().as_u16();
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|error| format!("consumer body: {error}"))?
        .to_bytes()
        .to_vec();
    Ok((status, bytes))
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One provisioned relay and device, with nothing running yet.
struct Deployment {
    nonce: String,
    relay_bin: PathBuf,
    client_bin: PathBuf,
    relay_config: PathBuf,
    client_config: PathBuf,
    consumer: SocketAddr,
    /// The relay's device listener, for a test that puts a proxy in front.
    device_listener: SocketAddr,
    server_ca_pem: String,
    issuer_key: jsonwebtoken::EncodingKey,
    subject: String,
    echo_path: String,
    /// What re-issuing the device certificate needs: the CSR, the device CA
    /// and its key, the device identity, and the path the profile reads.
    reissue: Reissue,
    _namespace: NamespaceGuard,
    _workdir: Workdir,
}

impl Deployment {
    /// The M6-C21 operator procedure, with shipped binaries only.
    async fn provision(label: &str) -> Self {
        let redis_url = env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL (plaintext) is required");
        let client_bin = PathBuf::from(
            env::var_os("TUNNEL_EXIT_NODE_BIN")
                .expect("TUNNEL_EXIT_NODE_BIN must name a freshly built tunnel-exit-node"),
        );
        let relay_bin = env::var_os("TUNNEL_RELAY_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_tunnel-relay")));
        let (upstream, database) = parse_plaintext_redis(&redis_url);
        let nonce = Uuid::new_v4().simple().to_string();
        let namespace = format!("m6c23-{label}-{nonce}");
        let incarnation = format!("m6c23-{label}-{nonce}");
        let examples = repository().join("examples");
        let catalog_example =
            fs::read_to_string(examples.join("m6-catalog.toml")).expect("read m6-catalog.toml");
        let catalog_value: toml::Value = toml::from_str(&catalog_example).expect("parse catalog");
        let id = |table: &str| -> Uuid {
            catalog_value[table]["id"]
                .as_str()
                .and_then(|value| value.parse().ok())
                .unwrap_or_else(|| panic!("m6-catalog.toml [{table}].id"))
        };
        let (device, service) = (id("device"), id("service"));
        let subject = catalog_value["user"]["oidc_subject"]
            .as_str()
            .expect("m6-catalog.toml [user].oidc_subject")
            .to_owned();
        let namespace_guard = NamespaceGuard {
            upstream,
            database,
            namespace: namespace.clone(),
        };
        let dir = Workdir(env::temp_dir().join(format!("m6c23-{label}-{nonce}")));
        fs::create_dir_all(&dir.0).expect("create workdir");
        let work = dir.0.canonicalize().expect("canonical workdir");
        println!(
            "m6c23-reconnect start label={label} nonce={nonce} namespace={namespace} relay={} client={} workdir={}",
            relay_bin.display(),
            client_bin.display(),
            work.display()
        );

        let pki = server_pki();
        let server_ca = work.join("server-ca.pem");
        fs::write(&server_ca, &pki.ca_pem).expect("server CA");
        let server_chain = work.join("relay-cert-chain.pem");
        fs::write(&server_chain, &pki.chain_pem).expect("server chain");
        let server_key = work.join("relay-key.pem");
        fs::write(&server_key, &pki.key_pem).expect("server key");
        let redis_tls = redis_tls_forwarder(upstream, &pki).await;
        let (issuer_key, jwks) = oidc_issuer(&work);
        let consumer = free_port();
        let device_listener = free_port();

        let mut client_toml =
            fs::read_to_string(examples.join("m1-client.toml")).expect("read m1-client.toml");
        client_toml = set_key(
            &client_toml,
            "relay_url",
            &format!(
                "\"wss://127.0.0.1:{}/v1/tunnel/control\"",
                device_listener.port()
            ),
        );
        client_toml.push_str(RECONNECT);
        fs::create_dir_all(work.join("device")).expect("device dir");
        let client_config = work.join("device/client.toml");
        fs::write(&client_config, client_toml).expect("client config");
        step(
            "device key and CSR (tunnel-exit-node credentials create)",
            Command::new(&client_bin)
                .args(["credentials", "create", "--config"])
                .arg(&client_config)
                .args(["--csr-out", "device.csr"]),
        );
        let device_ca_key = work.join("device-ca-key.pem");
        let device_ca = work.join("device-ca.pem");
        write_mldsa_device_ca(&device_ca, &device_ca_key, "M6-C23 synthetic device CA");
        let device_cert = work.join("device/device-cert.pem");
        issue_mldsa_device_certificate(
            &work.join("device/device.csr"),
            &device_ca,
            &device_ca_key,
            &device_cert,
            device,
            None,
            None,
        );
        step(
            "certificate import (tunnel-exit-node credentials import)",
            Command::new(&client_bin)
                .args(["credentials", "import", "--config"])
                .arg(&client_config)
                .args(["--certificate", "device-cert.pem", "--server-ca"])
                .arg(&server_ca),
        );

        let mut relay_toml =
            fs::read_to_string(examples.join("m1-relay.toml")).expect("read m1-relay.toml");
        for (key, value) in [
            ("consumer_bind", format!("\"{consumer}\"")),
            ("device_bind", format!("\"{device_listener}\"")),
            ("oidc_issuer", format!("\"{ISSUER}\"")),
            ("oidc_jwks_path", toml_string(&jwks)),
            (
                "redis_url",
                format!("\"rediss://localhost:{}/{database}\"", redis_tls.port()),
            ),
            ("redis_namespace", format!("\"{namespace}\"")),
            ("device_tls_cert_chain", toml_string(&server_chain)),
            ("device_tls_private_key", toml_string(&server_key)),
            ("device_tls_client_ca", toml_string(&device_ca)),
            ("consumer_tls_cert_chain", toml_string(&server_chain)),
            ("consumer_tls_private_key", toml_string(&server_key)),
            ("deployment_incarnation", format!("\"{incarnation}\"")),
        ] {
            relay_toml = set_key(&relay_toml, key, &value);
        }
        // The shipped example configures no boot identifier: each process
        // has a fresh one, which is what lets a restarted relay take its
        // earlier boot's owner records over (M6-C40).
        assert!(
            !relay_toml.lines().any(|line| line.starts_with("boot_id")),
            "the shipped relay example sets a fixed boot_id"
        );
        relay_toml = format!(
            "redis_tls_root_ca_path = {}\n{relay_toml}",
            toml_string(&server_ca)
        );
        let relay_config = work.join("relay.toml");
        fs::write(&relay_config, relay_toml).expect("relay config");
        let records = work.join("device/catalog.toml");
        fs::write(&records, &catalog_example).expect("records");
        step(
            "first incarnation (tunnel-relay activate-first-incarnation)",
            Command::new(&relay_bin)
                .args(["activate-first-incarnation", "--config"])
                .arg(&relay_config),
        );
        step(
            "catalog records (tunnel-relay provision-catalog)",
            Command::new(&relay_bin)
                .args(["provision-catalog", "--config"])
                .arg(&relay_config)
                .arg("--records")
                .arg(&records),
        );
        Self {
            nonce,
            relay_bin,
            client_bin,
            relay_config,
            client_config,
            consumer,
            device_listener,
            server_ca_pem: pki.ca_pem,
            issuer_key,
            subject,
            echo_path: format!("/v1/devices/{device}/services/{service}/echo"),
            reissue: Reissue {
                csr: work.join("device/device.csr"),
                ca: device_ca,
                ca_key: device_ca_key,
                device,
                installed: work.join("device/credentials/device-cert-chain.pem"),
            },
            _namespace: namespace_guard,
            _workdir: dir,
        }
    }

    /// Start `serve` and wait until it prints `tunnel-relay listening`.
    fn serve(&self, name: &str) -> Running {
        self.serve_at(name, "warn", None)
    }

    /// [`Deployment::serve`] at the relay's default `info` level, keeping
    /// every stderr line after `listening` for the caller (M6-C52).
    fn serve_logged(&self, name: &str) -> (Running, Collected<String>) {
        let (keep, lines) = Collected::channel();
        let relay = self.serve_at(name, "info", Some(keep));
        (relay, lines)
    }

    fn serve_at(
        &self,
        name: &str,
        level: &str,
        keep: Option<std::sync::mpsc::Sender<String>>,
    ) -> Running {
        self.serve_config(name, level, keep, &self.relay_config)
    }

    fn serve_config(
        &self,
        name: &str,
        level: &str,
        keep: Option<std::sync::mpsc::Sender<String>>,
        config: &Path,
    ) -> Running {
        let mut relay = Running(
            Command::new(&self.relay_bin)
                .args(["serve", "--config"])
                .arg(config)
                .env("RUST_LOG", level)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn serve"),
        );
        let stderr = relay.0.stderr.take().expect("serve stderr");
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let deadline = Instant::now() + STEP_DEADLINE;
        let mut lines = Vec::new();
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(line) if line.starts_with("tunnel-relay listening") => break,
                Ok(line) => lines.push(line),
                Err(_) => {}
            }
            if let Ok(Some(status)) = relay.0.try_wait() {
                panic!("step {name}: serve exited {status} before listening: {lines:?}");
            }
            assert!(
                Instant::now() < deadline,
                "step {name}: serve not listening within {STEP_DEADLINE:?}: {lines:?}"
            );
        }
        // Keep draining so a full pipe can never stall the relay.
        std::thread::spawn(move || {
            while let Ok(line) = rx.recv() {
                if let Some(keep) = &keep {
                    let _ = keep.send(line);
                }
            }
        });
        relay
    }

    /// One echo through the relay to the device, retried until the step
    /// deadline; returns only on the device's canary followed by the bytes.
    async fn echo(&self, step_name: &str, client: &mut Client) {
        self.echo_at(self.consumer, step_name, client).await;
    }

    /// [`Deployment::echo`] through the relay whose consumer listener is
    /// `consumer`.
    async fn echo_at(&self, consumer: SocketAddr, step_name: &str, client: &mut Client) {
        let token = access_token(&self.issuer_key, &self.subject);
        let payload = format!("m6c23-{step_name}-{}", self.nonce);
        let deadline = Instant::now() + STEP_DEADLINE;
        let expected = format!("{CANARY}{payload}");
        loop {
            let attempt = consumer_post(
                consumer,
                &self.server_ca_pem,
                &self.echo_path,
                &token,
                payload.as_bytes(),
            )
            .await;
            if let Ok((200, body)) = &attempt {
                assert_eq!(
                    String::from_utf8_lossy(body),
                    expected,
                    "step {step_name}: the reply must be the canary and the bytes sent"
                );
                return;
            }
            assert!(
                Instant::now() < deadline,
                "step {step_name}: no echo within {STEP_DEADLINE:?}; last {attempt:?}; client {}",
                client.context()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    fn connect(&self) -> Client {
        self.connect_with(&self.client_config)
    }

    fn connect_with(&self, profile: &Path) -> Client {
        let mut child = Command::new(&self.client_bin)
            .args(["connect", "--config"])
            .arg(profile)
            .arg("--json")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn connect");
        let (collect, events) = Collected::channel();
        let stdout = child.stdout.take().expect("connect stdout");
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let value = serde_json::from_str(&line)
                    .unwrap_or_else(|_| Value::String(format!("non-JSON stdout: {line}")));
                let _ = collect.send((Instant::now(), value));
            }
        });
        Client {
            process: Running(child),
            events,
        }
    }
}

struct Reissue {
    csr: PathBuf,
    ca: PathBuf,
    ca_key: PathBuf,
    device: Uuid,
    installed: PathBuf,
}

impl Deployment {
    /// The issuer re-signs the same CSR (same key, so the catalog's SPKI
    /// still matches) with the validity window `[not_before, not_after]`,
    /// unix seconds, and it replaces the certificate the profile reads.
    fn reissue_device_certificate(&self, not_before: i64, not_after: i64) {
        let issued = self.reissue.installed.with_extension("reissued.pem");
        issue_mldsa_device_certificate(
            &self.reissue.csr,
            &self.reissue.ca,
            &self.reissue.ca_key,
            &issued,
            self.reissue.device,
            Some(not_before),
            Some(not_after),
        );
        fs::copy(&issued, &self.reissue.installed).expect("install re-issued certificate");
    }
}

fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// What a reader thread has collected so far, in arrival order.
///
/// The thread sends each item as it reads it; the one test that owns this
/// value moves whatever has arrived into `seen` whenever it looks.
struct Collected<T> {
    incoming: std::sync::mpsc::Receiver<T>,
    seen: Vec<T>,
}

impl<T> Collected<T> {
    fn channel() -> (std::sync::mpsc::Sender<T>, Self) {
        let (collect, incoming) = std::sync::mpsc::channel();
        (
            collect,
            Self {
                incoming,
                seen: Vec::new(),
            },
        )
    }

    /// Everything collected up to now.
    fn all(&mut self) -> &[T] {
        self.seen.extend(self.incoming.try_iter());
        &self.seen
    }
}

/// A running `tunnel-exit-node connect --json` and its timestamped events.
struct Client {
    process: Running,
    events: Collected<(Instant, Value)>,
}

impl Client {
    fn events(&mut self) -> Vec<(Instant, Value)> {
        self.events.all().to_vec()
    }

    fn states(&mut self, state: &str) -> Vec<(Instant, Value)> {
        self.events()
            .into_iter()
            .filter(|(_, event)| {
                // `lost` is a `disconnected` event that ended a ready
                // session; the others end an attempt that never got one.
                if state == "lost" {
                    event["result"]["state"] == "disconnected"
                        && event["result"]["session_id"].is_string()
                } else {
                    event["result"]["state"] == state
                }
            })
            .collect()
    }

    fn context(&mut self) -> String {
        let events: Vec<Value> = self.events().into_iter().map(|(_, event)| event).collect();
        format!("{events:?}")
    }

    /// Wait until at least `count` events of `state` exist; the client must
    /// stay running meanwhile.
    fn wait_for(&mut self, step_name: &str, state: &str, count: usize) -> Vec<(Instant, Value)> {
        self.wait_for_within(step_name, state, count, STEP_DEADLINE)
    }

    fn wait_for_within(
        &mut self,
        step_name: &str,
        state: &str,
        count: usize,
        within: Duration,
    ) -> Vec<(Instant, Value)> {
        let deadline = Instant::now() + within;
        loop {
            let found = self.states(state);
            if found.len() >= count {
                return found;
            }
            if let Ok(Some(status)) = self.process.0.try_wait() {
                std::thread::sleep(Duration::from_millis(100));
                panic!(
                    "step {step_name}: the client exited ({status}) instead of reaching {count} `{state}` event(s): {}",
                    self.context()
                );
            }
            assert!(
                Instant::now() < deadline,
                "step {step_name}: fewer than {count} `{state}` events within {within:?}: {}",
                self.context()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait for the process to exit by itself.
    fn wait_exit(&mut self, step_name: &str) -> std::process::ExitStatus {
        let deadline = Instant::now() + STEP_DEADLINE;
        loop {
            if let Some(exit) = self.process.0.try_wait().expect("poll client") {
                std::thread::sleep(Duration::from_millis(100));
                return exit;
            }
            assert!(
                Instant::now() < deadline,
                "step {step_name}: the client did not exit: {}",
                self.context()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// SIGTERM, then the orderly stop: exit `0` and a `stopped` event.
    fn stop(mut self) {
        let status = Command::new("/bin/kill")
            .arg("-TERM")
            .arg(self.process.0.id().to_string())
            .status()
            .expect("run kill");
        assert!(status.success());
        let deadline = Instant::now() + STEP_DEADLINE;
        let exit = loop {
            if let Some(exit) = self.process.0.try_wait().expect("poll client") {
                break exit;
            }
            assert!(Instant::now() < deadline, "client did not stop");
            std::thread::sleep(Duration::from_millis(10));
        };
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(exit.code(), Some(0), "orderly stop: {}", self.context());
        let stopped = self.states("stopped");
        assert!(
            stopped
                .last()
                .is_some_and(|(_, event)| event["result"]["signal"] == "SIGTERM"),
            "a `stopped` event naming SIGTERM: {}",
            self.context()
        );
    }
}

fn session_id(event: &Value) -> String {
    event["result"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("event without session_id: {event}"))
        .to_owned()
}

/// Stop a relay with SIGTERM and wait for its orderly exit.
fn stop_relay(mut relay: Running) {
    let status = Command::new("/bin/kill")
        .arg("-TERM")
        .arg(relay.0.id().to_string())
        .status()
        .expect("run kill");
    assert!(status.success());
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        if let Some(status) = relay.0.try_wait().expect("poll relay") {
            assert_eq!(status.code(), Some(0), "relay orderly stop");
            return;
        }
        assert!(Instant::now() < deadline, "relay did not stop");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Wait until the client has backed off at least twice since `since`, every
/// time for a cause other than a credential or configuration refusal.
fn wait_for_backoffs_since(
    client: &mut Client,
    step_name: &str,
    since: Instant,
    count: usize,
) -> Vec<Value> {
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        let recent: Vec<Value> = client
            .states("backoff")
            .into_iter()
            .filter(|(at, _)| *at >= since)
            .map(|(_, event)| event)
            .collect();
        if recent.len() >= count {
            return recent;
        }
        if let Ok(Some(status)) = client.process.0.try_wait() {
            std::thread::sleep(Duration::from_millis(100));
            panic!(
                "step {step_name}: the client exited ({status}) instead of backing off: {}",
                client.context()
            );
        }
        assert!(
            Instant::now() < deadline,
            "step {step_name}: fewer than {count} backoffs: {}",
            client.context()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c23_connect_reconnects_after_the_relay_is_killed_and_after_it_is_stopped() {
    let deployment = Deployment::provision("restart").await;
    let relay = deployment.serve("serve 1");
    let mut client = deployment.connect();
    let first = session_id(&client.wait_for("session 1", "ready", 1)[0].1);
    deployment.echo("echo 1", &mut client).await;

    // 1. The relay dies without a word.
    drop(relay);
    let killed = Instant::now();
    let disconnected = client.wait_for("disconnect after SIGKILL", "lost", 1);
    let lost = &disconnected[0].1["result"];
    assert_eq!(lost["session_id"], first.as_str(), "{lost}");
    assert_eq!(lost["sessions"], 1, "{lost}");
    let down = wait_for_backoffs_since(&mut client, "relay down after SIGKILL", killed, 2);
    let relay = deployment.serve("serve 2");
    let restarted = Instant::now();
    // M6-C40: the dead process's owner record is still live (its lease has
    // most of its 30 s left), and the restarted relay takes it over.
    let reconnected = client.wait_for_within(
        "reconnect after SIGKILL",
        "reconnected",
        1,
        RESTART_IN_PLACE_BOUND,
    );
    let readies = client.wait_for("session 2", "ready", 2);
    let second = session_id(&readies[1].1);
    assert_ne!(second, first, "a new session, not the old one");
    assert_eq!(session_id(&reconnected[0].1), second);
    let kill_reconnect = reconnected[0].0.duration_since(restarted);
    assert!(
        kill_reconnect < RESTART_IN_PLACE_BOUND,
        "the reconnect took {kill_reconnect:?} after the restart; bound {RESTART_IN_PLACE_BOUND:?}"
    );
    // Nothing refused the device while the relay was back: every refusal in
    // this step is the relay being away.
    let busy = client
        .states("backoff")
        .iter()
        .filter(|(at, event)| *at >= killed && event["result"]["code"] == "OWNER_BUSY")
        .count();
    assert_eq!(busy, 0, "refused OWNER_BUSY: {}", client.context());
    deployment.echo("echo 2", &mut client).await;

    // 2. The relay is stopped in order, as a service manager would.
    stop_relay(relay);
    let stopped = Instant::now();
    let disconnected = client.wait_for("disconnect after SIGTERM", "lost", 2);
    let lost = &disconnected[1].1["result"];
    assert_eq!(lost["session_id"], second.as_str(), "{lost}");
    assert_eq!(lost["sessions"], 2, "{lost}");
    wait_for_backoffs_since(&mut client, "relay down after SIGTERM", stopped, 2);
    let relay = deployment.serve("serve 3");
    let restarted = Instant::now();
    let reconnected = client.wait_for("reconnect after SIGTERM", "reconnected", 2);
    let readies = client.wait_for("session 3", "ready", 3);
    let third = session_id(&readies[2].1);
    assert!(third != first && third != second);
    let stop_reconnect = reconnected[1].0.duration_since(restarted);
    deployment.echo("echo 3", &mut client).await;

    let causes: Vec<String> = client
        .states("disconnected")
        .iter()
        .chain(client.states("backoff").iter())
        .map(|(_, event)| event["result"]["code"].as_str().unwrap_or("?").to_owned())
        .collect();
    let backoffs = client.states("backoff").len();
    client.stop();
    drop(relay);
    println!(
        "m6c23-reconnect ok label=restart nonce={} sessions=3 backoffs={backoffs} \
         down_backoffs_after_kill={} reconnect_after_kill_restart_ms={} \
         restart_in_place_bound_ms={} owner_busy_after_kill=0 \
         reconnect_after_orderly_restart_ms={} causes={causes:?}",
        deployment.nonce,
        down.len(),
        kill_reconnect.as_millis(),
        RESTART_IN_PLACE_BOUND.as_millis(),
        stop_reconnect.as_millis()
    );
}

/// Copy a directory of regular files and directories, keeping file modes
/// (the client refuses a private key readable by others).
fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create directory copy");
    fs::set_permissions(
        to,
        fs::metadata(from).expect("directory mode").permissions(),
    )
    .expect("copy directory mode");
    for entry in fs::read_dir(from).expect("read directory") {
        let entry = entry.expect("directory entry");
        let target = to.join(entry.file_name());
        let kind = entry.file_type().expect("entry type");
        if kind.is_dir() {
            copy_tree(&entry.path(), &target);
        } else if kind.is_file() {
            // `fs::copy` keeps the permission bits.
            fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

/// A second relay process of the same node: the same configuration and so
/// the same `node_id`, catalog and incarnation, on listeners of its own.
struct SecondRelay {
    config: PathBuf,
    consumer: SocketAddr,
    /// A device profile that reaches this process.
    profile: PathBuf,
}

impl Deployment {
    fn second_relay(&self) -> SecondRelay {
        let consumer = free_port();
        let device_listener = free_port();
        let mut relay_toml = fs::read_to_string(&self.relay_config).expect("read relay config");
        for (key, value) in [
            ("consumer_bind", format!("\"{consumer}\"")),
            ("device_bind", format!("\"{device_listener}\"")),
        ] {
            relay_toml = set_key(&relay_toml, key, &value);
        }
        let config = self.relay_config.with_file_name("relay-second.toml");
        fs::write(&config, relay_toml).expect("second relay config");
        // A copy of the whole device directory: `connect` takes a supervisor
        // lock beside the client key, so a second process on the same
        // directory would be refused before it reached any relay.
        let device_dir = self.client_config.parent().expect("device directory");
        let second_dir = device_dir.with_file_name("device-second");
        copy_tree(device_dir, &second_dir);
        let profile = second_dir.join(self.client_config.file_name().expect("profile name"));
        fs::write(
            &profile,
            set_key(
                &fs::read_to_string(&self.client_config).expect("read profile"),
                "relay_url",
                &format!(
                    "\"wss://127.0.0.1:{}/v1/tunnel/control\"",
                    device_listener.port()
                ),
            ),
        )
        .expect("second profile");
        SecondRelay {
            config,
            consumer,
            profile,
        }
    }

    async fn readyz(&self, consumer: SocketAddr) -> Result<u16, String> {
        consumer_get_status(consumer, &self.server_ca_pem, "/readyz").await
    }
}

/// Task row M6-C40: two live relay processes with one `node_id`.  The last
/// to start holds the node's boot fence.  It takes the device from the
/// first process's live owner record at once; the first process learns it is
/// fenced within `FENCED_NOTICE_BOUND`, says so in one payload-free log
/// line, ends its device session, answers `/readyz` `503`, and from then on
/// admits neither the device nor an echo -- and never takes the device back
/// while the second process holds the fence.  When the second process stops
/// in order the first serves again within one check; when a second process
/// is killed instead, the first serves again once the dead process's fence
/// has lapsed.
///
/// The device is reached by two `connect` processes holding the same
/// credential, one for each relay: the first stands for the session the
/// fenced process still holds, the second for the device arriving at the
/// process that replaced it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c40_a_second_relay_of_the_node_takes_the_device_and_the_first_fails_closed() {
    let deployment = Deployment::provision("fence").await;
    let (first_relay, mut first_log) = deployment.serve_logged("first relay");
    let mut first_client = deployment.connect();
    let first_session = session_id(&first_client.wait_for("first session", "ready", 1)[0].1);
    deployment
        .echo("echo through the first", &mut first_client)
        .await;
    assert_eq!(deployment.readyz(deployment.consumer).await, Ok(200));

    // The second process of the node starts; the first is alive and holds
    // the device's owner record, renewed moments ago.
    let second = deployment.second_relay();
    let second_relay = deployment.serve_config("second relay", "warn", None, &second.config);
    let second_started = Instant::now();
    let mut second_client = deployment.connect_with(&second.profile);
    let ready = second_client.wait_for_within(
        "the second relay takes the device",
        "ready",
        1,
        RESTART_IN_PLACE_BOUND,
    );
    let takeover = ready[0].0.duration_since(second_started);
    let second_session = session_id(&ready[0].1);
    assert_ne!(second_session, first_session);
    deployment
        .echo_at(
            second.consumer,
            "echo through the second",
            &mut second_client,
        )
        .await;

    // The first process fails closed: one log line, no session, not ready.
    let fenced_line = wait_for_log_line(&mut first_log, "\"phase\":\"node_fenced\"");
    let fenced_fields: Value = serde_json::from_str(&fenced_line).expect("JSON log line");
    let fenced_fields = &fenced_fields["fields"];
    assert_eq!(fenced_fields["node_id"], "relay-m1-local", "{fenced_line}");
    assert!(fenced_fields["boot_id"].is_string(), "{fenced_line}");
    let evidence = fenced_fields["evidence"]
        .as_str()
        .expect("evidence label")
        .to_owned();
    let lost =
        first_client.wait_for_within("the first ends its session", "lost", 1, FENCED_NOTICE_BOUND);
    let fenced_after = lost[0].0.duration_since(second_started);
    assert_eq!(lost[0].1["result"]["session_id"], first_session.as_str());
    let deadline = Instant::now() + FENCED_NOTICE_BOUND;
    loop {
        let status = deployment.readyz(deployment.consumer).await;
        if status == Ok(503) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the fenced relay's /readyz answered {status:?}, not 503"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // It refuses the device for good: the first client keeps backing off
    // against it and never has a second session, and it serves no echo.
    let refused_since = Instant::now();
    let refusals = wait_for_backoffs_since(
        &mut first_client,
        "the fenced relay refuses the device",
        refused_since,
        3,
    );
    assert_eq!(
        first_client.states("ready").len(),
        1,
        "the fenced relay admitted the device again: {}",
        first_client.context()
    );
    let token = access_token(&deployment.issuer_key, &deployment.subject);
    let refused_echo = consumer_post(
        deployment.consumer,
        &deployment.server_ca_pem,
        &deployment.echo_path,
        &token,
        b"m6c40-fenced",
    )
    .await
    .map(|(status, _)| status);
    assert!(
        matches!(refused_echo, Ok(status) if status != 200),
        "the fenced relay served an echo: {refused_echo:?}"
    );

    // The second process is untouched: same session, ready, still serving.
    assert_eq!(deployment.readyz(second.consumer).await, Ok(200));
    deployment
        .echo_at(
            second.consumer,
            "echo through the second again",
            &mut second_client,
        )
        .await;
    assert_eq!(second_client.states("ready").len(), 1);
    assert_eq!(
        second_client.states("lost").len(),
        0,
        "{}",
        second_client.context()
    );

    let refusal_codes: Vec<String> = refusals
        .iter()
        .map(|event| event["result"]["code"].as_str().unwrap_or("?").to_owned())
        .collect();
    let lost_code = lost[0].1["result"]["code"]
        .as_str()
        .unwrap_or("?")
        .to_owned();

    // The second process stops in order.  It releases the device and gives
    // the fence back, so the first process -- still running, still fenced --
    // is the node's only process again: within one check it takes the free
    // fence, is ready, and admits the device, which has been retrying it
    // all along.
    stop_relay(second_relay);
    let stopped = Instant::now();
    let readies = first_client.wait_for_within(
        "the first relay serves again after the second stopped",
        "ready",
        2,
        FENCED_NOTICE_BOUND,
    );
    let recovered_after_stop = readies[1].0.duration_since(stopped);
    deployment
        .echo("echo through the recovered first", &mut first_client)
        .await;
    assert_eq!(deployment.readyz(deployment.consumer).await, Ok(200));
    wait_for_log_line(&mut first_log, "\"phase\":\"node_fence_recovered\"");

    // A second process again, and this time it is killed: it releases
    // nothing and its fence stays until it lapses.  The first process is
    // fenced again and then serves again once the dead process's fence has
    // lapsed.
    let second_relay = deployment.serve_config("second relay again", "warn", None, &second.config);
    second_client.wait_for_within(
        "the restarted second relay takes the device",
        "ready",
        2,
        RESTART_IN_PLACE_BOUND,
    );
    first_client.wait_for_within("the first is fenced again", "lost", 2, FENCED_NOTICE_BOUND);
    drop(second_relay);
    let killed = Instant::now();
    let readies = first_client.wait_for_within(
        "the first relay serves again after the second was killed",
        "ready",
        3,
        FENCE_LAPSE_BOUND,
    );
    let recovered_after_kill = readies[2].0.duration_since(killed);
    assert!(
        recovered_after_kill > OWNER_LEASE,
        "the first relay served {recovered_after_kill:?} after the kill: before the dead \
         process's owner lease could have lapsed"
    );
    deployment
        .echo("echo through the first after the kill", &mut first_client)
        .await;
    assert_eq!(deployment.readyz(deployment.consumer).await, Ok(200));

    drop(second_client);
    first_client.stop();
    drop(first_relay);
    println!(
        "m6c40-node-fence ok label=fence nonce={} takeover_ms={} takeover_bound_ms={} \
         first_fenced_after_ms={} fenced_bound_ms={} evidence={evidence} lost_code={lost_code} \
         first_readyz=503 second_readyz=200 fenced_echo_status={} refusal_codes={refusal_codes:?} \
         recovered_after_graceful_stop_ms={} recovered_after_kill_ms={} fence_lapse_bound_ms={}",
        deployment.nonce,
        takeover.as_millis(),
        RESTART_IN_PLACE_BOUND.as_millis(),
        fenced_after.as_millis(),
        FENCED_NOTICE_BOUND.as_millis(),
        refused_echo.unwrap_or(0),
        recovered_after_stop.as_millis(),
        recovered_after_kill.as_millis(),
        FENCE_LAPSE_BOUND.as_millis(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c23_connect_started_before_its_relay_backs_off_until_the_relay_appears() {
    let deployment = Deployment::provision("late-relay").await;
    let mut client = deployment.connect();
    let started = Instant::now();
    let backoffs = wait_for_backoffs_since(&mut client, "relay absent", started, 2);
    for event in &backoffs {
        assert_eq!(event["result"]["code"], "TRANSPORT_ERROR", "{event}");
    }
    assert!(client.states("ready").is_empty());
    let relay = deployment.serve("serve");
    let appeared = Instant::now();
    let reconnected = client.wait_for("connect once the relay appears", "reconnected", 1);
    let ready = client.wait_for("ready", "ready", 1);
    assert_eq!(session_id(&reconnected[0].1), session_id(&ready[0].1));
    let attempts = reconnected[0].1["result"]["attempt"].as_u64().unwrap_or(0);
    let waited = reconnected[0].0.duration_since(appeared);
    deployment.echo("echo", &mut client).await;
    client.stop();
    drop(relay);
    println!(
        "m6c23-reconnect ok label=late-relay nonce={} backoffs_before_relay={} \
         reconnected_attempt={attempts} ready_after_relay_ms={}",
        deployment.nonce,
        backoffs.len(),
        waited.as_millis()
    );
}

/// Clock skew against a real relay: a device certificate whose `notBefore`
/// is 20 s ahead is refused by `serve`'s TLS verifier with
/// `certificate_expired` -- the same alert as a genuinely expired one. The
/// client, reading its own certificate, finds it not yet valid, retries with
/// a message naming the clock, and connects once it is valid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c23_a_device_certificate_not_yet_valid_is_retried_until_it_is() {
    let deployment = Deployment::provision("not-yet-valid").await;
    let valid_from = unix_now() + 20;
    deployment.reissue_device_certificate(valid_from, valid_from + 86_400);
    let relay = deployment.serve("serve");
    let mut client = deployment.connect();
    let refused = client.wait_for("refused while not yet valid", "disconnected", 1);
    let first = &refused[0].1["result"];
    assert_eq!(first["code"], "TRANSPORT_ERROR", "{first}");
    let message = first["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("as expired or not yet valid on the relay's clock")
            && message.contains("not valid until unix time"),
        "the relay's alert, and the client's own reading of its certificate: {first}"
    );
    let ready = client.wait_for_within("connect once valid", "ready", 1, Duration::from_secs(60));
    let ready_at = unix_now();
    assert!(
        ready_at >= valid_from,
        "a session before the certificate was valid: {}",
        client.context()
    );
    let backoffs = client.states("backoff").len();
    deployment.echo("echo", &mut client).await;
    client.stop();
    drop(relay);
    println!(
        "m6c23-reconnect ok label=not-yet-valid nonce={} session={} backoffs_before_valid={backoffs} \
         ready_after_not_before_s={}",
        deployment.nonce,
        session_id(&ready[0].1),
        ready_at - valid_from
    );
}

/// A genuinely expired device certificate against a real relay: the same
/// alert, but past `notAfter` on the client's clock too, so terminal --
/// exit `3`, `CREDENTIAL_ERROR` naming the expiry, no backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c23_an_expired_device_certificate_exits_three_without_retrying() {
    let deployment = Deployment::provision("expired").await;
    let now = unix_now();
    deployment.reissue_device_certificate(now - 172_800, now - 3_600);
    let (relay, mut relay_log) = deployment.serve_logged("serve");
    let mut client = deployment.connect();
    let exit = client.wait_exit("expired certificate");
    let events: Vec<Value> = client
        .events()
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    let last = events.last().cloned().unwrap_or(Value::Null);
    assert_eq!(exit.code(), Some(3), "{events:?}");
    assert_eq!(last["error"]["code"], "CREDENTIAL_ERROR", "{events:?}");
    let message = last["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("this device's certificate expired at unix time"),
        "{events:?}"
    );
    assert!(client.states("backoff").is_empty(), "{events:?}");
    // M6-C52: the relay's side of the same refusal, at its default level.
    let refusal = wait_for_log_line(&mut relay_log, "TLS handshake refused");
    assert!(
        refusal.contains("\"refusal\":\"client_certificate_expired\""),
        "{refusal}"
    );
    drop(relay);
    println!(
        "m6c23-reconnect ok label=expired nonce={} exit=3 code=CREDENTIAL_ERROR backoffs=0 \
         relay_tls_refusal_logged=true",
        deployment.nonce
    );
}

/// The integration with M6-C32: the relay closes a `device_id` mismatch with
/// `1008 DEVICE_IDENTITY_REJECTED`, the client reports `CREDENTIAL_ERROR`,
/// and the reconnect loop -- on, with its default policy apart from short
/// delays -- exits `3` after that one attempt instead of backing off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c23_an_identity_mismatch_exits_three_without_retrying() {
    let deployment = Deployment::provision("identity").await;
    let mismatched = deployment
        .client_config
        .with_file_name("mismatched-device-id.toml");
    fs::write(
        &mismatched,
        set_key(
            &fs::read_to_string(&deployment.client_config).expect("read profile"),
            "device_id",
            &format!("\"{}\"", Uuid::new_v4()),
        ),
    )
    .expect("mismatched profile");
    let (relay, mut relay_log) = deployment.serve_logged("serve");
    let mut client = deployment.connect_with(&mismatched);
    let exit = client.wait_exit("identity mismatch");
    let events: Vec<Value> = client
        .events()
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    let last = events.last().cloned().unwrap_or(Value::Null);
    assert_eq!(exit.code(), Some(3), "{events:?}");
    assert_eq!(last["error"]["code"], "CREDENTIAL_ERROR", "{events:?}");
    assert_eq!(last["error"]["retryable"], false, "{events:?}");
    assert!(
        last["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("refused this device's identity"),
        "the message only the 1008 DEVICE_IDENTITY_REJECTED close produces: {events:?}"
    );
    assert!(client.states("backoff").is_empty(), "{events:?}");
    assert!(client.states("disconnected").is_empty(), "{events:?}");
    // M6-C52: the relay says why, in one bounded line naming the stage and
    // the certificate's device, and nothing the device sent.
    let refusal = wait_for_log_line(&mut relay_log, "device session refused");
    assert!(refusal.contains("\"stage\":\"control_hello\""), "{refusal}");
    assert!(refusal.contains("identity_rejected"), "{refusal}");
    let mismatched_id = fs::read_to_string(&mismatched)
        .expect("read mismatched profile")
        .lines()
        .find_map(|line| line.strip_prefix("device_id = "))
        .map(|value| value.trim_matches('"').to_owned())
        .expect("mismatched device_id");
    assert!(
        !refusal.contains(&mismatched_id),
        "the HELLO's connector_id is not logged: {refusal}"
    );
    drop(relay);
    println!(
        "m6c23-reconnect ok label=identity nonce={} exit=3 code=CREDENTIAL_ERROR backoffs=0 \
         relay_refusal_logged=true",
        deployment.nonce
    );
}

/// Wait up to the step deadline for a relay log line containing `needle`.
fn wait_for_log_line(lines: &mut Collected<String>, needle: &str) -> String {
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        if let Some(line) = lines.all().iter().find(|line| line.contains(needle)) {
            return line.clone();
        }
        assert!(
            Instant::now() < deadline,
            "no relay log line containing {needle:?} within {STEP_DEADLINE:?}: {:?}",
            lines.all()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// M6-C38, the relay half, against the real `serve`: a HELLO naming another
/// protocol major is closed with the typed `1002 PROTOCOL_UNSUPPORTED`, not
/// dropped.  The device is a raw WebSocket holding the provisioned device
/// certificate and key, because the shipped client cannot be made to send
/// another major; the client half of the row is proved with the real client
/// binary against a stand-in relay (`reconnect_cli.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c38_a_hello_on_another_protocol_major_is_closed_typed() {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::{
        Connector, connect_async_tls_with_config,
        tungstenite::{Message as WsMessage, client::IntoClientRequest, http::HeaderValue},
    };

    let deployment = Deployment::provision("protocol-major").await;
    let (relay, mut relay_log) = deployment.serve_logged("serve");
    let credentials = deployment
        .client_config
        .parent()
        .expect("profile directory")
        .join("credentials");
    let tls = tunnel_transport::load_client_config_from_pem_with_alpn(
        &fs::read(credentials.join("device-cert-chain.pem")).expect("device certificate"),
        &fs::read(credentials.join("device-key.pem")).expect("device key"),
        &fs::read(credentials.join("relay-ca.pem")).expect("relay CA"),
        &[b"http/1.1"],
    )
    .expect("device TLS configuration");
    let mut request = format!(
        "wss://127.0.0.1:{}/v1/tunnel/control",
        deployment.device_listener.port()
    )
    .into_client_request()
    .expect("control request");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("agent-tunnel.control.v1"),
    );
    let (mut socket, _) = tokio::time::timeout(
        STEP_DEADLINE,
        connect_async_tls_with_config(request, None, false, Some(Connector::Rustls(tls))),
    )
    .await
    .expect("control upgrade in time")
    .expect("control upgrade");
    let device = fs::read_to_string(&deployment.client_config)
        .expect("profile")
        .lines()
        .find_map(|line| line.strip_prefix("device_id = "))
        .map(|value| value.trim_matches('"').to_owned())
        .expect("device_id");
    let mut hello = tunnel_protocol::Hello::new(Uuid::new_v4().to_string(), device, 2, 0);
    hello.features.push("echo".to_owned());
    let text = tunnel_protocol::encode_control(&tunnel_protocol::ControlMessage::Hello(hello))
        .expect("encode HELLO");
    socket
        .send(WsMessage::Text(
            String::from_utf8(text).expect("UTF-8 HELLO").into(),
        ))
        .await
        .expect("send HELLO");
    let close = loop {
        match tokio::time::timeout(STEP_DEADLINE, socket.next())
            .await
            .expect("the relay answers the HELLO in time")
        {
            Some(Ok(WsMessage::Close(frame))) => break frame,
            Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => {}
            other => panic!("expected a close frame, got {other:?}"),
        }
    };
    let frame = close.expect("a close frame with a code and a reason");
    assert_eq!(
        u16::from(frame.code),
        tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE
    );
    assert_eq!(
        frame.reason.as_str(),
        tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON
    );
    let refusal = wait_for_log_line(&mut relay_log, "device session refused");
    assert!(refusal.contains("protocol_major_unsupported"), "{refusal}");
    assert!(refusal.contains("\"stage\":\"control_hello\""), "{refusal}");
    drop(relay);
    println!(
        "m6c38-protocol ok nonce={} close_code={} close_reason={} relay_refusal_logged=true",
        deployment.nonce,
        u16::from(frame.code),
        frame.reason
    );
}

/// Wait for a terminal exit `3` `CREDENTIAL_ERROR` whose message contains
/// `reason`, after one attempt and no backoff.
fn expect_terminal_credential(client: &mut Client, step_name: &str, reason: &str) {
    let exit = client.wait_exit(step_name);
    let events: Vec<Value> = client
        .events()
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    let last = events.last().cloned().unwrap_or(Value::Null);
    assert_eq!(exit.code(), Some(3), "step {step_name}: {events:?}");
    assert_eq!(
        last["error"]["code"], "CREDENTIAL_ERROR",
        "step {step_name}: {events:?}"
    );
    assert_eq!(
        last["error"]["retryable"], false,
        "step {step_name}: {events:?}"
    );
    assert!(
        last["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains(reason),
        "step {step_name}: expected {reason:?}: {events:?}"
    );
    assert!(
        client.states("backoff").is_empty(),
        "step {step_name}: {events:?}"
    );
    println!("m6c23-issuer {step_name} exit=3 code=CREDENTIAL_ERROR backoffs=0");
}

/// M6-C54's two issuer cases, re-measured against a real `serve` with
/// reconnect on: a device certificate from a rogue CA (the relay's TLS
/// verifier refuses it with an `unknown_ca` alert) and a profile whose
/// `server_ca` did not sign the relay's certificate (this client refuses
/// the relay: unknown issuer). Both are terminal: exit `3`, no backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c23_a_rogue_device_ca_and_a_wrong_server_ca_exit_three_without_retrying() {
    let deployment = Deployment::provision("issuer").await;
    let credentials = deployment
        .reissue
        .installed
        .parent()
        .expect("credentials dir")
        .to_path_buf();
    let profile_text = fs::read_to_string(&deployment.client_config).expect("read profile");

    // Wrong server CA: trust the device CA, which did not sign the relay.
    let wrong_ca = credentials.join("wrong-server-ca.pem");
    fs::copy(&deployment.reissue.ca, &wrong_ca).expect("wrong server CA");
    let wrong_ca_profile = deployment
        .client_config
        .with_file_name("wrong-server-ca.toml");
    fs::write(
        &wrong_ca_profile,
        set_key(
            &profile_text,
            "server_ca",
            "\"credentials/wrong-server-ca.pem\"",
        ),
    )
    .expect("wrong server CA profile");

    // Rogue device CA: the same CSR signed by a CA the relay does not trust.
    let rogue_key = credentials.join("rogue-ca-key.pem");
    let rogue_ca = credentials.join("rogue-ca.pem");
    write_mldsa_device_ca(&rogue_ca, &rogue_key, "M6-C23 synthetic rogue CA");
    let rogue_cert = credentials.join("rogue-device-cert.pem");
    issue_mldsa_device_certificate(
        &deployment.reissue.csr,
        &rogue_ca,
        &rogue_key,
        &rogue_cert,
        deployment.reissue.device,
        None,
        None,
    );
    let rogue_profile = deployment.client_config.with_file_name("rogue-ca.toml");
    fs::write(
        &rogue_profile,
        set_key(
            &profile_text,
            "client_certificate",
            "\"credentials/rogue-device-cert.pem\"",
        ),
    )
    .expect("rogue CA profile");

    let relay = deployment.serve("serve");
    let mut client = deployment.connect_with(&wrong_ca_profile);
    expect_terminal_credential(
        &mut client,
        "wrong server CA",
        "the relay's certificate was refused: unknown issuer",
    );
    let mut client = deployment.connect_with(&rogue_profile);
    expect_terminal_credential(
        &mut client,
        "rogue device CA",
        "the relay refused this device's certificate",
    );
    drop(relay);
    println!(
        "m6c23-reconnect ok label=issuer nonce={} wrong_server_ca=exit3 rogue_device_ca=exit3",
        deployment.nonce
    );
}

/// A TCP proxy in front of the relay's device listener that can cut the
/// device's side of every connection it carries while holding the relay's
/// side open and silent -- what the relay sees when a device's network path
/// vanishes without a FIN or RST reaching it.  Connections accepted after a
/// cut are forwarded normally.
struct CutPathProxy {
    /// New connections are dropped as well.
    shut: Arc<std::sync::atomic::AtomicBool>,
    address: SocketAddr,
    generation: tokio::sync::watch::Sender<u64>,
    /// The relay-side halves of cut connections, never read or written again
    /// until the test ends: the cut connections park them here, and nothing
    /// takes them out, so they stay open for as long as the proxy does.
    _held: tokio::sync::mpsc::UnboundedReceiver<TcpStream>,
    held_count: Arc<AtomicUsize>,
}

impl CutPathProxy {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TokioTcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind cut-path proxy");
        let address = listener.local_addr().expect("proxy address");
        let (generation, _) = tokio::sync::watch::channel(0_u64);
        let (hold, held) = tokio::sync::mpsc::unbounded_channel();
        let held_count = Arc::new(AtomicUsize::new(0));
        let accept_generation = generation.clone();
        let shut = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accept_shut = Arc::clone(&shut);
        let accept_held = (hold, Arc::clone(&held_count));
        tokio::spawn(async move {
            loop {
                let Ok((mut device, _)) = listener.accept().await else {
                    return;
                };
                if accept_shut.load(Ordering::SeqCst) {
                    continue;
                }
                let mut cut = accept_generation.subscribe();
                let born = *cut.borrow_and_update();
                let (hold, held_count) = accept_held.clone();
                tokio::spawn(async move {
                    let Ok(mut relay) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let was_cut = tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut device, &mut relay) => false,
                        _ = cut.wait_for(|now| *now > born) => true,
                    };
                    if was_cut {
                        drop(device);
                        if hold.send(relay).is_ok() {
                            held_count.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        Self {
            shut,
            address,
            generation,
            _held: held,
            held_count,
        }
    }

    /// Cut every connection open now; returns how many relay-side halves are
    /// held after the cut settles.
    async fn cut(&self) -> usize {
        self.generation.send_modify(|now| *now += 1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        self.held_count.load(Ordering::SeqCst)
    }
}

impl Deployment {
    /// Point the device profile at `address` instead of the relay itself.
    fn route_client_through(&self, address: SocketAddr) {
        let profile = fs::read_to_string(&self.client_config).expect("read profile");
        fs::write(
            &self.client_config,
            set_key(
                &profile,
                "relay_url",
                &format!("\"wss://127.0.0.1:{}/v1/tunnel/control\"", address.port()),
            ),
        )
        .expect("rewrite profile");
    }
}

/// The bound, stated in docs/operator.md, within which a relay ends the
/// session of a device whose path vanished: its idle timeout, plus the
/// bounded (5 s) disconnect hand-off to the actor, plus the client's largest
/// backoff step in this run (1 s) and scheduling slack.  It must stay inside
/// the client's 60 s `OWNER_BUSY` window, or the test would only measure the
/// client giving up.
const CUT_PATH_RECONNECT_BOUND: Duration =
    Duration::from_secs(DEVICE_CONTROL_IDLE_TIMEOUT.as_secs() + 5 + 1 + 4);
const _: () = assert!(CUT_PATH_RECONNECT_BOUND.as_secs() < 60);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c68_a_relay_evicts_a_device_whose_path_vanished_and_admits_its_reconnect() {
    let deployment = Deployment::provision("cut-path").await;
    let proxy = CutPathProxy::start(deployment.device_listener).await;
    deployment.route_client_through(proxy.address);
    let relay = deployment.serve("serve");
    let mut client = deployment.connect();
    let first = session_id(&client.wait_for("session 1", "ready", 1)[0].1);
    deployment.echo("echo 1", &mut client).await;

    // 1. A healthy device that sends nothing for longer than the idle
    //    timeout is not evicted: the relay's Pings draw Pongs, and a Pong is
    //    an inbound frame.  Without the Pong arm the relay would drop the
    //    session at its first Pong; without the deadline reset, at the idle
    //    timeout.
    let quiet = DEVICE_CONTROL_IDLE_TIMEOUT + DEVICE_CONTROL_PING_INTERVAL;
    tokio::time::sleep(quiet).await;
    assert!(
        client.states("disconnected").is_empty() && client.states("backoff").is_empty(),
        "a healthy idle session must survive {quiet:?}: {}",
        client.context()
    );
    deployment.echo("echo after idle", &mut client).await;

    // 2. The device's path vanishes; the relay's half stays open and silent.
    let held = proxy.cut().await;
    let cut = Instant::now();
    assert!(held >= 2, "control and data relay halves held, got {held}");
    let lost = client.wait_for("disconnect after the cut", "lost", 1);
    assert_eq!(lost[0].1["result"]["session_id"], first.as_str());
    let reconnected = client.wait_for_within(
        "reconnect after the cut",
        "reconnected",
        1,
        CUT_PATH_RECONNECT_BOUND,
    );
    let readies = client.wait_for("session 2", "ready", 2);
    let second = session_id(&readies[1].1);
    assert_ne!(second, first, "a new session, not the old one");
    assert_eq!(session_id(&reconnected[0].1), second);
    let reconnect_after_cut = reconnected[0].0.duration_since(cut);
    let owner_busy = client
        .states("backoff")
        .iter()
        .filter(|(_, event)| event["result"]["code"] == "OWNER_BUSY")
        .count();
    // The test reproduces the defect rather than passing around it: the
    // relay really did hold the dead session for a while, and refused the
    // device while it did.
    assert!(
        owner_busy >= 1,
        "the relay must have refused OWNER_BUSY while it still held the dead session: {}",
        client.context()
    );
    deployment.echo("echo after reconnect", &mut client).await;
    client.stop();
    drop(relay);
    println!(
        "m6c68-liveness ok label=cut-path nonce={} idle_survived_ms={} held_relay_halves={held} \
         owner_busy_refusals={owner_busy} reconnect_after_cut_ms={} bound_ms={}",
        deployment.nonce,
        quiet.as_millis(),
        reconnect_after_cut.as_millis(),
        CUT_PATH_RECONNECT_BOUND.as_millis()
    );
}

/// Wait until the relay refused this client `count` times because the device
/// was connected already.
async fn wait_for_refusals(client: &mut Client, count: usize) {
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        let refusals = client.states("backoff").into_iter();
        let busy = refusals.filter(|(_, event)| event["result"]["code"] == "OWNER_BUSY");
        if busy.count() >= count {
            return;
        }
        assert!(Instant::now() < deadline, "{}", client.context());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Task row LOSS-02: with `device_follow_network`, a refused connection makes
/// the relay ask the session it already has.  Two processes hold one
/// credential here, the only way to have two connections at once.  A session
/// that answers keeps its place however often it is asked, one whose path has
/// gone gives it up long before the idle timeout, and the two never take
/// turns: once the second has the place, the first cannot take it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn loss02_a_device_that_answers_keeps_its_place_and_a_lost_one_gives_it_up() {
    let deployment = Deployment::provision("follow").await;
    let relay_toml = fs::read_to_string(&deployment.relay_config).expect("read relay config");
    fs::write(
        &deployment.relay_config,
        format!("device_follow_network = true\n{relay_toml}"),
    )
    .expect("relay follows");
    // The second process reaches the relay directly, the first through the
    // proxy that is cut below.
    let device_dir = deployment.client_config.parent().expect("device directory");
    let second_dir = device_dir.with_file_name("device-second");
    copy_tree(device_dir, &second_dir);
    let second_profile = second_dir.join(deployment.client_config.file_name().expect("name"));
    let proxy = CutPathProxy::start(deployment.device_listener).await;
    deployment.route_client_through(proxy.address);
    let _relay = deployment.serve("serve");
    let mut first = deployment.connect();
    first.wait_for("session of the first", "ready", 1);

    // Beside a live session the second is refused each time, for longer than
    // that session has to answer.
    let mut second = deployment.connect_with(&second_profile);
    wait_for_refusals(&mut second, 4).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(second.states("ready").is_empty(), "{}", second.context());
    assert!(first.states("lost").is_empty(), "{}", first.context());
    deployment.echo("echo beside the second", &mut first).await;

    // The first sees the cut at once, and must not be back before the second.
    proxy.shut.store(true, Ordering::SeqCst);
    let held = proxy.cut().await;
    let cut = Instant::now();
    assert!(held >= 2, "control and data relay halves held, got {held}");
    let ready = second.wait_for("the second takes the place", "ready", 1);
    proxy.shut.store(false, Ordering::SeqCst);
    let taken_after = ready[0].0.duration_since(cut);
    assert!(
        taken_after < DEVICE_CONTROL_IDLE_TIMEOUT / 2,
        "{taken_after:?}"
    );

    // The first comes back and is refused, and each refusal asks the second.
    first.wait_for("the first notices", "lost", 1);
    wait_for_refusals(&mut first, 4).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(first.states("ready").len(), 1, "{}", first.context());
    assert!(second.states("lost").is_empty(), "{}", second.context());
    deployment
        .echo("echo through the second", &mut second)
        .await;
    println!(
        "loss02-follow ok nonce={} taken_after_ms={}",
        deployment.nonce,
        taken_after.as_millis()
    );
}

/// Task row LOSS-05: a device that loses its path as soon as it has connected
/// notices, as one that loses it later does.  The cut comes before the relay's
/// first Ping, which used to start the device's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn loss05_a_path_lost_soon_after_connecting_is_noticed() {
    let deployment = Deployment::provision("early-cut").await;
    let proxy = CutPathProxy::start(deployment.device_listener).await;
    deployment.route_client_through(proxy.address);
    let _relay = deployment.serve("serve");
    let mut client = deployment.connect();
    client.wait_for("session 1", "ready", 1);
    proxy.cut().await;
    let cut = Instant::now();
    // Two and a half keepalive intervals of silence, and scheduling slack.
    let bound = DEVICE_CONTROL_PING_INTERVAL * 5 / 2 + Duration::from_secs(5);
    let lost = client.wait_for_within("the cut is noticed", "lost", 1, bound);
    let noticed_after = lost[0].0.duration_since(cut);
    client.wait_for_within("session 2", "ready", 2, CUT_PATH_RECONNECT_BOUND);
    println!(
        "loss05-early-cut ok nonce={} noticed_after_ms={}",
        deployment.nonce,
        noticed_after.as_millis()
    );
}

/// Task row M6-C105: a TCP proxy that can **hold** the relay-to-device
/// direction of the data socket while everything else keeps flowing -- the
/// deterministic form of what a stalled or lossy device produced live
/// (SIGSTOP for 40 s with an echo in flight): the owner's `STREAM_FORGET`
/// arrives on the control socket, the owner's final data-channel ACK does
/// not, and the connector's bounded proof window runs out.
///
/// Connections are numbered in accept order; a session opens its control
/// socket first and its data socket second, so connection `1` is the first
/// session's data socket. Once `arm` is called, the first bytes the device
/// sends on that socket -- its answer to the relay's DATA and FIN, which
/// were forwarded -- latch the hold **before** they are forwarded, so the
/// relay's ACK for them, and everything after it, is read and never
/// delivered. Every other connection, and every connection of a later
/// session, is forwarded normally.
struct HeldAckProxy {
    address: SocketAddr,
    armed: Arc<std::sync::atomic::AtomicBool>,
    holding: Arc<std::sync::atomic::AtomicBool>,
    held_bytes: Arc<std::sync::atomic::AtomicUsize>,
}

impl HeldAckProxy {
    const DATA_CONNECTION: usize = 1;

    async fn start(upstream: SocketAddr) -> Self {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TokioTcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind held-ACK proxy");
        let address = listener.local_addr().expect("proxy address");
        let armed = Arc::new(AtomicBool::new(false));
        let holding = Arc::new(AtomicBool::new(false));
        let held_bytes = Arc::new(AtomicUsize::new(0));
        let (accept_armed, accept_holding, accept_held) = (
            Arc::clone(&armed),
            Arc::clone(&holding),
            Arc::clone(&held_bytes),
        );
        tokio::spawn(async move {
            let mut index = 0_usize;
            loop {
                let Ok((device, _)) = listener.accept().await else {
                    return;
                };
                let gated = index == Self::DATA_CONNECTION;
                index += 1;
                let (armed, holding, held) = (
                    Arc::clone(&accept_armed),
                    Arc::clone(&accept_holding),
                    Arc::clone(&accept_held),
                );
                tokio::spawn(async move {
                    let Ok(relay) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let (mut device_read, mut device_write) = device.into_split();
                    let (mut relay_read, mut relay_write) = relay.into_split();
                    let upstream_holding = Arc::clone(&holding);
                    let to_relay = async move {
                        let mut buffer = vec![0_u8; 16 * 1024];
                        while let Ok(read) = device_read.read(&mut buffer).await {
                            if read == 0 {
                                break;
                            }
                            if gated && armed.load(Ordering::SeqCst) {
                                upstream_holding.store(true, Ordering::SeqCst);
                            }
                            if relay_write.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                        let _ = relay_write.shutdown().await;
                    };
                    let to_device = async move {
                        let mut buffer = vec![0_u8; 16 * 1024];
                        while let Ok(read) = relay_read.read(&mut buffer).await {
                            if read == 0 {
                                break;
                            }
                            if gated && holding.load(Ordering::SeqCst) {
                                held.fetch_add(read, Ordering::SeqCst);
                                continue;
                            }
                            if device_write.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                        let _ = device_write.shutdown().await;
                    };
                    tokio::join!(to_relay, to_device);
                });
            }
        });
        Self {
            address,
            armed,
            holding,
            held_bytes,
        }
    }

    fn arm(&self) {
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn holding(&self) -> bool {
        self.holding.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn held_bytes(&self) -> usize {
        self.held_bytes.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// How long after the hold the client must have given up the session: the
/// connector's 5 s `STREAM_FORGET` revalidation window, its 100 ms deadline
/// poll, and slack. Well inside the relay's 30 s idle eviction, so the relay
/// cannot be what ends the session.
const HELD_ACK_LOSS_BOUND: Duration = Duration::from_secs(15);
const _: () = assert!(HELD_ACK_LOSS_BOUND.as_secs() < DEVICE_CONTROL_IDLE_TIMEOUT.as_secs());

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-reconnect-verify.sh"]
async fn m6c105_a_forget_proof_starved_of_its_ack_reconnects_instead_of_exiting() {
    let deployment = Deployment::provision("held-ack").await;
    let proxy = HeldAckProxy::start(deployment.device_listener).await;
    deployment.route_client_through(proxy.address);
    let relay = deployment.serve("serve");
    let mut client = deployment.connect();
    let first = session_id(&client.wait_for("session 1", "ready", 1)[0].1);
    assert!(
        !proxy.holding(),
        "nothing may be held before the proxy is armed"
    );

    // 1. One echo whose FORGET arrives while the owner's final ACK is held.
    //    The relay answers the consumer on the connector's FIN, which was
    //    forwarded, so this echo really completed and its 200 is the truth.
    proxy.arm();
    let token = access_token(&deployment.issuer_key, &deployment.subject);
    let payload = format!("m6c105-held-{}", deployment.nonce);
    let completed = consumer_post(
        deployment.consumer,
        &deployment.server_ca_pem,
        &deployment.echo_path,
        &token,
        payload.as_bytes(),
    )
    .await;
    let held_at = Instant::now();
    assert_eq!(
        completed
            .as_ref()
            .map(|(status, body)| (*status, String::from_utf8_lossy(body).into_owned())),
        Ok((200, format!("{CANARY}{payload}"))),
        "the echo whose ACK is held completed: {}",
        client.context()
    );
    assert!(
        proxy.holding(),
        "the device's answer latched the hold on the data socket"
    );

    // 2. A second echo while the hold lasts: its OPEN crosses the control
    //    socket but its DATA and FIN are held, so it is in flight when the
    //    session ends. It must end in the relay's explicit unknown outcome --
    //    not a 200, and not a replay on the next session.
    let in_flight = {
        let (consumer, ca, path, token) = (
            deployment.consumer,
            deployment.server_ca_pem.clone(),
            deployment.echo_path.clone(),
            token.clone(),
        );
        let payload = format!("m6c105-in-flight-{}", deployment.nonce);
        tokio::spawn(async move {
            consumer_post(consumer, &ca, &path, &token, payload.as_bytes()).await
        })
    };

    // 3. The proof window runs out. Before M6-C105 this exited 1 with a
    //    non-retryable PROTOCOL_ERROR; it must be a retryable end of session
    //    followed by a fresh one.
    let lost = client.wait_for_within(
        "session lost to the held ACK",
        "lost",
        1,
        HELD_ACK_LOSS_BOUND,
    );
    let lost_at = lost[0].0;
    let lost = &lost[0].1["result"];
    assert_eq!(lost["session_id"], first.as_str(), "{lost}");
    assert_eq!(lost["code"], "TRANSPORT_ERROR", "{lost}");
    assert_eq!(
        lost["message"], "STREAM_FORGET terminal proof did not converge before its deadline",
        "{lost}"
    );
    let reconnected = client.wait_for("reconnect after the held ACK", "reconnected", 1);
    let readies = client.wait_for("session 2", "ready", 2);
    let second = session_id(&readies[1].1);
    assert_ne!(second, first, "a new session, not the old one");
    assert_eq!(session_id(&reconnected[0].1), second);

    let (status, body) = tokio::time::timeout(STEP_DEADLINE, in_flight)
        .await
        .expect("the in-flight echo is answered")
        .expect("in-flight task")
        .expect("in-flight echo reached the relay");
    let body: Value = serde_json::from_slice(&body).expect("typed failure body");
    // Which code names the interruption depends on which side the relay
    // hears from first (`DEVICE_RESET` when the connector's shutdown resets
    // the stream, `REVERSE_CHANNEL_INTERRUPTED` when the session is torn
    // down under it); the contract is the explicit unknown execution.
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["execution"], "unknown", "{body}");
    let in_flight_code = body["code"].as_str().unwrap_or("?").to_owned();
    assert!(
        matches!(
            in_flight_code.as_str(),
            "DEVICE_RESET" | "REVERSE_CHANNEL_INTERRUPTED"
        ),
        "{body}"
    );

    deployment.echo("echo after reconnect", &mut client).await;
    let held_bytes = proxy.held_bytes();
    assert!(
        held_bytes > 0,
        "the relay's data after the hold was withheld"
    );
    client.stop();
    drop(relay);
    println!(
        "m6c105-held-ack ok label=held-ack nonce={} lost_after_hold_ms={} held_relay_bytes={held_bytes} \
         in_flight_status={status} in_flight_code={in_flight_code} in_flight_execution=unknown",
        deployment.nonce,
        lost_at.duration_since(held_at).as_millis(),
    );
}
