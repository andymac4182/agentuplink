//! Redis restarts, and with it or after it the relay: the shipped program
//! against a Redis process of its own.  What is proven to have kept its data
//! is served again with nobody's help, and nothing else is.

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use crate::support::free_port;

const DOMAIN: &str = "restart.test";
const DURABLE: &str = "always";
/// How long the relay may take to notice, with a token each second.
const SOON: Duration = Duration::from_secs(25);

struct Machine {
    directory: PathBuf,
    redis_port: u16,
    relay_port: u16,
    redis: Option<Child>,
    relay: Option<Child>,
    tls: Arc<rustls::ClientConfig>,
}

impl Machine {
    async fn new() -> Self {
        let _ = tunnel_identity::install_process_crypto_provider();
        let temporary = fs::canonicalize(std::env::temp_dir()).expect("a directory");
        let directory = temporary.join(format!("restart-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(directory.join("redis")).expect("directory");
        let ca_key = rcgen::KeyPair::generate().expect("CA key");
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&ca_key).expect("CA");
        let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).expect("issuer");
        let key = rcgen::KeyPair::generate().expect("key");
        let names = vec!["localhost".to_owned(), format!("*.{DOMAIN}")];
        let certificate = rcgen::CertificateParams::new(names)
            .expect("names")
            .signed_by(&key, &issuer)
            .expect("certificate");
        let (chain, key) = (certificate.pem(), key.serialize_pem());
        for (name, content) in [
            ("ca.pem", &ca.pem()),
            ("chain.pem", &chain),
            ("key.pem", &key),
        ] {
            fs::write(directory.join(name), content).expect("write");
        }
        private(&directory.join("key.pem"));
        let (redis_port, relay_port) = (free_port(), free_port());
        let front = redis_over_tls(redis_port, &chain, &key).await;
        let at = directory.display();
        let config = format!(
            r#"redis_url = "rediss://localhost:{}/0"
redis_tls_root_ca_path = "{at}/ca.pem"
redis_namespace = "restart"
deployment_incarnation = "one"
redis_restart_continuity_seconds = 1
[public]
domain = "{DOMAIN}"
bind = "127.0.0.1:{relay_port}"
public_port = {relay_port}
tls_cert_chain = "{at}/chain.pem"
tls_private_key = "{at}/key.pem"
state_dir = "{at}/state"
"#,
            front.port()
        );
        fs::write(directory.join("relay.toml"), config).expect("write");
        let tenant = "label = \"home\"\nname = \"Home\"\n[passkeys]\n";
        fs::write(directory.join("home.toml"), tenant).expect("write");
        let tls = tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(
            ca.pem().as_bytes(),
            &[b"http/1.1"],
        )
        .expect("client TLS");
        Self {
            directory,
            redis_port,
            relay_port,
            redis: None,
            relay: None,
            tls,
        }
    }

    fn data(&self) -> PathBuf {
        self.directory.join("redis")
    }

    fn witness(&self) -> PathBuf {
        self.directory.join("state/redis-restart-witness")
    }

    fn tokens(&self) -> Vec<String> {
        let proof = fs::read_to_string(self.witness()).expect("a proof");
        let lines: Vec<_> = proof.lines().map(str::to_owned).collect();
        lines[1..lines.len() - 1].to_vec()
    }

    async fn start_redis(&mut self, fsync: &str) {
        let port = self.redis_port.to_string();
        let mut command = Command::new("redis-server");
        command
            .args(["--bind", "127.0.0.1", "--save", "", "--appendonly", "yes"])
            .args(["--appendfsync", fsync, "--port", &port, "--dir"])
            .arg(self.data());
        self.redis = Some(quiet(&mut command, &self.directory.join("redis.log")));
        let started = Instant::now();
        while TcpStream::connect(("127.0.0.1", self.redis_port))
            .await
            .is_err()
        {
            assert!(started.elapsed() < SOON, "Redis did not start");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn command(&self, parts: &[&str]) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.redis_port))
            .await
            .expect("Redis");
        let command = format!("{}\r\n", parts.join(" "));
        stream.write_all(command.as_bytes()).await.expect("write");
        let mut reply = [0; 5];
        stream.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"+OK\r\n");
    }

    fn stop_redis(&mut self) {
        stop(self.redis.take(), "TERM");
    }

    async fn restart_redis(&mut self) {
        self.stop_redis();
        self.start_redis(DURABLE).await;
    }

    fn start_relay(&mut self) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tunnel-relay"));
        command
            .args(["serve", "--config"])
            .arg(self.directory.join("relay.toml"));
        self.relay = Some(quiet(&mut command, &self.directory.join("relay.log")));
    }

    fn stop_relay(&mut self) {
        stop(self.relay.take(), "TERM");
    }

    /// A command an operator gives, and whether it succeeded.
    fn operate(&self, command: &[&str], more: &[&str]) -> bool {
        let output = Command::new(env!("CARGO_BIN_EXE_tunnel-relay"))
            .args(command)
            .arg("--config")
            .arg(self.directory.join("relay.toml"))
            .args(more)
            .output()
            .expect("tunnel-relay");
        if !output.status.success() {
            println!("{command:?}: {}", String::from_utf8_lossy(&output.stderr));
        }
        output.status.success()
    }

    fn add_tenant(&self) -> bool {
        let file = self.directory.join("home.toml");
        self.operate(
            &["public", "add"],
            &["--tenant", file.to_str().expect("a path")],
        )
    }

    fn copy_data(&self, name: &str) {
        copy(&self.data(), &self.directory.join(name));
    }

    fn use_copy(&self, name: &str) {
        fs::remove_dir_all(self.data()).expect("remove");
        copy(&self.directory.join(name), &self.data());
    }

    /// What a check from outside sees: `ok`, a reason, or nothing at all.
    async fn health(&self) -> Option<String> {
        let ask = async {
            let socket = TcpStream::connect(("127.0.0.1", self.relay_port))
                .await
                .ok()?;
            let host = format!("relay.{DOMAIN}");
            let name = rustls::pki_types::ServerName::try_from(host.clone()).ok()?;
            let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
            let mut stream = connector.connect(name, socket).await.ok()?;
            let request =
                format!("GET /health HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.ok()?;
            let mut answer = Vec::new();
            let _ = stream.read_to_end(&mut answer).await;
            let answer = String::from_utf8(answer).ok()?;
            let (head, body) = answer.split_once("\r\n\r\n")?;
            let body: serde_json::Value = serde_json::from_str(body).ok()?;
            if head.starts_with("HTTP/1.1 200 ") {
                assert_eq!(body["ok"], true);
                return Some("ok".to_owned());
            }
            assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
            Some(body["reason"].as_str()?.to_owned())
        };
        tokio::time::timeout(Duration::from_secs(5), ask)
            .await
            .ok()?
    }

    /// Wait until the same relay process says so, and for a refusal that it
    /// stays with it.
    async fn until(&mut self, expected: &str) {
        let started = Instant::now();
        while self.health().await.as_deref() != Some(expected) {
            let ended = self
                .relay
                .as_mut()
                .expect("a relay")
                .try_wait()
                .expect("wait");
            assert!(
                started.elapsed() < SOON && ended.is_none(),
                "not {expected} but {:?} ({ended:?}): {}",
                self.health().await,
                fs::read_to_string(self.directory.join("relay.log")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if expected != "ok" {
            // It may be out of reach for a moment while it tries to start.
            let mut answers = Vec::new();
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                answers.extend(self.health().await);
            }
            assert!(answers.len() >= 10, "{answers:?}");
            assert!(
                answers.iter().all(|answer| answer == expected),
                "{answers:?}"
            );
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        stop(self.relay.take(), "KILL");
        stop(self.redis.take(), "KILL");
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("permissions");
}

fn quiet(command: &mut Command, log: &Path) -> Child {
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .expect("log");
    command
        .stdin(Stdio::null())
        .stdout(log.try_clone().expect("log"))
        .stderr(log)
        .spawn()
        .unwrap_or_else(|error| panic!("{:?}: {error}", command.get_program()))
}

fn stop(child: Option<Child>, signal: &str) {
    if let Some(mut child) = child {
        let id = child.id().to_string();
        let _ = Command::new("kill")
            .args([&format!("-{signal}"), &id])
            .status();
        let _ = child.wait();
    }
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("directory");
    for entry in fs::read_dir(from).expect("read") {
        let entry = entry.expect("entry");
        let to = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).expect("copy");
        }
    }
}

/// The relay takes a Redis with a private CA over TLS only.
async fn redis_over_tls(port: u16, chain: &str, key: &str) -> SocketAddr {
    let tls = tunnel_identity::load_server_config_from_pem_with_alpn(
        chain.as_bytes(),
        key.as_bytes(),
        None,
        &[],
    )
    .expect("TLS");
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut plain = TcpStream::connect(("127.0.0.1", port)).await?;
                let mut tls = acceptor.accept(socket).await?;
                tokio::io::copy_bidirectional(&mut tls, &mut plain).await
            });
        }
    });
    address
}

/// A machine whose relay has served, with one tenant.
async fn serving() -> Machine {
    let mut machine = Machine::new().await;
    machine.start_redis(DURABLE).await;
    assert!(machine.operate(&["public", "init"], &[]));
    machine.start_relay();
    machine.until("ok").await;
    assert!(machine.add_tenant());
    machine
}

/// Until the relay has written a token after everything before this.
async fn a_token_later() {
    tokio::time::sleep(Duration::from_millis(2500)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires redis-server"]
async fn a_redis_that_kept_its_data_needs_nobody() {
    let mut machine = serving().await;
    let served = machine.relay.as_ref().expect("a relay").id();

    // While the relay serves.
    machine.restart_redis().await;
    machine.until("ok").await;
    machine.stop_redis();
    machine.until("io").await;
    machine.start_redis(DURABLE).await;
    machine.until("ok").await;
    assert_eq!(machine.relay.as_ref().expect("a relay").id(), served);
    a_token_later().await;

    // Both, as when a machine updates itself.
    machine.stop_relay();
    machine.restart_redis().await;
    machine.start_relay();
    machine.until("ok").await;
    machine.stop_redis();
    machine.stop_relay();
    machine.start_redis(DURABLE).await;
    // Setting up what is set up already spoils nothing.
    assert!(!machine.operate(&["public", "init"], &[]));
    assert!(!machine.operate(&["activate-first-incarnation"], &[]));
    assert!(machine.witness().exists());
    machine.start_relay();
    machine.until("ok").await;

    // Both at once with no warning, again and again, at any moment between
    // two tokens and in either order.
    for (count, wait) in [0, 150, 400, 700, 950, 1000].into_iter().enumerate() {
        tokio::time::sleep(Duration::from_millis(wait)).await;
        if count % 2 == 0 {
            stop(machine.relay.take(), "KILL");
            stop(machine.redis.take(), "KILL");
        } else {
            stop(machine.redis.take(), "KILL");
            stop(machine.relay.take(), "KILL");
        }
        machine.start_redis(DURABLE).await;
        machine.start_relay();
        machine.until("ok").await;
    }

    // Redis goes away at any moment while the relay starts.
    for wait in [20, 60, 100, 150, 250, 400] {
        machine.stop_relay();
        machine.start_relay();
        tokio::time::sleep(Duration::from_millis(wait)).await;
        stop(machine.redis.take(), "KILL");
        // Longer than any part of the start tries for by itself.
        tokio::time::sleep(Duration::from_secs(4)).await;
        machine.start_redis(DURABLE).await;
        machine.until("ok").await;
    }

    // The relay first: it waits for Redis.
    machine.stop_relay();
    machine.stop_redis();
    machine.start_relay();
    machine.until("io").await;
    machine.start_redis(DURABLE).await;
    machine.until("ok").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires redis-server"]
async fn an_older_or_empty_redis_is_refused_when_the_relay_starts() {
    let mut machine = serving().await;
    a_token_later().await;
    machine.stop_redis();
    machine.copy_data("older");
    machine.start_redis(DURABLE).await;
    machine.until("ok").await;
    a_token_later().await;
    machine.stop_relay();
    machine.stop_redis();
    machine.copy_data("right");

    machine.use_copy("older");
    machine.start_redis(DURABLE).await;
    machine.start_relay();
    machine.until("continuity").await;

    // Under the relay that waits: empty, not durable, and the right one.
    machine.stop_redis();
    fs::remove_dir_all(machine.data()).expect("remove");
    fs::create_dir(machine.data()).expect("directory");
    machine.start_redis(DURABLE).await;
    machine.until("unbound").await;
    machine.stop_redis();
    machine.use_copy("right");
    machine.start_redis("everysec").await;
    machine.until("persistence").await;
    machine.restart_redis().await;
    machine.until("ok").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires redis-server"]
async fn without_proof_an_operator_decides_and_the_relay_goes_on() {
    let mut machine = serving().await;
    a_token_later().await;
    machine.stop_relay();
    assert!(machine.witness().exists());
    machine.stop_redis();
    machine.copy_data("before");
    machine.start_redis(DURABLE).await;
    assert!(machine.operate(&["rebind-redis-run"], &["--redis-restarted-in-place"]));
    assert!(machine.operate(&["public", "list"], &[]));
    assert!(machine.witness().exists(), "looking changes nothing");

    // Someone is shut out while no relay runs, and Redis is then restored
    // from before that.  Nothing in it says that it is older.
    assert!(machine.operate(&["public", "suspend"], &["--label", "home"]));
    assert!(!machine.witness().exists());
    machine.stop_redis();
    machine.copy_data("after");
    machine.use_copy("before");
    machine.start_redis(DURABLE).await;
    machine.start_relay();
    machine.until("run_changed").await;

    machine.stop_redis();
    machine.use_copy("after");
    machine.start_redis(DURABLE).await;
    machine.until("run_changed").await;
    assert!(machine.operate(&["rebind-redis-run"], &["--redis-restarted-in-place"]));
    machine.until("ok").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires redis-server"]
async fn proof_from_before_the_setting_was_off_counts_no_more() {
    let mut machine = serving().await;
    a_token_later().await;
    machine.stop_relay();
    let path = machine.directory.join("relay.toml");
    let with = fs::read_to_string(&path).expect("read");
    let without = with.replace("redis_restart_continuity_seconds = 1\n", "");
    let proof = fs::read(machine.witness()).expect("a proof");
    fs::write(&path, without).expect("write");
    machine.start_relay();
    machine.until("ok").await;
    assert!(!machine.witness().exists());
    machine.stop_relay();

    // Even if the file is brought back, Redis has no such token any more.
    fs::write(machine.witness(), proof).expect("write");
    fs::write(&path, with).expect("write");
    machine.restart_redis().await;
    machine.start_relay();
    machine.until("continuity").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires redis-server"]
async fn a_proof_that_cannot_be_renewed_goes_and_one_that_is_refused_stays() {
    let mut machine = serving().await;
    // Nothing can be written in its place: better none than an old one.
    let new = machine.directory.join("state/redis-restart-witness.new");
    fs::create_dir(&new).expect("directory");
    a_token_later().await;
    assert!(!machine.witness().exists());
    assert_eq!(machine.health().await.as_deref(), Some("ok"));
    fs::remove_dir(&new).expect("remove");
    a_token_later().await;
    assert!(machine.witness().exists());

    // Redis takes no writes: a relay that starts is refused again and again.
    machine.stop_relay();
    let tokens = machine.tokens();
    machine.command(&["CONFIG", "SET", "maxmemory", "1"]).await;
    machine.start_relay();
    machine.until("reply").await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    machine.stop_relay();
    // It may have been stopped with one more on its way.
    let kept = machine.tokens();
    assert!(kept.starts_with(&tokens), "{kept:?} {tokens:?}");
    assert!(kept.len() <= tokens.len() + 1, "{kept:?} {tokens:?}");
    machine.restart_redis().await;
    machine.start_relay();
    machine.until("ok").await;

    // Redis keeps the tenants from it, but not the catalog.
    machine.stop_relay();
    let catalog = "ACL SETUSER default resetkeys ~tunnel-catalog:*";
    machine.command(&[catalog]).await;
    machine.start_relay();
    machine.until("noperm").await;
    machine.command(&["ACL SETUSER default allkeys"]).await;
    machine.until("ok").await;

    // Not durable for a while: the proof goes, and comes back afterwards.
    machine
        .command(&["CONFIG", "SET", "appendfsync", "everysec"])
        .await;
    a_token_later().await;
    assert!(!machine.witness().exists());
    a_token_later().await;
    assert!(!machine.witness().exists());
    machine
        .command(&["CONFIG", "SET", "appendfsync", DURABLE])
        .await;
    a_token_later().await;
    assert!(machine.witness().exists());
}

/// A service manager often lets a relay write nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires redis-server"]
async fn a_relay_that_may_not_write_its_directory_serves_and_can_be_given_another() {
    use std::os::unix::fs::PermissionsExt;
    let mut machine = serving().await;
    a_token_later().await;
    machine.stop_relay();
    fs::remove_file(machine.witness()).expect("remove");
    let state = machine.directory.join("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).expect("permissions");
    machine.start_relay();
    machine.until("ok").await;
    a_token_later().await;
    assert!(!machine.witness().exists());
    // As a relay from before the file did.
    machine.stop_relay();
    machine.restart_redis().await;
    machine.start_relay();
    machine.until("run_changed").await;
    machine.stop_relay();
    assert!(machine.operate(&["rebind-redis-run"], &["--redis-restarted-in-place"]));

    let elsewhere = machine.directory.join("elsewhere");
    let path = machine.directory.join("relay.toml");
    let config = fs::read_to_string(&path).expect("read");
    let setting = format!(
        "redis_restart_witness_path = \"{}/proof\"\n",
        elsewhere.display()
    );
    fs::write(&path, setting + &config).expect("write");
    // Asked for by name, it has to work.
    machine.start_relay();
    let mut relay = machine.relay.take().expect("a relay");
    let ended = tokio::task::spawn_blocking(move || relay.wait()).await;
    assert!(!ended.expect("wait").expect("wait").success());
    fs::create_dir(&elsewhere).expect("directory");
    machine.start_relay();
    machine.until("ok").await;
    a_token_later().await;
    machine.stop_relay();
    machine.restart_redis().await;
    machine.start_relay();
    machine.until("ok").await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires redis-server"]
async fn redis_transport_switch_survives_restart_and_returns_to_default() {
    let mut machine = Machine::new().await;
    machine.start_redis(DURABLE).await;
    assert!(machine.operate(&["public", "init"], &[]));
    let path = machine.directory.join("relay.toml");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        format!("redis_transport = \"authorization\"\n{original}"),
    )
    .unwrap();
    machine.start_relay();
    machine.until("ok").await;
    let log = machine.directory.join("relay.log");
    assert!(
        fs::read_to_string(&log)
            .unwrap()
            .contains("tunnel-relay: Redis transport in use: authorization fallbacks=0\n")
    );
    assert!(machine.add_tenant());
    a_token_later().await;
    machine.restart_redis().await;
    machine.until("ok").await;

    // Removing the key on reload must restore the default on the same process.
    fs::write(&path, original).unwrap();
    let id = machine.relay.as_ref().unwrap().id();
    assert!(
        Command::new("kill")
            .args(["-HUP", &id.to_string()])
            .status()
            .unwrap()
            .success()
    );
    tokio::time::timeout(SOON, async {
        while !fs::read_to_string(&log)
            .unwrap()
            .contains("tunnel-relay: Redis transport in use: off fallbacks=0\n")
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("relay did not confirm return to redis-rs");
    machine.until("ok").await;
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn redis_transport_switch_reports_a_fallback_even_after_repair() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::{Barrier, mpsc};
    use tunnel_catalog::{Catalog, RedisCatalog, RedisTransport};
    use tunnel_relay::redis_transport::use_configured;

    let mut machine = Machine::new().await;
    let port = machine.redis_port;
    tokio::time::timeout(Duration::from_secs(10), async {
        machine.start_redis(DURABLE).await;
        // Each time the proxy is armed, spoil one reply from this primary.
        // No watcher subscribes until after the lane has fallen back.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}", listener.local_addr().unwrap());
        let spoil = Arc::new(AtomicBool::new(false));
        let arm = Arc::clone(&spoil);
        let (pause, mut next) = mpsc::channel::<Arc<Barrier>>(1);
        let proxy = tokio::spawn(async move {
            for _ in 0..2 * tunnel_catalog::LANE_CONNECTIONS {
                let (mut client, _) = listener.accept().await.unwrap();
                if let Ok(gate) = next.try_recv() {
                    gate.wait().await; // the new connection has arrived
                    gate.wait().await; // the existing lane has fallen back
                }
                let spoil = Arc::clone(&spoil);
                tokio::spawn(async move {
                    let mut redis = TcpStream::connect(("127.0.0.1", port)).await?;
                    let (mut requests, mut replies) = client.split();
                    let (mut from, mut to) = redis.split();
                    let forward = async {
                        let mut buf = [0; 4096];
                        while let n @ 1.. = from.read(&mut buf).await? {
                            if spoil.swap(false, Ordering::AcqRel) {
                                return replies.write_all(b"?unreadable\r\n").await;
                            }
                            replies.write_all(&buf[..n]).await?;
                        }
                        Ok(())
                    };
                    tokio::select! {
                        result = tokio::io::copy(&mut requests, &mut to) => result.map(drop),
                        result = forward => result,
                    }
                });
            }
        });
        let catalog = RedisCatalog::connect(&url, "fleet-check").await.unwrap();
        let mode = RedisTransport::Maintenance;
        let prefix = "tunnel-relay: Redis transport in use: maintenance";
        // One lane fails its opening probe, the other can still change.
        arm.store(true, Ordering::Release);
        assert!(
            use_configured(&catalog, mode).await.starts_with(
                "tunnel-relay: Redis transport maintenance is not in use on every lane"
            )
        );
        assert_eq!(
            use_configured(&catalog, mode).await,
            format!("{prefix} fallbacks=0")
        );
        // Hold the first authorization connection open while an already
        // switched maintenance lane falls back. Sampling before use_transport
        // completes would miss it. Neither check relies on the watcher.
        let gate = Arc::new(Barrier::new(2));
        pause.send(Arc::clone(&gate)).await.unwrap();
        let fingerprint = "a".repeat(64);
        let fall_back = async {
            gate.wait().await;
            arm.store(true, Ordering::Release);
            assert!(
                catalog
                    .resolve_device(&fingerprint, chrono::Utc::now())
                    .await
                    .is_err()
            );
            assert_eq!(*catalog.lanes_gone_back().borrow(), 1);
            gate.wait().await;
        };
        let mode = RedisTransport::Authorization;
        let (line, ()) = tokio::join!(use_configured(&catalog, mode), fall_back);
        let expected = "tunnel-relay: Redis transport in use: authorization fallbacks=1";
        assert_eq!(line, expected);
        // An unchanged reload replaces the failed lane. A second one skips
        // healthy connections. Both must retain the evidence.
        for _ in 0..2 {
            assert_eq!(use_configured(&catalog, mode).await, expected);
            assert!(
                catalog
                    .resolve_device(&fingerprint, chrono::Utc::now())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        proxy.abort();
    })
    .await
    .expect("Redis fallback check exceeded its deadline");
}
