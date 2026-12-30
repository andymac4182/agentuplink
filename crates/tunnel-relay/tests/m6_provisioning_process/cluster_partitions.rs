//! Live single-process, multi-partition coverage with the shipped CLIs.
//! The Redis fixture is deliberately separate from the standalone M6 gate.

use super::*;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

const RELAY: &str = env!("CARGO_BIN_EXE_tunnel-relay");

struct Partition {
    name: &'static str,
    relay: PathBuf,
    client: PathBuf,
    consumer: SocketAddr,
    device: SocketAddr,
    path: String,
}

fn profile(root: &Path, name: &'static str, client_bin: &Path, jwks: &Path) -> Partition {
    let examples = repository().join("examples");
    let work = root.join(name);
    fs::create_dir_all(work.join("device")).unwrap();
    let consumer = free_port();
    let device = free_port();
    let records = set_key(
        &fs::read_to_string(examples.join("m6-catalog.toml")).unwrap(),
        "oidc_subject",
        &format!("\"user-{name}\""),
    );
    let doc: toml::Value = toml::from_str(&records).unwrap();
    let device_id = doc["device"]["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let service_id = doc["service"]["id"].as_str().unwrap();
    let path = format!("/v1/devices/{device_id}/services/{service_id}/echo");
    fs::write(work.join("device/catalog.toml"), &records).unwrap();

    let client = work.join("device/client.toml");
    let mut exit = fs::read_to_string(examples.join("m1-client.toml")).unwrap();
    exit = set_key(
        &exit,
        "relay_url",
        &format!("\"wss://{device}/v1/tunnel/control\""),
    );
    exit = set_key(&exit, "device_canary", &format!("\"{name}-\""));
    fs::write(&client, exit).unwrap();
    let (device_ca, _) = provision_device_identity(
        &work,
        device_id,
        client_bin,
        &client,
        &root.join("server-ca.pem"),
    );

    let mut config = fs::read_to_string(examples.join("m1-relay.toml")).unwrap();
    for (key, value) in [
        ("redis_url", toml_string(&root.join("redis.url"))),
        ("redis_namespace", "\"composition-acme\"".into()),
        ("deployment_incarnation", format!("\"incarnation-{name}\"")),
        ("consumer_bind", format!("\"{consumer}\"")),
        ("device_bind", format!("\"{device}\"")),
        ("device_tls_client_ca", toml_string(&device_ca)),
        (
            "device_tls_cert_chain",
            toml_string(&root.join("chain.pem")),
        ),
        ("device_tls_private_key", toml_string(&root.join("key.pem"))),
        (
            "consumer_tls_cert_chain",
            toml_string(&root.join("chain.pem")),
        ),
        (
            "consumer_tls_private_key",
            toml_string(&root.join("key.pem")),
        ),
        ("oidc_issuer", format!("\"{ISSUER}\"")),
        ("oidc_jwks_path", toml_string(jwks)),
    ] {
        config = set_key(&config, key, &value);
    }
    config = config.replace("redis_url = ", "redis_url_path = ");
    for (setting, var) in [
        (
            "redis_tls_root_ca_path",
            "TUNNEL_TEST_REDIS_TLS_ROOT_CA_PATH",
        ),
        (
            "redis_tls_client_cert_path",
            "TUNNEL_TEST_REDIS_TLS_CLIENT_CERT_PATH",
        ),
        (
            "redis_tls_client_key_path",
            "TUNNEL_TEST_REDIS_TLS_CLIENT_KEY_PATH",
        ),
    ] {
        let path = PathBuf::from(env::var_os(var).expect("Redis fixture TLS material"));
        config = format!("{setting} = {}\n{config}", toml_string(&path));
    }
    config.push_str(&format!(
        "\n[redis_cluster]\npartition = \"{name}\"\nallowed_hosts = [\"localhost\"]\n"
    ));
    let relay = work.join("relay.toml");
    fs::write(&relay, config).unwrap();
    Partition {
        name,
        relay,
        client,
        consumer,
        device,
        path,
    }
}

fn provision(profile: &Partition) {
    for op in ["activate-first-incarnation", "provision-catalog"] {
        let mut command = Command::new(RELAY);
        command.args([op, "--config"]).arg(&profile.relay);
        if op == "provision-catalog" {
            command
                .arg("--records")
                .arg(profile.client.with_file_name("catalog.toml"));
        }
        step(op, &mut command);
        let repeated = command.output().unwrap();
        assert!(!repeated.status.success(), "repeated {op} must be refused");
        let stderr = String::from_utf8_lossy(&repeated.stderr);
        assert!(
            !stderr.contains("rediss://")
                && !stderr.contains(&env::var("TUNNEL_TEST_REDIS_PASSWORD").unwrap())
        );
    }
}

fn group(operation: &str, east: &Partition, west: &Partition) -> Command {
    let mut command = Command::new(RELAY);
    command.arg(operation);
    for partition in [east, west] {
        command.arg("--config").arg(&partition.relay);
    }
    command
}

async fn check_echo(
    profile: &Partition,
    foreign: &Partition,
    ca: &str,
    key: &jsonwebtoken::EncodingKey,
) {
    let name = profile.name;
    let token = access_token(key, &format!("user-{name}"));
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        let result = consumer_post(profile.consumer, ca, &profile.path, &token, b"probe").await;
        match result {
            Ok((200, body)) => {
                assert_eq!(body, format!("{name}-probe").as_bytes());
                break;
            }
            _ if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(150)).await,
            Ok((status, _)) => panic!("{name} echo returned HTTP {status}"),
            Err(error) => panic!("{name} echo failed: {error}"),
        }
    }
    let foreign_token = access_token(key, &format!("user-{}", foreign.name));
    let (status, _) = consumer_post(
        profile.consumer,
        ca,
        &profile.path,
        &foreign_token,
        b"probe",
    )
    .await
    .expect("independent identity check");
    assert!(
        matches!(status, 401 | 403 | 404),
        "cross-partition request returned {status}"
    );
}

#[tokio::test]
#[ignore = "requires scripts/verify-redis-cluster.py"]
async fn two_partitions_one_stock_relay() {
    use std::io::Write;

    // The driver always provisions its own temporary loopback cluster. Never
    // use a normal TEST_REDIS_URL for this destructive first-activation gate.
    let url = env::var("TEST_REDIS_URL").unwrap();
    assert!(url.starts_with("rediss://default:fixture-") && url.contains("@localhost:"));
    let client_bin = PathBuf::from(env::var_os("TUNNEL_EXIT_NODE_BIN").unwrap());
    let dir = Workdir(env::temp_dir().join(format!("redis-partitions-{}", Uuid::new_v4())));
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let root = dir.0.canonicalize().unwrap();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("redis.url"))
        .unwrap()
        .write_all(url.as_bytes())
        .unwrap();
    let pki = server_pki();
    fs::write(root.join("server-ca.pem"), &pki.ca_pem).unwrap();
    fs::write(root.join("chain.pem"), &pki.chain_pem).unwrap();
    fs::write(root.join("key.pem"), &pki.key_pem).unwrap();
    let (key, jwks) = oidc_issuer(&root);
    let east = profile(&root, "east", &client_bin, &jwks);
    let west = profile(&root, "west", &client_bin, &jwks);
    let checked = step(
        "validate both profiles",
        &mut group("check-serve-config", &east, &west),
    );
    assert!(stdout(&checked).contains("Validated 2 independent Redis Cluster partitions"));
    assert!(
        !group("check-serve-config", &east, &east)
            .output()
            .unwrap()
            .status
            .success()
    );

    provision(&east);
    // When the second partition is uninitialized, a partial startup must
    // close the first listener, with no implicit first activation of west.
    let mut partial = Running(
        group("serve", &east, &west)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        if let Some(status) = partial.0.try_wait().unwrap() {
            assert_eq!(status.code(), Some(1));
            break;
        }
        assert!(Instant::now() < deadline, "partial startup must terminate");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(TcpStream::connect(east.consumer).await.is_err());
    provision(&west);
    let mut relay = Running(group("serve", &east, &west).spawn().unwrap());
    let mut exits = Vec::new();
    for partition in [&east, &west] {
        let deadline = Instant::now() + STEP_DEADLINE;
        while TcpStream::connect(partition.device).await.is_err() {
            assert!(
                relay.0.try_wait().unwrap().is_none(),
                "relay exited during startup"
            );
            assert!(Instant::now() < deadline, "listener startup timed out");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        exits.push(Running(
            Command::new(&client_bin)
                .args(["connect", "--config"])
                .arg(&partition.client)
                .arg("--json")
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        ));
    }
    // Identical tenant, user, device and service UUIDs and the same issuer.
    // Only listener selection distinguishes the two sets of records.
    tokio::join!(
        check_echo(&east, &west, &pki.ca_pem, &key),
        check_echo(&west, &east, &pki.ca_pem, &key)
    );
    m6c65_stop_relay(&mut relay);
    for partition in [&east, &west] {
        assert!(TcpStream::connect(partition.consumer).await.is_err());
        assert!(TcpStream::connect(partition.device).await.is_err());
    }
}
