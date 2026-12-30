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

// Each request needs a fresh credential when the verifier rejects replay.
async fn wait_for_echo(profile: &Partition, ca: &str, issue: impl Fn() -> String) -> String {
    let name = profile.name;
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        let token = issue();
        let result = consumer_post(profile.consumer, ca, &profile.path, &token, b"probe").await;
        match result {
            Ok((200, body)) => {
                assert_eq!(body, format!("{name}-probe").as_bytes());
                return token;
            }
            _ if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(150)).await,
            Ok((status, _)) => panic!("{name} echo returned HTTP {status}"),
            Err(error) => panic!("{name} echo failed: {error}"),
        }
    }
}

async fn check_echo(
    profile: &Partition,
    foreign: &Partition,
    ca: &str,
    key: &jsonwebtoken::EncodingKey,
) {
    wait_for_echo(profile, ca, || {
        access_token(key, &format!("user-{}", profile.name))
    })
    .await;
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

fn cluster_inputs() -> (Workdir, ServerPki, PathBuf) {
    use std::io::Write;

    // The driver always provisions its own temporary loopback cluster. Never
    // use a normal TEST_REDIS_URL for this destructive first-activation gate.
    let url = env::var("TEST_REDIS_URL").unwrap();
    assert!(url.starts_with("rediss://default:fixture-") && url.contains("@localhost:"));
    let client_bin = PathBuf::from(env::var_os("TUNNEL_EXIT_NODE_BIN").unwrap());
    let mut dir = Workdir(env::temp_dir().join(format!("redis-partitions-{}", Uuid::new_v4())));
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    dir.0 = dir.0.canonicalize().unwrap();
    let root = &dir.0;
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
    (dir, pki, client_bin)
}

#[tokio::test]
#[ignore = "requires scripts/verify-redis-cluster.py"]
async fn two_partitions_one_stock_relay() {
    let (dir, pki, client_bin) = cluster_inputs();
    let (key, jwks) = oidc_issuer(&dir.0);
    let east = profile(&dir.0, "east", &client_bin, &jwks);
    let west = profile(&dir.0, "west", &client_bin, &jwks);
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
    drop(exits);
    for partition in [&east, &west] {
        assert!(TcpStream::connect(partition.consumer).await.is_err());
        assert!(TcpStream::connect(partition.device).await.is_err());
    }
    check_recovery_cli(&east);
}

// Exercise the operator-facing path as well as the catalog's live slot
// move test. Both writers have stopped and this fixture owns the cluster.
fn check_recovery_cli(east: &Partition) {
    use std::io::Write;
    use tunnel_catalog::{RecoveryApproval, RecoveryApprovalIssuer};

    const DEPLOYMENT: &str = "composition-east";
    const NEXT: &str = "east-recovered";
    const KEY: &str = "fixture-operator";
    let root = east.relay.parent().unwrap();
    let fence = root.join("approval-fence.json");
    let trusted = root.join("operator-keys.json");
    let profile = root.join("recover.toml");
    let issuer = RecoveryApprovalIssuer::generate(KEY).unwrap().0;
    let public_key: String = issuer
        .public_key()
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let keys = serde_json::json!({
        "schema_version": 1,
        "keys": [{"key_id": KEY, "public_key": public_key}],
    });
    let write = |path: &Path, content: &[u8]| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(content)
            .unwrap();
    };
    write(&trusted, &serde_json::to_vec(&keys).unwrap());
    let settings = format!(
        "{}\n[recovery]\ndeployment_id = \"{DEPLOYMENT}\"\ndeployment_incarnation = \"{NEXT}\"\nfence_path = {}\ntrusted_keys_path = {}\n",
        fs::read_to_string(&east.relay).unwrap(),
        toml_string(&fence),
        toml_string(&trusted)
    );
    write(&profile, settings.as_bytes());
    let cli = |action: &str| {
        let mut command = Command::new(RELAY);
        command.args([action, "--config"]).arg(&profile);
        command
    };
    let initialized = step(
        "bootstrap east recovery fence",
        &mut cli("recovery-initialize"),
    );
    assert!(stdout(&initialized).contains("composition-acme:east"));
    let output = step("observe east", &mut cli("recovery-observe"));
    let observed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(observed["redis_namespace"], "composition-acme:east");
    assert_eq!(observed["deployment_incarnation"], NEXT);
    assert_eq!(observed["deployment_id"], DEPLOYMENT);
    assert_eq!(observed["quiescence"], "unproven");
    let signed_command = |partition: &str| {
        let nonce = Uuid::new_v4().to_string();
        let now = chrono::Utc::now();
        let approval = RecoveryApproval {
            schema_version: 1,
            deployment_id: DEPLOYMENT.into(),
            redis_namespace: format!("composition-acme:{partition}"),
            redis_run_id: observed["redis_run_id"].as_str().unwrap().into(),
            deployment_incarnation: NEXT.into(),
            approval_version: 1,
            nonce: nonce.clone(),
            catalog_digest: observed["catalog_digest"].as_str().unwrap().into(),
            issued_at: now - chrono::Duration::seconds(1),
            not_before: now - chrono::Duration::seconds(1),
            expires_at: now + chrono::Duration::seconds(30),
        };
        let path = root.join(format!("approval-{partition}.json"));
        write(&path, &issuer.sign_approval_bytes(approval).unwrap());
        let mut command = cli("recover");
        command.arg("--approval").arg(path).args([
            "--expected-nonce",
            &nonce,
            "--acknowledgement-id",
            "local-quiesced",
            "--old-primary-fenced",
            "--old-relays-fenced",
        ]);
        command
    };
    // Even a valid signature over this exact digest and run must not be
    // transferable between two profiles sharing the base namespace.
    assert!(!signed_command("west").output().unwrap().status.success());
    let mut command = signed_command("east");
    let output = step("recover east", &mut command);
    let outcome: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(outcome["deployment_incarnation"], NEXT);
    assert_eq!(outcome["approval_version"], 1);
    assert_eq!(outcome["quiescence_declared"], true);
    assert!(
        !command.output().unwrap().status.success(),
        "approval replay"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires scripts/verify-redis-cluster.py"]
async fn verified_caller_through_one_origin_on_a_tls_partition() {
    let (dir, pki, client_bin) = cluster_inputs();
    let (oidc, jwks) = oidc_issuer(&dir.0);
    let mut partition = profile(&dir.0, "gateway", &client_bin, &jwks);
    let examples = repository().join("examples");
    let verifier_dir = callers::verifier_directory();
    let socket = verifier_dir.0.join("verify.sock");
    let verifier = callers::Example::launch(&verifier_dir.0, &socket, None).await;
    let origin = partition.consumer;
    let gateway = DeviceGateway::new();
    let mut proxy = TestTlsTerminator::start(
        "127.0.0.1:0".parse().unwrap(),
        origin,
        &pki,
        Some(gateway.clone()),
    )
    .await;
    partition.consumer = proxy.address;

    // Keep the cluster profile and the provisioned device CA. Only the
    // listener and caller policy change, as in the deployment guide.
    let read =
        |file: &Path| toml::from_str::<toml::Table>(&fs::read_to_string(file).unwrap()).unwrap();
    let mut config = read(&partition.relay);
    for name in [
        "consumer_bind",
        "device_bind",
        "consumer_tls_cert_chain",
        "consumer_tls_private_key",
        "device_tls_cert_chain",
        "device_tls_private_key",
        "oidc_issuer",
        "oidc_audience",
        "oidc_jwks_path",
    ] {
        config.remove(name).expect("direct listener setting");
    }
    let mut listener = read(&examples.join("proxy-terminated-relay.toml"))
        .remove("proxy_terminated")
        .unwrap();
    listener["bind"] = origin.to_string().into();
    listener["relay_hostnames"] = toml::Value::try_from(["127.0.0.1"]).unwrap();
    listener["trusted_proxy_cidrs"] = toml::Value::try_from(["127.0.0.1/32"]).unwrap();
    config.insert("proxy_terminated".into(), listener);
    let mut callers = read(&examples.join("caller-relay.toml"))
        .remove("caller_verification")
        .unwrap();
    callers["socket"] = socket.to_str().unwrap().into();
    callers["verifier_uid"] = i64::from(rustix::process::geteuid().as_raw()).into();
    config.insert("caller_verification".into(), callers);
    fs::write(&partition.relay, toml::to_string(&config).unwrap()).unwrap();
    fs::copy(
        examples.join("caller-catalog.toml"),
        partition.client.with_file_name("catalog.toml"),
    )
    .unwrap();
    let exit = set_key(
        &fs::read_to_string(&partition.client).unwrap(),
        "relay_url",
        &format!("\"wss://{}/v1/tunnel/control\"", proxy.address),
    );
    fs::write(
        &partition.client,
        format!("{exit}\n[connection]\ndevice_auth = \"key-proof\"\n"),
    )
    .unwrap();

    gateway.install(&partition.client, proxy.address);
    provision(&partition);
    let (mut relay, log) = start_serve(Path::new(RELAY), &partition.relay);
    let _exit = Running(
        Command::new(client_bin)
            .args(["connect", "--config"])
            .arg(&partition.client)
            .arg("--json")
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let redeemed = wait_for_echo(&partition, &pki.ca_pem, || verifier.token()).await;
    let substitution = access_token(&oidc, "workload.example");
    for token in [&redeemed, &substitution] {
        let (status, _) = consumer_post(
            proxy.address,
            &pki.ca_pem,
            &partition.path,
            token,
            b"refuse",
        )
        .await
        .expect("bounded admission response");
        assert!(
            matches!(status, 401 | 403),
            "invalid credential received {status}"
        );
    }
    m6c65_stop_relay(&mut relay);
    proxy.stop().await;
    let secrets = [
        &redeemed,
        &substitution,
        &gateway.initial,
        &gateway.replacement,
    ];
    verifier.check_log(&secrets.map(String::as_str));
    for line in log.try_iter() {
        assert!(secrets.iter().all(|value| !line.contains(value.as_str())));
    }
}
