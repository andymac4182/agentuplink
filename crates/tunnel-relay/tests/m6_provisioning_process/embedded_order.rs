//! E1-92: exercise the first-deployment order with the real relay CLI and a
//! configuration that an embedded relay accepts.
//!
//! The command order is intentionally kept independent from the ordinary M6
//! listener fixture.  `initialize` creates the local membership fence first,
//! `activate-first-incarnation` binds the empty Redis namespace, and only then
//! does `provision-catalog` write the initial catalog.  The negative cases use
//! a correct device SAN with either an untrusted issuer or a server-only
//! purpose.  Both must fail while the namespace still contains only its
//! activation fence.

use super::*;

const EMBEDDED_ISSUER: &str = "https://issuer.e1-92.invalid/";
const EMBEDDED_AUDIENCE: &str = "agent-tunnel";

/// A bounded process runner for short CLI commands.  Keeping stdout and
/// stderr in files avoids a pipe filling if a future diagnostic grows while
/// retaining the shared process-gate deadline.
fn bounded_command(name: &str, command: &mut Command, work: &Path) -> Output {
    let stem = work.join(format!("e1-92-{name}-{}", Uuid::new_v4().simple()));
    let stdout_path = stem.with_extension("out");
    let stderr_path = stem.with_extension("err");
    let mut child = Running(
        command
            // The catalog Redis tests use this variable for their own
            // ignored fixture. It must not override this process gate's
            // configuration when the parent gate exports it.
            .env_remove("TUNNEL_CATALOG_REDIS_URL")
            .stdout(fs::File::create(&stdout_path).expect("create command stdout"))
            .stderr(fs::File::create(&stderr_path).expect("create command stderr"))
            .spawn()
            .unwrap_or_else(|error| panic!("step {name}: could not start: {error}")),
    );
    let deadline = Instant::now() + STEP_DEADLINE;
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll command") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "step {name}: command exceeded {STEP_DEADLINE:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let output = Output {
        status,
        stdout: fs::read(&stdout_path).expect("read command stdout"),
        stderr: fs::read(&stderr_path).expect("read command stderr"),
    };
    let _ = fs::remove_file(stdout_path);
    let _ = fs::remove_file(stderr_path);
    output
}

fn successful_command(name: &str, command: &mut Command, work: &Path) -> Output {
    let output = bounded_command(name, command, work);
    assert!(
        output.status.success(),
        "step {name}: exited {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn refused_command(name: &str, command: &mut Command, work: &Path) -> Output {
    let output = bounded_command(name, command, work);
    assert_eq!(
        output.status.code(),
        Some(1),
        "step {name}: expected exit 1, got {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn output_text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Build a CA and three leaf certificates.  The leaves all carry the same
/// device URI SAN so a failure in the negative cases is attributable to trust
/// or purpose, rather than an unrelated identity mismatch.
fn write_device_certificates(work: &Path, device: Uuid) -> PathBuf {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device CA key");
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "E1-92 trusted device CA");
    ca_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    ca_params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = ca_params.self_signed(&ca_key).expect("trusted device CA");

    let other_ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("untrusted CA key");
    let mut other_ca_params = CertificateParams::default();
    other_ca_params
        .distinguished_name
        .push(DnType::CommonName, "E1-92 untrusted device CA");
    other_ca_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    other_ca_params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    other_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    other_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let other_ca = other_ca_params
        .self_signed(&other_ca_key)
        .expect("untrusted device CA");

    let leaf = |issuer: &rcgen::Certificate,
                issuer_key: &KeyPair,
                purpose: ExtendedKeyUsagePurpose,
                label: &str| {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device leaf key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("E1-92 {label} device"));
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:device:{device}")
                .try_into()
                .expect("device URI SAN"),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![purpose];
        let issuer = rcgen::Issuer::from_ca_cert_der(issuer.der(), issuer_key)
            .unwrap_or_else(|error| panic!("parse {label} issuer certificate: {error}"));
        params
            .signed_by(&key, &issuer)
            .unwrap_or_else(|error| panic!("sign {label} device certificate: {error}"))
            .pem()
    };

    let ca_path = work.join("device-ca.pem");
    let good_path = work.join("device-good.pem");
    let wrong_issuer_path = work.join("device-wrong-issuer.pem");
    let wrong_purpose_path = work.join("device-wrong-purpose.pem");
    fs::write(&ca_path, ca.pem()).expect("write trusted device CA");
    fs::write(
        &good_path,
        leaf(&ca, &ca_key, ExtendedKeyUsagePurpose::ClientAuth, "good"),
    )
    .expect("write good device certificate");
    fs::write(
        &wrong_issuer_path,
        leaf(
            &other_ca,
            &other_ca_key,
            ExtendedKeyUsagePurpose::ClientAuth,
            "wrong issuer",
        ),
    )
    .expect("write wrong-issuer device certificate");
    fs::write(
        &wrong_purpose_path,
        leaf(
            &ca,
            &ca_key,
            ExtendedKeyUsagePurpose::ServerAuth,
            "wrong purpose",
        ),
    )
    .expect("write wrong-purpose device certificate");
    ca_path
}

fn records_document(
    tenant: Uuid,
    user: Uuid,
    device: Uuid,
    credential: Uuid,
    service: Uuid,
    certificate: &str,
) -> String {
    format!(
        "[tenant]\nid = \"{tenant}\"\ndisplay_name = \"E1-92 tenant\"\n\n\
         [user]\nid = \"{user}\"\ndisplay_name = \"E1-92 user\"\n\
         oidc_subject = \"e1-92-subject\"\n\n\
         [device]\nid = \"{device}\"\ndisplay_name = \"E1-92 device\"\n\
         certificate = \"{certificate}\"\ncredential_id = \"{credential}\"\n\n\
         [service]\nid = \"{service}\"\ndisplay_name = \"E1-92 echo\"\n\
         type = \"echo\"\noperations = [\"echo:invoke\"]\n\n\
         [grant]\noperations = [\"echo:invoke\"]\n"
    )
}

fn embedded_config(
    redis_url: &str,
    namespace: &str,
    incarnation: &str,
    ca_path: &Path,
    redis_ca_path: &Path,
    jwks_path: &Path,
    state_path: &Path,
) -> String {
    let peer_port = free_port().port();
    format!(
        "oidc_issuer = {EMBEDDED_ISSUER:?}\n\
         oidc_audience = [{EMBEDDED_AUDIENCE:?}]\n\
         oidc_jwks_path = {}\n\
         redis_url = {redis_url:?}\n\
         redis_namespace = {namespace:?}\n\
         redis_tls_root_ca_path = {}\n\
         device_tls_client_ca = {}\n\
         node_id = \"e1-92-relay\"\n\
         deployment_incarnation = {incarnation:?}\n\n\
         [embedded]\n\
         relay_hostnames = [\"localhost\"]\n\
         path_prefix = \"/tunnel\"\n\n\
         [cluster]\n\
         deployment_id = \"e1-92-deployment\"\n\
         peer_bind = \"127.0.0.1:{peer_port}\"\n\
         peer_tls_cert_chain = \"peer-cert.pem\"\n\
         peer_tls_private_key = \"peer-key.pem\"\n\
         peer_tls_client_ca = \"peer-ca.pem\"\n\
         membership_signer_trust_path = \"membership-trust.json\"\n\
         checkpoint_authority_endpoint = \"https://checkpoint.e1-92.invalid/v1/checkpoint\"\n\
         checkpoint_authority_trust_path = \"checkpoint-ca.pem\"\n\
         membership_version_state_path = {}\n\n\
         [cluster.endpoint_policy]\n\
         allowed_ports = [{peer_port}]\n\
         require_private_ip = true\n",
        toml_string(jwks_path),
        toml_string(redis_ca_path),
        toml_string(ca_path),
        toml_string(state_path),
    )
}

fn write_private_state_directory(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .expect("create private membership state directory");
    }
    #[cfg(not(unix))]
    fs::create_dir(path).expect("create membership state directory");
}

/// E1-92's real process gate.  The fixture intentionally does not start an
/// embedded relay because `tunnel-relay serve` is refused for `[embedded]`.
/// `check-serve-config` is the executable's same parser and is the accepted
/// preflight for the host process that will call the embedded API.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_REDIS_URL; run the targeted m6 provisioning process gate"]
async fn e1_92_embedded_cli_deployment_order_and_credential_preflight() {
    let redis_url = env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL (plaintext) is required");
    let (upstream, database) = parse_plaintext_redis(&redis_url);
    let nonce = Uuid::new_v4().simple().to_string();
    let namespace = format!("e1-92-{nonce}");
    let incarnation = format!("e1-92-incarnation-{nonce}");
    let directory = env::temp_dir().join(format!("e1-92-{nonce}"));
    let _dir = Workdir(directory.clone());
    fs::create_dir_all(&directory).expect("create E1-92 work directory");
    let work = directory
        .canonicalize()
        .expect("canonical E1-92 work directory");
    let state_dir = work.join("state");
    write_private_state_directory(&state_dir);
    let state_path = state_dir.join("membership-version-state.json");
    let redis_pki = server_pki();
    let redis_ca_path = work.join("redis-ca.pem");
    fs::write(&redis_ca_path, &redis_pki.ca_pem).expect("write Redis TLS CA");
    let redis_tls = redis_tls_forwarder(upstream, &redis_pki, None).await;
    let redis_config_url = format!(
        "rediss://localhost:{}/{}",
        redis_tls.address.port(),
        database
    );
    let device = Uuid::new_v4();
    let tenant = Uuid::new_v4();
    let user = Uuid::new_v4();
    let credential = Uuid::new_v4();
    let service = Uuid::new_v4();
    let ca_path = write_device_certificates(&work, device);
    let records_path = work.join("catalog.toml");
    let wrong_issuer_records_path = work.join("catalog-wrong-issuer.toml");
    let wrong_purpose_records_path = work.join("catalog-wrong-purpose.toml");
    fs::write(
        &records_path,
        records_document(tenant, user, device, credential, service, "device-good.pem"),
    )
    .expect("write valid catalog records");
    fs::write(
        &wrong_issuer_records_path,
        records_document(
            tenant,
            user,
            device,
            credential,
            service,
            "device-wrong-issuer.pem",
        ),
    )
    .expect("write wrong-issuer catalog records");
    fs::write(
        &wrong_purpose_records_path,
        records_document(
            tenant,
            user,
            device,
            credential,
            service,
            "device-wrong-purpose.pem",
        ),
    )
    .expect("write wrong-purpose catalog records");
    let jwks_path = work.join("oidc-jwks.json");
    let config_path = work.join("embedded-relay.toml");
    fs::write(
        &config_path,
        embedded_config(
            &redis_config_url,
            &namespace,
            &incarnation,
            &ca_path,
            &redis_ca_path,
            &jwks_path,
            &state_path,
        ),
    )
    .expect("write embedded relay configuration");
    let relay_bin = env::var_os("TUNNEL_RELAY_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_tunnel-relay")));
    let _namespace_guard = NamespaceGuard {
        upstream,
        database,
        namespace: namespace.clone(),
    };

    let checked = successful_command(
        "embedded config preflight",
        Command::new(&relay_bin)
            .args(["check-serve-config", "--config"])
            .arg(&config_path),
        &work,
    );
    let checked_text = output_text(&checked);
    assert!(
        checked_text.contains("Relay embedded configuration is valid")
            && checked_text.contains("path_prefix=/tunnel"),
        "embedded preflight output: {checked_text}"
    );

    let initialized = successful_command(
        "initialize membership state",
        Command::new(&relay_bin)
            .args(["initialize", "--config"])
            .arg(&config_path),
        &work,
    );
    assert!(
        output_text(&initialized).contains("Initialized membership version state"),
        "initialize output: {}",
        output_text(&initialized)
    );
    let state_after_initialize = fs::read(&state_path).expect("read initialized state");
    let reinitialized = refused_command(
        "refuse membership re-initialize",
        Command::new(&relay_bin)
            .args(["initialize", "--config"])
            .arg(&config_path),
        &work,
    );
    let reinitialized_text = output_text(&reinitialized);
    assert!(
        reinitialized_text.contains("membership state already exists"),
        "re-initialize diagnostic: {reinitialized_text}"
    );
    assert_eq!(
        fs::read(&state_path).expect("read state after refused re-initialize"),
        state_after_initialize,
        "refused re-initialize must not replace local state"
    );
    assert!(
        namespace_keys(upstream, database, &namespace).is_empty(),
        "initialize and its refusal must not write Redis"
    );

    let activated = successful_command(
        "activate first incarnation",
        Command::new(&relay_bin)
            .args(["activate-first-incarnation", "--config"])
            .arg(&config_path),
        &work,
    );
    assert!(
        output_text(&activated).contains("as the first incarnation"),
        "activation output: {}",
        output_text(&activated)
    );
    let activated_keys = namespace_keys(upstream, database, &namespace);
    assert_eq!(
        activated_keys,
        ["meta:active_incarnation", "meta:redis_run_id"],
        "first activation must leave only the incarnation fence"
    );
    let refused_activation = refused_command(
        "refuse second first-incarnation activation",
        Command::new(&relay_bin)
            .args(["activate-first-incarnation", "--config"])
            .arg(&config_path),
        &work,
    );
    let refused_activation_text = output_text(&refused_activation);
    assert!(
        refused_activation_text.contains("first activation requires an empty namespace")
            || refused_activation_text.contains("namespace is not empty")
            || refused_activation_text.contains("already has a deployment incarnation"),
        "second activation diagnostic: {refused_activation_text}"
    );
    assert_eq!(
        namespace_keys(upstream, database, &namespace),
        activated_keys,
        "refused second activation must not mutate the namespace"
    );

    let wrong_issuer = refused_command(
        "refuse untrusted issuer preflight",
        Command::new(&relay_bin)
            .args(["provision-catalog", "--config"])
            .arg(&config_path)
            .args(["--records"])
            .arg(&wrong_issuer_records_path),
        &work,
    );
    let wrong_issuer_text = output_text(&wrong_issuer);
    let wrong_issuer_lower = wrong_issuer_text.to_ascii_lowercase();
    assert!(
        wrong_issuer_text.contains("invalid device certificate")
            && (wrong_issuer_lower.contains("unknownissuer")
                || wrong_issuer_lower.contains("unknown issuer")),
        "untrusted issuer diagnostic: {wrong_issuer_text}"
    );
    assert_eq!(
        namespace_keys(upstream, database, &namespace),
        activated_keys,
        "untrusted issuer preflight must not mutate the catalog"
    );

    let wrong_purpose = refused_command(
        "refuse invalid client purpose preflight",
        Command::new(&relay_bin)
            .args(["provision-catalog", "--config"])
            .arg(&config_path)
            .args(["--records"])
            .arg(&wrong_purpose_records_path),
        &work,
    );
    let wrong_purpose_text = output_text(&wrong_purpose);
    let wrong_purpose_lower = wrong_purpose_text.to_ascii_lowercase();
    assert!(
        wrong_purpose_text.contains("invalid device certificate")
            && (wrong_purpose_lower.contains("invalidpurpose")
                || wrong_purpose_lower.contains("invalid purpose")
                || wrong_purpose_lower.contains("extended key usage")),
        "invalid purpose diagnostic: {wrong_purpose_text}"
    );
    assert_eq!(
        namespace_keys(upstream, database, &namespace),
        activated_keys,
        "invalid purpose preflight must not mutate the catalog"
    );

    let provisioned = successful_command(
        "provision valid embedded catalog",
        Command::new(&relay_bin)
            .args(["provision-catalog", "--config"])
            .arg(&config_path)
            .args(["--records"])
            .arg(&records_path),
        &work,
    );
    let provisioned_text = output_text(&provisioned);
    assert!(
        provisioned_text.contains(&format!("tenant={tenant}"))
            || provisioned_text.contains("Provisioned namespace"),
        "provision output: {provisioned_text}"
    );
    let provisioned_keys = namespace_keys(upstream, database, &namespace);
    assert!(
        provisioned_keys.len() > activated_keys.len(),
        "valid provisioning must add catalog records: {provisioned_keys:?}"
    );
    println!(
        "e1-92-embedded-order ok namespace={namespace} activation_keys={} catalog_keys={}",
        activated_keys.len(),
        provisioned_keys.len()
    );
}
