//! M6-C56: add a fresh externally issued credential to an already provisioned
//! device, hand the live grant to a fresh session, and retire the predecessor
//! at the explicit overlap deadline.
//!
//! This is deliberately a process gate. The relay and client are the shipped
//! binaries. The parent fixture uses a synthetic ML-DSA-65 issuer and a
//! disposable Redis authority. The test does not write catalog keys
//! directly: the only catalog mutation after the initial bootstrap is the
//! operator's add-credential command.

use super::*;
use chrono::{DateTime, Duration as ChronoDuration, Utc};

const HANDOFF_OVERLAP: ChronoDuration = ChronoDuration::seconds(10);
const HANDOFF_TIMEOUT: Duration = Duration::from_secs(120);
const INCUMBENT_EXPIRY_BOUND: Duration = Duration::from_secs(20);

struct Session {
    id: String,
    epoch: u64,
}

fn uuid_field(value: &toml::Value, table: &str, field: &str) -> Uuid {
    value[table][field]
        .as_str()
        .and_then(|text| text.parse().ok())
        .unwrap_or_else(|| panic!("catalog [{table}].{field} is not a UUID"))
}

fn credential_ids(fixture: &Provisioned, tenant: Uuid, device: Uuid) -> Vec<Uuid> {
    let prefix = format!("credential:{tenant}:{device}:");
    namespace_keys(fixture.upstream, fixture.database, &fixture.namespace)
        .into_iter()
        .filter_map(|key| key.strip_prefix(&prefix)?.parse().ok())
        .collect()
}

/// Read one catalog hash field through the fixture's read-only RESP witness.
/// The command itself is still the only writer in this gate.
fn credential_field(
    fixture: &Provisioned,
    tenant: Uuid,
    device: Uuid,
    credential: Uuid,
    field: &str,
) -> Option<String> {
    let key = format!(
        "tunnel-catalog:{}:credential:{tenant}:{device}:{credential}",
        fixture.namespace
    );
    let reply = redis_command(fixture.upstream, fixture.database, &["HGET", &key, field]);
    let text = String::from_utf8_lossy(&reply);
    let mut lines = text.split("\r\n");
    assert_eq!(lines.next(), Some("+OK"), "HGET SELECT did not succeed");
    let header = lines.next().unwrap_or_default();
    if header == "$-1" {
        return None;
    }
    let length = header
        .strip_prefix('$')
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_else(|| panic!("unexpected HGET reply header: {text:?}"));
    let value = lines.next().unwrap_or_default();
    assert_eq!(value.len(), length, "truncated HGET reply: {text:?}");
    Some(value.to_owned())
}

fn command_output(_fixture: &Provisioned, name: &str, command: &mut Command) -> Output {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("step {name}: could not start: {error}"));
    assert!(
        output.status.success(),
        "step {name}: exited {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn refused_output(_fixture: &Provisioned, name: &str, command: &mut Command) -> Output {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("step {name}: could not start: {error}"));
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

fn add_credential_command(fixture: &Provisioned, records: &Path, dry_run: bool) -> Command {
    let mut command = Command::new(&fixture.relay_bin);
    command
        .arg("add-credential")
        .args(["--config"])
        .arg(&fixture.relay_config)
        .args(["--records"])
        .arg(records);
    if dry_run {
        command.arg("--dry-run");
    }
    command
}

#[allow(clippy::too_many_arguments)]
fn write_credential_record(
    path: &Path,
    tenant: Uuid,
    device: Uuid,
    owner: Uuid,
    previous: Uuid,
    credential: Uuid,
    certificate: &str,
    overlap_until: DateTime<Utc>,
) {
    fs::write(
        path,
        format!(
            "[credential]\ntenant = \"{tenant}\"\ndevice = \"{device}\"\nowner = \"{owner}\"\n\
             previous_credential = \"{previous}\"\nid = \"{credential}\"\n\
             certificate = \"{certificate}\"\noverlap_until = \"{}\"\n",
            overlap_until.to_rfc3339()
        ),
    )
    .expect("write credential records");
}

fn issue_ca(dir: &Path, label: &str) -> (PathBuf, PathBuf) {
    let ca = dir.join(format!("{label}-ca.pem"));
    let key = dir.join(format!("{label}-ca-key.pem"));
    super::write_mldsa_device_ca(&ca, &key, &format!("M6-C56 {label} CA"));
    (ca, key)
}

fn issue_certificate(
    fixture: &Provisioned,
    csr: &Path,
    ca: &Path,
    ca_key: &Path,
    output: &Path,
    expires: DateTime<Utc>,
) {
    super::issue_mldsa_device_certificate(
        csr,
        ca,
        ca_key,
        output,
        fixture.device,
        None,
        Some(expires.timestamp()),
    );
}

fn prepare_successor(fixture: &Provisioned) -> (PathBuf, PathBuf) {
    prepare_successor_named(fixture, "successor.csr")
}

fn prepare_successor_named(fixture: &Provisioned, csr_name: &str) -> (PathBuf, PathBuf) {
    let dir = fixture
        .client_config
        .parent()
        .expect("profile directory")
        .to_owned();
    command_output(
        fixture,
        "request a fresh key on the existing profile",
        Command::new(&fixture.client_bin)
            .args(["credentials", "renew", "--config"])
            .arg(&fixture.client_config)
            .args(["--csr-out", csr_name]),
    );
    (dir.clone(), dir.join(csr_name))
}

fn save_incumbent_profile(fixture: &Provisioned, ipc: &Workdir) -> PathBuf {
    let dir = fixture
        .client_config
        .parent()
        .expect("profile directory")
        .to_owned();
    let credentials = dir.join("credentials");
    fs::copy(
        credentials.join("device-key.pem"),
        credentials.join("device-key.pem.incumbent"),
    )
    .expect("save incumbent private key");
    fs::copy(
        credentials.join("device-cert-chain.pem"),
        credentials.join("device-cert-chain.pem.incumbent"),
    )
    .expect("save incumbent certificate");

    let profile = fs::read_to_string(&fixture.client_config).expect("incumbent profile");
    let source_ipc = format!("ipc_path = {}", toml_string(&ipc.0.join("s")));
    let incumbent_ipc = format!("ipc_path = {}", toml_string(&ipc.0.join("i")));
    let profile = profile
        .replace(
            "credentials/device-key.pem",
            "credentials/device-key.pem.incumbent",
        )
        .replace(
            "credentials/device-cert-chain.pem",
            "credentials/device-cert-chain.pem.incumbent",
        )
        .replace(&source_ipc, &incumbent_ipc);
    assert!(
        profile.contains(&incumbent_ipc),
        "incumbent profile must use its distinct IPC path"
    );
    let config = dir.join("incumbent.toml");
    fs::write(&config, profile).expect("write incumbent profile");
    config
}

fn start_connector(fixture: &Provisioned, config: &Path, log: &Path) -> Running {
    Running(
        Command::new(&fixture.client_bin)
            .args(["connect", "--config"])
            .arg(config)
            .arg("--json")
            .stdout(fs::File::create(log).expect("connector log"))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn connector"),
    )
}

async fn ready(
    _fixture: &Provisioned,
    process: &mut Running,
    log: &Path,
    previous: Option<&Session>,
) -> Session {
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        assert!(
            process.0.try_wait().expect("poll connector").is_none(),
            "connector exited before a fresh ready session: {}",
            fs::read_to_string(log).unwrap_or_default()
        );
        for line in fs::read_to_string(log).unwrap_or_default().lines().rev() {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let result = &value["result"];
            if result["state"] != "ready" {
                continue;
            }
            let session = Session {
                id: result["session_id"]
                    .as_str()
                    .expect("ready event session_id")
                    .to_owned(),
                epoch: result["epoch"].as_u64().expect("ready event epoch"),
            };
            if previous.is_none_or(|old| session.id != old.id && session.epoch > old.epoch) {
                return session;
            }
        }
        assert!(
            Instant::now() < deadline,
            "connector did not become ready within {STEP_DEADLINE:?}: {}",
            fs::read_to_string(log).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn echo_until_ready(fixture: &Provisioned, token: &str, payload: &str) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + STEP_DEADLINE;
    let path = format!(
        "/v1/devices/{}/services/{}/echo",
        fixture.device, fixture.service
    );
    loop {
        let result = tokio::time::timeout_at(
            deadline,
            consumer_post(
                fixture.consumer,
                &fixture.pki.ca_pem,
                &path,
                token,
                payload.as_bytes(),
            ),
        )
        .await
        .expect("echo request deadline")
        .expect("echo request transport");
        if result.0 == 200 {
            return result.1;
        }
        assert!(
            result.0 == 503,
            "echo failed with non-retryable HTTP {}: {}",
            result.0,
            String::from_utf8_lossy(&result.1)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn echo_once(fixture: &Provisioned, token: &str, payload: &str) -> Vec<u8> {
    let path = format!(
        "/v1/devices/{}/services/{}/echo",
        fixture.device, fixture.service
    );
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        consumer_post(
            fixture.consumer,
            &fixture.pki.ca_pem,
            &path,
            token,
            payload.as_bytes(),
        ),
    )
    .await
    .expect("near-deadline echo request");
    let (status, body) = result.expect("near-deadline echo transport");
    assert_eq!(
        status,
        200,
        "incumbent must remain live near the overlap deadline: {}",
        String::from_utf8_lossy(&body)
    );
    body
}

async fn stop_connector(fixture: &Provisioned, config: &Path, process: &mut Running) {
    command_output(
        fixture,
        "disconnect connector",
        Command::new(&fixture.client_bin)
            .args(["disconnect", "--config"])
            .arg(config)
            .arg("--json"),
    );
    let deadline = Instant::now() + STEP_DEADLINE;
    loop {
        if let Some(status) = process.0.try_wait().expect("poll stopped connector") {
            assert_eq!(status.code(), Some(0), "connector must stop cleanly");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "disconnect left connector running"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_expired_incumbent(process: &mut Running, log: &Path) {
    let deadline = Instant::now() + INCUMBENT_EXPIRY_BOUND;
    loop {
        if let Some(status) = process.0.try_wait().expect("poll expired incumbent") {
            assert_eq!(
                status.code(),
                Some(3),
                "expired incumbent must stop with a credential refusal: {}",
                fs::read_to_string(log).unwrap_or_default()
            );
            let output = fs::read_to_string(log).expect("expired incumbent log");
            assert!(
                output.contains("\"code\":\"CREDENTIAL_ERROR\""),
                "expired incumbent must publish CREDENTIAL_ERROR: {output}"
            );
            assert!(
                output.contains("refused this device's identity"),
                "expired incumbent must name the identity refusal: {output}"
            );
            return;
        }
        assert!(
            Instant::now() < deadline,
            "incumbent did not stop within {INCUMBENT_EXPIRY_BOUND:?}: {}",
            fs::read_to_string(log).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn drill() {
    let fixture = provision_and_serve_with(
        "m6c56-same-device",
        None,
        ServiceKind::Echo,
        ProvisionOptions {
            skip_stage_cases: true,
            ..ProvisionOptions::default()
        },
    )
    .await;
    let catalog: toml::Value = toml::from_str(
        &fs::read_to_string(repository().join("examples/m6-catalog.toml")).expect("catalog"),
    )
    .expect("parse catalog");
    let tenant = uuid_field(&catalog, "tenant", "id");
    let owner = uuid_field(&catalog, "user", "id");
    let old_credential = credential_ids(&fixture, tenant, fixture.device)
        .into_iter()
        .next()
        .expect("initial credential key");

    let token = access_token(&fixture.issuer_key, &fixture.subject);

    // A long macOS TMPDIR plus the full fixture path can exceed the
    // 103-byte Unix socket path bound. Keep the control socket in its own
    // short, private directory and exercise the real disconnect command.
    use std::os::unix::fs::DirBuilderExt;
    let directory = env::temp_dir().join(format!("ipc-{}", &fixture.nonce[..12]));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .expect("private IPC directory");
    let ipc = Workdir(directory);
    let profile = fs::read_to_string(&fixture.client_config).expect("client profile");
    fs::write(
        &fixture.client_config,
        format!(
            "{profile}\n[supervisor]\nipc_path = {}\n",
            toml_string(&ipc.0.join("s"))
        ),
    )
    .expect("short IPC path");

    // Keep the currently authorised old owner live while the operator stages
    // the replacement. This is the authorization/fencing witness: the
    // replacement is published for the existing device, not as a new device.
    let old_log = fixture.work.join("same-device-old.log");
    let mut old_process = start_connector(&fixture, &fixture.client_config, &old_log);
    let old_session = ready(&fixture, &mut old_process, &old_log, None).await;
    let old_payload = format!("m6c56-old-{}", fixture.nonce);
    let old_body = echo_until_ready(&fixture, &token, &old_payload).await;
    assert_eq!(
        String::from_utf8_lossy(&old_body),
        format!("{}{old_payload}", CANARY)
    );

    let (successor_dir, csr) = prepare_successor(&fixture);
    // X.509 timestamps have second precision. Even if issuance happens in
    // one second, each successor must outlive its predecessor (24h initially)
    // and expire before the two-day CA. Keep the untrusted control identical.
    let issued = Utc::now();
    let first_expiry = issued + ChronoDuration::hours(30);
    let second_expiry = issued + ChronoDuration::hours(36);
    let (rogue_ca, rogue_ca_key) = issue_ca(&successor_dir, "rogue");
    let rogue_certificate = successor_dir.join("rogue-cert.pem");
    issue_certificate(
        &fixture,
        &csr,
        &rogue_ca,
        &rogue_ca_key,
        &rogue_certificate,
        first_expiry,
    );
    let successor_credential = Uuid::new_v4();
    let rogue_record = successor_dir.join("rogue-credential.toml");
    let rogue_overlap = Utc::now() + HANDOFF_OVERLAP;
    write_credential_record(
        &rogue_record,
        tenant,
        fixture.device,
        owner,
        old_credential,
        successor_credential,
        "rogue-cert.pem",
        rogue_overlap,
    );

    // The operator preflight must reject an externally issued certificate
    // that is not rooted in the configured device CA, before Redis is read or
    // written. Observe durable changes separately from live owner leases.
    let initial_generation = namespace_get(&fixture, "meta:catalog_generation");
    let initial_expiry = credential_field(
        &fixture,
        tenant,
        fixture.device,
        old_credential,
        "expires_at_us",
    );
    let preflight = refused_output(
        &fixture,
        "untrusted successor preflight",
        &mut add_credential_command(&fixture, &rogue_record, true),
    );
    let preflight_text = format!(
        "{}{}",
        String::from_utf8_lossy(&preflight.stdout),
        String::from_utf8_lossy(&preflight.stderr)
    )
    .to_ascii_lowercase();
    assert!(
        preflight_text.contains("certificate")
            || preflight_text.contains("issuer")
            || preflight_text.contains("ca"),
        "untrusted preflight should identify certificate trust, got: {preflight_text}"
    );
    assert_eq!(
        namespace_get(&fixture, "meta:catalog_generation"),
        initial_generation,
        "untrusted preflight must not change the catalog"
    );

    // Carry the same CSR to the configured external issuer. Leave the
    // original profile untouched until the catalog accepts the successor.
    let trusted_certificate = successor_dir.join("new-cert.pem");
    issue_certificate(
        &fixture,
        &csr,
        &fixture.device_ca,
        &fixture.device_ca_key,
        &trusted_certificate,
        first_expiry,
    );
    // Redis must refuse a valid certificate paired with the wrong owner.
    let bad_owner = Uuid::new_v4();
    let bad_owner_record = successor_dir.join("bad-owner-credential.toml");
    let bad_owner_overlap = Utc::now() + HANDOFF_OVERLAP;
    write_credential_record(
        &bad_owner_record,
        tenant,
        fixture.device,
        bad_owner,
        old_credential,
        successor_credential,
        "new-cert.pem",
        bad_owner_overlap,
    );
    let bad_owner_result = refused_output(
        &fixture,
        "unauthorised owner",
        &mut add_credential_command(&fixture, &bad_owner_record, false),
    );
    let bad_owner_text = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_owner_result.stdout),
        String::from_utf8_lossy(&bad_owner_result.stderr)
    )
    .to_ascii_lowercase();
    assert!(
        bad_owner_text.contains("owner")
            || bad_owner_text.contains("member")
            || bad_owner_text.contains("user"),
        "unauthorised owner should be named safely: {bad_owner_text}"
    );
    assert_eq!(
        credential_ids(&fixture, tenant, fixture.device),
        vec![old_credential],
        "a refused owner must not publish a credential"
    );

    assert_eq!(
        namespace_get(&fixture, "meta:catalog_generation"),
        initial_generation
    );
    assert_eq!(
        credential_field(
            &fixture,
            tenant,
            fixture.device,
            old_credential,
            "expires_at_us"
        ),
        initial_expiry
    );
    let overlap_until = Utc::now() + HANDOFF_OVERLAP;
    let record = successor_dir.join("credential.toml");
    write_credential_record(
        &record,
        tenant,
        fixture.device,
        owner,
        old_credential,
        successor_credential,
        "new-cert.pem",
        overlap_until,
    );
    let added = command_output(
        &fixture,
        "add-credential",
        &mut add_credential_command(&fixture, &record, false),
    );
    let added_text = format!(
        "{}{}",
        String::from_utf8_lossy(&added.stdout),
        String::from_utf8_lossy(&added.stderr)
    );
    assert!(
        added_text.contains(&successor_credential.to_string())
            && added_text.contains(&old_credential.to_string()),
        "add-credential must identify both credentials: {added_text}"
    );
    let ids = credential_ids(&fixture, tenant, fixture.device);
    assert_eq!(
        ids.len(),
        2,
        "same device must now have old and new credentials"
    );
    let assert_catalog_expiry = |credential, expected: DateTime<Utc>| {
        let stored = credential_field(
            &fixture,
            tenant,
            fixture.device,
            credential,
            "expires_at_us",
        )
        .expect("successor credential expiry");
        assert_eq!(
            stored,
            (expected.timestamp() * 1_000_000).to_string(),
            "catalog must preserve the certificate’s whole-second notAfter"
        );
    };
    assert_catalog_expiry(successor_credential, first_expiry);
    let old_expiry = credential_field(
        &fixture,
        tenant,
        fixture.device,
        old_credential,
        "expires_at_us",
    )
    .expect("old credential expiry");
    let overlap_us = overlap_until.timestamp_micros();
    assert_eq!(
        old_expiry,
        overlap_us.to_string(),
        "old credential ends at overlap"
    );
    let old_spki = credential_field(
        &fixture,
        tenant,
        fixture.device,
        old_credential,
        "spki_fingerprint",
    )
    .expect("old SPKI");
    let new_spki = credential_field(
        &fixture,
        tenant,
        fixture.device,
        successor_credential,
        "spki_fingerprint",
    )
    .expect("new SPKI");
    assert_ne!(old_spki, new_spki, "renewal must use a fresh key");
    assert_eq!(
        credential_field(
            &fixture,
            tenant,
            fixture.device,
            successor_credential,
            "active"
        )
        .as_deref(),
        Some("1")
    );

    // Complete the real two-phase client renewal on the same profile while
    // the running supervisor still pins the old pair.
    command_output(
        &fixture,
        "install the registered successor",
        Command::new(&fixture.client_bin)
            .args(["credentials", "renew", "--config"])
            .arg(&fixture.client_config)
            .args(["--certificate", "new-cert.pem"]),
    );
    // The old pair remains usable during the explicit overlap, proving that
    // publishing the successor did not revoke an in-flight owner abruptly.
    let during_overlap = echo_until_ready(
        &fixture,
        &token,
        &format!("m6c56-during-overlap-{}", fixture.nonce),
    )
    .await;
    assert!(String::from_utf8_lossy(&during_overlap).starts_with(CANARY));
    stop_connector(&fixture, &fixture.client_config, &mut old_process).await;

    // A fresh process presents only the new key. Its owner epoch and session
    // must both advance, while the original service/grant continues to work.
    let new_log = fixture.work.join("same-device-new.log");
    let mut new_process = start_connector(&fixture, &fixture.client_config, &new_log);
    let new_session = ready(&fixture, &mut new_process, &new_log, Some(&old_session)).await;
    assert!(
        new_session.epoch > old_session.epoch,
        "handoff must use a fresh epoch"
    );
    let new_payload = format!("m6c56-new-{}", fixture.nonce);
    let new_body = echo_until_ready(&fixture, &token, &new_payload).await;
    assert_eq!(
        String::from_utf8_lossy(&new_body),
        format!("{}{new_payload}", CANARY),
        "the successor must retain the original service grant"
    );

    // Cross the predecessor's real catalog deadline while the successor is
    // live. A new-key request still works after the old deadline.
    let wait_ms = (overlap_until - Utc::now()).num_milliseconds().max(0) as u64 + 500;
    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    let after_deadline_payload = format!("m6c56-after-old-deadline-{}", fixture.nonce);
    let after_deadline = echo_until_ready(&fixture, &token, &after_deadline_payload).await;
    assert_eq!(
        String::from_utf8_lossy(&after_deadline),
        format!("{}{after_deadline_payload}", CANARY),
        "successor remains authorised at the predecessor deadline"
    );
    stop_connector(&fixture, &fixture.client_config, &mut new_process).await;

    // Once no owner slot can mask the identity result, the old certificate is
    // refused before its one-day X.509 expiry because the catalog expiry was
    // shortened atomically by add-credential.
    let old_config = successor_dir.join("previous.toml");
    let previous = fs::read_to_string(&fixture.client_config)
        .expect("existing profile")
        .replace(
            "credentials/device-key.pem",
            "credentials/device-key.pem.renew-previous",
        )
        .replace(
            "credentials/device-cert-chain.pem",
            "credentials/device-cert-chain.pem.renew-previous",
        );
    fs::write(&old_config, previous).expect("predecessor check profile");
    expect_identity_refusal(
        "old credential after overlap",
        &fixture.client_bin,
        &old_config,
    );
    assert_eq!(
        credential_field(
            &fixture,
            tenant,
            fixture.device,
            successor_credential,
            "active"
        )
        .as_deref(),
        Some("1"),
        "successor remains active after old credential expiry"
    );

    // Keep the first successor live while publishing a second successor. This
    // exercises the incumbent path: its pinned old key must be closed by the
    // relay after the predecessor deadline, and its automatic reconnect with
    // that same key must become the terminal identity refusal. The first
    // rotation above deliberately retains the explicit orderly stop/start
    // handoff; this second rotation covers expiry-driven retirement as well.
    let incumbent_config = save_incumbent_profile(&fixture, &ipc);
    let incumbent_log = fixture.work.join("same-device-incumbent.log");
    let mut incumbent_process = start_connector(&fixture, &incumbent_config, &incumbent_log);
    let incumbent_session = ready(
        &fixture,
        &mut incumbent_process,
        &incumbent_log,
        Some(&new_session),
    )
    .await;
    let incumbent_payload = format!("m6c56-incumbent-{}", fixture.nonce);
    let incumbent_body = echo_until_ready(&fixture, &token, &incumbent_payload).await;
    assert_eq!(
        String::from_utf8_lossy(&incumbent_body),
        format!("{}{incumbent_payload}", CANARY),
        "the incumbent successor must retain the original grant before expiry"
    );

    let (successor_two_dir, csr_two) = prepare_successor_named(&fixture, "successor-2.csr");
    // Use the configured external issuer for the real successor, matching the
    // first handoff's trust boundary while retaining a distinct key.
    let trusted_successor_two_certificate = successor_two_dir.join("trusted-cert-2.pem");
    issue_certificate(
        &fixture,
        &csr_two,
        &fixture.device_ca,
        &fixture.device_ca_key,
        &trusted_successor_two_certificate,
        second_expiry,
    );
    let successor_two_credential = Uuid::new_v4();
    let overlap_until_two = Utc::now() + HANDOFF_OVERLAP;
    assert!(
        overlap_until_two > overlap_until,
        "the incumbent regression must use a later predecessor deadline"
    );
    let record_two = successor_two_dir.join("credential-2.toml");
    write_credential_record(
        &record_two,
        tenant,
        fixture.device,
        owner,
        successor_credential,
        successor_two_credential,
        "trusted-cert-2.pem",
        overlap_until_two,
    );
    command_output(
        &fixture,
        "add second credential",
        &mut add_credential_command(&fixture, &record_two, false),
    );
    assert_catalog_expiry(successor_two_credential, second_expiry);
    command_output(
        &fixture,
        "install the second registered successor",
        Command::new(&fixture.client_bin)
            .args(["credentials", "renew", "--config"])
            .arg(&fixture.client_config)
            .args(["--certificate", "trusted-cert-2.pem"]),
    );
    let during_second_overlap = echo_until_ready(
        &fixture,
        &token,
        &format!("m6c56-during-second-overlap-{}", fixture.nonce),
    )
    .await;
    assert!(String::from_utf8_lossy(&during_second_overlap).starts_with(CANARY));

    let near_deadline_wait = (overlap_until_two - Utc::now())
        .num_milliseconds()
        .saturating_sub(2_000)
        .max(0) as u64;
    tokio::time::sleep(Duration::from_millis(near_deadline_wait)).await;
    let near_deadline_payload = format!("m6c56-near-second-deadline-{}", fixture.nonce);
    let near_deadline_body = echo_once(&fixture, &token, &near_deadline_payload).await;
    assert_eq!(
        String::from_utf8_lossy(&near_deadline_body),
        format!("{}{near_deadline_payload}", CANARY)
    );
    let wait_ms = (overlap_until_two - Utc::now()).num_milliseconds().max(0) as u64 + 500;
    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    wait_for_expired_incumbent(&mut incumbent_process, &incumbent_log).await;

    // The old successor is now the predecessor of the second rotation. Its
    // persisted pair must still be refused on a fresh reconnect, while the
    // current profile (same device ID, new key) claims a strictly newer epoch.
    expect_identity_refusal(
        "incumbent credential after second overlap",
        &fixture.client_bin,
        &incumbent_config,
    );
    let fresh_log = fixture.work.join("same-device-fresh-after-incumbent.log");
    let mut fresh_process = start_connector(&fixture, &fixture.client_config, &fresh_log);
    let fresh_session = ready(
        &fixture,
        &mut fresh_process,
        &fresh_log,
        Some(&incumbent_session),
    )
    .await;
    assert!(
        fresh_session.epoch > incumbent_session.epoch,
        "fresh same-device session must claim a higher epoch after expiry retirement"
    );
    let fresh_payload = format!("m6c56-fresh-after-incumbent-{}", fixture.nonce);
    let fresh_body = echo_until_ready(&fixture, &token, &fresh_payload).await;
    assert_eq!(
        String::from_utf8_lossy(&fresh_body),
        format!("{}{fresh_payload}", CANARY),
        "the second successor must retain the original service grant"
    );
    stop_connector(&fixture, &fixture.client_config, &mut fresh_process).await;
    println!(
        "m6c56-same-device ok nonce={} namespace={} preflight_untrusted=true \
         owner_authorized=true same_device=true fresh_key=true old_session={} \
         new_session={} epoch={} original_grant=true old_deadline_crossed=true \
         old_refused=true incumbent_expired=true incumbent_session={} \
         fresh_session={} fresh_epoch={} second_old_refused=true",
        fixture.nonce,
        fixture.namespace,
        old_session.id,
        new_session.id,
        new_session.epoch,
        incumbent_session.id,
        fresh_session.id,
        fresh_session.epoch
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m6-provisioning-verify.sh"]
async fn m6c56_same_device_new_key_handoff_uses_add_credential() {
    tokio::time::timeout(HANDOFF_TIMEOUT, drill())
        .await
        .expect("bounded same-device credential handoff");
}
