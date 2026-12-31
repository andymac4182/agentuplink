//! Exercise the shipped exit binary against the same certificate-only
//! gateway as the embedding tests, using the checked-in example profile.

use super::*;
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    process::Stdio,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses the stock exit binary built by scripts/verify-viewer-mtls.sh"]
async fn viewer_mtls_cli_resolves_both_identities_and_exercises_the_example() {
    let binary = std::env::var_os("TUNNEL_EXIT_NODE_BIN").expect("stock exit binary");
    let deployment = super::super::deploy(&["localhost"]).await;
    let viewer = ViewerFiles::issue("stock-exit");
    let mut edge = ViewerTerminator::open(
        &deployment,
        &viewer,
        Behavior::Relay(deployment.ingress.clone()),
    )
    .await;

    // Keep the supervisor socket below the Unix path limit even if TMPDIR
    // includes the full build path. The process runs one level above the
    // profile so opening relative paths from its working directory fails.
    let root = tempfile::Builder::new()
        .prefix("uplink-")
        .tempdir_in("/tmp")
        .unwrap();
    let credentials = root.path().join("profile/credentials");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&credentials)
        .unwrap();
    let device = deployment.device();
    for (name, pem) in [
        ("device-cert-chain.pem", &device.certificate.certificate_pem),
        ("device-key.pem", &device.certificate.private_key_pem),
        (
            "gateway-server-ca.pem",
            &deployment.pki.server_ca.certificate_pem,
        ),
    ] {
        write_private_file(&credentials.join(name), pem);
    }
    fs::copy(
        &viewer.certificate_path,
        credentials.join("viewer-cert-chain.pem"),
    )
    .unwrap();
    let key = credentials.join("viewer-key.pem");
    fs::copy(&viewer.key_path, &key).unwrap();
    let profile = include_str!("../../../../examples/viewer-mtls-client.toml")
        .replace(
            "33333333-3333-4333-8333-333333333333",
            &device.id.to_string(),
        )
        .replace(
            "44444444-4444-4444-8444-444444444444",
            &deployment.service().to_string(),
        )
        .replace(
            "relay.example.test",
            &format!("localhost:{}{PREFIX}", edge.address.port()),
        );
    fs::write(root.path().join("profile/client.toml"), profile).unwrap();

    let exit = |verb: &str| {
        let mut cmd = Command::new(&binary);
        cmd.current_dir(root.path())
            .args([verb, "--config", "profile/client.toml", "--json"])
            .stdin(Stdio::null())
            .kill_on_drop(true);
        cmd
    };
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let refused = timeout(BUDGET, exit("connect").arg("--no-reconnect").output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refused.status.code(), Some(3));
    for output in [refused.stdout, refused.stderr] {
        let text = String::from_utf8_lossy(&output);
        assert!(!text.contains("viewer-key.pem") && !text.contains("-----BEGIN"));
    }
    assert!(matches!(
        edge.tls.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let checked = timeout(BUDGET, exit("doctor").output())
        .await
        .unwrap()
        .unwrap();
    assert!(checked.status.success(), "offline credential validation");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(report["result"]["viewer_mtls"]["status"], "ok");
    assert_eq!(
        report["result"]["expiry"]["viewer_certificate"]["certificates"],
        2
    );

    let mut process = exit("connect")
        .arg("--no-reconnect")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(process.stdout.take().unwrap()).lines();
    timeout(BUDGET, async {
        while let Some(line) = lines.next_line().await.unwrap() {
            assert!(!line.contains("viewer-key.pem") && !line.contains("-----BEGIN"));
            let event: serde_json::Value = serde_json::from_str(&line).unwrap();
            if event["result"]["state"] == "ready" {
                return;
            }
        }
        panic!("stock exit stopped before ready");
    })
    .await
    .expect("stock exit admission");
    let tls = [edge.next_tls().await, edge.next_tls().await];
    for observation in &tls {
        assert_verified_viewer(observation);
    }
    let heads = edge.device_heads(2).await;
    assert_has_control_and_data(&heads);
    assert_tls_matches_requests(&tls, &heads);
    assert_device_heads_have_no_gateway_credential(&heads);
    let payload = b"stock CLI without a broker";
    assert_eq!(
        deployment.echo(payload).await,
        (axum::http::StatusCode::OK, payload.to_vec())
    );
    let stopped = timeout(BUDGET, exit("disconnect").output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        stopped.status.success(),
        "ordered disconnect over local IPC"
    );
    assert!(
        timeout(BUDGET, process.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    edge.stop().await;
    deployment.running.shutdown().await.expect("relay shutdown");
}
