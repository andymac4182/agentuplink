//! #403: the shipped relay process owns one HTTP/1.1 origin behind a
//! synthetic TLS terminator, while Redis remains TLS protected.

use super::*;

async fn status(fixture: &Provisioned, path: &str) -> u16 {
    consumer_request(
        fixture.consumer,
        &fixture.pki.ca_pem,
        "GET",
        path,
        "",
        &[],
        b"",
    )
    .await
    .unwrap_or_else(|error| panic!("proxy-terminated GET {path}: {error}"))
    .0
}

async fn wait_for_status(fixture: &Provisioned, path: &str, expected: u16) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let current = status(fixture, path).await;
        if current == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "proxy-terminated {path} stayed {current}, expected {expected}; relay log: {:?}",
            fixture.relay_log.try_iter().collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn echo(fixture: &Provisioned, token: &str, payload: &str) {
    let path = format!(
        "/v1/devices/{}/services/{}/echo",
        fixture.device, fixture.service
    );
    let (status, body) = consumer_post(
        fixture.consumer,
        &fixture.pki.ca_pem,
        &path,
        token,
        payload.as_bytes(),
    )
    .await
    .unwrap_or_else(|error| panic!("proxy-terminated echo: {error}"));
    assert_eq!(status, 200, "proxy-terminated echo response: {body:?}");
    assert_eq!(
        body,
        format!("{CANARY}{payload}").as_bytes(),
        "real echo returned the device canary and exact payload"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL and TUNNEL_EXIT_NODE_BIN; run by scripts/m7-proxy-terminated-verify.sh"]
async fn m7_proxy_terminated_stock_process_provisions_echo_and_recovers() {
    let mut fixture = provision_and_serve_with(
        "m7-proxy-terminated",
        Some(FAST_ROTATION),
        ServiceKind::Echo,
        ProvisionOptions {
            skip_stage_cases: true,
            proxy_terminated: true,
            ..ProvisionOptions::default()
        },
    )
    .await;

    // check-serve-config is the shipped, inert preflight. Provisioning above
    // also ran against this profile, then proved `serve` refuses before first
    // activation and while the activated namespace is still unprovisioned.
    let checked = stdout(&step(
        "proxy-terminated check-serve-config",
        Command::new(&fixture.relay_bin)
            .args(["check-serve-config", "--config"])
            .arg(&fixture.relay_config),
    ));
    assert!(
        checked.contains("Proxy-terminated single-node serving configuration is valid")
            && checked.contains("protocol=http/1.1"),
        "proxy-terminated preflight output: {checked}"
    );

    // The origin is reachable only from the configured proxy source. A
    // direct loopback client reaches TCP but is closed before HTTP dispatch.
    let origin = fixture.proxy_origin.expect("configured origin socket");
    // Without a second loopback address the proxy and the direct client
    // have the same source. Exercise exactly the same rejection with a
    // different allowlist before starting the positive control.
    let single_loopback = fixture.consumer.ip() == origin.ip();
    if single_loopback {
        m6c65_stop_relay(&mut fixture.relay);
        let mut untrusted: toml::Table =
            toml::from_str(&fs::read_to_string(&fixture.relay_config).unwrap()).unwrap();
        untrusted["proxy_terminated"]["trusted_proxy_cidrs"] =
            toml::Value::try_from(["127.0.0.2/32"]).unwrap();
        let path = fixture.work.join("deny-source.toml");
        fs::write(&path, toml::to_string(&untrusted).unwrap()).unwrap();
        (fixture.relay, fixture.relay_log) = start_serve(&fixture.relay_bin, &path);
    }
    let mut direct = TcpStream::connect(origin)
        .await
        .expect("connect directly to protected origin");
    let mut byte = [0_u8; 1];
    let eof = tokio::time::timeout(
        Duration::from_secs(1),
        tokio::io::AsyncReadExt::read(&mut direct, &mut byte),
    )
    .await
    .expect("direct origin refusal is bounded")
    .expect("direct origin read");
    assert_eq!(eof, 0, "untrusted origin source received an HTTP response");
    if single_loopback {
        m6c65_stop_relay(&mut fixture.relay);
        (fixture.relay, fixture.relay_log) = start_serve(&fixture.relay_bin, &fixture.relay_config);
    }

    let token = access_token(&fixture.issuer_key, &fixture.subject);
    let client_log = fixture.work.join("proxy-device-connect.log");
    let client_stderr = fixture.work.join("proxy-device-connect.stderr.log");
    let device = Running(
        Command::new(&fixture.client_bin)
            .args(["connect", "--config"])
            .arg(&fixture.client_config)
            .arg("--json")
            .env("RUST_LOG", "info")
            .stdout(Stdio::from(
                fs::File::create(&client_log).expect("device log"),
            ))
            .stderr(Stdio::from(
                fs::File::create(&client_stderr).expect("device stderr log"),
            ))
            .spawn()
            .expect("start stock exit node"),
    );
    let path = format!(
        "/v1/devices/{}/services/{}/echo",
        fixture.device, fixture.service
    );
    let warm_deadline = Instant::now() + STEP_DEADLINE;
    loop {
        let attempt = consumer_post(
            fixture.consumer,
            &fixture.pki.ca_pem,
            &path,
            &token,
            b"proxy-warm",
        )
        .await;
        if matches!(&attempt, Ok((200, body)) if body == format!("{CANARY}proxy-warm").as_bytes()) {
            break;
        }
        assert!(
            Instant::now() < warm_deadline,
            "stock echo did not start through TLS proxy: {attempt:?}; client log: {}; stderr: {}",
            fs::read_to_string(&client_log).unwrap_or_default(),
            fs::read_to_string(&client_stderr).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The stock caller path still refuses an absent/empty bearer identity.
    let (unauthenticated, _) = consumer_post(
        fixture.consumer,
        &fixture.pki.ca_pem,
        &path,
        "",
        b"no-caller-token",
    )
    .await
    .expect("unauthenticated caller gets a response");
    assert_eq!(unauthenticated, 401, "caller without auth was admitted");
    let (unconfigured_host, _, _) = consumer_request(
        fixture.consumer,
        &fixture.pki.ca_pem,
        "GET",
        "/livez",
        "",
        &[("host", "unconfigured.invalid")],
        b"",
    )
    .await
    .expect("unconfigured Host gets a response");
    assert_eq!(
        unconfigured_host, 421,
        "request Host selected an unconfigured relay hostname"
    );

    // One negotiated protocol key proof succeeds for control and data. Both
    // data sockets rotate twice without leaving their original device session.
    let initial_sessions = connect_sessions_and_rotations(&client_log).0;
    assert_eq!(initial_sessions.len(), 1, "one initial device session");
    let rotation_deadline = Instant::now() + Duration::from_secs(25);
    let mut echoes = 0_u64;
    let rotations = loop {
        assert!(
            Instant::now() < rotation_deadline,
            "two data rotations did not complete; client log: {}; stderr: {}",
            fs::read_to_string(&client_log).unwrap_or_default(),
            fs::read_to_string(&client_stderr).unwrap_or_default()
        );
        let payload = format!("rotation-echo-{echoes}");
        echo(&fixture, &token, &payload).await;
        echoes += 1;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let (sessions, rotations) = connect_sessions_and_rotations(&client_log);
        assert_eq!(sessions.len(), 1, "rotation opened a second session");
        if rotations >= 2 {
            break rotations;
        }
    };

    assert_eq!(status(&fixture, "/livez").await, 200);
    assert_eq!(status(&fixture, "/readyz").await, 200);
    fixture.redis_tls.stop().await;
    wait_for_status(&fixture, "/readyz", 503).await;
    assert_eq!(
        status(&fixture, "/livez").await,
        200,
        "Redis loss changed process liveness"
    );
    fixture.redis_tls.restart().await;
    wait_for_status(&fixture, "/readyz", 200).await;

    // Restarting the TLS terminator closes both existing device sockets. The
    // stock client's retry path must reconnect and serve a fresh echo.
    fixture
        .proxy
        .as_mut()
        .expect("synthetic TLS terminator")
        .stop()
        .await;
    fixture
        .proxy
        .as_mut()
        .expect("synthetic TLS terminator")
        .restart()
        .await;
    let reconnect_deadline = Instant::now() + STEP_DEADLINE;
    loop {
        let attempt = consumer_post(
            fixture.consumer,
            &fixture.pki.ca_pem,
            &path,
            &token,
            b"after-proxy-reconnect",
        )
        .await;
        if let Ok((200, body)) = attempt
            && body == format!("{CANARY}after-proxy-reconnect").as_bytes()
        {
            break;
        }
        assert!(
            Instant::now() < reconnect_deadline,
            "device did not reconnect after proxy reset; client log: {}; stderr: {}",
            fs::read_to_string(&client_log).unwrap_or_default(),
            fs::read_to_string(&client_stderr).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (sessions, _) = connect_sessions_and_rotations(&client_log);
    assert!(
        sessions.len() >= 2,
        "proxy reset did not create a new session"
    );

    drop(device);
    m6c65_stop_relay(&mut fixture.relay);
    println!(
        "m7-proxy-terminated-process ok nonce={} namespace={} real_echo=true missing_caller_auth=401 unconfigured_host=421 source_cidr_refused=true rotations={} reconnect_sessions={} redis_ready=503_live=200 recovered=true clean_sigterm=true",
        fixture.nonce,
        fixture.namespace,
        rotations,
        sessions.len()
    );
}
