//! Caller policies over a real relay, TLS Redis and exit. Only the test
//! issuer and credentials are synthetic. Never print tokens on failure.

use super::*;
use futures_util::{SinkExt, StreamExt};
use std::os::unix::fs::DirBuilderExt;
use tokio::time::timeout;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Error as WsError, Message, client::IntoClientRequest},
};

const TENANT: &str = "11111111-1111-4111-8111-111111111111";
const PERSON: &str = "people.example";
const STAFF: &str = "staff.example";
const SERVICE: &str = "workload.example";
const DESTINATION: &str = "relay.example";
const PAYLOAD: &str = "synthetic-echo";

type Stream = WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

pub(super) struct Example {
    _process: Running,
    key: jsonwebtoken::EncodingKey,
    fixtures: serde_json::Value,
    log: PathBuf,
}

impl Example {
    pub(super) async fn launch(dir: &Path, socket: &Path, pin: Option<&str>) -> Self {
        let binary =
            env::var_os("TUNNEL_CALLER_VERIFIER_BIN").expect("fresh caller_verifier example");
        let fixture_file = dir.join("fixtures.json");
        let mut generate = Command::new(&binary);
        generate.arg("--generate-fixtures").arg(&fixture_file);
        if let Some(pin) = pin {
            generate.args(["--proxy-spki-sha256", pin]);
        }
        step("generate verifier fixtures", &mut generate);
        let fixtures = serde_json::from_slice(&fs::read(&fixture_file).unwrap()).unwrap();
        let pair = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let public = dir.join("workload.pub");
        fs::write(&public, pair.public_key_pem()).unwrap();
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(pair.serialize_pem().as_bytes()).unwrap();
        let log = dir.join("verifier.log");
        let output = fs::File::create(&log).unwrap();
        let mut process = Running(
            Command::new(binary)
                .arg("--socket")
                .arg(socket)
                .arg("--public-key")
                .arg(public)
                .arg("--fixtures")
                .arg(fixture_file)
                .stdout(output.try_clone().unwrap())
                .stderr(output)
                .spawn()
                .unwrap(),
        );
        timeout(STEP_DEADLINE, async {
            while !socket.exists() {
                assert!(
                    process.0.try_wait().unwrap().is_none(),
                    "verifier exited before bind"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("verifier socket");
        Self {
            _process: process,
            fixtures,
            key,
            log,
        }
    }

    fn credential(&self, role: &str, field: &str) -> &str {
        self.fixtures[role][field]
            .as_str()
            .expect("opaque fixture value")
    }

    pub(super) fn token(&self) -> String {
        issue(
            &self.key,
            SERVICE,
            DESTINATION,
            "workload.example/key-1",
            60,
        )
    }

    pub(super) fn check_log(&self, secrets: &[&str]) {
        let log = fs::read_to_string(&self.log).unwrap();
        for secret in secrets {
            assert!(
                !log.contains(secret),
                "credential appeared in verifier output"
            );
        }
    }
}

fn issue(
    key: &jsonwebtoken::EncodingKey,
    issuer: &str,
    audience: &str,
    kid: &str,
    ttl: i64,
) -> String {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(kid.into());
    let now = chrono::Utc::now().timestamp();
    jsonwebtoken::encode(
        &header,
        &serde_json::json!({
            "iss":issuer, "aud":audience, "iat":now + ttl.min(0) - i64::from(ttl <= 0),
            "exp":now+ttl, "jti":Uuid::new_v4(), "sub":"user-1"
        }),
        key,
    )
    .expect("sign synthetic service credential")
}

async fn wait_for_device(device: &Device) {
    timeout(STEP_DEADLINE, async {
        while connect_sessions_and_rotations(&device.log).0.is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("device registered");
}

pub(super) fn verifier_directory() -> Workdir {
    // Keep the socket path short even on macOS with a long TMPDIR.
    let path = PathBuf::from("/tmp").join(format!("caller-{}", Uuid::new_v4().simple()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    Workdir(path)
}

async fn start(socket: &Path) -> Provisioned {
    provision_and_serve_with(
        "caller",
        None,
        ServiceKind::Echo,
        ProvisionOptions {
            caller: Some((socket.to_owned(), rustix::process::geteuid().as_raw())),
            skip_stage_cases: true,
            ..ProvisionOptions::default()
        },
    )
    .await
}

fn user_records(f: &Provisioned, tenant: &str, id: Uuid, issuer: &str, subject: &str) -> PathBuf {
    let path = f.work.join("caller-user.toml");
    fs::write(
        &path,
        format!(
            "[user]\ntenant = '{tenant}'\nid = '{id}'\ndisplay_name = 'Synthetic caller'\n\
         external_identity = {{ issuer = '{issuer}', subject = '{subject}' }}\n"
        ),
    )
    .unwrap();
    path
}

fn add_user(f: &Provisioned, issuer: &str, subject: &str) -> Uuid {
    let id = Uuid::new_v4();
    let path = user_records(f, TENANT, id, issuer, subject);
    let result = relay_change(
        f,
        "add caller",
        &["add-user", "--records", path.to_str().unwrap()],
    );
    assert!(result.contains(&id.to_string()));
    id
}

async fn assert_isolated_subject(f: &Provisioned) {
    use tunnel_catalog::{Catalog, CatalogError, TenantRecord};
    use tunnel_relay::{
        ServeFile, catalog_changes::plan_add_user_for_config, startup::open_catalog,
    };

    let config = ServeFile::parse(&fs::read_to_string(&f.relay_config).unwrap())
        .unwrap()
        .config;
    let catalog = open_catalog(&config).await.unwrap();
    let tenant = TenantRecord {
        tenant_id: Uuid::new_v4(),
        display_name: "Other tenant".into(),
        active: true,
    };
    let member = Uuid::new_v4();
    let plan = |issuer| {
        let path = user_records(f, &tenant.tenant_id.to_string(), member, issuer, "user-1");
        plan_add_user_for_config(&path, &config).unwrap()
    };
    // A second tenant cannot take an already-bound identity.
    let same = plan(PERSON);
    assert!(matches!(
        catalog
            .add_tenant(&tenant, &same.user, &same.identity, &same.membership)
            .await,
        Err(CatalogError::Conflict(_))
    ));
    // A different verified provider may name the same subject in that
    // tenant, but it cannot address this tenant or inherit this grant.
    let other = plan(STAFF);
    catalog
        .add_tenant(&tenant, &other.user, &other.identity, &other.membership)
        .await
        .unwrap();
    let primary: Uuid = TENANT.parse().unwrap();
    for (identity, home, foreign, expected_access) in [
        (same.identity, primary, tenant.tenant_id, true),
        (other.identity, tenant.tenant_id, primary, false),
    ] {
        assert!(
            catalog
                .resolve_consumer(&identity.issuer, &identity.subject, Some(foreign))
                .await
                .unwrap()
                .is_none()
        );
        let principal = catalog
            .resolve_consumer(&identity.issuer, &identity.subject, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(principal.tenant_id, home);
        let now = chrono::Utc::now();
        let grant = catalog
            .authorize(&principal, f.device, f.service, now, now)
            .await
            .unwrap();
        assert_eq!(grant.is_some(), expected_access);
    }
}

fn grant(f: &Provisioned, id: Uuid) {
    let path = f.work.join("caller-grant.toml");
    fs::write(
        &path,
        format!(
            "[grant]\ntenant = '{TENANT}'\nuser = '{id}'\ndevice = '{}'\n\
         service = '{}'\noperations = ['echo:invoke']\n",
            f.device, f.service
        ),
    )
    .unwrap();
    relay_change(
        f,
        "grant caller echo",
        &["set-grant", "--records", path.to_str().unwrap()],
    );
}

fn revoke(f: &Provisioned, id: Uuid) {
    relay_change(
        f,
        "revoke caller echo",
        &[
            "revoke-grant",
            "--tenant",
            TENANT,
            "--user",
            &id.to_string(),
            "--device",
            &f.device.to_string(),
            "--service",
            &f.service.to_string(),
        ],
    );
}

fn path(f: &Provisioned, call: &str) -> String {
    format!("/v1/devices/{}/services/{}/{call}", f.device, f.service)
}

async fn call(f: &Provisioned, bearer: &str, extra: &[(&str, &str)], h2: bool) -> u16 {
    let path = path(f, "echo");
    let (status, _, body) = if h2 {
        consumer_request_h2(
            f.consumer,
            &f.pki.ca_pem,
            "POST",
            &path,
            bearer,
            extra,
            PAYLOAD.as_bytes(),
        )
        .await
    } else {
        consumer_request(
            f.consumer,
            &f.pki.ca_pem,
            "POST",
            &path,
            bearer,
            extra,
            PAYLOAD.as_bytes(),
        )
        .await
    }
    .expect("HTTPS request failed");
    if status == 200 {
        assert!(
            body == format!("{CANARY}{PAYLOAD}").as_bytes(),
            "unexpected device response"
        );
    }
    assert!(
        bearer.is_empty()
            || !body
                .windows(bearer.len())
                .any(|window| window == bearer.as_bytes())
    );
    status
}

async fn upgrade(
    f: &Provisioned,
    bearer: &str,
    extra: &[(&str, &str)],
    tls: &rustls::ClientConfig,
) -> Result<Stream, u16> {
    timeout(STEP_DEADLINE, async {
        let tcp = TcpStream::connect(f.consumer).await.unwrap();
        let socket = TlsConnector::from(Arc::new(tls.clone()))
            .connect(f.consumer.ip().to_string().try_into().unwrap(), tcp)
            .await
            .expect("consumer TLS handshake");
        let mut request = format!("wss://{}{}", f.consumer, path(f, "stream"))
            .into_client_request()
            .unwrap();
        let headers = request.headers_mut();
        headers.insert("authorization", format!("Bearer {bearer}").parse().unwrap());
        headers.insert(
            "sec-websocket-protocol",
            "agent-tunnel.echo.v1".parse().unwrap(),
        );
        for &(key, value) in extra {
            headers.append(
                http::HeaderName::from_bytes(key.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        match tokio_tungstenite::client_async(request, socket).await {
            Ok((stream, response)) => {
                assert_eq!(response.status(), 101);
                Ok(stream)
            }
            Err(WsError::Http(response)) => Err(response.status().as_u16()),
            Err(_) => panic!("consumer WebSocket transport failed"),
        }
    })
    .await
    .expect("bounded upgrade")
}

async fn ws_echo(stream: &mut Stream) {
    let mut body = (PAYLOAD.len() as u32).to_be_bytes().to_vec();
    body.extend_from_slice(PAYLOAD.as_bytes());
    timeout(STEP_DEADLINE, async {
        stream.send(Message::Binary(body.into())).await.unwrap();
        let Some(Ok(Message::Binary(reply))) = stream.next().await else {
            panic!("no binary device echo");
        };
        let expected = format!("{CANARY}{PAYLOAD}");
        assert_eq!(reply.len(), expected.len() + 4);
        assert_eq!(reply[..4], (expected.len() as u32).to_be_bytes());
        assert!(reply[4..] == *expected.as_bytes());
    })
    .await
    .expect("bounded WebSocket echo");
}

async fn expect_stream_end(stream: &mut Stream, reason: &'static str) {
    timeout(STEP_DEADLINE, async {
        loop {
            match stream.next().await {
                None | Some(Ok(Message::Close(_))) => return,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Err(WsError::Protocol(tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake))) => return,
                _ => panic!("unexpected WebSocket event after {reason}"),
            }
        }
    }).await.expect(reason);
}

fn assert_redacted(f: &Provisioned, device: &Device, secrets: &[&str]) {
    let mut diagnostics = device.log();
    for line in f.relay_log.try_iter() {
        diagnostics.push_str(&line);
    }
    let keys = namespace_keys(f.upstream, f.database, &f.namespace);
    assert!(!keys.is_empty());
    for key in keys {
        let full = format!("tunnel-catalog:{}:{key}", f.namespace);
        diagnostics.push_str(&full);
        // Read decoded fields. A binary DUMP can compress the value.
        let kind = redis_command(f.upstream, f.database, &["TYPE", &full]);
        let command: &[&str] = match &kind[..] {
            b"+OK\r\n+string\r\n" => &["GET", &full],
            b"+OK\r\n+hash\r\n" => &["HGETALL", &full],
            b"+OK\r\n+set\r\n" => &["SMEMBERS", &full],
            b"+OK\r\n+zset\r\n" => &["ZRANGE", &full, "0", "-1"],
            b"+OK\r\n+list\r\n" => &["LRANGE", &full, "0", "-1"],
            b"+OK\r\n+stream\r\n" => &["XRANGE", &full, "-", "+"],
            b"+OK\r\n+none\r\n" => continue,
            _ => panic!("unexpected synthetic catalog record type"),
        };
        let metadata = redis_command(f.upstream, f.database, command);
        assert!(
            metadata.starts_with(b"+OK\r\n") && !metadata.starts_with(b"+OK\r\n-"),
            "read synthetic catalog record"
        );
        diagnostics.push_str(&String::from_utf8_lossy(&metadata));
    }
    for secret in secrets {
        assert!(
            !diagnostics.contains(secret),
            "credential appeared in diagnostics or catalog"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires TEST_REDIS_URL and fresh binaries, see scripts/verify-caller-auth.sh"]
async fn proxy_terminated_key_proof_and_verified_callers_share_one_stock_origin() {
    let dir = verifier_directory();
    let socket = dir.0.join("verify.sock");
    let gateway = DeviceGateway::new();
    let mut f = provision_and_serve_with(
        "caller-origin",
        Some(FAST_ROTATION),
        ServiceKind::Echo,
        ProvisionOptions {
            caller: Some((socket.clone(), rustix::process::geteuid().as_raw())),
            proxy_terminated: true,
            gateway: Some(gateway.clone()),
            skip_stage_cases: true,
            ..ProvisionOptions::default()
        },
    )
    .await;
    let verifier = Example::launch(&dir.0, &socket, None).await;
    let context = verifier.credential("user_context", "credential");
    let user = add_user(&f, PERSON, "user-1");
    grant(&f, user);
    gateway.install(&f.client_config, f.consumer);
    let device = Device::start(&f);
    wait_for_device(&device).await;
    let service = verifier.token();
    assert_eq!(call(&f, &service, &[], false).await, 200);
    let tls = consumer_tls(&f.pki.ca_pem).unwrap();
    let assertion = verifier.credential("proxy", "credential");
    // A reverse proxy permitted to reach the origin has no authority to
    // assert a service identity or redeem a gateway reference by itself.
    assert!(matches!(
        call(&f, assertion, &[("x-forwarded-user", "staff-1")], false).await,
        401 | 403
    ));
    assert!(matches!(
        upgrade(&f, &verifier.token(), &[], &tls).await,
        Err(401 | 403)
    ));
    let delegated = verifier.token();
    let mut stream = upgrade(&f, &delegated, &[("User-Context", context)], &tls)
        .await
        .expect("verified upgrade through the same proxy as the device");
    ws_echo(&mut stream).await;
    // The same delegated stream must survive a real data replacement with
    // a new broker value. The old value is no longer accepted at the proxy.
    let (sessions, rotations) = connect_sessions_and_rotations(&device.log);
    assert_eq!(sessions.len(), 1);
    gateway.refresh(&f.client_config, f.consumer);
    timeout(STEP_DEADLINE, async {
        loop {
            let (active, completed) = connect_sessions_and_rotations(&device.log);
            assert_eq!(active, sessions, "gateway renewal caused a reconnect");
            if gateway.accepted_replacement() && completed > rotations {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a rotation completed with a refreshed gateway credential");
    ws_echo(&mut stream).await;
    drop(stream);
    m6c65_stop_relay(&mut f.relay);
    let secrets = [
        &*service,
        &*delegated,
        context,
        assertion,
        &gateway.initial,
        &gateway.replacement,
    ];
    assert_redacted(&f, &device, &secrets);
    verifier.check_log(&secrets);
    println!("caller-origin ok gateway_pair=true gateway_renewal=true same_delegated_stream=true");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires TEST_REDIS_URL and fresh binaries, see scripts/verify-caller-auth.sh"]
async fn service_delegated_and_staff_policies_require_distinct_proofs_and_current_grants() {
    let dir = verifier_directory();
    let socket = dir.0.join("verify.sock");
    let f = start(&socket).await;
    let device = Device::start(&f);
    let verifier = Example::launch(&dir.0, &socket, None).await;
    let context = verifier.credential("user_context", "credential");
    let staff = verifier.credential("staff", "credential");
    let reference = verifier.credential("proxy", "credential");
    let tls = consumer_tls(&f.pki.ca_pem).unwrap();
    wait_for_device(&device).await;

    let first = verifier.token();
    assert_eq!(call(&f, &first, &[], false).await, 200);
    assert!(
        matches!(call(&f, &first, &[], true).await, 401 | 403),
        "replayed ASAP token"
    );
    let oidc = access_token(&f.issuer_key, &f.subject);
    let kid = "workload.example/key-1";
    for invalid in [
        oidc.clone(),
        staff.to_owned(),
        issue(&verifier.key, "other.example", DESTINATION, kid, 60),
        issue(&verifier.key, SERVICE, "other.example", kid, 60),
        issue(
            &verifier.key,
            SERVICE,
            DESTINATION,
            "other.example/key-1",
            60,
        ),
        issue(&f.issuer_key, SERVICE, DESTINATION, kid, 60),
        issue(&verifier.key, SERVICE, DESTINATION, kid, -1),
    ] {
        assert!(matches!(call(&f, &invalid, &[], false).await, 401 | 403));
        assert!(matches!(
            upgrade(&f, &invalid, &[("User-Context", context)], &tls).await,
            Err(401 | 403)
        ));
    }
    let duplicate = format!("Bearer {}", verifier.token());
    assert!(matches!(
        call(
            &f,
            &verifier.token(),
            &[("authorization", &duplicate)],
            true
        )
        .await,
        400 | 401 | 403
    ));
    assert!(matches!(
        call(&f, &verifier.token(), &[("User-Context", context)], false).await,
        400 | 401 | 403
    ));
    assert!(matches!(
        call(&f, reference, &[("x-service-issuer", SERVICE)], false).await,
        400 | 401 | 403
    ));

    let user_header = [("User-Context", context)];
    for headers in [
        &[][..],
        &[("User-Context", context), ("user-context", context)][..],
        &[("User-Context", staff)][..],
        &[("X-Account-Id", "user-1")][..],
        &[
            ("authorization", duplicate.as_str()),
            ("User-Context", context),
        ][..],
    ] {
        assert!(matches!(
            upgrade(&f, &verifier.token(), headers, &tls).await,
            Err(400 | 401 | 403)
        ));
    }
    // The service's asserted subject and a verified user credential grant
    // nothing until the operator provisions the user and its own grant.
    assert!(matches!(
        upgrade(&f, &verifier.token(), &user_header, &tls).await,
        Err(401 | 403)
    ));
    let person = add_user(&f, PERSON, "user-1");
    let employee = add_user(&f, STAFF, "staff-1");
    grant(&f, employee);
    assert!(matches!(
        upgrade(&f, &verifier.token(), &user_header, &tls).await,
        Err(403 | 404)
    ));
    grant(&f, person);
    assert_isolated_subject(&f).await;
    let (status, _, body) = consumer_request(
        f.consumer,
        &f.pki.ca_pem,
        "GET",
        "/v1/devices",
        staff,
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains(&f.device.to_string()));
    assert!(matches!(
        upgrade(&f, staff, &user_header, &tls).await,
        Err(401 | 403)
    ));
    let delegated = verifier.token();
    let mut stream = upgrade(&f, &delegated, &user_header, &tls)
        .await
        .expect("delegated user");
    ws_echo(&mut stream).await;
    assert!(matches!(
        upgrade(&f, &delegated, &user_header, &tls).await,
        Err(401 | 403)
    ));
    revoke(&f, person);
    assert!(matches!(
        upgrade(&f, &verifier.token(), &user_header, &tls).await,
        Err(403 | 404)
    ));
    expect_stream_end(&mut stream, "revoked grant").await;
    // The service's independent grant is unchanged.
    assert_eq!(call(&f, &verifier.token(), &[], true).await, 200);
    let secrets = [context, staff, reference, &first, &oidc, &delegated];
    assert_redacted(&f, &device, &secrets);
    verifier.check_log(&secrets);
    let fresh = verifier.token();
    drop(verifier);
    assert!(matches!(
        call(&f, &fresh, &[], false).await,
        401 | 403 | 503
    ));
    println!("caller-identity ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires TEST_REDIS_URL and fresh binaries, see scripts/verify-caller-auth.sh"]
async fn delegated_http_service_upgrade_and_explicit_oidc_have_no_fallback() {
    let dir = verifier_directory();
    let socket = dir.0.join("verify.sock");
    let mut f = start(&socket).await;
    m6c65_stop_relay(&mut f.relay);
    let mut config: toml::Table =
        toml::from_str(&fs::read_to_string(&f.relay_config).unwrap()).unwrap();
    let settings = config
        .get_mut("caller_verification")
        .unwrap()
        .as_table_mut()
        .unwrap();
    let policies = settings.get_mut("policy").unwrap().as_array_mut().unwrap();
    assert_eq!(policies.len(), 3);
    policies[0]["routes"] = toml::Value::try_from(["streaming"]).unwrap();
    policies[1]["routes"] = toml::Value::try_from(["unary"]).unwrap();
    policies.pop();
    settings.insert(
        "oidc_routes".into(),
        toml::Value::try_from(["discovery"]).unwrap(),
    );
    config.insert("oidc_issuer".into(), ISSUER.into());
    config.insert(
        "oidc_audience".into(),
        toml::Value::try_from([AUDIENCE]).unwrap(),
    );
    config.insert(
        "oidc_jwks_path".into(),
        f.work.join("oidc-jwks.json").to_str().unwrap().into(),
    );
    fs::write(&f.relay_config, toml::to_string(&config).unwrap()).unwrap();
    (f.relay, f.relay_log) = start_serve(&f.relay_bin, &f.relay_config);
    let person = add_user(&f, PERSON, "user-1");
    grant(&f, person);
    let device = Device::start(&f);
    let verifier = Example::launch(&dir.0, &socket, None).await;
    let context = verifier.credential("user_context", "credential");
    let user_header = [("User-Context", context)];
    let tls = consumer_tls(&f.pki.ca_pem).unwrap();
    wait_for_device(&device).await;
    let direct = verifier.token();
    assert!(matches!(
        call(&f, &direct, &[], false).await,
        400 | 401 | 403
    ));
    assert!(matches!(
        call(
            &f,
            &direct,
            &[("User-Context", context), ("user-context", context)],
            true
        )
        .await,
        400 | 401 | 403
    ));
    assert_eq!(call(&f, &direct, &user_header, true).await, 200);
    assert!(matches!(
        call(&f, &direct, &user_header, false).await,
        401 | 403
    ));

    // An identically named OIDC subject still needs a separate binding.
    let oidc = access_token_with_scope(&f.issuer_key, "user-1", "devices:list echo:invoke");
    for credential in [&oidc, &verifier.token()] {
        let (status, _, _) = consumer_request(
            f.consumer,
            &f.pki.ca_pem,
            "GET",
            "/v1/devices",
            credential,
            &[],
            b"",
        )
        .await
        .unwrap();
        assert!(matches!(status, 401 | 403));
    }
    let id = Uuid::new_v4();
    let path = f.work.join("oidc-user.toml");
    fs::write(&path, format!("[user]\ntenant = '{TENANT}'\nid = '{id}'\ndisplay_name = 'OIDC user'\noidc_subject = 'user-1'\n")).unwrap();
    relay_change(
        &f,
        "add OIDC user",
        &["add-user", "--records", path.to_str().unwrap()],
    );
    grant(&f, id);
    let (status, _, list) = consumer_request(
        f.consumer,
        &f.pki.ca_pem,
        "GET",
        "/v1/devices",
        &oidc,
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&list).contains(&f.device.to_string()));
    assert!(matches!(
        call(&f, &oidc, &user_header, false).await,
        401 | 403
    ));
    assert!(matches!(
        upgrade(&f, &oidc, &[], &tls).await,
        Err(401 | 403)
    ));
    assert!(matches!(
        upgrade(&f, &verifier.token(), &user_header, &tls).await,
        Err(400 | 401 | 403)
    ));
    let short = issue(
        &verifier.key,
        SERVICE,
        DESTINATION,
        "workload.example/key-1",
        5,
    );
    let mut stream = upgrade(&f, &short, &[], &tls)
        .await
        .expect("service-only upgrade");
    ws_echo(&mut stream).await;
    expect_stream_end(&mut stream, "service credential expiry").await;
    assert_eq!(call(&f, &verifier.token(), &user_header, false).await, 200);
    assert_redacted(&f, &device, &[context, &direct, &oidc, &short]);
    verifier.check_log(&[context, &direct, &oidc, &short]);
    println!("caller-mixed ok");
}

struct Gateway {
    pin: String,
    credentials: rustls::ClientConfig,
}

impl Gateway {
    fn new(f: &Provisioned) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut root = CertificateParams::default();
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.distinguished_name
            .push(DnType::CommonName, "Synthetic caller gateway CA");
        let ca = root.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::default();
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let certificate = leaf.signed_by(&key, &issuer).unwrap();
        let pin = tunnel_transport::spki_sha256_from_der(certificate.der())
            .unwrap()
            .to_hex();
        let credentials = tunnel_transport::load_client_config_from_pem_with_alpn(
            certificate.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            f.pki.ca_pem.as_bytes(),
            &[b"http/1.1"],
        )
        .unwrap();
        fs::write(f.work.join("gateway-ca.pem"), ca.pem()).unwrap();
        Self {
            pin,
            credentials: Arc::unwrap_or_clone(credentials),
        }
    }

    fn install(&self, f: &mut Provisioned) {
        m6c65_stop_relay(&mut f.relay);
        let ca = toml_string(&f.work.join("gateway-ca.pem"));
        let mut profile = fs::read_to_string(&f.relay_config).unwrap();
        profile = set_key(
            &profile,
            "mode",
            &format!("\"proxy\"\nproxy_spki_sha256 = [\"{}\"]", self.pin),
        );
        fs::write(
            &f.relay_config,
            format!("consumer_tls_client_ca = {ca}\n{profile}"),
        )
        .unwrap();
        (f.relay, f.relay_log) = start_serve(&f.relay_bin, &f.relay_config);
    }

    async fn post(&self, f: &Provisioned, handoff: &str) -> u16 {
        let (status, _, body) = timeout(
            STEP_DEADLINE,
            consumer_request_unbounded(
                f.consumer,
                self.credentials.clone(),
                true,
                "POST",
                &path(f, "echo"),
                handoff,
                &[("content-type", "application/octet-stream")],
                PAYLOAD.as_bytes(),
            ),
        )
        .await
        .unwrap()
        .expect("pinned gateway HTTP/2 request");
        if status == 200 {
            assert!(body == format!("{CANARY}{PAYLOAD}").as_bytes());
        }
        status
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires TEST_REDIS_URL and a fresh exit binary, see scripts/verify-caller-auth.sh"]
async fn pinned_gateway_binds_http_and_websocket_handoffs_to_the_mtls_peer() {
    let dir = verifier_directory();
    let socket = dir.0.join("verify.sock");
    let mut f = start(&socket).await;
    let gateway = Gateway::new(&f);
    gateway.install(&mut f);
    let id = add_user(&f, PERSON, "user-1");
    grant(&f, id);
    let device = Device::start(&f);
    let verifier = Example::launch(&dir.0, &socket, Some(&gateway.pin)).await;
    let reference = verifier.credential("proxy", "credential");
    let delegated = verifier.credential("proxy", "delegated_credential");
    let context = verifier.credential("user_context", "credential");
    // Raw assertions on an untrusted connection cannot mint a decision.
    let untrusted = consumer_request(
        f.consumer,
        &f.pki.ca_pem,
        "POST",
        &path(&f, "echo"),
        reference,
        &[
            ("x-service-issuer", SERVICE),
            ("x-proxy-spki", &gateway.pin),
        ],
        b"x",
    )
    .await;
    assert!(untrusted.is_err(), "missing mTLS reached a router");
    wait_for_device(&device).await;
    // A decision for a different operation or context must not be consumed.
    assert!(matches!(gateway.post(&f, delegated).await, 401 | 403));
    assert_eq!(gateway.post(&f, reference).await, 200);
    assert!(matches!(gateway.post(&f, reference).await, 401 | 403));
    let extra = [("User-Context", context)];
    let mut stream = upgrade(&f, delegated, &extra, &gateway.credentials)
        .await
        .expect("verified delegated gateway upgrade");
    ws_echo(&mut stream).await;
    let _ = stream.close(None).await;
    assert!(matches!(
        upgrade(&f, delegated, &extra, &gateway.credentials).await,
        Err(401 | 403)
    ));
    assert_redacted(&f, &device, &[reference, delegated, context]);
    verifier.check_log(&[reference, delegated, context]);
    println!("caller-proxy ok");
}
