//! Connections that the relay carries and cannot read, through a whole relay
//! (docs/end-to-end-encryption.md).  What somebody between the two ends can
//! do is tested in `tunnel-sealed`.

use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tunnel_connector::LoopbackOrigin;
use tunnel_exit_node::connector::{Direct, Event, Sealing};
use tunnel_sealed::{
    Fingerprint, PATH, Refusal, Store,
    app::{self, AppKey, Connection},
};

use crate::{
    addresses::{self, join},
    http_proxy::{default_file, is_proxied},
    links::{App, WEB_SCOPES, hostname, link as link_host},
    support::{Answer, BYTE_STREAMS, Connector, DOMAIN, Deployment, ENVIRONMENT_ID, Host},
};

const INVITE_LASTS: Duration = Duration::from_secs(60);

struct Machine {
    host: Host,
    token: String,
    running: Connector,
    store: Store,
}

fn sealing(host: &Host, only: bool) -> Sealing {
    let origin = LoopbackOrigin::new("127.0.0.1", host.port).expect("an origin");
    Sealing {
        origin,
        only,
        direct: None,
    }
}

fn address() -> String {
    format!("app--home.{DOMAIN}")
}

impl Machine {
    async fn start(deployment: &Deployment, only: bool) -> Self {
        addresses::add_home(deployment).await;
        let home = deployment.tenant("home");
        let host = Host::start(&home.relay_url).await;
        let (token, _) = join(&home, &host, ("app", "service", None), ("ann", "yes"))
            .await
            .expect("an address");
        let running = deployment.connect_sealed(&token, "machine", Some(sealing(&host, only)));
        running.ready().await;
        Self {
            host,
            token,
            running,
            store: Store::in_state(&deployment.directory.join("machine")),
        }
    }

    fn key(&self) -> Fingerprint {
        self.store.machine().expect("files").expect("a key")
    }
}

/// Through the relay, as an app comes.
async fn open(
    deployment: &Deployment,
    name: &str,
    machine: Fingerprint,
    key: &AppKey,
    invite: Option<&tunnel_sealed::Invite>,
) -> std::io::Result<Connection> {
    let stream = deployment.dial(name).await;
    let invite = invite.map(|invite| (invite, "Test"));
    app::connect_websocket(stream, name, machine, key, invite, None).await
}

/// What the service got.
async fn seen(app: &mut Connection, body: &str) -> std::io::Result<Value> {
    let body = Full::new(Bytes::from(body.to_owned()))
        .map_err(|never| match never {})
        .boxed();
    let request = Request::post(format!("https://{}/seen?a=b", address()))
        .body(body)
        .expect("request");
    let answer = app.send(request).await?;
    assert_eq!(answer.status(), StatusCode::OK);
    let body = answer.into_body().collect().await?.to_bytes();
    Ok(serde_json::from_slice(&body).expect("JSON"))
}

/// It takes the same apps at an address of its own, says so where only they can
/// read it, and goes on there while the relay is gone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_app_hears_from_the_machine_how_to_reach_it_without_the_relay() {
    let deployment = Deployment::empty().await;
    addresses::add_home(&deployment).await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let (token, _) = join(&home, &host, ("app", "service", None), ("ann", "yes"))
        .await
        .expect("an address");
    let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = free.local_addr().unwrap().to_string();
    drop(free);
    let with = |direct| Sealing {
        direct,
        ..sealing(&host, false)
    };
    let direct = Direct::parse(&at, None, None);
    let running = deployment.connect_sealed(&token, "machine", Some(with(direct)));
    running.ready().await;
    let store = Store::in_state(&deployment.directory.join("machine"));
    let key = AppKey::generate().expect("key");
    let invite = async {
        loop {
            let invite = store.invite(INVITE_LASTS).expect("files").expect("one");
            if !invite.direct.is_empty() {
                return invite;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let invite = tokio::time::timeout(Duration::from_secs(5), invite)
        .await
        .expect("an invite that says where the machine is");
    assert_eq!(invite.direct, std::slice::from_ref(&at));
    let mut app = open(&deployment, &address(), invite.machine, &key, Some(&invite))
        .await
        .expect("a connection");
    seen(&mut app, "").await.expect("an answer");
    assert_eq!(app.direct(), Some(std::slice::from_ref(&at)));

    let near = tokio::net::TcpStream::connect(&at).await.expect("there");
    let mut near = app::connect_websocket(near, &at, invite.machine, &key, None, None)
        .await
        .expect("a connection");
    let got = seen(&mut near, "near").await.expect("an answer");
    assert_eq!(got["body"], "near");
    // The service knows that it did not start on its own machine.
    assert!(got["headers"]["x-t3-relay-request"].is_string());

    // Started without it, the machine names the address to nobody any more.
    running.stop().await;
    drop((app, near));
    let running = deployment.connect_sealed(&token, "machine", Some(with(None)));
    running.ready().await;
    let mut app = open(&deployment, &address(), invite.machine, &key, None)
        .await
        .expect("a connection");
    seen(&mut app, "").await.expect("an answer");
    assert_eq!(app.direct(), Some(&[][..]));
    assert!(tokio::net::TcpStream::connect(&at).await.is_err());
    let invite = store.invite(INVITE_LASTS).expect("files").expect("one");
    assert!(invite.direct.is_empty());
}

async fn plainly(deployment: &Deployment) -> Answer {
    deployment.send(&address(), Request::get("/seen"), "").await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_app_reaches_a_machine_past_the_relay() {
    let deployment = Deployment::empty().await;
    let mut machine = Machine::start(&deployment, false).await;
    let key = AppKey::generate().expect("key");
    let invite = machine
        .store
        .invite(INVITE_LASTS)
        .expect("files")
        .expect("an invite");
    assert!(invite.hostname.starts_with(&address()));
    let mut app = open(&deployment, &address(), invite.machine, &key, Some(&invite))
        .await
        .expect("a connection");
    let got = seen(&mut app, "hello").await.expect("an answer");
    assert_eq!(got["uri"], "/seen?a=b");
    assert_eq!(got["body"], "hello");
    // The address the app asked for, and not what the relay calls the machine.
    assert_eq!(got["headers"]["host"], *address());
    assert_eq!(got["headers"]["x-forwarded-proto"], "https");
    // A service must not take it for a request from its own machine.
    assert!(got["headers"]["x-t3-relay-request"].is_string());
    let large = "x".repeat(3 << 20);
    let got = seen(&mut app, &large).await.expect("an answer");
    assert_eq!(got["body"].as_str().map(str::len), Some(large.len()));

    // What the relay can read goes on as before.
    assert_eq!(plainly(&deployment).await.status, StatusCode::OK);

    // Someone else's key stands in for the machine's: the app stops.
    let other = Fingerprint::of(b"another machine");
    assert!(
        open(&deployment, &address(), other, &key, None)
            .await
            .is_err()
    );
    // A stranger comes no further than the hello.
    let stranger = AppKey::generate().expect("key");
    let mut refused = open(&deployment, &address(), invite.machine, &stranger, None)
        .await
        .expect("a connection");
    assert!(seen(&mut refused, "").await.is_err());
    assert_eq!(refused.refusal(), Some(Refusal::NotApproved));

    let mut told = Vec::new();
    while let Ok(event) = machine.running.events.try_recv() {
        told.push(event);
    }
    let fingerprint = machine.key().to_string();
    assert!(
        told.contains(&Event::Sealed {
            key: fingerprint,
            only: false
        }),
        "{told:?}"
    );
    let (id, name) = (key.id().to_string(), "Test".to_owned());
    assert!(told.contains(&Event::AppApproved { id, name }), "{told:?}");
    machine.running.stop().await;
    machine.host.stop();
    deployment.stop().await;
}

/// The relay carries only so much to one machine at once, for everybody.
/// Strangers who hold on to it have to leave some for the machine's own apps,
/// and for what still comes the plain way.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn strangers_do_not_take_all_that_the_relay_carries() {
    let deployment = Deployment::empty().await;
    let machine = Machine::start(&deployment, false).await;
    let key = AppKey::generate().expect("key");
    let invite = machine
        .store
        .invite(INVITE_LASTS)
        .expect("files")
        .expect("an invite");
    let mut crowd = Vec::new();
    for _ in 0..40 {
        let request = format!("wss://{}{PATH}", address())
            .into_client_request()
            .expect("request");
        let stream = deployment.dial(&address()).await;
        crowd.push(tokio_tungstenite::client_async(request, stream).await);
    }
    let came = crowd.iter().filter(|it| it.is_ok()).count();
    assert!(came >= 32, "{came} of them came in");
    // The relay hears of those that left a moment later.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut inside = Vec::new();
    for body in ["linked", "back", "and once more"] {
        let known = inside.is_empty().then_some(&invite);
        let mut app = open(&deployment, &address(), invite.machine, &key, known)
            .await
            .expect("room for an app");
        assert_eq!(seen(&mut app, body).await.expect("an answer")["body"], body);
        inside.push(app);
    }
    assert_eq!(plainly(&deployment).await.status, StatusCode::OK);
    machine.running.stop().await;
    machine.host.stop();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_app_comes_back_after_a_restart_of_either_side() {
    let mut deployment = Deployment::empty().await;
    let machine = Machine::start(&deployment, false).await;
    let key = AppKey::generate().expect("key");
    let invite = machine
        .store
        .invite(INVITE_LASTS)
        .expect("files")
        .expect("an invite");
    let mut app = open(&deployment, &address(), invite.machine, &key, Some(&invite))
        .await
        .expect("a connection");
    seen(&mut app, "").await.expect("an answer");

    deployment.restart().await;
    let ended = tokio::time::timeout(Duration::from_secs(10), seen(&mut app, "")).await;
    assert!(ended.expect("the app is told").is_err());
    let again = async {
        while plainly(&deployment).await.status != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), again)
        .await
        .expect("the machine is back");
    // The key it knows is enough, and it is still the machine's.
    let mut app = open(&deployment, &address(), invite.machine, &key, None)
        .await
        .expect("a connection");
    seen(&mut app, "").await.expect("an answer");

    machine.running.stop().await;
    assert!(seen(&mut app, "").await.is_err());
    let sealing = sealing(&machine.host, false);
    let running = deployment.connect_sealed(&machine.token, "machine", Some(sealing));
    running.ready().await;
    let mut app = open(&deployment, &address(), invite.machine, &key, None)
        .await
        .expect("a connection");
    seen(&mut app, "").await.expect("an answer");
    running.stop().await;
    machine.host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_can_refuse_all_that_the_relay_can_read() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let session = home.session("ann").await;
    let linked = link_host(&home, &session, &host).await;
    let token = linked["endpointRuntime"]["connectorToken"]
        .as_str()
        .expect("token");
    let name = hostname(&linked);
    let phone = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");

    // As it is today, and as it stays with both ways open: the relay asks the
    // machine for a credential, and gets one without anybody at the machine.
    let running = deployment.connect_sealed(token, "machine", Some(sealing(&host, false)));
    running.ready().await;
    let connected = phone.call(&home, "POST", &path, json!({})).await.ok();
    assert_eq!(connected["credential"], "minted");
    running.stop().await;

    let running = deployment.connect_sealed(token, "machine", Some(sealing(&host, true)));
    running.ready().await;
    let refused = phone.call(&home, "POST", &path, json!({})).await;
    assert!(!refused.status.is_success(), "{}", refused.text());
    for request in [
        Request::get("/seen"),
        Request::post("/api/t3-connect/mint-credential"),
    ] {
        let answer = deployment.send(&name, request, "{}").await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.text());
    }

    let store = Store::in_state(&deployment.directory.join("machine"));
    let invite = store
        .invite(INVITE_LASTS)
        .expect("files")
        .expect("an invite");
    let key = AppKey::generate().expect("key");
    let mut app = open(&deployment, &name, invite.machine, &key, Some(&invite))
        .await
        .expect("a connection");
    seen(&mut app, "").await.expect("an answer");
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn without_it_the_path_is_the_services_own() {
    let deployment = Deployment::empty().await;
    let mut machine = Machine::start(&deployment, false).await;
    machine.running.stop().await;
    machine.running = deployment.connect_sealed(&machine.token, "off", None);
    machine.running.ready().await;
    let key = AppKey::generate().expect("key");
    let opened = open(&deployment, &address(), machine.key(), &key, None).await;
    assert!(opened.is_err());
    assert_eq!(plainly(&deployment).await.status, StatusCode::OK);
    assert!(!deployment.directory.join("off/sealed").exists());
    while let Ok(event) = machine.running.events.try_recv() {
        assert!(!matches!(event, Event::Sealed { .. }));
    }
    machine.running.stop().await;
    machine.host.stop();
    deployment.stop().await;
}

/// The relay moves devices between its two ways to them.  Whatever is sealed
/// goes on over the one it began on, and what begins later takes the new one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_sealed_connection_goes_on_while_the_path_changes() {
    let deployment = Deployment::empty().await;
    let file = default_file(&deployment);
    let off = file.replace("[adapter]", &format!("{BYTE_STREAMS}\n[adapter]"));
    deployment.add_file("home", &file).await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let (token, _) = join(&home, &host, ("app", "service", None), ("ann", "yes"))
        .await
        .expect("an address");
    let running = deployment.connect_sealed(&token, "machine", Some(sealing(&host, false)));
    running.ready().await;
    let store = Store::in_state(&deployment.directory.join("machine"));
    let invite = store
        .invite(INVITE_LASTS)
        .expect("files")
        .expect("an invite");
    let key = AppKey::generate().expect("key");
    let mut apps = Vec::new();
    let text = "what the relay cannot read, and so cannot pack. ".repeat(4000);
    for (file, proxied) in [(&file, true), (&off, false), (&file, true)] {
        deployment.update(file).await;
        assert_eq!(is_proxied(&deployment).await, proxied);
        let mut app = open(&deployment, &address(), invite.machine, &key, Some(&invite))
            .await
            .expect("a connection");
        seen(&mut app, "").await.expect("an answer");
        apps.push(app);
        for app in &mut apps {
            let got = seen(app, &text).await.expect("an answer");
            assert_eq!(got["body"], *text);
        }
        // The first TLS bytes, beside the request, reach the machine and its
        // word for that comes back.
        let mut request = format!("wss://{}{PATH}", address())
            .into_client_request()
            .expect("request");
        let first = "FgMBAA".parse().expect("a header");
        request.headers_mut().insert("x-sealed-hello", first);
        let stream = deployment.dial(&address()).await;
        let (_socket, answer) = tokio_tungstenite::client_async(request, stream)
            .await
            .expect("a WebSocket");
        assert_eq!(answer.headers()["x-sealed-hello"], "read");
    }
    running.stop().await;
    host.stop();
    deployment.stop().await;
}

/// Pair two client controls and one caller-selected candidate with the connector.
/// Kept out of the ordinary public suite, which does not require Node or a fork.
#[cfg(feature = "sealed-client-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the local sealed clients and disposable loopback Redis (docs/testing.md)"]
async fn paired_sealed_client() {
    use std::{net::SocketAddr, process::Stdio};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        process::{Child, Command},
        time::timeout,
    };

    const DEADLINE: Duration = Duration::from_secs(25);

    let clients = std::env::var_os("T3_SEALED_CLIENTS").expect("prepared clients");
    let redis = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("disposable Redis");
    assert!(
        redis
            .strip_prefix("redis://")
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .is_some_and(|at| at.ip().is_loopback())
    );

    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let (token, _) = join(&home, &host, ("app", "service", None), ("ann", "yes"))
        .await
        .expect("an address");
    let store = Store::in_state(&deployment.directory.join("machine"));
    let client = async |variant: &str, mode: &str, flag: Option<&str>, prior_port: u16| {
        let invite = store.invite(INVITE_LASTS).unwrap().unwrap();
        assert!(invite.direct.is_empty());
        let mut command = Command::new("node");
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("NODE_EXTRA_CA_CERTS", deployment.directory.join("ca.pem"));
        // No parent environment or connector setting may opt in a client.
        if let Some(value) = flag {
            command.env("T3CODE_SEALED_DIRECT_ON_REQUEST", value);
        }
        let mut child = command
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../scripts/t3-connect/sealed-client.mjs"
            ))
            .arg(&clients)
            .arg(variant)
            .arg(mode)
            .arg(deployment.address.port().to_string())
            .arg(prior_port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("start the TypeScript client");
        // Never put an invitation in argv, the environment or diagnostics.
        let input = child.stdin.as_mut().unwrap();
        input.write_all(invite.encode().as_bytes()).await.unwrap();
        input.write_all(b"\n").await.unwrap();
        child
    };
    let finish = async |child: Child| {
        let output = timeout(DEADLINE, child.wait_with_output())
            .await
            .expect("client deadline")
            .expect("client exited");
        assert!(output.status.success(), "paired client failed");
        std::str::from_utf8(&output.stdout)
            .unwrap()
            .trim()
            .parse::<u16>()
            .expect("port or zero")
    };

    // Each upload has its own origin event. Detach stdin before wait(),
    // which would otherwise close it even when the other branch wins.
    let uploading = async |child: &mut Child, id: &str| {
        let mut input = child.stdin.take().unwrap();
        let mut hooks = host.hooks.subscribe();
        let began = format!("{id} began");
        let started = async {
            tokio::select! {
                _ = child.wait() => panic!("client exited before {id}"),
                seen = hooks.wait_for(|seen| seen.contains(&began)) => {
                    seen.unwrap();
                }
            }
            input.write_all(b"upload-started\n").await.unwrap();
        };
        timeout(DEADLINE, started).await.expect("upload deadline");
        input
    };
    let start = |direct| {
        deployment.connect_sealed(
            &token,
            "machine",
            Some(Sealing {
                direct,
                ..sealing(&host, false)
            }),
        )
    };
    for variant in ["control", "candidate"] {
        let mut ask = Direct::parse("ask", None, None).unwrap();
        ask.ask_on_loopback = true;
        let running = start(Some(ask));
        running.ready().await;
        assert_eq!(
            is_proxied(&deployment).await,
            !crate::support::by_byte_streams()
        );
        let enabled = (variant == "candidate").then_some("1");
        if variant == "control" {
            let previous = client("previous", "relay", None, 0).await;
            assert_eq!(finish(previous).await, 0);
        } else {
            for (mode, flag) in [("unset", None), ("zero", Some("0"))] {
                let opted_out = client(variant, mode, flag, 0).await;
                assert_eq!(finish(opted_out).await, 0);
            }
        }

        // Drop both direct carriers only after the origin has the POST.
        let mut loss = client(variant, "ask", enabled, 0).await;
        drop(uploading(&mut loss, &format!("{variant}-loss")).await);
        let port = finish(loss).await;
        assert_ne!(port, 0);

        // Separately, let the network watcher promote new traffic while
        // the first upload and WebSocket continue using their relay lanes.
        let mut watcher = client(variant, "watch", enabled, port).await;
        let mut input = uploading(&mut watcher, &format!("{variant}-watch")).await;
        let mut ready = [0; b"restart\n".len()];
        let output = watcher.stdout.as_mut().unwrap();
        timeout(DEADLINE, output.read_exact(&mut ready))
            .await
            .expect("watcher deadline")
            .expect("watcher exited before restart");
        assert!(&ready == b"restart\n", "expected restart signal");
        assert!(
            store
                .invite(INVITE_LASTS)
                .unwrap()
                .unwrap()
                .direct
                .is_empty()
        );
        running.stop().await;
        let refused = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect_err("the temporary listener must close before restart");
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);

        // Keep the watcher key across restart, without another invitation.
        let running = start(None);
        running.ready().await;
        input.write_all(b"restarted\n").await.unwrap();
        drop(input);
        assert_eq!(finish(watcher).await, 0);
        if variant == "candidate" {
            let disabled = client(variant, "disabled", None, port).await;
            assert_eq!(finish(disabled).await, 0);
        }
        running.stop().await;
    }
    let off = deployment.connect_sealed(&token, "unsealed", None);
    off.ready().await;
    assert_eq!(plainly(&deployment).await.status, StatusCode::OK);
    assert!(!deployment.directory.join("unsealed/sealed").exists());
    off.stop().await;
    // Count at the origin after all clients and connectors have stopped.
    // An earlier start or a second delivery cannot satisfy another case.
    {
        let mut hooks = host.hooks.subscribe();
        let events = timeout(DEADLINE, hooks.wait_for(|seen| seen.len() >= 8))
            .await
            .expect("upload outcomes")
            .unwrap();
        assert_eq!(events.len(), 8);
        for variant in ["control", "candidate"] {
            for (case, outcome) in [("loss", "broke off"), ("watch", "whole 11")] {
                let id = format!("{variant}-{case} ");
                let observed: Vec<_> = events
                    .iter()
                    .filter_map(|event| event.strip_prefix(id.as_str()))
                    .collect();
                assert_eq!(observed, ["began", outcome], "{variant} {case}");
            }
            eprintln!("{variant} origin: interrupted once, completed once, no replay");
        }
    }
    let route = if crate::support::by_byte_streams() {
        "streams"
    } else {
        "proxy"
    };
    eprintln!("paired {route}: 10 client cases and 1 plain control passed");
    host.stop();
    deployment.stop().await;
}
