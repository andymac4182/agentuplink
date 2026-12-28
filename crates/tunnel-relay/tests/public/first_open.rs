//! Open from a cold cloud machine's link. Nothing asks for status, visits
//! the endpoint or prewarms the device before the first POST.

use std::{fmt, path::PathBuf, time::Duration};

use futures_util::{SinkExt, StreamExt};
use http::{StatusCode, header};
use serde_json::{Value, json};
use t3_connect::contract::jwt::TUNNEL_RECOVERY_TYP;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    Layer,
    layer::{Context, SubscriberExt},
};

use uuid::Uuid;

use super::{ADMINS, MACHINE, Manager, SECRET, ask, environments, finish, machine_pass, secret};
use crate::{
    links::{App, WEB_SCOPES, connector, hostname, link},
    managed, passkeys,
    returning::{address_lookup, disconnected},
    support::{Deployment, Dpop, ENVIRONMENT_ID, FirstOpen, HoldAt, Host, ReplyGate, Tenant},
};

struct Trial {
    deployment: Deployment,
    manager: Manager,
    file: PathBuf,
}

impl Trial {
    async fn new(wait: bool) -> Self {
        let returning = std::env::var_os("T3_CONNECT_TEST_DEVICE_RETURN").is_some();
        Self::with_return(wait, u64::from(returning)).await
    }

    async fn with_return(wait: bool, return_seconds: u64) -> Self {
        let (manager, address) = Manager::start().await;
        manager.answers(StatusCode::NO_CONTENT, Value::Null);
        let file = secret();
        let mut extra = String::new();
        if wait {
            extra.push_str("wait_for_ready = true\n");
        }
        if return_seconds != 0 {
            extra.push_str(&format!(
                "[public.http_forward]\ndevice_return_seconds = {return_seconds}\n"
            ));
        }
        let deployment = Deployment::with_machine_settings(&file, Some(address), &extra).await;
        if return_seconds != 0 {
            // Age the relay past its startup grace *before* creating a tenant
            // or device. There is no delay between link visibility and Open.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(return_seconds + 1)).await;
            tokio::time::resume();
        }
        Self {
            deployment,
            manager,
            file,
        }
    }

    async fn link(&self, host: &Host, session: &str, account: &str) -> Value {
        let home = self.deployment.tenant("home");
        let pass = machine_pass(SECRET, &home.relay_url, account, MACHINE, 60);
        let asked = ask(&home, host, &pass).await.ok();
        let report = self.manager.next().await;
        assert_eq!(report.headers["x-agentuplink-account"], account);
        assert_eq!(report.headers["x-agentuplink-origin"], *home.relay_url);
        assert_eq!(report.body["environmentId"], ENVIRONMENT_ID);
        assert_eq!(environments(&home, session).await, 0);
        let linked = finish(&home, host, &asked).await;
        assert_eq!(linked["cloudUserId"], account);
        assert_eq!(environments(&home, session).await, 1);
        linked
    }

    async fn machine(&self, hold: Option<ReplyGate>) -> (App, Host, Value) {
        self.deployment.add("home", ADMINS).await;
        let home = self.deployment.tenant("home");
        let session = home.session("ann").await;
        let account = home.account(&session).await;
        let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
        let host = Host::machine(
            &home.relay_url,
            FirstOpen {
                account: account.clone(),
                hold,
                lose_mint_reply: false,
            },
        )
        .await;
        let linked = self.link(&host, &session, &account).await;
        (app, host, linked)
    }

    // Check the active path only after Open, preserving the cold start.
    async fn check_transport(&self, linked: &Value) {
        let deployment = &self.deployment;
        let proxied =
            crate::cluster::is_proxied(deployment, deployment.address, &hostname(linked)).await;
        assert_eq!(proxied, !crate::support::by_byte_streams());
    }

    async fn stop(self) {
        self.deployment.stop().await;
        std::fs::remove_file(self.file).expect("remove");
    }
}

async fn register_port(home: &Tenant<'_>, account: &str, linked: &Value, host: &Host) {
    let tunnel = &linked["endpointRuntime"]["tunnelId"];
    let claims = host.claims(json!({
        "action": "register", "cloudUserId": account, "tunnelId": tunnel, "origin": host.origin(),
    }));
    let body = json!({
        "cloudUserId": account, "tunnelId": tunnel, "origin": host.origin(),
        "proof": host.sign(TUNNEL_RECOVERY_TYP, &claims),
    });
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/tunnel/recovery");
    let credential = linked["environmentCredential"].as_str().expect("linked");
    assert_eq!(
        home.api("POST", &path, credential, body).await.ok()["status"],
        "ready"
    );
}

// Observe only the fixed events the browser trial counts. Keep neither
// request contents nor log lines. Each test uses a current-thread runtime.
struct OpenEvents {
    trace_id: Option<Uuid>,
    sender: watch::Sender<Observed>,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Observed {
    offline: bool,
    prepared: u32,
    verified: u32,
    open_id: Option<Uuid>,
    mixed: bool,
}

#[derive(Default)]
struct OpenEvent {
    trace_id: Option<Uuid>,
    open_id: Option<Uuid>,
    waiting: bool,
    down: bool,
    prepared: bool,
    verified: bool,
}

impl Visit for OpenEvent {
    fn record_str(&mut self, field: &Field, value: &str) {
        match (field.name(), value) {
            ("trace_id", id) => self.trace_id = Uuid::parse_str(id).ok(),
            ("open_id", id) => self.open_id = Uuid::parse_str(id).ok(),
            ("failure", "TunnelDown") => self.down = true,
            ("message", "t3-connect: waiting for machine health") => self.waiting = true,
            ("message", "t3-connect: machine mint prepared") => self.prepared = true,
            ("message", "t3-connect: machine mint verified") => self.verified = true,
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if matches!(field.name(), "failure" | "message" | "trace_id" | "open_id") {
            self.record_str(field, &format!("{value:?}"));
        }
    }
}

impl<S: Subscriber> Layer<S> for OpenEvents {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let meta = event.metadata();
        if meta.target() != "t3_connect::environment" || *meta.level() != tracing::Level::DEBUG {
            return;
        }
        let mut logged = OpenEvent::default();
        event.record(&mut logged);
        let offline = logged.waiting && logged.down;
        if !(offline || logged.prepared || logged.verified)
            || (self.trace_id.is_some() && self.trace_id != logged.trace_id)
        {
            return;
        }
        let Some(open_id) = logged.open_id else {
            return;
        };
        self.sender.send_if_modified(|seen| {
            let before = *seen;
            seen.mixed |= seen.open_id.is_some_and(|id| id != open_id);
            seen.open_id = Some(open_id);
            seen.offline |= offline;
            seen.prepared += u32::from(logged.prepared);
            seen.verified += u32::from(logged.verified);
            *seen != before
        });
    }
}

fn observe(
    trace_id: Option<Uuid>,
) -> (tracing::subscriber::DefaultGuard, watch::Receiver<Observed>) {
    let (sender, observed) = watch::channel(Observed::default());
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::registry().with(OpenEvents { trace_id, sender }),
    );
    (guard, observed)
}

#[test]
fn a_different_open_cannot_supply_the_selected_trial_evidence() {
    let selected = Uuid::from_u128(1);
    let (_guard, observed) = observe(Some(selected));
    let down = |trace: Uuid, open: Uuid| {
        tracing::debug!(
            target: "t3_connect::environment",
            trace_id = %trace.simple(),
            open_id = %open.simple(),
            failure = "TunnelDown",
            "t3-connect: waiting for machine health"
        );
    };
    let first = Uuid::from_u128(2);
    let retry = Uuid::from_u128(3);
    down(Uuid::from_u128(4), first);
    assert!(!observed.borrow().offline);
    down(selected, first);
    assert!(observed.borrow().offline);
    assert!(!observed.borrow().mixed);
    down(selected, retry);
    assert!(observed.borrow().mixed);
}

// The synthetic host requires the credential returned by this Open. The
// browser trial exercises the fork's actual bootstrap and WebSocket flow.
async fn authenticated_socket(home: &Tenant<'_>, linked: &Value, credential: &str) {
    let name = hostname(linked);
    let mut request = format!("wss://{name}/ws")
        .into_client_request()
        .expect("request");
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {credential}")
            .parse()
            .expect("synthetic credential"),
    );
    let stream = home.deployment.dial(&name).await;
    let (mut socket, _) = tokio_tungstenite::client_async(request, stream)
        .await
        .expect("authenticated socket");
    let message = Message::text("first Open");
    socket.send(message.clone()).await.expect("send");
    let echo = tokio::time::timeout(Duration::from_secs(3), socket.next()).await;
    assert_eq!(
        echo.expect("in time").expect("open").expect("frame"),
        message
    );
    socket.close(None).await.expect("close");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_cloud_machine_link_is_visible_before_its_first_open_can_succeed() {
    for wait in [false, true] {
        let selected = Uuid::new_v4();
        let (_guard, mut observed) = observe(Some(selected));
        let trial = Trial::new(wait).await;
        trial.deployment.add("home", ADMINS).await;
        let home = trial.deployment.tenant("home");
        let session = home.session("ann").await;
        let account = home.account(&session).await;
        let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
        let host = Host::machine(
            &home.relay_url,
            FirstOpen {
                account: account.clone(),
                hold: None,
                lose_mint_reply: false,
            },
        )
        .await;
        // The same environment can register a different loopback port
        // between publishing the link and serving the first health reply.
        let original = Host::with_key(&home.relay_url, host.key.clone()).await;
        let linked = trial
            .link(if wait { &original } else { &host }, &session, &account)
            .await;
        let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
        let open = || {
            let request = app.request("POST", &path).header(
                "traceparent",
                format!("00-{}-00f067aa0ba902b7-01", selected.simple()),
            );
            home.send(request, "{}")
        };
        if !wait {
            let error = open().await.refused(502);
            assert_eq!(error["_tag"], "RelayEnvironmentEndpointUnavailableError");
            assert_eq!(error["reason"], "endpoint_request_failed");
            assert_eq!(error["endpointFailure"], "tunnel_down");
            assert!(!observed.borrow().offline);
        }
        let start = async {
            if wait {
                tokio::time::timeout(Duration::from_secs(4), observed.changed())
                    .await
                    .expect("relay tried the offline machine")
                    .expect("observer");
                assert!(observed.borrow().offline);
                register_port(&home, &account, &linked, &host).await;
            }
            assert_eq!(*host.calls.borrow(), (0, 0));
            let running = connector(&home, &linked);
            running.ready().await;
            running
        };
        let (result, running) = if wait {
            tokio::join!(open(), start)
        } else {
            let running = start.await;
            (open().await, running)
        };
        let answer = result.ok();
        let credential = answer["credential"].as_str().expect("credential");
        assert_eq!(credential, "minted");
        authenticated_socket(&home, &linked, credential).await;
        assert_eq!(*host.calls.borrow(), (u32::from(wait), 1));
        assert_eq!(*original.calls.borrow(), (0, 0));
        let events = *observed.borrow();
        assert_eq!(events.open_id.is_some(), wait);
        assert!(!events.mixed, "health and mint belong to one POST");
        assert_eq!(
            (events.prepared, events.verified),
            (u32::from(wait), u32::from(wait))
        );
        trial.check_transport(&linked).await;
        running.stop().await;
        host.stop();
        original.stop();
        trial.stop().await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DuringOpen {
    DelayHealth,
    Transfer,
    SignOut,
    RemoveDevice,
    LoseMintReply,
}

async fn while_health_is_held(change: DuringOpen) {
    let trial = Trial::new(true).await;
    let deployment = &trial.deployment;
    let home = deployment.tenant("home");
    let session = if change == DuringOpen::SignOut {
        let mut file = passkeys::file("home") + "[machines]\nadmins = [\"andy\"]\n";
        if crate::support::by_byte_streams() {
            file.push_str(crate::support::BYTE_STREAMS);
        }
        deployment.add_file("home", &file).await;
        let mut phone = passkeys::Phone::invited(&home, "home", "andy").await;
        phone.session(&home).await
    } else {
        let devices = if change == DuringOpen::RemoveDevice {
            "\n[managed_devices]"
        } else {
            ""
        };
        deployment.add("home", &format!("{ADMINS}{devices}")).await;
        home.session("ann").await
    };
    let account = home.account(&session).await;
    let key = Dpop::new();
    if change == DuringOpen::RemoveDevice {
        let token = deployment.device_token("home", "TEST1").await;
        managed::enroll(&home, &session, &key, &token).await.ok();
    }
    let app = App::sign_in_with(&home, &session, "t3-web", WEB_SCOPES, key).await;
    let gate = ReplyGate::new(HoldAt::HealthHeaders);
    let host = Host::machine(
        &home.relay_url,
        FirstOpen {
            account: account.clone(),
            hold: Some(gate.clone()),
            lose_mint_reply: change == DuringOpen::LoseMintReply,
        },
    )
    .await;
    let linked = trial.link(&host, &session, &account).await;
    let running = connector(&home, &linked);
    running.ready().await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let result = {
        let mut calls = host.calls.clone();
        let mut opening = std::pin::pin!(app.call(&home, "POST", &path, json!({})));
        tokio::select! {
            early = &mut opening => panic!("answered before health: {}", early.status),
            seen = tokio::time::timeout(Duration::from_secs(4), calls.changed()) => {
                seen.expect("probe arrived").expect("host listening");
            }
        }
        assert_eq!(*calls.borrow(), (1, 0));
        // The host has the signed health request. Keep its reply back until
        // the real local policy or link change is visible.
        match change {
            DuringOpen::Transfer => {
                let bob = home.session("bob").await;
                let moved = link(&home, &bob, &host).await;
                assert_ne!(linked["endpoint"], moved["endpoint"]);
                assert_eq!(environments(&home, &session).await, 0);
                assert_eq!(environments(&home, &bob).await, 1);
            }
            DuringOpen::SignOut => {
                let people = deployment.operator.list_people("home").await.expect("list");
                deployment
                    .operator
                    .remove_passkey("home", "andy", passkeys::first_passkey(&people))
                    .await
                    .expect("signed out");
                assert_eq!(home.lists(&session).await, StatusCode::UNAUTHORIZED);
            }
            DuringOpen::RemoveDevice => {
                deployment
                    .operator
                    .remove_device("home", "TEST1")
                    .await
                    .expect("removed");
            }
            DuringOpen::DelayHealth | DuringOpen::LoseMintReply => {}
        }
        assert_eq!(*calls.borrow(), (1, 0));
        gate.release.cancel();
        opening.await
    };
    let mints = match change {
        DuringOpen::DelayHealth => {
            assert_eq!(result.ok()["credential"], "minted");
            1
        }
        DuringOpen::LoseMintReply => {
            assert!(matches!(
                result.status,
                StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
            ));
            1
        }
        DuringOpen::Transfer => {
            // Transfer revokes the old tunnel. Its health reply can be
            // interrupted before the relay can re-read the missing link.
            assert!(matches!(
                result.status,
                StatusCode::FORBIDDEN | StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
            ));
            0
        }
        DuringOpen::RemoveDevice | DuringOpen::SignOut => {
            // The operator also ends the tenant's existing streams. Either
            // cancellation or the new access check must win over minting.
            assert!(matches!(
                result.status,
                StatusCode::UNAUTHORIZED | StatusCode::GATEWAY_TIMEOUT
            ));
            0
        }
    };
    assert_eq!(*host.calls.borrow(), (1, mints), "{change:?}");
    running.stop().await;
    host.stop();
    trial.stop().await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_delayed_health_response_permits_one_mint() {
    while_health_is_held(DuringOpen::DelayHealth).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn transfer_during_health_prevents_mint() {
    while_health_is_held(DuringOpen::Transfer).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn sign_out_during_health_prevents_mint() {
    while_health_is_held(DuringOpen::SignOut).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn removing_the_callers_device_during_health_prevents_mint() {
    while_health_is_held(DuringOpen::RemoveDevice).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn losing_the_response_after_issuance_never_repeats_mint() {
    while_health_is_held(DuringOpen::LoseMintReply).await;
}

/// Drive the authenticated HTTP/1 request on this task. A detached client
/// driver could otherwise keep the POST alive after the caller gives up.
async fn cancel_open(home: &Tenant<'_>, app: &App, path: &str, when: impl Future<Output = ()>) {
    use axum::body::Bytes;
    use http_body_util::Full;
    use hyper_util::rt::TokioIo;
    use std::io::ErrorKind;

    let tls = home.deployment.dial(&home.host).await;
    let (mut sender, mut connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("HTTP");
    let request = app
        .request("POST", path)
        .header(header::HOST, home.host.as_str())
        .body(Full::new(Bytes::from_static(b"{}")))
        .expect("connect request");
    tokio::select! {
        biased;
        _ = &mut connection => panic!("connection closed before cancellation"),
        _ = sender.send_request(request) => panic!("answered before cancellation"),
        ready = timeout(Duration::from_secs(3), when) => ready.expect("reached the hold"),
    }
    // Send close_notify, then wait for the relay to close its end *before*
    // the machine comes back or sends the delayed bytes. No polling sleep.
    let mut tls = connection.into_parts().io.into_inner();
    tls.shutdown().await.expect("cancel Open");
    let end = timeout(Duration::from_secs(1), tls.read_u8())
        .await
        .expect("relay dropped the cancelled request")
        .expect_err("no HTTP response after the client disconnected");
    assert!(matches!(
        end.kind(),
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
    ));
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_departed_cloud_machine_wakes_only_the_open_that_is_still_waiting() {
    let (_guard, observed) = observe(None);
    let trial = Trial::with_return(true, 5).await;
    let (app, host, linked) = trial.machine(None).await;
    let home = trial.deployment.tenant("home");
    let first = connector(&home, &linked);
    first.ready().await;
    disconnected(&trial.deployment, first).await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");

    // The relay was already past startup before the tenant existed. Its only
    // reason to wait is this machine's observed departure. Status never waits.
    let read = address_lookup(&trial.deployment).await;
    cancel_open(&home, &app, &path, async {
        read.await;
        assert_eq!(app.status(&home).await["status"], "offline");
    })
    .await;
    assert_eq!(*host.calls.borrow(), (0, 0));

    let returns = || {
        tunnel_public::edge::outcomes()
            .into_iter()
            .find(|(outcome, _)| *outcome == "device_waited_for")
            .expect("successful wait counter")
            .1
    };
    let before = returns();
    let read = address_lookup(&trial.deployment).await;
    let back = async {
        read.await;
        assert_eq!(app.status(&home).await["status"], "offline");
        assert_eq!(*host.calls.borrow(), (0, 0));
        assert!(
            !observed.borrow().offline,
            "health probed before device return"
        );
        let running = connector(&home, &linked);
        running.ready().await;
        running
    };
    let (answer, running) = tokio::join!(app.call(&home, "POST", &path, json!({})), back);
    let answer = answer.ok();
    assert!(returns() > before, "the device woke its waiting caller");
    assert!(
        !observed.borrow().offline,
        "a health retry masked a missing return wait"
    );
    let credential = answer["credential"].as_str().expect("credential");
    authenticated_socket(&home, &linked, credential).await;
    assert_eq!(*host.calls.borrow(), (1, 1));
    let events = *observed.borrow();
    assert_eq!((events.prepared, events.verified), (1, 1));
    trial.check_transport(&linked).await;
    running.stop().await;
    host.stop();
    trial.stop().await;
}

#[derive(Clone, Copy)]
enum End {
    Deadline,
    Cancel,
    Release,
}

async fn held_reply(at: HoldAt, end: End) {
    let (_guard, observed) = observe(None);
    let trial = Trial::new(true).await;
    let gate = ReplyGate::new(at);
    let (app, host, linked) = trial.machine(Some(gate.clone())).await;
    let home = trial.deployment.tenant("home");
    let running = connector(&home, &linked);
    running.ready().await;
    let path = format!("/v1/environments/{ENVIRONMENT_ID}/connect");
    let issued = u32::from(at == HoldAt::MintBody);
    let check_hold = async {
        gate.blocked.cancelled().await;
        assert_eq!(*host.calls.borrow(), (1, issued), "{at:?}");
    };
    let expected = match end {
        End::Cancel => {
            cancel_open(&home, &app, &path, check_hold).await;
            issued
        }
        End::Deadline | End::Release => {
            let start = Instant::now();
            let mut open = std::pin::pin!(app.call(&home, "POST", &path, json!({})));
            tokio::select! {
                biased;
                _ = &mut open => panic!("answered before the hold at {at:?}"),
                ready = timeout(Duration::from_secs(3), check_hold) => ready.expect("reached the hold"),
            }
            if matches!(end, End::Release) {
                gate.release.cancel();
                assert_eq!(open.await.ok()["credential"], "minted");
                1
            } else {
                let cutoff = Duration::from_secs(if at == HoldAt::MintBody { 8 } else { 5 });
                let response = timeout_at(start + cutoff + Duration::from_secs(1), open)
                    .await
                    .expect("endpoint cutoff before the outer API timeout");
                assert!(start.elapsed() >= cutoff, "early timeout at {at:?}");
                let error = response.refused(504);
                assert_eq!(error["_tag"], "RelayEnvironmentEndpointTimedOutError");
                assert_eq!(error["code"], "environment_endpoint_timed_out");
                assert!(error.get("error").is_none(), "outer API deadline fired");
                issued
            }
        }
    };
    // A late signed answer must neither start a mint nor cause another one.
    // Follow it with a fresh signed status exchange through the same device.
    assert_eq!(*host.calls.borrow(), (1, expected), "{at:?}");
    gate.release.cancel();
    timeout(Duration::from_secs(2), gate.finished.cancelled())
        .await
        .expect("host dropped or completed the held response");
    assert_eq!(app.status(&home).await["status"], "online");
    assert_eq!(*host.calls.borrow(), (2, expected), "{at:?}");
    let events = *observed.borrow();
    assert_eq!(events.prepared, expected, "{at:?}");
    assert_eq!(
        events.verified,
        u32::from(matches!(end, End::Release)),
        "{at:?}"
    );
    trial.check_transport(&linked).await;
    running.stop().await;
    host.stop();
    trial.stop().await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_stalled_health_reply_cannot_outlive_five_seconds_or_mint() {
    for at in [HoldAt::HealthHeaders, HoldAt::HealthBody] {
        held_reply(at, End::Deadline).await;
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_mint_reply_stalled_past_eight_seconds_is_not_reissued() {
    held_reply(HoldAt::MintBody, End::Deadline).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn cancelling_a_real_open_before_releasing_the_host_prevents_late_mints() {
    for at in [HoldAt::HealthHeaders, HoldAt::HealthBody, HoldAt::MintBody] {
        held_reply(at, End::Cancel).await;
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn releasing_a_partial_signed_reply_in_time_allows_one_mint() {
    for at in [HoldAt::HealthBody, HoldAt::MintBody] {
        held_reply(at, End::Release).await;
    }
}
