//! Open from a cold cloud machine's link. Nothing asks for status, visits
//! the endpoint or prewarms the device before the first POST.

use std::{fmt, path::PathBuf, time::Duration};

use futures_util::{SinkExt, StreamExt};
use http::{StatusCode, header};
use serde_json::{Value, json};
use t3_connect::contract::jwt::TUNNEL_RECOVERY_TYP;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    Layer,
    layer::{Context, SubscriberExt},
};

use super::{ADMINS, MACHINE, Manager, SECRET, ask, environments, finish, machine_pass, secret};
use crate::{
    links::{App, WEB_SCOPES, connector, hostname, link},
    managed, passkeys,
    support::{Deployment, Dpop, ENVIRONMENT_ID, FirstOpen, Host, Tenant},
};

struct Trial {
    deployment: Deployment,
    manager: Manager,
    file: PathBuf,
}

impl Trial {
    async fn new(wait: bool) -> Self {
        let (manager, address) = Manager::start().await;
        manager.answers(StatusCode::NO_CONTENT, Value::Null);
        let file = secret();
        let mut extra = String::new();
        if wait {
            extra.push_str("wait_for_ready = true\n");
        }
        // Exercise both settings together on a combined build.
        let returning = std::env::var_os("T3_CONNECT_TEST_DEVICE_RETURN").is_some();
        if returning {
            extra.push_str("[public.http_forward]\ndevice_return_seconds = 1\n");
        }
        let deployment = Deployment::with_machine_settings(&file, Some(address), &extra).await;
        if returning {
            // Age the relay past its startup grace *before* creating a tenant
            // or device. There is no delay between link visibility and Open.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(2)).await;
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
        assert_eq!(
            self.manager.next().await.body["environmentId"],
            ENVIRONMENT_ID
        );
        assert_eq!(environments(&home, session).await, 0);
        let linked = finish(&home, host, &asked).await;
        assert_eq!(environments(&home, session).await, 1);
        linked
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

// A thread-local subscriber on this test's current-thread runtime observes
// only the relay's pre-mint retry event. Keep no logs or request contents.
struct Offline(watch::Sender<bool>);

#[derive(Default)]
struct Failure(bool);

impl Visit for Failure {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "failure" {
            self.0 = format!("{value:?}") == "TunnelDown";
        }
    }
}

impl<S: Subscriber> Layer<S> for Offline {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let meta = event.metadata();
        if meta.target() == "t3_connect::environment" && meta.fields().field("attempt").is_some() {
            let mut failure = Failure::default();
            event.record(&mut failure);
            if failure.0 {
                self.0.send_replace(true);
            }
        }
    }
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
        let (offline, mut observed) = watch::channel(false);
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(Offline(offline)));
        let trial = Trial::new(wait).await;
        trial.deployment.add("home", ADMINS).await;
        let home = trial.deployment.tenant("home");
        let session = home.session("ann").await;
        let account = home.account(&session).await;
        let app = App::sign_in(&home, &session, "t3-web", WEB_SCOPES).await;
        let (_ready, health_ready) = watch::channel(true);
        let host = Host::machine(
            &home.relay_url,
            FirstOpen {
                account: account.clone(),
                health_ready,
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
        let open = || app.call(&home, "POST", &path, json!({}));
        if !wait {
            let error = open().await.refused(502);
            assert_eq!(error["_tag"], "RelayEnvironmentEndpointUnavailableError");
            assert_eq!(error["reason"], "endpoint_request_failed");
            assert_eq!(error["endpointFailure"], "tunnel_down");
            assert!(!*observed.borrow());
        }
        let start = async {
            if wait {
                tokio::time::timeout(Duration::from_secs(4), observed.changed())
                    .await
                    .expect("relay tried the offline machine")
                    .expect("observer");
                assert!(*observed.borrow());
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
    let (release, health_ready) = watch::channel(false);
    let host = Host::machine(
        &home.relay_url,
        FirstOpen {
            account: account.clone(),
            health_ready,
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
        release.send_replace(true);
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
