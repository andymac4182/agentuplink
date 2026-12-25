//! What people and devices meet while Redis does not answer, and that all of
//! it works again by itself afterwards.

use std::{net::SocketAddr, time::Duration};

use http::{Request, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tunnel_exit_node::connector::Asked;

use crate::{
    addresses,
    sign_in::{Attempt, CLI, location, text},
    support::{Answer, Deployment, Host, Tenant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Redis {
    Answers,
    /// It does as it is told, and its replies come only once it answers again.
    Silent,
    /// Connections end, and new ones are refused.
    Gone,
    /// It answers until it is told to write this, and is silent from then on.
    SilentAfter(&'static str),
}

/// Stands between a deployment and Redis.
pub struct Gate {
    state: watch::Sender<Redis>,
    url: String,
}

impl Gate {
    /// Lead the relay of a deployment through a gate.
    pub async fn before(deployment: &mut Deployment) -> Self {
        let gate = Self::start().await;
        deployment.redis.clone_from(&gate.url);
        deployment.restart().await;
        deployment.until_status("home", StatusCode::OK).await;
        gate
    }

    async fn start() -> Self {
        let redis = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("Redis");
        let redis = url::Url::parse(&redis).expect("an address");
        let to = (
            redis.host_str().expect("a host").to_owned(),
            redis.port().unwrap_or(6379),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address: SocketAddr = listener.local_addr().expect("address");
        let state = watch::Sender::new(Redis::Answers);
        let (seen, falls) = (state.subscribe(), state.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let (to, mut gone, state) = (to.clone(), seen.clone(), falls.clone());
                tokio::spawn(async move {
                    tokio::select! {
                        _ = gone.wait_for(|state| *state == Redis::Gone) => Ok(()),
                        ended = lead(client, to, state) => ended,
                    }
                });
            }
        });
        Self {
            state,
            url: format!("redis://{address}/"),
        }
    }

    pub fn set(&self, state: Redis) {
        self.state.send_replace(state);
    }

    /// Have it answer again after a while.
    fn returns_in(&self, seconds: u64) {
        let state = self.state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            state.send_replace(Redis::Answers);
        });
    }
}

async fn lead(
    client: TcpStream,
    to: (String, u16),
    state: watch::Sender<Redis>,
) -> std::io::Result<()> {
    let (mut asks, mut hears) = client.into_split();
    let (mut replies, mut redis) = TcpStream::connect(to).await?.into_split();
    let mut silent = state.subscribe();
    let up = async {
        let mut chunk = vec![0; 64 * 1024];
        loop {
            let read = asks.read(&mut chunk).await?;
            if read == 0 {
                return Ok(());
            }
            state.send_if_modified(|state| {
                let Redis::SilentAfter(written) = *state else {
                    return false;
                };
                let falls = String::from_utf8_lossy(&chunk[..read]).contains(written);
                if falls {
                    *state = Redis::Silent;
                }
                falls
            });
            redis.write_all(&chunk[..read]).await?;
        }
    };
    let down = async {
        let mut chunk = vec![0; 64 * 1024];
        loop {
            let read = replies.read(&mut chunk).await?;
            if read == 0 {
                return Ok(());
            }
            let _ = silent.wait_for(|state| *state != Redis::Silent).await;
            hears.write_all(&chunk[..read]).await?;
        }
    };
    tokio::select! { ended = up => ended, ended = down => ended }
}

/// A deployment whose relay reaches Redis through a gate.  Whoever runs it
/// does not, so what is stored can be looked at.
async fn start() -> (Deployment, Gate) {
    let mut deployment = addresses::start().await;
    let gate = Gate::before(&mut deployment).await;
    (deployment, gate)
}

/// The same request, until the server can answer it.
async fn once_it_can(ask: impl AsyncFn() -> Answer) -> Answer {
    let answered = async {
        loop {
            let answer = ask().await;
            if !answer.status.is_server_error() {
                return answer;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(15), answered)
        .await
        .expect("it recovers")
}

pub async fn until_redis_answers(home: &Tenant<'_>) {
    let nobody = once_it_can(async || home.refresh(CLI.0, "nothing").await).await;
    assert_eq!(nobody.json()["error"], "invalid_grant");
}

async fn page_for<'a>(home: &Tenant<'a>, asked: &Asked) -> (Attempt<'a>, Answer) {
    let browser = Attempt::for_device(home, &asked.user_code).await;
    let page = browser.come_back(&browser.approved_by("ann")).await;
    (browser, page)
}

async fn a_device_joins(during: Redis) {
    let (deployment, gate) = start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let wanted = ("site", "service", None);

    // Before anyone is asked: the command says that it may be run again.
    gate.set(during);
    let refused = addresses::ask(&home, &host, wanted, async |_| panic!("nobody is asked")).await;
    let refused = refused.unwrap_err();
    assert!(refused.contains("try again"), "{refused}");
    gate.set(Redis::Answers);
    until_redis_answers(&home).await;

    // While the person says yes, and again while the device comes for it.
    let joined = addresses::ask(&home, &host, wanted, async |asked| {
        let (browser, page) = page_for(&home, &asked).await;
        gate.set(during);
        let failed = browser.answer(&page, "yes").await;
        assert_eq!(
            failed.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            failed.text()
        );
        assert!(failed.text().contains("in a minute"), "{}", failed.text());
        gate.set(Redis::Answers);
        until_redis_answers(&home).await;
        let (browser, page) = page_for(&home, &asked).await;
        let mut agreed = browser.answer(&page, "yes").await;
        if agreed.status == StatusCode::SERVICE_UNAVAILABLE {
            // The catalog does not repeat a command that may have run, so its
            // first one on a connection that was lost fails.
            let (browser, page) = page_for(&home, &asked).await;
            agreed = browser.answer(&page, "yes").await;
        }
        assert_eq!(agreed.status, StatusCode::OK, "{}", agreed.text());
        gate.set(during);
        gate.returns_in(8);
    });
    let (token, _) = joined.await.expect("an address");
    let list = deployment.operator.addresses("home").await.expect("list");
    assert_eq!(list.trim().lines().count(), 1, "{list}");

    // A device that cannot have its session yet has it later.
    gate.set(during);
    gate.returns_in(8);
    let running = deployment.connect_host(&token);
    running.ready().await;
    let seen = home.at("site", Request::get("/seen")).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.text());

    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_device_joins_although_redis_goes_away() {
    a_device_joins(Redis::Gone).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_device_joins_although_redis_falls_silent() {
    a_device_joins(Redis::Silent).await;
}

/// The app is told to come back, and no half of a sign-in is of use.
async fn a_person_signs_in(during: Redis) {
    let mut deployment = Deployment::start().await;
    let gate = Gate::before(&mut deployment).await;
    let home = deployment.tenant("home");

    let attempt = Attempt::begin(&home, CLI).await;
    let page = attempt.come_back(&attempt.approved_by("ann")).await;
    gate.set(during);
    let failed = attempt.answer(&page, "yes").await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    gate.set(Redis::Answers);
    until_redis_answers(&home).await;

    // The code may be spent when the answer was lost: then a new sign-in is
    // needed, and nothing else.
    let attempt = Attempt::begin(&home, CLI).await;
    let code = attempt.code_for("ann").await;
    gate.set(during);
    let failed = attempt.redeem_at(&home, &code).await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(failed.json()["error"], "temporarily_unavailable");
    gate.set(Redis::Answers);
    let again = once_it_can(async || attempt.redeem_at(&home, &code).await).await;
    let signed_in = match (during, again.status) {
        (_, StatusCode::OK) => again.ok(),
        (Redis::Silent, StatusCode::BAD_REQUEST) => {
            assert_eq!(again.json()["error"], "invalid_grant");
            crate::sign_in::sign_in(&home, CLI, "ann").await
        }
        _ => panic!("{}", again.text()),
    };

    // A session outlives a refresh whose answer was lost.
    let refresh = text(&signed_in, "refresh_token");
    gate.set(during);
    let failed = home.refresh(CLI.0, &refresh).await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    gate.set(Redis::Answers);
    let renewed = once_it_can(async || home.refresh(CLI.0, &refresh).await).await;
    let session = text(&renewed.ok(), "access_token");
    assert_eq!(home.lists(&session).await, StatusCode::OK);
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_person_signs_in_although_redis_goes_away() {
    a_person_signs_in(Redis::Gone).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_person_signs_in_although_redis_falls_silent() {
    a_person_signs_in(Redis::Silent).await;
}
