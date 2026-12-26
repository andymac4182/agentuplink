//! One account with far more machines than a person has, as when they are
//! started in a cloud.
//!
//! `T3_CONNECT_TEST_MACHINES` says how many.  Each needs about four open files
//! in this process.

use std::time::{Duration, Instant};

use futures_util::{StreamExt, stream};
use http::{Request, StatusCode};
use serde_json::{Value, json};

use crate::links::{connector, hostname, link_as};
use crate::support::{Connector, Deployment, Host};

/// More than the 64 that an account could once have.
const MACHINES: usize = 80;
/// How many join at the same moment.
const AT_ONCE: usize = 16;

fn machines() -> usize {
    std::env::var("T3_CONNECT_TEST_MACHINES").map_or(MACHINES, |many| many.parse().expect("number"))
}

async fn all_connect(connectors: &[Connector], within: Duration) {
    let deadline = Instant::now() + within;
    loop {
        let missing = connectors.iter().filter(|it| !it.is_connected()).count();
        if missing == 0 {
            return;
        }
        assert!(Instant::now() < deadline, "{missing} are not connected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn one_account_has_many_machines() {
    let many = machines();
    // Three minutes for a thousand, and never less than a slow machine needs.
    let patience = Duration::from_secs(30 + many as u64 / 6);
    let mut deployment = Deployment::direct(&format!("max_devices = {}", many + 10)).await;
    deployment.add("home", "").await;
    let file = deployment.settings("home", "");
    let raised = file.replace(
        "max_tunnels_per_user = 2",
        &format!("max_tunnels_per_user = {many}"),
    );
    deployment.update(&raised).await;
    let home = deployment.tenant("home");
    let session = home.session("ann").await;
    let host = Host::start(&home.relay_url).await;

    let started = Instant::now();
    let linked: Vec<(Value, usize)> = stream::iter(0..many)
        .map(|number| {
            let (home, session, host) = (&home, &session, &host);
            async move {
                // The relay may be too busy with the others for a moment.
                for tries in 1..=20 {
                    let name = format!("env-{number}");
                    let answer = link_as(home, session, host, &name).await;
                    if answer.status == StatusCode::OK {
                        return (answer.ok(), tries);
                    }
                    assert!(
                        answer.status.is_server_error()
                            || answer.status == StatusCode::TOO_MANY_REQUESTS,
                        "{number}: {answer:?}"
                    );
                    tokio::time::sleep(Duration::from_millis(100 * tries as u64)).await;
                }
                panic!("{number} was never linked");
            }
        })
        .buffer_unordered(AT_ONCE)
        .collect()
        .await;
    let retried = linked.iter().filter(|(_, tries)| *tries > 1).count();
    eprintln!(
        "{many} linked in {:?}, {retried} after a retry",
        started.elapsed()
    );

    // One more than the tenant allows.
    let refused = link_as(&home, &session, &host, "one-more")
        .await
        .refused(403);
    assert_eq!(refused["maxTunnels"], many);

    let started = Instant::now();
    let connectors: Vec<_> = linked.iter().map(|(it, _)| connector(&home, it)).collect();
    all_connect(&connectors, patience).await;
    eprintln!("{many} connected in {:?}", started.elapsed());

    let started = Instant::now();
    let answer = home
        .api("GET", "/v1/environments", &session, json!({}))
        .await;
    eprintln!(
        "the list: {} bytes in {:?}",
        answer.body.len(),
        started.elapsed()
    );
    let listed = answer.ok();
    assert_eq!(listed["environments"].as_array().map(Vec::len), Some(many));

    // Each is reached by its own name.
    let last = hostname(&linked[many - 1].0);
    let started = Instant::now();
    let seen = deployment.send(&last, Request::get("/seen"), "").await.ok();
    assert!(
        seen["headers"]["host"]
            .as_str()
            .is_some_and(|it| it.starts_with(&last))
    );
    eprintln!("the last answers in {:?}", started.elapsed());

    // All of them come back at once after a restart.
    drop(home);
    deployment.restart().await;
    let started = Instant::now();
    // They notice that the relay went before they come back.
    tokio::time::sleep(Duration::from_millis(500)).await;
    all_connect(&connectors, patience).await;
    eprintln!("{many} connected again in {:?}", started.elapsed());

    for connector in connectors {
        connector.stop().await;
    }
    host.stop();
    deployment.stop().await;
}
