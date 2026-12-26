//! Devices that join at the same moment through different relays.
//!
//! People use the first relay.  A device's requests go to both in turn, so of
//! two that ask together each talks to another relay.

use std::time::Duration;

use futures_util::future::join_all;
use http::{Request, StatusCode};
use tunnel_exit_node::connector::{self, Observer, Rejection};

use crate::{
    addresses::{self, join},
    beside::OWN_LISTENERS,
    cluster::Relays,
    support::{Deployment, Host, Tenant},
};

struct Silent;

impl Observer for Silent {
    fn event(&self, _: &connector::Event) {}
}

/// Two relays, one tenant without an adapter, and a service on a device.
async fn start() -> (Deployment, Relays, Host) {
    let mut deployment = Deployment::direct(OWN_LISTENERS).await;
    addresses::add_home(&deployment).await;
    let pair = Relays::start(&mut deployment, 2).await;
    deployment.until_status("home", StatusCode::OK).await;
    let host = Host::start(&deployment.tenant("home").relay_url).await;
    (deployment, pair, host)
}

async fn stop(deployment: Deployment, pair: Relays, host: Host) {
    host.stop();
    pair.stop().await;
    deployment.stop().await;
}

async fn seen_at_both(home: &Tenant<'_>, pair: &Relays, name: &str) -> Vec<StatusCode> {
    let host = format!("{name}--home.{}", crate::support::DOMAIN);
    let ask = async |address| {
        let request = Request::get("/seen").header(http::header::HOST, &host);
        let answer = home.deployment.send_to(address, &host, request, "").await;
        answer.status
    };
    join_all(pair.addresses.iter().map(|address| ask(*address))).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_name_two_devices_ask_for_goes_to_one() {
    let (deployment, pair, host) = start().await;
    let home = deployment.tenant("home");
    let wanted = ("site", "service", None);
    let (ann, bob) = tokio::join!(
        join(&home, &host, wanted, ("ann", "yes")),
        join(&home, &host, wanted, ("bob", "yes")),
    );
    let (won, lost) = if ann.is_ok() { (ann, bob) } else { (bob, ann) };
    let lost = lost.expect_err("one of them");
    assert!(lost.contains("is in use"), "{lost}");
    let (token, _) = won.expect("the other");
    let running = deployment.connect_host(&token);
    running.ready().await;
    assert_eq!(
        seen_at_both(&home, &pair, "site").await,
        [StatusCode::OK; 2]
    );
    running.stop().await;
    stop(deployment, pair, host).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn devices_that_join_together_stay_within_the_accounts_limit() {
    let (deployment, pair, host) = start().await;
    let home = deployment.tenant("home");
    let asked = ["one", "two", "three", "four"]
        .map(|name| join(&home, &host, (name, "service", None), ("ann", "yes")));
    let (got, refused): (Vec<_>, Vec<_>) =
        join_all(asked).await.into_iter().partition(Result::is_ok);
    assert_eq!((got.len(), refused.len()), (2, 2), "{refused:?}");
    for refused in refused {
        let refused = refused.unwrap_err();
        assert!(refused.contains("has 2 addresses"), "{refused}");
    }
    stop(deployment, pair, host).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn of_two_machines_with_one_token_one_serves() {
    let (deployment, pair, host) = start().await;
    let home = deployment.tenant("home");
    let joined = join(&home, &host, ("site", "service", None), ("ann", "yes"));
    let (token, _) = joined.await.expect("an address");
    let mut one = deployment.connect_machine(&token, "one");
    let mut two = deployment.connect_machine(&token, "two");
    let (stays, goes) = tokio::select! {
        () = one.rejected(Rejection::KeyReplaced) => (two, one),
        () = two.rejected(Rejection::KeyReplaced) => (one, two),
    };
    stays.ready().await;
    assert!(!goes.is_connected());
    assert_eq!(
        seen_at_both(&home, &pair, "site").await,
        [StatusCode::OK; 2]
    );
    goes.stop().await;
    stays.stop().await;
    stop(deployment, pair, host).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_device_that_leaves_while_it_joins_is_gone() {
    let (deployment, pair, host) = start().await;
    let home = deployment.tenant("home");
    for wait in [0, 5, 20, 80] {
        let joined = join(&home, &host, ("site", "service", None), ("ann", "yes"));
        let (token, _) = joined.await.expect("the name is free");
        let mut running = deployment.connect_host(&token);
        tokio::time::sleep(Duration::from_millis(wait)).await;
        let ca = Some(deployment.directory.join("ca.pem"));
        let left = connector::leave(&token, ca, Some(deployment.proxy.clone()), &Silent);
        left.await.expect("leave");
        running.rejected(Rejection::DeviceRevoked).await;
        assert_eq!(
            seen_at_both(&home, &pair, "site").await,
            [StatusCode::SERVICE_UNAVAILABLE; 2],
            "after {wait} ms"
        );
        running.stop().await;
    }
    stop(deployment, pair, host).await;
}
