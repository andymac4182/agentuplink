//! Shards: whole servers, each with a domain, relays, keys and records of its
//! own.  A customer is on one of them, and can be moved to another.

use std::time::{Duration, Instant};

use http::{Request, StatusCode, header};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tunnel_exit_node::connector::Rejection;
use tunnel_public::store::TenantState;

use crate::{
    links::{connector, hostname, link},
    passkeys::{self, Phone},
    sign_in::{WEB, text},
    support::{Connector, DOMAIN, Deployment, ENVIRONMENT_ID, Host, Tenant},
};

#[cfg(feature = "http3")]
use crate::{beside::OWN_LISTENERS, cluster::Relays, passkeys::is_consent, support::SHARD};

#[cfg(feature = "http3")]
const RELAYS: u8 = 3;

/// One customer of a shard, with a passkey and a machine that is connected.
struct Customer {
    #[cfg(feature = "http3")]
    phone: Phone,
    session: String,
    host: Host,
    /// Of the machine.
    name: String,
    running: Connector,
}

impl Customer {
    async fn joins(home: &Tenant<'_>) -> Self {
        let mut phone = Phone::invited(home, "home", "andy").await;
        let session = phone.session(home).await;
        let host = Host::start(&home.relay_url).await;
        let linked = link(home, &session, &host).await;
        let running = connector(home, &linked);
        running.ready().await;
        Self {
            #[cfg(feature = "http3")]
            phone,
            session,
            host,
            name: hostname(&linked),
            running,
        }
    }

    /// What each relay of a shard says to a request for the machine.
    #[cfg(feature = "http3")]
    async fn seen(&self, deployment: &Deployment, relays: &Relays) -> Vec<StatusCode> {
        let mut answers = Vec::new();
        let known = deployment.tenant("home").host;
        for address in &relays.addresses {
            let request = Request::get("/seen").header(header::HOST, &self.name);
            let answer = deployment.send_to(*address, &known, request, "");
            answers.push(answer.await.status);
        }
        answers
    }

    async fn leaves(self) {
        self.running.stop().await;
        self.host.stop();
    }
}

#[cfg(feature = "http3")]
async fn shard(domain: &'static str) -> (Deployment, Relays) {
    let mut deployment = Deployment::shard(domain, OWN_LISTENERS).await;
    let file = passkeys::file("home");
    deployment.add_file("home", &file).await;
    let relays = Relays::start(&mut deployment, RELAYS).await;
    deployment.until_status("home", StatusCode::OK).await;
    (deployment, relays)
}

/// The second one's domain is below the first one's, as when a server that
/// was alone gets company and keeps its names.
#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn two_shards_serve_customers_of_the_same_name_and_know_nothing_of_each_other() {
    let ((first, first_relays), (second, second_relays)) =
        tokio::join!(shard(DOMAIN), shard(SHARD));
    let (here, there) = (first.tenant("home"), second.tenant("home"));
    let mut ann = Customer::joins(&here).await;
    let mut bob = Customer::joins(&there).await;
    assert!(ann.name.ends_with(&format!("--home.{DOMAIN}")));
    assert!(bob.name.ends_with(&format!("--home.{SHARD}")));

    let served = vec![StatusCode::OK; RELAYS.into()];
    assert_eq!(ann.seen(&first, &first_relays).await, served);
    assert_eq!(bob.seen(&second, &second_relays).await, served);

    // Nothing of one customer's counts at the other's shard.
    let unknown = vec![StatusCode::MISDIRECTED_REQUEST; RELAYS.into()];
    assert_eq!(ann.seen(&second, &second_relays).await, unknown);
    assert_eq!(bob.seen(&first, &first_relays).await, unknown);
    assert_eq!(there.lists(&ann.session).await, StatusCode::UNAUTHORIZED);
    assert_eq!(here.lists(&bob.session).await, StatusCode::UNAUTHORIZED);
    assert!(!is_consent(&ann.phone.tries(&there).await));
    assert!(!is_consent(&bob.phone.tries(&here).await));
    assert!(is_consent(&ann.phone.tries(&here).await));

    // One shard goes away whole.  The other does not notice.
    first_relays.stop().await;
    assert_eq!(bob.seen(&second, &second_relays).await, served);
    assert!(bob.running.is_connected());
    assert!(is_consent(&bob.phone.tries(&there).await));
    bob.session = bob.phone.session(&there).await;
    assert_eq!(there.lists(&bob.session).await, StatusCode::OK);

    ann.leaves().await;
    bob.leaves().await;
    second_relays.stop().await;
    first.stop().await;
    second.stop().await;
}

/// What stands in front of shards that share a domain: each of their own names
/// leads to one of them, and every other name to where its customer is.
struct Front {
    proxy: String,
    customer_is_at: watch::Sender<u16>,
}

impl Front {
    async fn start(own: [(&'static str, u16); 2]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let customer_is_at = watch::Sender::new(own[0].1);
        let customers = customer_is_at.subscribe();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let customer = *customers.borrow();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(client.read_u8().await?);
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let name = head.strip_prefix("CONNECT ").expect("CONNECT");
                    let of_a_shard = own.iter().find(|(own, _)| name.starts_with(own));
                    let to = of_a_shard.map_or(customer, |(_, port)| *port);
                    let mut shard = TcpStream::connect(("127.0.0.1", to)).await?;
                    client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                    tokio::io::copy_bidirectional(&mut client, &mut shard).await
                });
            }
        });
        Self {
            proxy: format!("http://{address}"),
            customer_is_at,
        }
    }
}

const NORTH: &str = "relay-north.shards.test";
const SOUTH: &str = "relay-south.shards.test";

/// Two servers for names below one domain, and what is in front of them.
async fn sharing(table: &str) -> (Deployment, Deployment, Front) {
    let mut first = Deployment::direct("").await;
    let own = first.config.public.as_mut().expect("the table");
    own.relay_name = Some(NORTH.to_owned());
    own.nested_addresses = table.contains("nested_addresses = true");
    first.restart().await;
    let mut second = Deployment::beside(&first, SOUTH, table).await;
    let front = Front::start([
        (NORTH, first.origin().port()),
        (SOUTH, second.origin().port()),
    ])
    .await;
    first.proxy.clone_from(&front.proxy);
    second.proxy.clone_from(&front.proxy);
    (first, second, front)
}

async fn status(deployment: &Deployment, name: &str) -> StatusCode {
    let request = Request::get("/seen").header(header::HOST, name);
    let known = deployment.tenant("home").host;
    let answer = deployment.send_to(deployment.origin(), &known, request, "");
    answer.await.status
}

/// The check that whoever sets up a shard runs at the end.
async fn passes_its_check(deployment: &Deployment, relay: &str) {
    let port = deployment.origin().port();
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/shard-check.sh");
    let checked = tokio::process::Command::new("sh")
        .arg(script)
        .arg(format!("{relay}:{port}"))
        .arg(format!("home.{DOMAIN}:{port}"))
        .env("MACHINE", format!("none--home.{DOMAIN}:{port}"))
        .env("https_proxy", &deployment.proxy)
        .env("no_proxy", "")
        .env("CURL_CA_BUNDLE", deployment.directory.join("ca.pem"))
        .output()
        .await
        .expect("sh");
    let said = String::from_utf8_lossy(&checked.stdout).into_owned();
    assert!(checked.status.success(), "{said}");
    assert_eq!(said.matches("ok   ").count(), 4, "{said}");
}

async fn until_seen(deployment: &Deployment, name: &str) {
    let seen = async {
        while status(deployment, name).await != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), seen)
        .await
        .expect("the machine is back");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_customer_moves_whole_to_another_shard_and_keeps_every_name_and_key() {
    let (first, second, front) = sharing("").await;
    first.add_file("home", &passkeys::file("home")).await;
    let (before, after) = (first.tenant("home"), second.tenant("home"));
    assert_eq!(before.relay_url, after.relay_url);

    let mut phone = Phone::invited(&before, "home", "andy").await;
    let signed_in = phone.signs_in(&before, WEB).await;
    let session = text(&signed_in, "access_token");
    let account = before.account(&session).await;
    let host = Host::start(&before.relay_url).await;
    let linked = link(&before, &session, &host).await;
    let token = linked["endpointRuntime"]["connectorToken"]
        .as_str()
        .expect("a token");
    let name = hostname(&linked);
    // A copy of the machine that a newer one has taken the place of.
    let copy = first.connect_machine(token, "copy");
    copy.ready().await;
    copy.stop().await;
    let mut running = first.connect_host(token);
    running.ready().await;
    until_seen(&first, &name).await;

    // One file for the whole move, from one that is not served.
    assert!(first.operator.export("home").await.is_err());
    let away = Instant::now();
    first.operator.suspend("home").await.expect("suspend");
    let file = first.operator.export("home").await.expect("export");
    let refused = first.operator.resume("home").await.unwrap_err();
    assert!(refused.contains("another server may serve it"), "{refused}");
    first
        .until_status("home", StatusCode::SERVICE_UNAVAILABLE)
        .await;

    second.operator.import(&file).await.expect("import");
    // As at a second relay of the same shard.
    let again = second.operator.import(&file).await.expect("import");
    assert!(again.contains("records are here already"), "{again}");
    second
        .until_status("home", StatusCode::SERVICE_UNAVAILABLE)
        .await;
    front.customer_is_at.send_replace(second.origin().port());
    second.operator.resume("home").await.expect("resume");

    // Nobody does anything, and the machine is back under its name.
    until_seen(&second, &name).await;
    eprintln!("away for {:?}", away.elapsed());
    assert_eq!(status(&first, &name).await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        before.get("/").await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );

    passes_its_check(&second, SOUTH).await;

    // Whoever was signed in still is, and is still the same person.
    assert_eq!(after.lists(&session).await, StatusCode::OK);
    let renewed = after
        .refresh(WEB.0, &text(&signed_in, "refresh_token"))
        .await
        .ok();
    assert_eq!(
        after.account(&text(&renewed, "access_token")).await,
        account
    );
    let anew = phone.session(&after).await;
    assert_eq!(after.account(&anew).await, account);

    // The copy counts for as little as before, and the machine stays.
    let mut copy = first.connect_machine(token, "copy");
    copy.rejected(Rejection::KeyReplaced).await;
    copy.stop().await;
    assert!(running.is_connected());

    // What it left behind can go, and nothing here goes with it.
    first.operator.remove("home").await.expect("remove");
    assert_eq!(status(&second, &name).await, StatusCode::OK);
    let path = format!("/v1/client/environment-links/{ENVIRONMENT_ID}");
    after.api("DELETE", &path, &anew, json!({})).await.ok();
    running.rejected(Rejection::DeviceRevoked).await;

    running.stop().await;
    host.stop();
    first.stop().await;
    second.stop().await;
}

/// Everybody goes on while their tenant moves.  Whoever got a new token from
/// one shard can use it at the other, and no moment has both serve.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_move_under_load_loses_nothing_that_was_answered() {
    const PEOPLE: usize = 12;
    let (first, second, front) = sharing("").await;
    first.add_file("home", &passkeys::file("home")).await;
    let (before, after) = (first.tenant("home"), second.tenant("home"));
    let there = second.origin().port();
    let mut phone = Phone::invited(&before, "home", "andy").await;
    let mut tokens = Vec::new();
    for _ in 0..PEOPLE {
        let signed_in = phone.signs_in(&before, WEB).await;
        tokens.push(text(&signed_in, "refresh_token"));
    }

    let moved = watch::Sender::new(false);
    let person = |mut token: String| {
        let (before, after, front, moved) = (&before, &after, &front, moved.subscribe());
        async move {
            let (mut renewed, mut away, mut here_again) = (0, 0, 0);
            while here_again < 5 {
                let is_there = *front.customer_is_at.borrow() == there;
                let at = if is_there { after } else { before };
                let answer = at.refresh(WEB.0, &token).await;
                match answer.status {
                    StatusCode::OK => {
                        token = text(&answer.ok(), "refresh_token");
                        renewed += 1;
                        here_again += usize::from(is_there && *moved.borrow());
                    }
                    StatusCode::SERVICE_UNAVAILABLE => away += 1,
                    other => panic!("signed out after {renewed} ({is_there}): {other} {answer:?}"),
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            (renewed, away)
        }
    };
    let people = futures_util::future::join_all(tokens.into_iter().map(person));
    let moves = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let away = Instant::now();
        first.operator.suspend("home").await.expect("suspend");
        let file = first.operator.export("home").await.expect("export");
        second.operator.import(&file).await.expect("import");
        front.customer_is_at.send_replace(there);
        second.operator.resume("home").await.expect("resume");
        second.until_status("home", StatusCode::OK).await;
        assert_eq!(
            before.get("/").await.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        moved.send_replace(true);
        away.elapsed()
    };
    let (people, away) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(people, moves)
    })
    .await
    .expect("everybody is back");
    let renewed: usize = people.iter().map(|it| it.0).sum();
    let refused: usize = people.iter().map(|it| it.1).sum();
    eprintln!("away for {away:?}: {renewed} renewed, {refused} told to wait");
    first.stop().await;
    second.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_move_that_fails_is_taken_back() {
    let (first, second, _front) = sharing("").await;
    first.add_file("home", &passkeys::file("home")).await;
    second.add_file("other", &passkeys::file("other")).await;
    let home = first.tenant("home");
    let customer = Customer::joins(&home).await;

    let refused = first.operator.take_back("home").await.unwrap_err();
    assert!(refused.contains("was not exported"), "{refused}");
    first.operator.suspend("home").await.expect("suspend");
    let file = first.operator.export("home").await.expect("export");
    let (listed, _) = first.operator.list().await.expect("list");
    assert!(listed.starts_with("home\texported\t"), "{listed}");
    assert!(listed.ends_with("\t1"), "{listed}");

    // Files that cannot be right change nothing at the other one.
    let other = file.replace("\"domain\":\"t3.test\"", "\"domain\":\"t4.test\"");
    for (wrong, why) in [
        (&file[..file.len() - 9], "damaged"),
        (
            &file.replacen("\"version\":1", "\"version\":9", 1),
            "version 9",
        ),
        (&other, "would not know it"),
        (&file.replace("\"home\"", "\"other\""), "already"),
    ] {
        let refused = second.operator.import(wrong).await.unwrap_err();
        assert!(refused.contains(why), "{refused}");
    }
    let directory = second.shared().await.1.directory().await.expect("tenants");
    assert_eq!(directory.tenants.len(), 1);
    assert_eq!(directory.tenants["other"].state, TenantState::Active);

    first.operator.take_back("home").await.expect("take back");
    until_seen(&first, &customer.name).await;
    assert_eq!(home.lists(&customer.session).await, StatusCode::OK);
    customer.leaves().await;
    first.stop().await;
    second.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_has_a_level_below_its_customer_and_keeps_its_old_name() {
    let mut first = Deployment::direct("").await;
    first.add_file("home", &passkeys::file("home")).await;
    let customer = Customer::joins(&first.tenant("home")).await;
    let old = customer.name.clone();
    let key = old
        .strip_suffix(&format!("--home.{DOMAIN}"))
        .expect("a key");
    let new = format!("{key}.home.{DOMAIN}");
    assert_eq!(status(&first, &new).await, StatusCode::MISDIRECTED_REQUEST);

    let table = first.config.public.as_mut().expect("the table");
    table.nested_addresses = true;
    first.restart().await;
    until_seen(&first, &new).await;
    assert_eq!(status(&first, &old).await, StatusCode::OK);

    // Apps know this machine by the name it was linked under, until it
    // is linked again.
    let home = first.tenant("home");
    let listed = home.api("GET", "/v1/environments", &customer.session, json!({}));
    let listed = listed.await.text();
    assert!(listed.contains(&old) && !listed.contains(&new), "{listed}");
    let linked = link(&home, &customer.session, &customer.host).await;
    assert!(hostname(&linked).ends_with(&format!(".home.{DOMAIN}")));
    assert!(!hostname(&linked).contains("--"));
    customer.leaves().await;
    first.stop().await;
}
