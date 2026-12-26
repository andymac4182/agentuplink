//! Devices that join by themselves, and who gets through to them.  The
//! tenant has no adapter: none of this needs T3 Connect.

use std::time::Duration;

use http::{Request, StatusCode, header};
use tokio::sync::oneshot;
use tunnel_connector::LoopbackOrigin;
use tunnel_exit_node::connector::{self, Asked, Observer, Rejection};
use tunnel_public::identity::Person;

use crate::{
    sign_in::{Attempt, cookie_of, location},
    support::{Answer, DOMAIN, Deployment, Host, Tenant},
};

struct Silent;

impl Observer for Silent {
    fn event(&self, _: &connector::Event) {}
}

pub async fn start() -> Deployment {
    let deployment = Deployment::empty().await;
    add_home(&deployment).await;
    deployment
}

/// A tenant without an adapter.
pub async fn add_home(deployment: &Deployment) {
    let file = deployment.settings("home", "");
    let (native, _) = file.split_once("[adapter]").expect("an adapter");
    deployment.add_file("home", native).await;
}

/// What a device that runs `join` gets to hear, once someone was shown what it
/// asks and did as they liked.
pub async fn ask(
    home: &Tenant<'_>,
    host: &Host,
    (name, access, webhooks): (&str, &str, Option<&str>),
    decide: impl AsyncFnOnce(Asked),
) -> Result<(String, String), String> {
    let deployment = home.deployment;
    let request = connector::Request {
        server: home.relay_url.clone(),
        name: name.to_owned(),
        origin: LoopbackOrigin::new("127.0.0.1", host.port).expect("an origin"),
        access: access.to_owned(),
        webhooks: webhooks.map(str::to_owned),
        state_dir: deployment.directory.join("machine"),
        extra_ca_file: Some(deployment.directory.join("ca.pem")),
        proxy: Some(deployment.proxy.clone()),
    };
    let (shown, asked) = oneshot::channel();
    let approve = async {
        if let Ok(asked) = asked.await {
            decide(asked).await;
        }
    };
    let (told, ()) = tokio::join!(
        connector::ask(request, &Silent, |asked| drop(shown.send(asked.clone()))),
        approve
    );
    told
}

/// The same, once `person` said `answer`.
pub async fn join(
    home: &Tenant<'_>,
    host: &Host,
    (name, access, webhooks): (&str, &str, Option<&str>),
    (person, answer): (&str, &str),
) -> Result<(String, String), String> {
    let decide = async |asked: Asked| {
        assert!(asked.verification_uri_complete.contains(&asked.user_code));
        let browser = Attempt::for_device(home, &asked.user_code).await;
        let page = browser.come_back(&browser.approved_by(person)).await;
        let text = page.text();
        assert!(text.contains(&asked.user_code), "{text}");
        assert!(text.contains(&asked.fingerprint), "{text}");
        assert!(text.contains(&format!("{name}--home.{DOMAIN}")), "{text}");
        assert_eq!(text.contains("Anyone on the internet"), access == "service");
        browser.answer(&page, answer).await;
    };
    ask(home, host, (name, access, webhooks), decide).await
}

pub fn host_of(name: &str) -> String {
    format!("{name}--home.{DOMAIN}")
}

impl Tenant<'_> {
    pub async fn at(&self, name: &str, request: http::request::Builder) -> Answer {
        self.deployment.send(&host_of(name), request, "").await
    }

    pub fn own_origin(&self, name: &str) -> String {
        let port = self.deployment.address.port();
        format!("https://{}:{port}", host_of(name))
    }

    /// Sign in for an address in a new browser: its cookie, and where on the
    /// address it is sent then.
    async fn signed_in(&self, name: &str, path: &str, person: &str) -> (String, String) {
        let page = Request::get(path).header(header::ACCEPT, "text/html");
        let sent = self.at(name, page).await;
        assert_eq!(sent.status, StatusCode::FOUND, "{}", sent.text());
        let authorize = location(&sent)
            .strip_prefix(&self.relay_url)
            .expect("the tenant's own sign-in");
        let provider = self.get(authorize).await;
        let browser = Attempt::sent(self, &provider, location(&provider));
        let page = browser.come_back(&browser.approved_by(person)).await;
        let back = browser.answer(&page, "yes").await;
        let callback = location(&back)
            .strip_prefix(&self.own_origin(name))
            .expect("the address again");
        (cookie_of(&sent), callback.to_owned())
    }

    /// The cookie of a browser that is signed in at an address.
    pub async fn cookie(&self, name: &str, person: &str) -> String {
        let (cookie, callback) = self.signed_in(name, "/seen", person).await;
        let request = Request::get(callback).header(header::COOKIE, cookie);
        cookie_of(&self.at(name, request).await)
    }

    /// Open an address, sign in, and come back to it.
    async fn open(&self, name: &str, path: &str, person: &str) -> Answer {
        let (cookie, callback) = self.signed_in(name, path, person).await;
        let request = Request::get(callback).header(header::COOKIE, cookie);
        self.at(name, request).await
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_address_is_its_owners_until_it_is_shared() {
    let deployment = start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let refused = join(&home, &host, ("laptop", "owner", None), ("ann", "no")).await;
    assert_eq!(refused.unwrap_err(), "the request was refused");

    let (token, name) = join(&home, &host, ("laptop", "owner", None), ("ann", "yes"))
        .await
        .expect("an address");
    assert_eq!(format!("https://{name}"), home.own_origin("laptop"));
    let running = deployment.connect_host(&token);
    running.ready().await;

    // A program is told, and a person is sent to sign in and back.
    let program = home.at("laptop", Request::get("/seen")).await;
    assert_eq!(program.status, StatusCode::UNAUTHORIZED);
    assert_eq!(program.headers["agent-uplink-error"], "sign_in_required");
    assert_eq!(program.headers["x-t3-relay-error"], "sign_in_required");
    let ann = home.open("laptop", "/seen?q=1", "ann").await;
    assert_eq!(ann.status, StatusCode::SEE_OTHER, "{}", ann.text());
    assert_eq!(
        location(&ann),
        format!("{}/seen?q=1", home.own_origin("laptop"))
    );
    let session = cookie_of(&ann);
    let mine = |request: http::request::Builder| {
        request.header(header::COOKIE, format!("theme=dark; {session}"))
    };
    let seen = home
        .at("laptop", mine(Request::get("/seen?q=1")))
        .await
        .ok();
    assert_eq!(seen["uri"], "/seen?q=1");
    assert_eq!(seen["headers"]["cookie"], "theme=dark");
    let bob = home.open("laptop", "/", "bob").await;
    assert_eq!(bob.status, StatusCode::FORBIDDEN);
    // An answer is of use only to the browser that asked.
    let (_, callback) = home.signed_in("laptop", "/", "ann").await;
    let stolen = home.at("laptop", Request::get(callback)).await;
    assert_eq!(stolen.status, StatusCode::BAD_REQUEST);

    // Another address is the same site to a browser, and no friend of this.
    let own = home.own_origin("laptop");
    let other = home.own_origin("other");
    for (origin, site, status) in [
        (own.as_str(), "same-origin", 200),
        (other.as_str(), "same-site", 403),
        (own.as_str(), "same-site", 403),
        ("null", "cross-site", 403),
    ] {
        let request = mine(Request::post("/seen"))
            .header(header::ORIGIN, origin)
            .header("sec-fetch-site", site);
        let answer = home.at("laptop", request).await;
        assert_eq!(answer.status.as_u16(), status, "{origin} {site}");
    }

    // A page of another address may lead here, and not show this in a frame.
    for (place, status) in [("document", 200), ("iframe", 403)] {
        let request = mine(Request::get("/seen"))
            .header("sec-fetch-site", "same-site")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", place);
        let answer = home.at("laptop", request).await;
        assert_eq!(answer.status.as_u16(), status, "{place}");
    }

    // The account may have two, and nobody gets a name that is taken.
    let taken = join(&home, &host, ("laptop", "owner", None), ("bob", "yes")).await;
    assert!(taken.unwrap_err().contains("is in use"));
    let (shared, _) = join(&home, &host, ("team", "members", None), ("ann", "yes"))
        .await
        .expect("a second address");
    let third = join(&home, &host, ("third", "owner", None), ("ann", "yes")).await;
    assert!(third.unwrap_err().contains("2 addresses"));

    let team = deployment.connect_machine(&shared, "machine");
    team.ready().await;
    let bob = home.open("team", "/seen", "bob").await;
    assert_eq!(bob.status, StatusCode::SEE_OTHER);
    let session = cookie_of(&bob);
    let get = |path: &str| Request::get(path).header(header::COOKIE, &session);
    assert_eq!(home.at("team", get("/seen")).await.status, StatusCode::OK);
    // What let Bob in there is nothing here.
    let here = home.at("laptop", get("/seen")).await;
    assert_eq!(here.status, StatusCode::UNAUTHORIZED);

    // Put out of the tenant, Bob is out of its addresses at once.
    let file = deployment.settings("home", "");
    let (native, _) = file.split_once("[adapter]").expect("an adapter");
    deployment
        .update(&native.replace("[\"ann\", \"bob\"]", "[\"ann\"]"))
        .await;
    let out = home.at("team", get("/seen")).await;
    assert_eq!(out.status, StatusCode::FORBIDDEN);

    running.stop().await;
    team.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn webhooks_wait_for_the_device_and_nothing_else_does() {
    let deployment = start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let (token, _) = join(
        &home,
        &host,
        ("ci", "owner", Some("/api/hooks")),
        ("ann", "yes"),
    )
    .await
    .expect("an address");
    let post = |path: &str| home.at("ci", Request::post(path));
    // The rest of the address is still Ann's alone.
    for private in ["/seen", "/api", "/api/hooksandmore", "/api/hooks/../seen"] {
        let refused = post(private).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{private}");
    }
    let held = post("/api/hooks/first/token").await;
    assert_eq!(held.status, StatusCode::ACCEPTED);

    let running = deployment.connect_host(&token);
    running.ready().await;
    let mut hooks = host.hooks.subscribe();
    let arrived = hooks.wait_for(|hooks| hooks.iter().any(|id| id == "first"));
    tokio::time::timeout(Duration::from_secs(10), arrived)
        .await
        .expect("the held webhook arrives")
        .expect("host");
    let direct = post("/api/hooks/second/token").await.ok();
    assert_eq!(direct["uri"], "/api/hooks/second/token");
    assert_eq!(*host.hooks.borrow(), ["first", "second"]);

    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_address_ends_for_good() {
    let deployment = start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let service = ("site", "service", None);
    let (token, _) = join(&home, &host, service, ("ann", "yes"))
        .await
        .expect("an address");
    let mut running = deployment.connect_host(&token);
    running.ready().await;
    let status = async || home.at("site", Request::get("/seen")).await.status;
    assert_eq!(status().await, StatusCode::OK, "anyone may open it");
    let list = deployment.operator.addresses("home").await.expect("list");
    assert!(list.contains("site"), "{list}");

    // Its device gives it up ...
    let ca = Some(deployment.directory.join("ca.pem"));
    let proxy = Some(deployment.proxy.clone());
    connector::leave(&token, ca.clone(), proxy.clone(), &Silent)
        .await
        .expect("leave");
    assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE);
    running.rejected(Rejection::DeviceRevoked).await;
    running.stop().await;
    connector::leave(&token, ca, proxy, &Silent)
        .await
        .expect("again");

    // ... or an operator takes it, and the name is free for someone else.
    let (token, _) = join(&home, &host, service, ("ann", "yes"))
        .await
        .expect("the name again");
    let mut running = deployment.connect_host(&token);
    running.ready().await;
    let end = deployment.operator.end_address("home", "site").await;
    end.expect("ended");
    assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE);
    running.rejected(Rejection::DeviceRevoked).await;
    running.stop().await;
    join(&home, &host, service, ("bob", "yes"))
        .await
        .expect("Bob's now");
    host.stop();
    deployment.stop().await;
}

/// Task row QUIET-01: a relay reads the person it expects along with the
/// address.  Neither is remembered: who is not let in is not from the next
/// request on, and a new owner is judged for themselves.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_address_is_served_while_its_present_owner_is_let_in() {
    let deployment = start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let service = ("site", "service", None);
    let store = deployment.store_of("home").await;
    let (catalog, all) = deployment.shared().await;
    let tenant = all.directory().await.expect("directory").tenants["home"].id;
    let status = async || home.at("site", Request::get("/seen")).await.status;
    let account = async || {
        let address = catalog.public_address_named(tenant, "site").await;
        address.expect("read").expect("an address").account
    };

    let joined = join(&home, &host, service, ("ann", "yes")).await;
    let running = deployment.connect_host(&joined.expect("an address").0);
    running.ready().await;
    for _ in 0..2 {
        assert_eq!(status().await, StatusCode::OK);
    }
    let ann = account().await;
    let person = store.take::<Person>(&ann).await.expect("read");
    let person = person.expect("Ann");
    assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE);
    store.save(&ann, &person, None).await.expect("save");
    for _ in 0..2 {
        assert_eq!(status().await, StatusCode::OK);
    }

    // Nobody asks while the name changes hands, so Ann is still expected.
    let end = deployment.operator.end_address("home", "site").await;
    end.expect("ended");
    running.stop().await;
    let joined = join(&home, &host, service, ("bob", "yes")).await;
    let running = deployment.connect_host(&joined.expect("Bob's now").0);
    running.ready().await;
    let bob = account().await;
    let person = store.take::<Person>(&bob).await.expect("read");
    assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE);
    let person = person.expect("Bob");
    store.save(&bob, &person, None).await.expect("save");
    assert_eq!(status().await, StatusCode::OK);

    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn what_waits_for_one_owner_is_not_the_next_ones() {
    let deployment = start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let wanted = ("ci", "owner", Some("/api/hooks"));
    let joined = join(&home, &host, wanted, ("ann", "yes")).await;
    let (token, _) = joined.expect("an address");
    let post = |path: &str| home.at("ci", Request::post(path));
    let held = post("/api/hooks/anns/token").await;
    assert_eq!(held.status, StatusCode::ACCEPTED);
    let ca = Some(deployment.directory.join("ca.pem"));
    let proxy = Some(deployment.proxy.clone());
    let left = connector::leave(&token, ca, proxy, &Silent).await;
    left.expect("leave");

    // Ann's is ahead of Bob's own in the queue.
    let joined = join(&home, &host, wanted, ("bob", "yes")).await;
    let (token, _) = joined.expect("the name again");
    let held = post("/api/hooks/bobs/token").await;
    assert_eq!(held.status, StatusCode::ACCEPTED);
    let running = deployment.connect_host(&token);
    running.ready().await;
    let mut hooks = host.hooks.subscribe();
    let arrived = hooks.wait_for(|hooks| hooks.iter().any(|id| id == "bobs"));
    let arrived = tokio::time::timeout(Duration::from_secs(10), arrived).await;
    arrived.expect("Bob's webhook arrives").expect("host");
    assert_eq!(*host.hooks.borrow(), ["bobs"]);

    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_yes_counts_once_and_only_for_a_device_that_waits() {
    let deployment = start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let wanted = ("site", "service", None);
    let page_for = async |asked: &Asked| {
        let browser = Attempt::for_device(&home, &asked.user_code).await;
        let page = browser.come_back(&browser.approved_by("ann")).await;
        (browser, page)
    };

    // The device gives up while the page is open.
    let (opened, page) = oneshot::channel();
    let (browser, page) = tokio::select! {
        _ = ask(&home, &host, wanted, async |asked| {
            drop(opened.send(page_for(&asked).await));
            std::future::pending::<()>().await;
        }) => panic!("nobody answered"),
        page = page => page.unwrap_or_else(|_| panic!("a page")),
    };
    browser.answer(&page, "yes").await;
    let list = deployment.operator.addresses("home").await.expect("list");
    assert!(!list.contains("site"), "{list}");

    // Yes in two tabs, the second after the device came for its address.
    let mut second = None;
    let joined = ask(&home, &host, wanted, async |asked| {
        let (first, page) = page_for(&asked).await;
        second = Some(page_for(&asked).await);
        first.answer(&page, "yes").await;
    });
    let (token, _) = joined.await.expect("an address");
    let running = deployment.connect_host(&token);
    running.ready().await;
    let (browser, page) = second.expect("a second tab");
    let again = browser.answer(&page, "yes").await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    let seen = home.at("site", Request::get("/seen")).await;
    assert_eq!(seen.status, StatusCode::OK, "it goes on");

    running.stop().await;
    host.stop();
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_name_of_t3_codes_is_nobody_elses() {
    let deployment = Deployment::start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let wanted = ("0123456789abcdef", "service", None);
    let refused = ask(&home, &host, wanted, async |_| panic!("nobody is asked")).await;
    let refused = refused.unwrap_err();
    assert!(refused.contains("given out by the server"), "{refused}");
    host.stop();
    deployment.stop().await;
}

/// How often a step was refused for a reason, in all tests of this process.
fn refused(step: &str, reason: &str) -> u64 {
    let counts = tunnel_public::refusals::counts();
    let found = counts.iter().find(|it| (it.0, it.1) == (step, reason));
    found.expect("a known reason").2
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn whoever_is_turned_away_is_counted() {
    let deployment = start().await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let wanted = ("counted", "owner", None);
    let expected = [
        ("sign_in", "said_no"),
        ("join", "said_no"),
        ("sign_in", "no_address"),
        ("join", "no_address"),
        ("join", "credential"),
        ("sign_in", "unknown_code"),
        ("sign_in", "ended"),
        ("join", "invalid"),
    ];
    let before = expected.map(|(step, reason)| refused(step, reason));

    join(&home, &host, wanted, ("ann", "no")).await.unwrap_err();
    join(&home, &host, wanted, ("ann", "yes"))
        .await
        .expect("an address");
    join(&home, &host, wanted, ("bob", "yes"))
        .await
        .unwrap_err();
    let nobody = format!("{}/{}", tunnel_connector::ENROLL_PATH, uuid::Uuid::new_v4());
    let answer = home.send(Request::post(&*nobody), "{}").await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    let form = |path: &str| {
        Request::post(path)
            .header(header::ORIGIN, &home.relay_url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
    };
    home.send(form("/device"), "user_code=BCDF-GHJK").await;
    home.send(form("/oauth/consent"), "id=none&answer=yes")
        .await;
    let unread = home
        .send(Request::post(tunnel_connector::JOINS_PATH), "{}")
        .await;
    assert_eq!(unread.status, StatusCode::BAD_REQUEST);

    for ((step, reason), before) in expected.into_iter().zip(before) {
        assert!(refused(step, reason) > before, "{step} {reason}");
    }
    host.stop();
    deployment.stop().await;
}
