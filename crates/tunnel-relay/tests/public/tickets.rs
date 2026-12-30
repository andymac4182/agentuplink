//! Apps that a machine knows, at a machine whose places strangers have taken
//! (docs/sealed-crowds.md).

use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use tokio::io::AsyncReadExt;
use tunnel_connector::{DoorKey, TICKET_HEADER};
use tunnel_sealed::{
    Invite, Store,
    app::{self, AppKey, Connection},
};

use crate::{
    stalled::{Client, PLACES, Scene, until},
    support::DOMAIN,
};

/// Of the places, those for apps with a ticket.
const KEPT: usize = 16;
const SOCKET: &str = "GET /socket HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
    Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
/// What a stranger can ask for that is never the stranger's turn.
const KINDS: [&str; 2] = ["GET /events HTTP/1.1\r\n\r\n", SOCKET];

struct App {
    key: AppKey,
    tickets: Vec<String>,
}

fn store(scene: &Scene) -> Store {
    Store::in_state(&scene.deployment.directory.join("machine"))
}

fn invite(scene: &Scene) -> Invite {
    let invite = store(scene).invite(Duration::from_secs(60));
    invite.expect("files").expect("an invite")
}

async fn open(
    scene: &Scene,
    key: &AppKey,
    invite: Option<&Invite>,
    ticket: Option<&str>,
) -> std::io::Result<Connection> {
    let name = format!("app--home.{DOMAIN}");
    let machine = store(scene).machine().expect("files").expect("a key");
    let stream = scene.deployment.dial(&name).await;
    let invite = invite.map(|invite| (invite, "Test"));
    app::connect_websocket(stream, &name, machine, key, invite, ticket).await
}

/// That the service answers, and the tickets for the times to come.
async fn use_it(connection: &mut Connection) -> Vec<String> {
    let body = Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed();
    let request = Request::get("https://machine.test/").body(body);
    let answer = connection.send(request.expect("request")).await;
    assert_eq!(answer.expect("an answer").status(), StatusCode::OK);
    connection.tickets().to_vec()
}

impl App {
    async fn new(scene: &Scene) -> Self {
        let key = AppKey::generate().expect("key");
        let mut connection = open(scene, &key, Some(&invite(scene)), None)
            .await
            .expect("a connection");
        let tickets = use_it(&mut connection).await;
        assert_eq!(tickets.len(), 8);
        Self { key, tickets }
    }

    async fn comes_back(&mut self, scene: &Scene) -> Connection {
        let refused = open(scene, &self.key, None, None).await;
        assert!(app::no_place_left(&refused.expect_err("no place")));
        let ticket = self.tickets.pop().expect("a ticket");
        let started = Instant::now();
        let mut connection = open(scene, &self.key, None, Some(&ticket))
            .await
            .expect("a kept place");
        assert!(started.elapsed() < Duration::from_secs(1));
        self.tickets.extend(use_it(&mut connection).await);
        connection
    }
}

/// Every place, from as many addresses, and nobody of them is slow.
async fn crowd(scene: &Scene) -> Vec<Client> {
    use futures_util::{StreamExt, stream};

    // Each HTTP event stream takes half a second to emit its first line.
    // Bound the overlap so the oldest connections spend less time waiting
    // while we prove that every new stream is answering.
    let crowd = stream::iter(0..PLACES)
        .map(|number| async move {
            let from = [127, 0, 3, u8::try_from(number + 1).expect("small")];
            let mut client = scene.asks(from, KINDS[number % KINDS.len()]).await;
            until(&mut client, "on\n").await;
            client
        })
        .buffered(4)
        .collect()
        .await;
    let home = scene.deployment.tenant("home");
    let refused = home.at("app", Request::get("/")).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.headers["agent-uplink-error"], "busy");
    assert_eq!(refused.headers["retry-after"], "1");
    crowd
}

/// How many of them still hear of the service.
async fn left(crowd: &mut [Client]) -> usize {
    let listens = crowd.iter_mut().map(|client| async move {
        let listening = async {
            // What came before it ended is still to be read.
            let until = Instant::now() + Duration::from_secs(2);
            let mut chunk = [0; 4096];
            while Instant::now() < until {
                if !matches!(client.read(&mut chunk).await, Ok(1..)) {
                    return false;
                }
            }
            true
        };
        let listening = tokio::time::timeout(Duration::from_secs(4), listening).await;
        listening.expect("one that ended hears it")
    });
    let left = futures_util::future::join_all(listens).await;
    left.into_iter().filter(|left| *left).count()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_app_that_a_machine_knows_gets_past_a_crowd() {
    let scene = Scene::with(true).await;
    let mut app = App::new(&scene).await;
    let mut crowd = crowd(&scene).await;
    assert_eq!(left(&mut crowd).await, PLACES);
    let mut open = Vec::new();
    for number in 1..=KEPT {
        open.push(app.comes_back(&scene).await);
        if number % 8 == 0 {
            // One stranger for each of them, and no more.
            assert_eq!(left(&mut crowd).await, PLACES - number);
        }
    }
    let ticket = app.tickets.pop();
    let more = self::open(&scene, &app.key, None, ticket.as_deref()).await;
    assert!(app::no_place_left(&more.expect_err("16 at most")));
    for connection in &mut open {
        use_it(connection).await;
    }
    // A place that such an app leaves is anyone's again.
    drop(open.pop());
    let started = Instant::now();
    while scene.newcomer().await != StatusCode::OK {
        assert!(started.elapsed() < Duration::from_secs(10));
    }
    scene.running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_link_lets_a_new_app_past_a_crowd_too() {
    let scene = Scene::with(true).await;
    let mut crowd = crowd(&scene).await;
    let (link, key) = (invite(&scene), AppKey::generate().expect("key"));
    let refused = open(&scene, &key, Some(&link), None).await;
    assert!(app::no_place_left(&refused.expect_err("no place")));
    let link = Invite::decode(&link.encode()).expect("a link");
    let mut connection = open(&scene, &key, Some(&link), Some(&link.ticket()))
        .await
        .expect("a kept place");
    assert_eq!(use_it(&mut connection).await.len(), 8);
    assert_eq!(left(&mut crowd).await, PLACES - 1);
    scene.running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_ticket_that_is_not_the_machines_is_worth_nothing() {
    let scene = Scene::with(true).await;
    let (mut app, removed) = (App::new(&scene).await, App::new(&scene).await);
    let mut crowd = crowd(&scene).await;
    let of_another = {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let ticket = DoorKey::generate().and_then(|door| door.ticket(30, &door));
        URL_SAFE_NO_PAD.encode(ticket.expect("a ticket"))
    };
    let own = &app.tickets[0];
    let last = if own.ends_with('A') { 'Q' } else { 'A' };
    let changed = format!("{}{last}", &own[..own.len() - 1]);
    let cases = [&*of_another, &*changed, "", "x", &own[1..], &own.repeat(9)];
    for (index, bad) in cases.into_iter().enumerate() {
        let started = Instant::now();
        let error = open(&scene, &app.key, None, Some(bad))
            .await
            .expect_err("a request without a valid ticket took a place");
        if !app::no_place_left(&error) {
            // Never include a ticket or response headers in a test failure.
            let detail = match error.get_ref().and_then(|e| e.downcast_ref()) {
                Some(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                    let headers = response.headers();
                    let marker = ["agent-uplink-error", "x-t3-relay-error"]
                        .into_iter()
                        .find_map(|name| headers.get(name));
                    let reason = match marker {
                        Some(value) if value == "device_offline" => "offline",
                        Some(_) => "other",
                        None => "absent",
                    };
                    Some((
                        response.status().as_u16(),
                        reason,
                        headers.contains_key("retry-after"),
                    ))
                }
                _ => None,
            };
            panic!(
                "expected busy for case {index}, got {:?}, HTTP (status, marker, retry) {detail:?}, proxied {}, connected {}, elapsed {:?}",
                error.kind(),
                scene.deployment.edge.is_some(),
                scene.running.is_connected(),
                started.elapsed()
            );
        }
    }
    assert_eq!(left(&mut crowd).await, PLACES);

    // The relay hears of a removed app within seconds.
    let mut still_open = app.comes_back(&scene).await;
    let from_before = app.tickets.clone();
    let id = removed.key.id();
    assert!(store(&scene).remove(id).expect("files"));
    tokio::time::sleep(Duration::from_secs(7)).await;
    let refused = open(&scene, &removed.key, None, Some(&removed.tickets[0])).await;
    assert!(app::no_place_left(&refused.expect_err("nobody's ticket")));
    // Nothing that is open ends for it.  And whoever was away meanwhile comes
    // in with what it had, though the crowd is still there.
    use_it(&mut still_open).await;
    app.tickets = from_before;
    app.comes_back(&scene).await;
    scene.running.stop().await;
}

/// Whoever shows one ticket many times, and never says who it is, leaves room
/// for the other apps.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn one_ticket_many_times_keeps_no_other_app_out() {
    let scene = Scene::with(true).await;
    let (one, mut other) = (App::new(&scene).await, App::new(&scene).await);
    let mut crowd = crowd(&scene).await;
    let request = SOCKET.replacen("/socket", tunnel_sealed::PATH, 1).replacen(
        "\r\n",
        &format!("\r\n{TICKET_HEADER}: {}\r\n", one.tickets[0]),
        1,
    );
    let shows = (0..KEPT).map(|number| {
        let from = [127, 0, 4, u8::try_from(number + 1).expect("small")];
        let (scene, request) = (&scene, &request);
        async move {
            let mut client = scene.asks(from, request).await;
            let mut answer = [0; 12];
            client.read_exact(&mut answer).await.expect("an answer");
            (answer == *b"HTTP/1.1 101", client)
        }
    });
    let silent = futures_util::future::join_all(shows).await;
    assert_eq!(silent.iter().filter(|(let_in, _)| *let_in).count(), 2);
    let mut connection = other.comes_back(&scene).await;
    use_it(&mut connection).await;
    assert_eq!(left(&mut crowd).await, PLACES - 3);
    drop(silent);
    scene.running.stop().await;
}
