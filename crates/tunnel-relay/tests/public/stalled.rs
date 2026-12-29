//! Clients that start something and leave it lying, and what they leave of a
//! machine's places for everybody else.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, WebSocketUpgrade, ws::Message},
    response::Response,
    routing::{get, post},
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use http::{Request, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
};
use tokio_rustls::client::TlsStream;
use tunnel_connector::LoopbackOrigin;
use tunnel_exit_node::connector::Sealing;

use crate::{
    addresses,
    support::{Connector, DOMAIN, Deployment, Host},
};

/// What the relay carries to one machine at once.
pub(crate) const PLACES: usize = 48;
const BIG: usize = 64 << 20;

pub(crate) type Client = TlsStream<TcpStream>;

/// Says something now and then, and hears nothing.
async fn socket(upgrade: WebSocketUpgrade) -> Response {
    upgrade.on_upgrade(|mut socket| async move {
        while socket.send(Message::text("on\n")).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
}

/// How many uploads the service got whole.
type Whole = Arc<AtomicUsize>;

fn service(whole: Whole) -> Router {
    let take = move |body: Bytes| async move {
        whole.fetch_add(1, Ordering::SeqCst);
        body.len().to_string()
    };
    let big = || async {
        let piece = Bytes::from(vec![7; 1 << 16]);
        Body::from_stream(
            stream::iter(0..BIG >> 16).map(move |_| Ok::<_, std::io::Error>(piece.clone())),
        )
    };
    // A line now and then, for as long as somebody listens.
    let events = || async {
        Body::from_stream(stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            Some((Ok::<_, std::io::Error>(Bytes::from_static(b"on\n")), ()))
        }))
    };
    let later = || async {
        tokio::time::sleep(Duration::from_secs(9)).await;
        "at last"
    };
    Router::new()
        .route("/", get(|| async { "here" }))
        .route("/take", post(take))
        .route("/big", get(big))
        .route("/events", get(events))
        .route("/later", get(later))
        .route("/socket", get(socket))
        .layer(DefaultBodyLimit::disable())
}

pub(crate) struct Scene {
    pub(crate) deployment: Deployment,
    pub(crate) running: Connector,
    whole: Whole,
}

impl Scene {
    async fn set() -> Self {
        Self::with(false).await
    }

    /// Whether the machine takes sealed connections too.  Its files are those
    /// of `machine` in the deployment's directory.
    pub(crate) async fn with(sealed: bool) -> Self {
        // macOS has no loopback address but 127.0.0.1. There the clients come
        // as from CloudFront, which names the address of each.
        let deployment = match TcpListener::bind("127.0.1.1:0").await {
            Ok(_) => Deployment::direct("").await,
            Err(_) => Deployment::behind_cloudfront().await,
        };
        addresses::add_home(&deployment).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let whole = Whole::default();
        tokio::spawn(axum::serve(listener, service(whole.clone())).into_future());
        let home = deployment.tenant("home");
        let mut host = Host::start(&home.relay_url).await;
        host.port = port;
        let (token, _) = addresses::join(&home, &host, ("app", "service", None), ("ann", "yes"))
            .await
            .expect("an address");
        let origin = LoopbackOrigin::new("127.0.0.1", port).expect("an origin");
        let sealing = Sealing {
            origin,
            only: false,
            direct: None,
            ask: false,
        };
        let running = if sealed {
            deployment.connect_sealed(&token, "machine", Some(sealing))
        } else {
            deployment.connect_host(&token)
        };
        running.ready().await;
        host.stop();
        Self {
            deployment,
            running,
            whole,
        }
    }

    /// Ask from an address of its own, and read nothing.
    pub(crate) async fn asks(&self, from: [u8; 4], request: &str) -> Client {
        let socket = TcpSocket::new_v4().expect("socket");
        // Little room, so that what is not read holds up the relay.
        socket.set_recv_buffer_size(1 << 14).expect("buffer");
        let name = format!("app--home.{DOMAIN}");
        let mut headers = format!("\r\nHost: {name}\r\n");
        let tls = if let Some(edge) = &self.deployment.edge {
            let from = std::net::Ipv4Addr::from(from);
            headers += &format!("X-Forwarded-For: {from}\r\n");
            edge.cloudfront.clone()
        } else {
            socket.bind((from, 0).into()).expect("an address");
            self.deployment.client_tls(&[b"http/1.1"])
        };
        let tcp = socket.connect(self.deployment.origin()).await;
        let mut client = tokio_rustls::TlsConnector::from(tls)
            .connect(name.clone().try_into().expect("name"), tcp.expect("dial"))
            .await
            .expect("TLS");
        let request = request.replacen("\r\n", &headers, 1);
        client.write_all(request.as_bytes()).await.expect("send");
        client
    }

    /// As many as there are places, from two addresses.
    async fn fill(&self, request: &str) -> Vec<Client> {
        let mut clients = Vec::new();
        for number in 0..PLACES {
            let from = [127, 0, 1, u8::try_from(number % 2 + 1).expect("small")];
            clients.push(self.asks(from, request).await);
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        clients
    }

    pub(crate) async fn newcomer(&self) -> StatusCode {
        let home = self.deployment.tenant("home");
        home.at("app", Request::get("/")).await.status
    }

    async fn newcomers_get_in(&self) {
        // What is on its way still moves for a while on a busy computer.
        let first = Instant::now();
        while self.newcomer().await != StatusCode::OK {
            assert!(first.elapsed() < Duration::from_secs(15), "never a place");
        }
        for number in 0..10 {
            assert_eq!(self.newcomer().await, StatusCode::OK, "number {number}");
        }
    }
}

const UPLOAD: &str = "POST /take HTTP/1.1\r\nContent-Length: 1000000\r\n\r\nx";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn uploads_that_stall_leave_room() {
    let scene = Scene::set().await;
    let mut stalled = scene.fill(UPLOAD).await;
    scene.newcomers_get_in().await;
    // One who had to go hears it, if there still is somebody.
    let told = stalled.iter_mut().map(|client| {
        Box::pin(async move {
            let mut answer = [0; 12];
            client.read_exact(&mut answer).await.map(|_| answer)
        })
    });
    let first = futures_util::future::select_ok(told).await;
    assert_eq!(&first.expect("an answer").0, b"HTTP/1.1 408");
    scene.running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn uploads_that_only_seem_to_move_leave_room() {
    let scene = Scene::set().await;
    let mut dripping = scene.fill(UPLOAD).await;
    let drip = tokio::spawn(async move {
        loop {
            for client in &mut dripping {
                let _ = client.write_all(b"x").await;
                let _ = client.flush().await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    scene.newcomers_get_in().await;
    drip.abort();
    scene.running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn answers_that_nobody_reads_leave_room() {
    let scene = Scene::set().await;
    let _unread = scene.fill("GET /big HTTP/1.1\r\n\r\n").await;
    scene.newcomers_get_in().await;
    scene.running.stop().await;
}

/// Who waits for the service, or moves, stays whatever the rest does.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn nobody_who_waits_or_moves_has_to_go() {
    let scene = Scene::set().await;
    let good = [127, 0, 2, 1];
    let mut events = scene.asks(good, "GET /events HTTP/1.1\r\n\r\n").await;
    let mut later = scene.asks(good, "GET /later HTTP/1.1\r\n\r\n").await;
    let size = 400_000;
    let head = format!("POST /take HTTP/1.1\r\nContent-Length: {size}\r\n\r\n");
    let mut moving = scene.asks(good, &head).await;
    let moves = async {
        // 40 kB a second, as over a poor mobile network.
        for _ in 0..size / 8_000 {
            moving.write_all(&[7; 8_000]).await.expect("still open");
            moving.flush().await.expect("still open");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        until(&mut moving, "400000").await;
    };
    let stall = async {
        let _stalled = scene.fill(UPLOAD).await;
        scene.newcomers_get_in().await;
        until(&mut later, "at last").await;
        // Still going on, half a minute's worth of lines later or not.
        for _ in 0..3 {
            until(&mut events, "on\n").await;
        }
    };
    tokio::join!(moves, stall);
    assert_eq!(scene.whole.load(Ordering::SeqCst), 1);
    scene.running.stop().await;
}

/// A machine whose places all wait for its service is busy, as before.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_busy_machine_cuts_nobody_off() {
    let scene = Scene::set().await;
    let mut listening = scene.fill("GET /events HTTP/1.1\r\n\r\n").await;
    assert_eq!(scene.newcomer().await, StatusCode::SERVICE_UNAVAILABLE);
    for client in &mut listening {
        until(client, "on\n").await;
        until(client, "on\n").await;
    }
    scene.running.stop().await;
}

/// Read up to `words`.
pub(crate) async fn until(client: &mut Client, words: &str) {
    let mut text = Vec::new();
    let mut chunk = [0; 4096];
    let reading = async {
        while !String::from_utf8_lossy(&text).contains(words) {
            let read = client.read(&mut chunk).await.expect("an answer");
            assert_ne!(read, 0, "cut off: {}", String::from_utf8_lossy(&text));
            text.extend_from_slice(&chunk[..read]);
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(20), reading).await;
    ended.expect("in time");
}
