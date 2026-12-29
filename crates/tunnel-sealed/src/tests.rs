//! Both ends with somebody between them who reads, changes, repeats and cuts
//! what it carries.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite::{
    Message, client::IntoClientRequest, handshake::derive_accept_key,
};
use tunnel_connector::LoopbackOrigin;

use crate::{
    Ended, Fingerprint, Invite, Machine, PATH, Refusal, Store,
    app::{self, AppKey, Body, Connection},
    link,
};

mod crowd;
mod review;
mod share;
mod smaller;
mod storm;

const HOST: &str = "app--home.example.test";
const SECRET: &str = "the-secret-of-this-test";
const HOUR: Duration = Duration::from_secs(3600);

/// A service that says what it got, echoes WebSockets and counts both.
#[derive(Clone, Default)]
struct Seen {
    requests: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
}

async fn answer(mut socket: TcpStream, seen: Seen) -> io::Result<()> {
    loop {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await?);
        }
        seen.requests.fetch_add(1, Ordering::SeqCst);
        let text = String::from_utf8_lossy(&head).to_lowercase();
        let value = |name: &str| {
            let line = text.lines().find(|line| line.starts_with(name))?;
            Some(line[name.len()..].trim().to_owned())
        };
        if value("upgrade:").is_some() {
            // The key as it was written, not in lower case.
            let text = String::from_utf8_lossy(&head).into_owned();
            let key = text
                .lines()
                .find(|line| line.to_lowercase().starts_with("sec-websocket-key:"))
                .and_then(|line| line.split_once(':'))
                .map(|(_, key)| derive_accept_key(key.trim().as_bytes()))
                .unwrap_or_default();
            let head = format!(
                "HTTP/1.1 101 x\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: {key}\r\n\r\n"
            );
            socket.write_all(head.as_bytes()).await?;
            seen.open.fetch_add(1, Ordering::SeqCst);
            let mut buffer = [0; 4096];
            while let Ok(read @ 1..) = socket.read(&mut buffer).await {
                if socket.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
            }
            seen.open.fetch_sub(1, Ordering::SeqCst);
            return Ok(());
        }
        let length = value("content-length:").and_then(|length| length.parse().ok());
        let mut body = vec![0; length.unwrap_or(0)];
        socket.read_exact(&mut body).await?;
        let said = [&head, &body[..]].concat();
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", said.len());
        socket.write_all(&[head.as_bytes(), &said].concat()).await?;
    }
}

struct Home {
    _directory: tempfile::TempDir,
    store: Store,
    machine: Arc<Machine>,
    seen: Seen,
}

/// A service that takes connections and says nothing, even once the other
/// side has said that it is done.
async fn silent(mut socket: TcpStream, seen: Seen) -> io::Result<()> {
    seen.requests.fetch_add(1, Ordering::SeqCst);
    seen.open.fetch_add(1, Ordering::SeqCst);
    while !matches!(socket.read(&mut [0; 4096]).await, Ok(0) | Err(_)) {}
    // Its own direction stays open, until the other side is gone for good.
    while socket.write_all(b" ").await.is_ok() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    seen.open.fetch_sub(1, Ordering::SeqCst);
    Ok(())
}

/// One that opens a WebSocket and then never ends its side.
async fn clinging(mut socket: TcpStream, seen: Seen) -> io::Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await?);
    }
    socket
        .write_all(b"HTTP/1.1 101 x\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n")
        .await?;
    silent(socket, seen).await
}

impl Home {
    async fn new() -> Self {
        Self::with(answer).await
    }

    async fn with<F>(service: fn(TcpStream, Seen) -> F) -> Self
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Seen::default();
        let told = seen.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(service(socket, told.clone()));
            }
        });
        let directory = tempfile::tempdir().unwrap();
        let store = Store::in_state(directory.path());
        let origin = LoopbackOrigin::new("127.0.0.1", port).unwrap();
        let machine = Machine::open(store.clone(), origin, |_| {}).unwrap();
        machine.at(HOST).await.unwrap();
        Self {
            _directory: directory,
            store,
            machine: Arc::new(machine),
            seen,
        }
    }

    fn invite(&self) -> Invite {
        self.store.invite(HOUR).unwrap().unwrap()
    }

    /// Wait until the service has `count` connections.
    async fn opened(&self, count: usize) {
        let there = async {
            while self.seen.open.load(Ordering::SeqCst) != count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(4), there)
            .await
            .unwrap_or_else(|_| panic!("the service never had {count} open"));
    }

    /// An open connection of an app that was let in, whose service need not
    /// answer.
    async fn entered(&self) -> (AppKey, Connection, JoinHandle<Ended>) {
        let key = AppKey::generate().unwrap();
        let (app, machine) = duplex(1 << 16);
        let served = self.serve(machine);
        let invite = self.invite();
        let http = open(app, invite.machine, &key, Some(&invite))
            .await
            .unwrap();
        (key, http, served)
    }

    /// Start the idle wakeup deadline only after invite redemption and ticket
    /// generation have finished on the blocking pool. No HTTP request helps
    /// the client notice the answer.
    async fn awaiting_welcome(&mut self) -> Connection {
        let ready = Arc::new(tokio::sync::Barrier::new(2));
        Arc::get_mut(&mut self.machine).unwrap().before_welcome = Some(ready.clone());
        let (_key, http, mut served) = self.entered().await;
        tokio::select! {
            ended = &mut served => panic!("machine ended before answering: {ended:?}"),
            result = tokio::time::timeout(Duration::from_secs(15), ready.wait()) => {
                result.expect("machine did not prepare its answer");
            }
        }
        http
    }

    fn requests(&self) -> usize {
        self.seen.requests.load(Ordering::SeqCst)
    }

    fn serve(&self, io: DuplexStream) -> JoinHandle<Ended> {
        let machine = self.machine.clone();
        tokio::spawn(async move { machine.serve_websocket(io, HOST).await })
    }

    /// An app the machine approved, by an honest way.
    async fn approved(&self) -> AppKey {
        let key = AppKey::generate().unwrap();
        // An approval waits for the disk.  On one that others keep busy it can
        // outlast the machine's patience, and an app would try again.
        for tries_left in (0..5).rev() {
            let (app, machine) = duplex(1 << 16);
            self.serve(machine);
            let invite = self.invite();
            match open(app, self.machine.fingerprint(), &key, Some(&invite)).await {
                Ok(mut http) => {
                    ask(&mut http, "").await.unwrap();
                    break;
                }
                Err(error) => assert!(tries_left > 0, "never approved: {error}"),
            }
        }
        key
    }
}

async fn open(
    io: DuplexStream,
    machine: Fingerprint,
    key: &AppKey,
    invite: Option<&Invite>,
) -> io::Result<Connection> {
    let invite = invite.map(|invite| (invite, "Test"));
    app::connect_websocket(io, HOST, machine, key, invite, None).await
}

/// As an app that says nothing about itself with its request.  To the machine
/// it is a stranger until its handshake is done.
async fn open_as_stranger(
    io: DuplexStream,
    machine: Fingerprint,
    key: &AppKey,
) -> io::Result<Connection> {
    let request = format!("ws://{HOST}{PATH}").into_client_request().unwrap();
    let limits = Some(link::limits());
    let (socket, _) = tokio_tungstenite::client_async_with_config(request, io, limits)
        .await
        .map_err(io::Error::other)?;
    app::connect(link::stream(socket), machine, key, None, None).await
}

fn body(text: &str) -> Body {
    Full::new(Bytes::from(text.to_owned()))
        .map_err(|never| match never {})
        .boxed()
}

/// Text that hardly gets smaller.
fn noise(length: usize) -> String {
    let next = |last: &u32| {
        let next = last ^ (last << 13);
        let next = next ^ (next >> 17);
        Some(next ^ (next << 5))
    };
    std::iter::successors(Some(1), next)
        .map(|n| char::from(b'!' + (n >> 25) as u8 % 90))
        .take(length)
        .collect()
}

/// What the service got, as text.
async fn ask(app: &mut Connection, text: &str) -> io::Result<String> {
    let request = Request::post(format!("https://{HOST}/threads?token={SECRET}"))
        .header("x-forwarded-for", "10.0.0.1")
        .header("x-agent-uplink-request", "claimed")
        .header("authorization", "Bearer mine")
        .body(body(text))
        .unwrap();
    let answer = app.send(request).await?;
    assert_eq!(answer.status(), StatusCode::OK);
    let bytes = answer.into_body().collect().await?.to_bytes();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Carries both ways through `change`, which gets every piece, whether it is
/// from the app, and may send something else.
fn between(
    app: DuplexStream,
    machine: DuplexStream,
    change: impl Fn(bool, Vec<u8>) -> Option<Vec<u8>> + Clone + Send + 'static,
) {
    let (from_app, to_app) = tokio::io::split(app);
    let (from_machine, to_machine) = tokio::io::split(machine);
    let carry = move |app: bool,
                      mut from: tokio::io::ReadHalf<DuplexStream>,
                      mut to: tokio::io::WriteHalf<DuplexStream>| {
        let change = change.clone();
        async move {
            let mut buffer = vec![0; 1 << 16];
            while let Ok(read @ 1..) = from.read(&mut buffer).await {
                let Some(piece) = change(app, buffer[..read].to_vec()) else {
                    break;
                };
                if to.write_all(&piece).await.is_err() {
                    break;
                }
            }
            let _ = to.shutdown().await;
        }
    };
    tokio::spawn(carry.clone()(true, from_app, to_machine));
    tokio::spawn(carry(false, from_machine, to_app));
}

/// Whether it is from the app, and what was carried.
type Piece = (bool, Vec<u8>);

/// A way to the machine that keeps all it carries.
fn recorded(
    home: &Home,
) -> (
    DuplexStream,
    mpsc::UnboundedReceiver<Piece>,
    JoinHandle<Ended>,
) {
    let (app, near) = duplex(1 << 16);
    let (far, machine) = duplex(1 << 16);
    let (keep, kept) = mpsc::unbounded_channel();
    between(near, far, move |app, piece| {
        let _ = keep.send((app, piece.clone()));
        Some(piece)
    });
    (app, kept, home.serve(machine))
}

fn holds(pieces: &[Piece], text: &str) -> bool {
    let all: Vec<u8> = pieces.iter().flat_map(|(_, piece)| piece.clone()).collect();
    all.windows(text.len())
        .any(|window| window == text.as_bytes())
}

fn drain(kept: &mut mpsc::UnboundedReceiver<Piece>) -> Vec<Piece> {
    std::iter::from_fn(|| kept.try_recv().ok()).collect()
}

#[tokio::test]
async fn an_approved_app_reaches_the_service_and_who_carries_it_reads_nothing() {
    let home = Home::new().await;
    let key = AppKey::generate().unwrap();
    let (app, mut kept, served) = recorded(&home);
    let invite = home.invite();
    let mut http = open(app, invite.machine, &key, Some(&invite))
        .await
        .unwrap();
    let said = ask(&mut http, SECRET).await.unwrap().to_lowercase();
    assert!(said.contains(&format!("host: {HOST}\r\n")), "{said}");
    assert!(said.contains("authorization: bearer mine"), "{said}");
    assert!(said.contains("x-forwarded-proto: https"), "{said}");
    // It says that it came from elsewhere, and claims nothing the app wrote.
    assert!(said.contains("x-t3-relay-request: "), "{said}");
    assert!(
        !said.contains("claimed") && !said.contains("10.0.0.1"),
        "{said}"
    );
    assert!(said.ends_with(SECRET), "{said}");
    // Large bodies cross both ways unchanged.
    let large = "0123456789abcdef".repeat(1 << 16);
    assert!(ask(&mut http, &large).await.unwrap().ends_with(&large));
    drop(http);
    assert!(matches!(served.await.unwrap(), Ended::Closed));
    let pieces = drain(&mut kept);
    assert!(pieces.len() > 4);
    for secret in [
        SECRET,
        "authorization",
        "/threads",
        "0123456789abcdef",
        &invite.secret(),
    ] {
        assert!(!holds(&pieces, secret), "{secret}");
    }
    // What it can read: that there is such a connection.
    assert!(holds(&pieces, PATH));
}

#[tokio::test]
async fn cancelling_connect_releases_a_silent_websocket_carrier() {
    let home = Home::new().await;
    let key = AppKey::generate().unwrap();
    let (app, peer) = duplex(1 << 16);
    let silent = async {
        let opening = open(app, home.machine.fingerprint(), &key, None);
        let peer = async {
            let mut stream = tokio_tungstenite::accept_async(peer)
                .await
                .unwrap()
                .into_inner();
            // The client has upgraded and started carrying its first bytes.
            stream.read_u8().await.unwrap();
            stream
        };
        tokio::select! {
            stream = peer => stream,
            _ = opening => panic!("the peer never answered the connection"),
        }
    };
    let peer = tokio::time::timeout(Duration::from_secs(3), silent)
        .await
        .unwrap();
    assert_carrier_dropped(peer).await;
}

#[tokio::test]
async fn dropping_an_idle_connection_releases_a_silent_websocket_carrier() {
    let home = Home::new().await;
    let key = AppKey::generate().unwrap();
    let invite = home.invite();
    let (app, mut peer) = duplex(1 << 16);
    let (mut far, machine) = duplex(1 << 16);
    home.serve(machine);
    let connect = async {
        let http = open(app, invite.machine, &key, Some(&invite))
            .await
            .unwrap();
        http.takes_websockets().await.unwrap();
        http
    };
    let http = tokio::select! {
        ready = tokio::time::timeout(Duration::from_secs(3), connect) => ready.unwrap(),
        _ = tokio::io::copy_bidirectional(&mut peer, &mut far) => panic!("carrier ended early"),
    };
    // Stop forwarding. The peer stays open and never replies to a Close.
    drop(http);
    assert_carrier_dropped(peer).await;
}

async fn assert_carrier_dropped(mut peer: DuplexStream) {
    let mut sink = tokio::io::sink();
    tokio::time::timeout(
        Duration::from_secs(1),
        tokio::io::copy(&mut peer, &mut sink),
    )
    .await
    .expect("carrier still waiting for a silent peer")
    .unwrap();
    assert_eq!(
        peer.write_u8(0).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn an_idle_app_hears_the_welcome_and_websocket_settings() {
    let mut home = Home::new().await;
    let http = home.awaiting_welcome().await;
    let wait = Duration::from_secs(3);
    tokio::time::timeout(wait, http.welcomed())
        .await
        .expect("the welcome did not wake the app")
        .unwrap();
    assert!(http.is_let_in(), "no welcome was read");
    tokio::time::timeout(wait, http.takes_websockets())
        .await
        .expect("the settings did not wake the app")
        .unwrap();
    assert_eq!(home.requests(), 0);
}

#[tokio::test]
async fn the_welcome_and_delayed_settings_wake_their_own_idle_waiters() {
    let mut home = Home::new().await;
    let resume = Arc::new(tokio::sync::Notify::new());
    Arc::get_mut(&mut home.machine).unwrap().before_settings = Some(resume.clone());
    let http = home.awaiting_welcome().await;
    let wait = Duration::from_secs(3);
    let mut settings = std::pin::pin!(async {
        tokio::try_join!(http.takes_websockets(), http.takes_websockets())
    });
    assert!(futures_util::poll!(&mut settings).is_pending());
    tokio::time::timeout(wait, async {
        tokio::try_join!(http.welcomed(), http.welcomed())
    })
    .await
    .expect("the welcome waited for SETTINGS")
    .unwrap();
    assert!(futures_util::poll!(&mut settings).is_pending());
    resume.notify_one();
    tokio::time::timeout(wait, &mut settings)
        .await
        .expect("SETTINGS did not wake both waiters")
        .unwrap();
    assert_eq!(home.requests(), 0);
}

#[tokio::test]
async fn an_idle_refusal_and_eof_before_welcome_remain_distinct() {
    let home = Home::new().await;
    let key = AppKey::generate().unwrap();
    let machine = home.machine.fingerprint();
    for refuse in [false, true] {
        let (near, far) = duplex(1 << 16);
        let http = if refuse {
            home.serve(far);
            open(near, machine, &key, None).await.unwrap()
        } else {
            // Drop the server as soon as the client connects, before it can
            // read the hello and answer.
            tokio::select! {
                biased;
                result = app::connect(near, machine, &key, None, None) => result.unwrap(),
                ended = home.machine.serve_tls(far, HOST) => panic!("peer ended during connect: {ended:?}"),
            }
        };
        let wait = async { tokio::join!(http.welcomed(), http.takes_websockets()) };
        let (welcome, settings) = tokio::time::timeout(Duration::from_secs(3), wait)
            .await
            .expect("idle waiters never heard the connection end");
        let expected = if refuse {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::UnexpectedEof
        };
        assert_eq!(welcome.unwrap_err().kind(), expected);
        assert_eq!(settings.unwrap_err().kind(), expected);
        assert_eq!(http.refusal(), refuse.then_some(Refusal::NotApproved));
    }
    assert_eq!(home.requests(), 0);
}

#[tokio::test]
async fn a_websocket_works_inside() {
    let home = Home::new().await;
    let key = home.approved().await;
    let (app, machine) = duplex(1 << 16);
    home.serve(machine);
    let mut http = open(app, home.machine.fingerprint(), &key, None)
        .await
        .unwrap();
    // The machine says that it takes WebSockets in its first bytes.
    ask(&mut http, "").await.unwrap();
    let request = app::websocket(&format!("https://{HOST}/ws")).unwrap();
    let mut answer = http.http.send_request(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let io = TokioIo::new(hyper::upgrade::on(&mut answer).await.unwrap());
    let role = tokio_tungstenite::tungstenite::protocol::Role::Client;
    let mut socket = tokio_tungstenite::WebSocketStream::from_raw_socket(io, role, None).await;
    use futures_util::{SinkExt, StreamExt};
    socket.send(Message::text("hello")).await.unwrap();
    // The service repeats the frame itself, which a client then refuses for
    // its mask.  That it came back is what counts here.
    assert!(socket.next().await.is_some());
    assert_eq!(home.seen.open.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn another_key_in_the_machines_place_gets_nothing() {
    let home = Home::new().await;
    let impostor = Home::new().await;
    let key = home.approved().await;
    let before = impostor.requests();
    // The relay leads the app to a machine of its own.
    let (app, mut kept, served) = recorded(&impostor);
    let invite = home.invite();
    let refused = open(app, home.machine.fingerprint(), &key, Some(&invite)).await;
    assert!(refused.is_err());
    assert!(matches!(served.await.unwrap(), Ended::Failed(_)));
    assert_eq!(impostor.requests(), before);
    assert!(!holds(&drain(&mut kept), &invite.secret()));
    // Nor does a machine whose key was replaced: the app stops.
    let (app, machine) = duplex(1 << 16);
    impostor.serve(machine);
    assert!(
        open(app, home.machine.fingerprint(), &key, None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_relay_cannot_let_itself_in() {
    let home = Home::new().await;
    home.approved().await;
    let before = home.requests();
    // It knows the machine's key and address, and has a key of its own.
    let relay = AppKey::generate().unwrap();
    let made_up = Invite::new(
        HOST.into(),
        home.machine.fingerprint(),
        Vec::new(),
        &home.store.door().unwrap().door_key,
    )
    .unwrap();
    for (invite, why) in [
        (None, Refusal::NotApproved),
        (Some(&made_up), Refusal::InviteInvalid),
    ] {
        let (app, machine) = duplex(1 << 16);
        let served = home.serve(machine);
        let mut http = open(app, home.machine.fingerprint(), &relay, invite)
            .await
            .unwrap();
        let error = ask(&mut http, "").await.expect_err("no answer");
        assert_eq!(http.refusal(), Some(why), "{error:?}");
        assert!(matches!(served.await.unwrap(), Ended::Refused(said) if said == why));
    }
    assert_eq!(home.requests(), before);
    assert_eq!(home.store.approved().unwrap().len(), 1);
}

#[tokio::test]
async fn an_invite_lets_one_app_in() {
    let home = Home::new().await;
    let invite = home.invite();
    for (first, key) in [(true, AppKey::generate()), (false, AppKey::generate())] {
        let (app, machine) = duplex(1 << 16);
        home.serve(machine);
        let key = key.unwrap();
        let mut http = open(app, invite.machine, &key, Some(&invite))
            .await
            .unwrap();
        assert_eq!(ask(&mut http, "").await.is_ok(), first);
    }
    assert_eq!(home.store.approved().unwrap()[0].name, "Test");
}

#[tokio::test]
async fn what_was_carried_once_is_worth_nothing_again() {
    let home = Home::new().await;
    let key = home.approved().await;
    let (app, mut kept, served) = recorded(&home);
    let mut http = open(app, home.machine.fingerprint(), &key, None)
        .await
        .unwrap();
    ask(&mut http, "pay").await.unwrap();
    drop(http);
    served.await.unwrap();
    let before = home.requests();
    let pieces = drain(&mut kept);
    let (mut relay, machine) = duplex(1 << 20);
    let served = home.serve(machine);
    for (_, piece) in pieces.iter().filter(|(app, _)| *app) {
        let _ = relay.write_all(piece).await;
    }
    assert!(matches!(served.await.unwrap(), Ended::Failed(_)));
    assert_eq!(home.requests(), before);
}

#[tokio::test]
async fn a_proof_for_one_connection_is_worth_nothing_on_another() {
    let home = Home::new().await;
    let key = home.approved().await;
    let before = home.requests();
    let (app, machine) = duplex(1 << 16);
    let served = home.serve(machine);
    let request = format!("ws://{HOST}{PATH}").into_client_request().unwrap();
    let (socket, _) = tokio_tungstenite::client_async(request, app).await.unwrap();
    // Such as another machine of the app's would pass on.
    let foreign = app::connect_with(
        link::stream(socket),
        home.machine.fingerprint(),
        &key,
        None,
        |_| key.hello(&[7; 32], None),
    );
    let mut http = foreign.await.unwrap();
    assert!(ask(&mut http, "").await.is_err());
    assert!(matches!(
        served.await.unwrap(),
        Ended::Refused(Refusal::BadHello)
    ));
    assert_eq!(home.requests(), before);
}

#[tokio::test]
async fn a_tls_client_certificate_is_required() {
    let home = Home::new().await;
    let (app, end) = duplex(1 << 16);
    let machine = home.machine.clone();
    let served = tokio::spawn(async move { machine.serve_tls(end, HOST).await });
    let mut config = app::client_config(home.machine.fingerprint())
        .unwrap()
        .with_no_client_auth();
    config.alpn_protocols = vec![crate::ALPN.to_vec()];
    let connection = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(rustls::pki_types::ServerName::try_from(HOST).unwrap(), app);
    // A TLS 1.3 client can finish sending its handshake before it reads the
    // server's alert. Check the server's result while keeping the client alive.
    let _client = connection.await;
    let Ended::Failed(error) = served.await.unwrap() else {
        panic!("the machine accepted TLS without a client certificate");
    };
    assert_eq!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<rustls::Error>()),
        Some(&rustls::Error::NoCertificatesPresented),
    );
    assert_eq!(home.requests(), 0);
}

#[tokio::test]
async fn a_hello_cannot_enroll_a_different_key_from_the_certificate() {
    let home = Home::new().await;
    let invite = home.invite();
    let key = AppKey::generate().unwrap();
    let other = AppKey::generate().unwrap();
    let (app, end) = duplex(1 << 16);
    let machine = home.machine.clone();
    let served = tokio::spawn(async move { machine.serve_tls(end, HOST).await });
    let mut http = app::connect_with(app, invite.machine, &key, Some(HOST), |exported| {
        other.hello(exported, Some((&invite, "app")))
    })
    .await
    .unwrap();
    assert!(ask(&mut http, "").await.is_err());
    assert!(matches!(
        served.await.unwrap(),
        Ended::Refused(Refusal::BadHello)
    ));
    assert_eq!(home.requests(), 0);
    assert!(home.store.approved().unwrap().is_empty());

    let (app, end) = duplex(1 << 16);
    let served = home.serve(end);
    let mut http = open(app, invite.machine, &key, Some(&invite))
        .await
        .unwrap();
    assert!(ask(&mut http, "paired").await.unwrap().ends_with("paired"));
    drop(http);
    served.await.unwrap();
}

/// One exchange over a relay that flips a bit of byte `at` of one direction.
async fn tampered(home: &Home, key: &AppKey, from_app: bool, at: usize) -> Option<String> {
    let (app, near) = duplex(1 << 16);
    let (far, machine) = duplex(1 << 16);
    let passed = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
    between(near, far, move |app, mut piece| {
        let before = passed[usize::from(app)].fetch_add(piece.len(), Ordering::SeqCst);
        if app == from_app && (before..before + piece.len()).contains(&at) {
            piece[at - before] ^= 1;
        }
        Some(piece)
    });
    home.serve(machine);
    let exchange = async {
        let mut http = open(app, home.machine.fingerprint(), key, None)
            .await
            .ok()?;
        ask(&mut http, "untouched").await.ok()
    };
    // A changed length may only make both wait for the rest.
    tokio::time::timeout(Duration::from_millis(500), exchange)
        .await
        .ok()
        .flatten()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_byte_never_reaches_either_side() {
    let home = Arc::new(Home::new().await);
    let key = Arc::new(home.approved().await);
    // How much an exchange takes, and where the WebSocket's own words end:
    // what is outside of the encryption a relay may write as it likes.
    let (app, mut kept, _) = recorded(&home);
    let mut http = open(app, home.machine.fingerprint(), &key, None)
        .await
        .unwrap();
    let whole = ask(&mut http, "untouched").await.unwrap();
    let pieces = drain(&mut kept);
    let mut trials = Vec::new();
    for from_app in [true, false] {
        let all: Vec<u8> = pieces
            .iter()
            .filter(|(app, _)| *app == from_app)
            .flat_map(|(_, piece)| piece.clone())
            .collect();
        let head = all.windows(4).position(|end| end == b"\r\n\r\n").unwrap() + 4;
        // The first bytes one by one, and then some of the rest.
        let near = head..(head + 24).min(all.len());
        let rest = (head + 24..all.len()).step_by(97);
        trials.extend(near.chain(rest).map(|at| (from_app, at)));
    }
    assert!(trials.len() > 60, "{}", trials.len());
    let mut answered = 0;
    let mut running = tokio::task::JoinSet::new();
    for (from_app, at) in trials {
        let (home, key) = (home.clone(), key.clone());
        running.spawn(async move { (from_app, at, tampered(&home, &key, from_app, at).await) });
        if running.len() == 16 {
            check(running.join_next().await, &whole, &mut answered);
        }
    }
    while let Some(done) = running.join_next().await {
        check(Some(done), &whole, &mut answered);
    }
    // Late bytes, after the answer, change nothing the app still waits for.
    assert!(answered < 12, "{answered} exchanges went through");
}

/// Which direction and byte, and what the app was told.
type Trial = (bool, usize, Option<String>);

/// Either nothing came of it, or exactly what an honest way brings.
fn check(done: Option<Result<Trial, tokio::task::JoinError>>, whole: &str, answered: &mut usize) {
    let (from_app, at, said) = done.unwrap().unwrap();
    if let Some(said) = said {
        let plain = |text: &str| {
            text.lines()
                .filter(|line| !line.to_lowercase().contains("-request:"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(
            plain(&said),
            plain(whole),
            "byte {at}, from the app: {from_app}"
        );
        *answered += 1;
    }
}

#[tokio::test]
async fn an_answer_cut_short_is_an_error() {
    let home = Home::new().await;
    let key = home.approved().await;
    let (app, near) = duplex(1 << 16);
    let (far, machine) = duplex(1 << 16);
    let passed = Arc::new(AtomicUsize::new(0));
    between(near, far, move |app, piece| {
        let before = if app {
            0
        } else {
            passed.fetch_add(piece.len(), Ordering::SeqCst)
        };
        (before < 300_000).then_some(piece)
    });
    home.serve(machine);
    let mut http = open(app, home.machine.fingerprint(), &key, None)
        .await
        .unwrap();
    assert!(ask(&mut http, &noise(1 << 20)).await.is_err());
    // The app comes back by itself, with no invite.
    let (app, machine) = duplex(1 << 16);
    home.serve(machine);
    let mut http = open(app, home.machine.fingerprint(), &key, None)
        .await
        .unwrap();
    ask(&mut http, "").await.unwrap();
}

#[tokio::test]
async fn a_removed_app_is_out_with_all_it_has_open() {
    let home = Home::new().await;
    let key = home.approved().await;
    let (app, machine) = duplex(1 << 16);
    let served = home.serve(machine);
    let mut http = open(app, home.machine.fingerprint(), &key, None)
        .await
        .unwrap();
    ask(&mut http, "").await.unwrap();
    let request = app::websocket(&format!("https://{HOST}/ws")).unwrap();
    let mut answer = http.http.send_request(request).await.unwrap();
    let _socket = hyper::upgrade::on(&mut answer).await.unwrap();
    assert_eq!(home.seen.open.load(Ordering::SeqCst), 1);
    assert!(home.store.remove(key.id()).unwrap());
    let ended = tokio::time::timeout(Duration::from_secs(5), served).await;
    assert!(matches!(ended.unwrap().unwrap(), Ended::Removed(app) if app == key.id()));
    let closed = async {
        while home.seen.open.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(2), closed)
        .await
        .expect("the service's side closes too");
    let (app, machine) = duplex(1 << 16);
    home.serve(machine);
    let mut http = open(app, home.machine.fingerprint(), &key, None)
        .await
        .unwrap();
    ask(&mut http, "").await.expect_err("it is out");
    assert_eq!(http.refusal(), Some(Refusal::NotApproved));
}

/// A WebSocket, once the machine said that it takes them.
async fn websocket(http: &mut Connection) -> http::Response<hyper::body::Incoming> {
    loop {
        http.http.ready().await.unwrap();
        let request = app::websocket(&format!("https://{HOST}/ws")).unwrap();
        match http.http.send_request(request).await {
            Ok(answer) => return answer,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
}

#[tokio::test]
async fn a_service_that_never_answers_is_let_go() {
    let home = Home::with(silent).await;
    let (_key, mut http, served) = home.entered().await;
    // A WebSocket has a limit of its own.
    assert_eq!(
        websocket(&mut http).await.status(),
        StatusCode::GATEWAY_TIMEOUT
    );
    home.opened(0).await;
    // A request lasts as long as the app waits,
    let ask = |http: &mut Connection| {
        http.http.send_request(
            Request::get(format!("https://{HOST}/"))
                .body(app::empty())
                .unwrap(),
        )
    };
    let waiting = tokio::spawn(ask(&mut http));
    home.opened(1).await;
    waiting.abort();
    home.opened(0).await;
    // and not longer than its connection.
    let waiting = tokio::spawn(ask(&mut http));
    home.opened(1).await;
    served.abort();
    assert!(waiting.await.unwrap().is_err());
    home.opened(0).await;
}

#[tokio::test]
async fn a_websocket_ends_with_either_side_and_with_its_connection() {
    let home = Home::with(clinging).await;
    let (key, mut http, served) = home.entered().await;
    let mut answer = websocket(&mut http).await;
    assert_eq!(answer.status(), StatusCode::OK);
    let socket = hyper::upgrade::on(&mut answer).await.unwrap();
    home.opened(1).await;
    // The app ends it properly, and the service does not follow.
    TokioIo::new(socket).shutdown().await.unwrap();
    home.opened(0).await;
    // The app gives up on one without a word.
    let mut answer = websocket(&mut http).await;
    let socket = hyper::upgrade::on(&mut answer).await.unwrap();
    home.opened(1).await;
    drop((answer, socket));
    home.opened(0).await;
    // The connection ends, and nothing of it is left once that was said.
    let mut answer = websocket(&mut http).await;
    let _socket = hyper::upgrade::on(&mut answer).await.unwrap();
    home.opened(1).await;
    home.store.remove(key.id()).unwrap();
    assert!(matches!(served.await.unwrap(), Ended::Removed(_)));
    home.opened(0).await;
}

#[tokio::test]
async fn an_app_that_kept_its_key_comes_back_after_a_restart() {
    let home = Home::new().await;
    let kept = home.approved().await.to_pkcs8().unwrap();
    let again = AppKey::from_pkcs8(&kept).unwrap();
    // One that lost it, by a reinstall for example, is another app.
    let reinstalled = AppKey::generate().unwrap();
    for (key, refused) in [(again, None), (reinstalled, Some(Refusal::NotApproved))] {
        let (app, machine) = duplex(1 << 16);
        home.serve(machine);
        let mut http = open(app, home.machine.fingerprint(), &key, None)
            .await
            .unwrap();
        assert_eq!(ask(&mut http, "").await.is_ok(), refused.is_none());
        assert_eq!(http.refusal(), refused);
    }
    assert!(AppKey::from_pkcs8(b"no key").is_err());
}

#[tokio::test]
async fn an_app_passes_on_the_address_it_asked_for() {
    let home = Home::new().await;
    let (_key, mut http, _served) = home.entered().await;
    for (asked, host, scheme) in [
        ("http://127.0.0.1:5123/", "127.0.0.1:5123", "http"),
        ("https://other.test/", "other.test", "https"),
    ] {
        let request = Request::get(asked).body(app::empty()).unwrap();
        http.http.ready().await.unwrap();
        let answer = http.http.send_request(request).await.unwrap();
        let said = answer.into_body().collect().await.unwrap().to_bytes();
        let said = String::from_utf8_lossy(&said).to_lowercase();
        assert!(said.contains(&format!("\r\nhost: {host}\r\n")), "{said}");
        assert!(
            said.contains(&format!("\r\nx-forwarded-host: {host}\r\n")),
            "{said}"
        );
        assert!(
            said.contains(&format!("\r\nx-forwarded-proto: {scheme}\r\n")),
            "{said}"
        );
        // It still says that it came from elsewhere.
        assert!(said.contains("x-t3-relay-request: "), "{said}");
    }
}

#[tokio::test]
async fn the_same_machine_takes_tls_that_was_passed_through() {
    let home = Home::new().await;
    let key = home.approved().await;
    for (machine, works) in [
        (home.machine.fingerprint(), true),
        (Fingerprint::of(b"other"), false),
    ] {
        let (app, end) = duplex(1 << 16);
        let served = home.machine.clone();
        tokio::spawn(async move { served.serve_tls(end, HOST).await });
        let http = app::connect(app, machine, &key, None, Some(HOST)).await;
        assert_eq!(http.is_ok(), works);
        if let Ok(mut http) = http {
            assert!(ask(&mut http, "direct").await.unwrap().ends_with("direct"));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn who_says_nothing_is_not_waited_for() {
    let directory = tempfile::tempdir().unwrap();
    let origin = LoopbackOrigin::new("127.0.0.1", 9).unwrap();
    let machine = Machine::open(Store::in_state(directory.path()), origin, |_| {}).unwrap();
    let machine = Arc::new(machine);
    let mut quiet = Vec::new();
    for _ in 0..crate::room::STRANGERS {
        let (app, end) = duplex(64);
        let machine = machine.clone();
        quiet.push((
            app,
            tokio::spawn(async move { machine.serve_tls(end, HOST).await }),
        ));
    }
    tokio::time::sleep(Duration::from_millis(1)).await;
    // One more, and the first has to leave.
    let (_app, end) = duplex(64);
    let last = machine.clone();
    let last = tokio::spawn(async move { last.serve_tls(end, HOST).await });
    let (_app, first) = quiet.remove(0);
    assert!(matches!(first.await.unwrap(), Ended::Crowded));
    for (_app, served) in quiet {
        assert!(matches!(served.await.unwrap(), Ended::Failed(_)));
    }
    assert!(matches!(last.await.unwrap(), Ended::Failed(_)));
    assert_eq!(machine.room.guests(), 0);
    let (app, end) = duplex(64);
    drop(app);
    assert!(matches!(
        machine.serve_tls(end, HOST).await,
        Ended::Failed(_)
    ));
}
