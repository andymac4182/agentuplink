//! A phone's app at its own address, with a machine behind a relay that these
//! tests play.  The relay ends TLS and can cut, stall, swap the machine and
//! say that it is full.  `sealed.rs` among the relay's public address tests
//! has a whole relay.

use std::{
    convert::Infallible,
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{Notify, watch},
};
use tokio_tungstenite::tungstenite::{
    Error as WsError, Message, client::IntoClientRequest, error::ProtocolError,
    handshake::derive_accept_key, protocol::Role,
};
use tokio_util::sync::CancellationToken;
use tunnel_connector::LoopbackOrigin;
use tunnel_sealed::{Machine as MachinesEnd, Store};
use tunnel_sealed_app::{Answer, App, Call, Config, Failure, Machine, Open};

const HOUR: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Requests {
    waiting: Notify,
    posts: AtomicUsize,
    reply: Notify,
}

/// Says what it got, echoes WebSockets, and has a page that moved.
async fn service(
    mut request: Request<Incoming>,
    requests: Arc<Requests>,
) -> Result<Response<Full<bytes::Bytes>>, Infallible> {
    if request.uri().path() == "/wait" {
        requests.waiting.notify_one();
        return std::future::pending().await;
    }
    if request.method() == http::Method::POST && request.uri().path() == "/record" {
        let body = request.into_body().collect().await.unwrap().to_bytes();
        let number = requests.posts.fetch_add(1, Ordering::SeqCst) + 1;
        if number == 1 {
            requests.waiting.notify_one();
            requests.reply.notified().await;
        }
        let receipt = [format!("recorded {number} ").as_bytes(), &body].concat();
        return Ok(Response::new(Full::new(receipt.into())));
    }
    let head = format!(
        "{} {}\n{:?}",
        request.method(),
        request.uri(),
        request.headers()
    );
    if let Some(key) = request.headers().get("sec-websocket-key") {
        let accept = derive_accept_key(key.as_bytes());
        tokio::spawn(async move {
            let io = TokioIo::new(hyper::upgrade::on(&mut request).await.unwrap());
            let socket =
                tokio_tungstenite::WebSocketStream::from_raw_socket(io, Role::Server, None);
            let (mut sink, mut stream) = socket.await.split();
            sink.send(Message::text(head)).await.unwrap();
            while let Some(Ok(message)) = stream.next().await {
                if sink.send(message).await.is_err() {
                    break;
                }
            }
        });
        let answer = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", accept);
        return Ok(answer.body(Full::default()).unwrap());
    }
    if request.uri().path() == "/moved" {
        let answer = Response::builder()
            .status(302)
            .header("location", "/there?x=1");
        return Ok(answer.body(Full::default()).unwrap());
    }
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let said = [head.as_bytes(), b"\n", &body].concat();
    Ok(Response::new(Full::new(said.into())))
}

struct Home {
    _directory: tempfile::TempDir,
    store: Store,
    machine: Arc<MachinesEnd>,
    requests: Arc<Requests>,
}

impl Home {
    async fn new(hostname: &str, approved: impl Fn() + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Requests::default());
        let pending = requests.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let pending = pending.clone();
                let answer = service_fn(move |request| service(request, pending.clone()));
                let serving = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), answer)
                    .with_upgrades();
                tokio::spawn(serving);
            }
        });
        let directory = tempfile::tempdir().unwrap();
        let store = Store::in_state(directory.path());
        let origin = LoopbackOrigin::new("127.0.0.1", port).unwrap();
        let machine = MachinesEnd::open(store.clone(), origin, move |_| approved()).unwrap();
        machine.at(hostname).await.unwrap();
        let machine = Arc::new(machine);
        Self {
            _directory: directory,
            store,
            machine,
            requests,
        }
    }

    fn at(&self, hostname: &str) -> Machine {
        Machine {
            hostname: hostname.to_owned(),
            key: self.machine.fingerprint().to_string(),
        }
    }

    /// The secret in a link of the machine's.
    fn link(&self) -> String {
        let link = self.store.invite(HOUR).unwrap().unwrap().encode();
        link.rsplit_once('.').unwrap().1.to_owned()
    }
}

#[derive(Default)]
struct Mood {
    /// Requests for a WebSocket.
    came: AtomicUsize,
    second_dial: Notify,
    /// Answers that no place is left, unless a ticket comes along.
    full: AtomicBool,
    /// Decline one WebSocket upgrade without forwarding it to the machine.
    refuse_upgrade: AtomicBool,
    /// The first request connection and the first WebSocket connection.
    ends: [CancellationToken; 2],
    /// Hold one TCP connection before TLS or one upgrade after TLS.
    hold_tls: AtomicBool,
    hold_next: AtomicBool,
    held: Notify,
    release: Notify,
}

struct Relay {
    hostname: String,
    roots: String,
    mood: Arc<Mood>,
    /// Who is behind the address.
    machine: watch::Sender<Arc<MachinesEnd>>,
    /// Cuts what is open.
    cut: watch::Sender<CancellationToken>,
    /// Stall the first N connections while letting later dials through.
    hold_first: watch::Sender<usize>,
}

/// Hold both directions without closing the connection.
async fn carry(
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
    number: usize,
    mut hold_first: watch::Receiver<usize>,
) {
    let mut piece = vec![0; 16 << 10];
    while let Ok(read @ 1..) = from.read(&mut piece).await {
        if hold_first.wait_for(|held| number >= *held).await.is_err()
            || to.write_all(&piece[..read]).await.is_err()
        {
            break;
        }
        let _ = to.flush().await;
    }
    let _ = to.shutdown().await;
}

impl Relay {
    async fn new() -> (Self, Home) {
        Self::on_approval(|_| {}).await
    }

    async fn on_approval(
        approved: impl Fn(&watch::Sender<usize>) + Send + Sync + 'static,
    ) -> (Self, Home) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hostname = format!("localhost:{}", listener.local_addr().unwrap().port());
        let hold_first = watch::Sender::new(0);
        let gate = hold_first.clone();
        let home = Home::new(&hostname, move || approved(&gate)).await;
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let certificate = certificate.self_signed(&key).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let relay = Self {
            hostname,
            roots: certificate.pem(),
            mood: Arc::default(),
            machine: watch::Sender::new(home.machine.clone()),
            cut: watch::Sender::new(CancellationToken::new()),
            hold_first,
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let (hostname, mood) = (relay.hostname.clone(), relay.mood.clone());
        let (machine, cut) = (relay.machine.subscribe(), relay.cut.subscribe());
        let hold_first = relay.hold_first.subscribe();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, hostname, mood) = (acceptor.clone(), hostname.clone(), mood.clone());
                let (machine, cut) = (machine.borrow().clone(), cut.borrow().clone());
                let hold_first = hold_first.clone();
                tokio::spawn(async move {
                    if mood.hold_tls.swap(false, Ordering::SeqCst) {
                        mood.held.notify_one();
                        mood.release.notified().await;
                    }
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = tls.read_u8().await else {
                            return;
                        };
                        head.push(byte);
                    }
                    let number = mood.came.fetch_add(1, Ordering::SeqCst);
                    if number == 1 {
                        mood.second_dial.notify_one();
                    }
                    if mood.hold_next.swap(false, Ordering::SeqCst) {
                        mood.held.notify_one();
                        mood.release.notified().await;
                    }
                    let end = mood.ends.get(number).cloned().unwrap_or_default();
                    let text = String::from_utf8_lossy(&head).to_lowercase();
                    if mood.refuse_upgrade.swap(false, Ordering::SeqCst) {
                        let refused = b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n";
                        let _ = tls.write_all(refused).await;
                        let _ = tls.shutdown().await;
                        return;
                    }
                    if mood.full.load(Ordering::SeqCst) && !text.contains("x-sealed-ticket:") {
                        let busy = b"HTTP/1.1 503 x\r\nagent-uplink-error: busy\r\ncontent-length: 0\r\n\r\n";
                        let _ = tls.write_all(busy).await;
                        let _ = tls.shutdown().await;
                        return;
                    }
                    let (near, mut far) = tokio::io::duplex(1 << 16);
                    far.write_all(&head).await.unwrap();
                    let (from_app, to_app) = tokio::io::split(tls);
                    let (from_machine, to_machine) = tokio::io::split(far);
                    tokio::select! {
                        () = cut.cancelled() => {}
                        () = end.cancelled() => {}
                        _ = machine.serve_websocket(near, &hostname) => {}
                        _ = carry(from_app, to_machine, number, hold_first.clone()) => {}
                        _ = carry(from_machine, to_app, number, hold_first) => {}
                    }
                });
            }
        });
        (relay, home)
    }

    fn cut(&self) {
        let before = self.cut.send_replace(CancellationToken::new());
        before.cancel();
    }

    fn app(&self) -> App {
        self.app_with(None)
    }

    fn app_with(&self, tickets: Option<PathBuf>) -> App {
        let config = Config {
            tickets,
            roots: Some(self.roots.clone()),
        };
        App::start(&config).unwrap()
    }

    fn came(&self) -> usize {
        self.mood.came.load(Ordering::SeqCst)
    }

    /// Open can reply before the socket lane's background dial arrives.
    async fn wait_for_both_lanes(&self) {
        tokio::time::timeout(Duration::from_secs(3), self.mood.second_dial.notified())
            .await
            .expect("the second lane never dialed");
        assert_eq!(self.came(), 2);
    }
}

struct Opened {
    /// `127.0.0.1:PORT`.
    authority: String,
    /// `/SECRET/`.
    inside: String,
    key: String,
}

fn opened(answer: Answer) -> Opened {
    match answer {
        Answer::Open {
            http_base_url,
            ws_base_url,
            app_key,
        } => {
            assert_eq!(ws_base_url, http_base_url.replace("http://", "ws://"));
            let rest = http_base_url.strip_prefix("http://").unwrap();
            let (authority, inside) = rest.split_once('/').unwrap();
            assert!(authority.starts_with("127.0.0.1:"), "{authority}");
            assert_eq!(inside.len(), 44, "{inside}");
            Opened {
                authority: authority.to_owned(),
                inside: format!("/{inside}"),
                key: app_key,
            }
        }
        Answer::Failed { failure, detail } => panic!("{failure:?}: {detail}"),
        Answer::Done => panic!("no address"),
    }
}

fn failure(answer: Answer) -> Failure {
    match answer {
        Answer::Failed { failure, .. } => failure,
        Answer::Open { .. } | Answer::Done => panic!("it opened"),
    }
}

fn invitation(machine: &Machine, secret: &str, app_key: Option<String>) -> Call {
    Call::Open(Open {
        machine: machine.clone(),
        app_key,
        invite_secret: Some(secret.to_owned()),
        device_name: "A phone".into(),
    })
}

async fn by_link(app: &App, machine: &Machine, secret: &str) -> Answer {
    app.call(invitation(machine, secret, None)).await
}

async fn by_key(app: &App, machine: &Machine, key: &str) -> Answer {
    app.call(Call::Open(Open {
        machine: machine.clone(),
        app_key: Some(key.to_owned()),
        invite_secret: None,
        device_name: String::new(),
    }))
    .await
}

/// Any request, as any program on the phone can send it.
async fn send(authority: &str, head: &str, body: &[u8]) -> io::Result<(String, String)> {
    let mut stream = TcpStream::connect(authority).await?;
    let length = body.len();
    let head = format!("{head}\r\nconnection: close\r\ncontent-length: {length}\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    let (head, body) = answer
        .split_once("\r\n\r\n")
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok((head.to_owned(), body.to_owned()))
}

impl Opened {
    async fn get(&self, path: &str) -> io::Result<(String, String)> {
        let (inside, authority) = (&self.inside, &self.authority);
        let head = format!("GET {inside}{path} HTTP/1.1\r\nhost: {authority}");
        send(authority, &head, b"").await
    }

    async fn works(&self) {
        let (head, body) = self.get("seen?a=b").await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(body.starts_with("GET /seen?a=b\n"), "{body}");
    }

    /// The request and WebSocket connections end independently. Wait for the
    /// client to see the old request fail before asking it to open again.
    async fn disconnect_during_request<T>(
        &self,
        home: &Home,
        disconnect: impl Future<Output = T>,
    ) -> T {
        let when_serving = async {
            home.requests.waiting.notified().await;
            disconnect.await
        };
        let both = async { tokio::join!(self.get("wait"), when_serving) };
        let (request, result) = tokio::time::timeout(Duration::from_secs(8), both)
            .await
            .expect("the old session did not end");
        let (head, _) = request.unwrap();
        assert!(head.starts_with("HTTP/1.1 502"), "{head}");
        result
    }

    async fn socket(
        &self,
        path: &str,
    ) -> Result<tokio_tungstenite::WebSocketStream<TcpStream>, tokio_tungstenite::tungstenite::Error>
    {
        let request = format!("ws://{}{path}", self.authority).into_client_request()?;
        let stream = TcpStream::connect(&self.authority).await?;
        Ok(tokio_tungstenite::client_async(request, stream).await?.0)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_opens_a_machine_and_the_key_opens_it_again() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let link = home.link();
    let app = relay.app();
    let first = opened(by_link(&app, &machine, &link).await);
    first.works().await;

    let inside = first.inside.trim_matches('/').to_owned();
    let head = format!(
        "POST {}upload HTTP/1.1\r\nhost: {}\r\nauthorization: DPoP x\r\nreferer: http://{}{}page",
        first.inside, first.authority, first.authority, first.inside
    );
    let large = "some text to send\n".repeat(100_000);
    let (_, body) = send(&first.authority, &head, large.as_bytes())
        .await
        .unwrap();
    assert!(body.starts_with("POST /upload\n"));
    assert!(body.ends_with(&large));
    assert!(body.contains("\"authorization\": \"DPoP x\""));
    // The machine hears the address without what only this app may know.
    assert!(body.contains(&format!("\"host\": \"{}\"", first.authority)));
    assert!(body.contains(&format!("\"referer\": \"http://{}/page\"", first.authority)));
    assert!(!body.contains(&inside));
    let (head, _) = first.get("moved").await.unwrap();
    assert!(
        head.contains(&format!("location: {}there?x=1", first.inside)),
        "{head}"
    );

    // The same link once more, as when the answer got lost.
    let again = opened(by_link(&app, &machine, &link).await);
    assert_eq!(
        (&again.authority, &again.key),
        (&first.authority, &first.key)
    );
    // And from another phone.
    let other = relay.app();
    assert_eq!(
        failure(by_link(&other, &machine, &link).await),
        Failure::LinkInvalid
    );
    drop(app);

    let app = relay.app();
    let later = opened(by_key(&app, &machine, &first.key).await);
    later.works().await;
    assert_ne!(later.inside, first.inside);
    let same = opened(by_key(&app, &machine, &first.key).await);
    assert_eq!(same.inside, later.inside);
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_gets_in_without_the_secret() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    let (inside, authority) = (&open.inside, &open.authority);
    let mut wrong = inside.clone().into_bytes();
    wrong[20] = if wrong[20] == b'A' { b'B' } else { b'A' };
    let wrong = String::from_utf8(wrong).unwrap();
    relay.wait_for_both_lanes().await;
    let host = format!("host: {authority}");
    for head in [
        format!("GET / HTTP/1.1\r\n{host}"),
        format!("GET /seen HTTP/1.1\r\n{host}"),
        format!("GET {wrong}seen HTTP/1.1\r\n{host}"),
        format!("GET {} HTTP/1.1\r\n{host}", inside.trim_end_matches('/')),
        format!("GET /seen?{inside} HTTP/1.1\r\n{host}"),
        format!("GET /../{inside}seen HTTP/1.1\r\n{host}"),
        format!("OPTIONS * HTTP/1.1\r\n{host}"),
        format!("GET http://{authority}/seen HTTP/1.1\r\n{host}"),
        format!("CONNECT {authority} HTTP/1.1\r\n{host}"),
        // A web page elsewhere whose name leads here.
        format!("GET {inside}seen HTTP/1.1\r\nhost: evil.example"),
        format!("GET {inside}seen HTTP/1.1\r\nhost: localhost:1"),
    ] {
        let (head, body) = send(authority, &head, b"").await.unwrap();
        assert!(head.starts_with("HTTP/1.1 404"), "{head}");
        assert_eq!(body, "");
        assert!(!head.contains("seen"), "{head}");
    }
    for path in ["/ws".to_owned(), format!("{wrong}ws")] {
        let refused = open.socket(&path).await.unwrap_err();
        assert!(refused.to_string().contains("404"), "{refused}");
    }
    open.works().await;
    assert_eq!(relay.came(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_works_beside_requests() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    let mut socket = open
        .socket(&format!("{}ws?ticket=1", open.inside))
        .await
        .unwrap();
    let head = socket.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(head.starts_with("GET /ws?ticket=1\n"), "{head}");
    assert!(!head.contains(open.inside.trim_matches('/')));
    let large = "x".repeat(300_000);
    for text in ["hello", large.as_str()] {
        socket.send(Message::text(text)).await.unwrap();
        assert_eq!(socket.next().await.unwrap().unwrap(), Message::text(text));
        open.works().await;
    }
    assert_eq!(relay.came(), 2);
    socket.close(None).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn another_key_in_the_machines_place_stops_the_app() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    // The relay leads to a machine of its own, which would let anyone in.
    let impostor = Home::new(&relay.hostname, || {}).await;
    open.disconnect_during_request(&home, async {
        relay.machine.send_replace(impostor.machine.clone());
        relay.cut();
    })
    .await;
    assert_eq!(
        failure(by_key(&app, &machine, &open.key).await),
        Failure::WrongKey
    );
    let (head, _) = open.get("seen").await.unwrap();
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert!(open.socket(&format!("{}ws", open.inside)).await.is_err());
    // A link of the right machine doesn't help either, and stays good.
    let link = home.link();
    assert_eq!(
        failure(by_link(&app, &machine, &link).await),
        Failure::WrongKey
    );
    relay.machine.send_replace(home.machine.clone());
    opened(by_link(&app, &machine, &link).await).works().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_app_is_told_and_a_new_link_lets_it_in() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    let mut socket = open.socket(&format!("{}ws", open.inside)).await.unwrap();
    let head = socket.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(head.starts_with("GET /ws\n"));
    let approved = home.store.approved().unwrap();
    assert_eq!(approved.len(), 1);
    let id = approved[0].id.expect("the approved app has an ID");
    let ended = open
        .disconnect_during_request(&home, async {
            assert!(home.store.remove(id).unwrap());
            socket.next().await
        })
        .await;
    assert_closed(ended);
    assert!(matches!(app.call(Call::Redial).await, Answer::Done));
    let before = relay.came();
    assert_eq!(
        failure(by_key(&app, &machine, &open.key).await),
        Failure::NotApproved
    );
    assert!(relay.came() > before, "the machine must be asked again");
    let again = opened(by_link(&app, &machine, &home.link()).await);
    assert!(again.key != open.key, "a new link must issue a new app key");
    again.works().await;
}

fn assert_closed(ended: Option<Result<Message, WsError>>) {
    // The bridge can end the TCP stream without sending a WebSocket close frame.
    match ended {
        None | Some(Ok(Message::Close(_))) => {}
        Some(Err(WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake))) => {}
        Some(Err(WsError::Io(error))) if error.kind() == io::ErrorKind::ConnectionReset => {}
        Some(Err(error)) => panic!("unexpected WebSocket error: {error}"),
        Some(Ok(_)) => panic!("expected the WebSocket to close"),
    }
}

#[tokio::test]
async fn the_request_connection_outlives_the_socket_connection_until_its_own_cut() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    let mut socket = open.socket(&format!("{}ws", open.inside)).await.unwrap();
    socket.next().await.unwrap().unwrap();
    open.disconnect_during_request(&home, async {
        relay.mood.ends[1].cancel();
        assert_closed(socket.next().await);
        open.works().await;
        assert_eq!(
            relay.came(),
            2,
            "the original request connection still works"
        );
        relay.mood.ends[0].cancel();
    })
    .await;
    open.works().await;
    assert_eq!(relay.came(), 3, "the next request needs a fresh connection");
}

#[tokio::test]
async fn a_new_invitation_works_with_the_removed_apps_saved_key() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let first = opened(by_link(&app, &machine, &home.link()).await);
    let id = home.store.approved().unwrap()[0].id.unwrap();
    assert!(home.store.remove(id).unwrap());
    assert!(matches!(app.call(Call::Redial).await, Answer::Done));
    assert_eq!(
        failure(by_key(&app, &machine, &first.key).await),
        Failure::NotApproved
    );

    let link = home.link();
    let call = invitation(&machine, &link, Some(first.key.clone()));
    let again = opened(app.call(call).await);
    assert!(again.key == first.key, "the supplied key must be kept");
    again.works().await;
    assert_eq!(home.store.approved().unwrap()[0].id, Some(id));
    let same = opened(by_key(&app, &machine, &first.key).await);
    assert!(same.inside == again.inside);
}

/// Stop just before the welcome can reach the app. The machine has already
/// accepted this key, so the same link and key must still work on retry.
async fn before_welcome() -> (Relay, Home, App, Call, impl Future<Output = Answer>) {
    let waiting = Arc::new(Notify::new());
    let approved = waiting.clone();
    let (relay, home) = Relay::on_approval(move |hold_first| {
        hold_first.send_replace(1);
        approved.notify_one();
    })
    .await;
    let app = relay.app();
    let call = invitation(&home.at(&relay.hostname), &home.link(), None);
    let first = app.ask(call.clone()).await;
    tokio::time::timeout(Duration::from_secs(5), waiting.notified())
        .await
        .expect("the machine never received the invitation");
    (relay, home, app, call, first)
}

#[tokio::test]
async fn a_refused_saved_key_preserves_the_working_http_and_websocket_gateway() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let removed = removed_key(&relay, &home).await;
    let app = relay.app();
    let live = opened(by_link(&app, &machine, &home.link()).await);
    let mut socket = live.socket(&format!("{}ws", live.inside)).await.unwrap();
    socket.next().await.unwrap().unwrap();

    assert_eq!(
        failure(by_key(&app, &machine, &removed).await),
        Failure::NotApproved
    );
    live.works().await;
    socket.send(Message::text("still here")).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::text("still here")
    );
    let same = opened(by_key(&app, &machine, &live.key).await);
    assert!(same.authority == live.authority && same.inside == live.inside);
}

/// Obtain another phone's saved key through an ordinary open, then remove
/// just that approval while leaving other phones alone.
async fn removed_key(relay: &Relay, home: &Home) -> String {
    let previous = home.store.approved().unwrap();
    let other = opened(by_link(&relay.app(), &home.at(&relay.hostname), &home.link()).await);
    let id = home
        .store
        .approved()
        .unwrap()
        .into_iter()
        .find(|app| !previous.iter().any(|known| known.id == app.id))
        .unwrap()
        .id
        .unwrap();
    assert!(home.store.remove(id).unwrap());
    other.key
}

#[tokio::test]
async fn a_late_invitation_cannot_replace_a_newer_saved_key() {
    let (relay, home, app, _call, first) = before_welcome().await;
    let machine = home.at(&relay.hostname);
    let other = opened(by_link(&relay.app(), &machine, &home.link()).await);
    let latest = opened(by_key(&app, &machine, &other.key).await);
    latest.works().await;

    relay.hold_first.send_replace(0);
    assert_eq!(failure(first.await), Failure::Unreachable);
    latest.works().await;
    let same = opened(by_key(&app, &machine, &other.key).await);
    assert!(same.inside == latest.inside && same.authority == latest.authority);
}

#[tokio::test]
async fn a_conflicting_saved_key_cannot_displace_an_invitations_first_key() {
    let (relay, home, app, call, first) = before_welcome().await;
    let mut conflicting = call.clone();
    let Call::Open(open) = &mut conflicting else {
        unreachable!()
    };
    open.app_key = Some(removed_key(&relay, &home).await);
    assert_eq!(
        failure(app.call(conflicting.clone()).await),
        Failure::LinkInvalid
    );
    relay.hold_first.send_replace(0);
    let accepted = opened(first.await);
    accepted.works().await;

    assert_eq!(failure(app.call(conflicting).await), Failure::LinkInvalid);
    let again = opened(app.call(call).await);
    assert!(accepted.key == again.key && accepted.inside == again.inside);
    again.works().await;
}

#[tokio::test]
async fn a_first_wrong_key_leaves_the_link_free_for_a_saved_key() {
    for close in [false, true] {
        let (relay, home) = Relay::new().await;
        let machine = home.at(&relay.hostname);
        let saved = removed_key(&relay, &home).await;
        let app = relay.app();
        let link = home.link();
        let other = Home::new(&relay.hostname, || {}).await;
        relay.machine.send_replace(other.machine.clone());
        assert_eq!(
            failure(by_link(&app, &machine, &link).await),
            Failure::WrongKey
        );
        if close {
            assert!(matches!(
                app.call(Call::Close {
                    machine: machine.clone()
                })
                .await,
                Answer::Done
            ));
        }
        relay.machine.send_replace(home.machine.clone());
        let retry = opened(
            app.call(invitation(&machine, &link, Some(saved.clone())))
                .await,
        );
        assert!(retry.key == saved);
        retry.works().await;
        assert!(opened(by_link(&app, &machine, &link).await).key == saved);
    }
}

/// The first connection has already reached the relay. It will go to a
/// different machine, but only after a second opening has had its turn.
async fn hold_wrong_key(
    relay: &Relay,
    home: &Home,
    app: &App,
    link: &str,
) -> impl Future<Output = Answer> + use<> {
    let other = Home::new(&relay.hostname, || {}).await;
    relay.machine.send_replace(other.machine.clone());
    relay.mood.hold_next.store(true, Ordering::SeqCst);
    let first = app
        .ask(invitation(&home.at(&relay.hostname), link, None))
        .await;
    tokio::time::timeout(Duration::from_secs(3), relay.mood.held.notified())
        .await
        .expect("the first dial never reached the relay");
    relay.machine.send_replace(home.machine.clone());
    async move {
        let _until_answer = other;
        first.await
    }
}

async fn retry_after_late_wrong_key(lose_welcome: bool) {
    let approved = Arc::new(Notify::new());
    let recorded = approved.clone();
    let (relay, home) = Relay::on_approval(move |hold_first| {
        if lose_welcome {
            // Stop the second connection after admission but before its reply.
            hold_first.send_replace(2);
            recorded.notify_one();
        }
    })
    .await;
    let app = relay.app();
    let link = home.link();
    let first = hold_wrong_key(&relay, &home, &app, &link).await;
    let alias = home.at(&relay.hostname.to_ascii_uppercase());
    let second = app.ask(invitation(&alias, &link, None)).await;
    let accepted = if lose_welcome {
        approved.notified().await;
        relay.mood.ends[1].cancel();
        assert_eq!(failure(second.await), Failure::Unreachable);
        relay.hold_first.send_replace(0);
        None
    } else {
        Some(opened(second.await))
    };
    assert_eq!(home.store.approved().unwrap().len(), 1);
    relay.mood.release.notify_one();
    assert_eq!(failure(first.await), Failure::WrongKey);

    let retry = opened(by_link(&app, &alias, &link).await);
    if let Some(accepted) = accepted {
        assert!(retry.key == accepted.key && retry.inside == accepted.inside);
    }
    retry.works().await;
    assert_eq!(home.store.approved().unwrap().len(), 1);
}

#[tokio::test]
async fn a_late_wrong_key_preserves_acceptance_under_another_hostname_spelling() {
    tokio::time::timeout(Duration::from_secs(5), retry_after_late_wrong_key(false))
        .await
        .expect("the independent openings did not finish");
}

#[tokio::test]
async fn a_late_wrong_key_preserves_a_lost_welcome_under_another_hostname_spelling() {
    tokio::time::timeout(Duration::from_secs(5), retry_after_late_wrong_key(true))
        .await
        .expect("the independent openings did not finish");
}

#[tokio::test]
async fn failed_relay_dials_leave_an_unsent_invitation_free_for_a_saved_key() {
    for concurrent in [false, true] {
        let (relay, home) = Relay::new().await;
        let app = relay.app();
        let link = home.link();
        let first = if concurrent {
            Some(hold_wrong_key(&relay, &home, &app, &link).await)
        } else {
            None
        };
        // Reserve a loopback port without listening. The dial fails before
        // the relay or the machine could have received the invitation.
        let idle = TcpSocket::new_v4().unwrap();
        idle.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let offline = home.at(&idle.local_addr().unwrap().to_string());
        assert_eq!(
            failure(by_link(&app, &offline, &link).await),
            Failure::Unreachable
        );
        let saved = removed_key(&relay, &home).await;
        let machine = home.at(&relay.hostname);
        let retry = invitation(&machine, &link, Some(saved.clone()));
        if let Some(first) = first {
            // One dial failed, but the other can still use its original key.
            assert_eq!(failure(app.call(retry.clone()).await), Failure::LinkInvalid);
            relay.mood.release.notify_one();
            assert_eq!(failure(first.await), Failure::WrongKey);
        }
        let retry = opened(app.call(retry).await);
        assert!(retry.key == saved);
        retry.works().await;
    }
}

async fn retry_unused_invitation(relay: &Relay, home: &Home, app: &App, link: &str) {
    assert!(home.store.approved().unwrap().is_empty());
    let saved = removed_key(relay, home).await;
    let retry = invitation(&home.at(&relay.hostname), link, Some(saved.clone()));
    let retry = opened(app.call(retry).await);
    assert!(retry.key == saved);
    retry.works().await;
    assert_eq!(home.store.approved().unwrap().len(), 1);
}

async fn expect_setup_timeout(
    started: tokio::time::Instant,
    pending: impl Future<Output = Answer>,
) {
    tokio::time::pause();
    let answer = tokio::time::timeout_at(started + Duration::from_secs(16), pending)
        .await
        .expect("the original opening deadline elapsed without a result");
    assert!(
        started.elapsed() >= Duration::from_secs(15),
        "setup ended early"
    );
    tokio::time::resume();
    assert_eq!(failure(answer), Failure::Unreachable);
}

async fn stall_relay_handshake(on_ticket_retry: bool) {
    let (relay, home) = Relay::new().await;
    let app = relay.app();
    let link = home.link();
    let mood = &relay.mood;
    if on_ticket_retry {
        mood.full.store(true, Ordering::SeqCst);
        mood.hold_next.store(true, Ordering::SeqCst);
    } else {
        mood.hold_tls.store(true, Ordering::SeqCst);
    }
    let started = tokio::time::Instant::now();
    let first = app
        .ask(invitation(&home.at(&relay.hostname), &link, None))
        .await;
    if on_ticket_retry {
        tokio::time::timeout(Duration::from_secs(3), mood.held.notified())
            .await
            .expect("the first upgrade never arrived");
        // Spend ten seconds of the opening deadline before the busy reply.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::time::resume();
        mood.hold_tls.store(true, Ordering::SeqCst);
        mood.release.notify_one();
    }
    tokio::time::timeout(Duration::from_secs(3), mood.held.notified())
        .await
        .expect("the relay never accepted TCP");
    expect_setup_timeout(started, first).await;
    assert_eq!(relay.came(), usize::from(on_ticket_retry));
    mood.full.store(false, Ordering::SeqCst);
    mood.release.notify_one();
    retry_unused_invitation(&relay, &home, &app, &link).await;
}

#[tokio::test]
async fn a_silent_relay_handshake_leaves_the_invitation_unused() {
    stall_relay_handshake(false).await;
}

#[tokio::test]
async fn a_silent_ticket_retry_keeps_the_original_deadline_and_leaves_the_invitation_unused() {
    stall_relay_handshake(true).await;
}

#[tokio::test]
async fn a_declined_upgrade_leaves_the_invitation_unused() {
    let (relay, home) = Relay::new().await;
    let app = relay.app();
    let link = home.link();
    relay.mood.refuse_upgrade.store(true, Ordering::SeqCst);
    let machine = home.at(&relay.hostname);
    let answer = tokio::time::timeout(Duration::from_secs(3), by_link(&app, &machine, &link))
        .await
        .expect("the declined upgrade never returned an error");
    assert_eq!(failure(answer), Failure::Unreachable);
    assert_eq!(relay.came(), 1);
    retry_unused_invitation(&relay, &home, &app, &link).await;
}

#[tokio::test]
async fn a_setup_timeout_after_the_relay_dial_keeps_the_original_key() {
    let (relay, home) = Relay::new().await;
    let app = relay.app();
    let call = invitation(&home.at(&relay.hostname), &home.link(), None);
    // After dialing, the gateway has no evidence of a refusal.
    relay.mood.hold_next.store(true, Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    let first = app.ask(call.clone()).await;
    tokio::time::timeout(Duration::from_secs(3), relay.mood.held.notified())
        .await
        .expect("the upgrade request never arrived");
    expect_setup_timeout(started, first).await;
    relay.mood.release.notify_one();
    assert_original_key_kept(&relay, &home, &app, call).await;
}

/// After an uncertain outcome, an invitation-only retry needs the first key.
async fn assert_original_key_kept(relay: &Relay, home: &Home, app: &App, call: Call) -> Opened {
    relay.machine.send_replace(home.machine.clone());
    let mut conflicting = call.clone();
    let Call::Open(open) = &mut conflicting else {
        unreachable!()
    };
    open.app_key = Some(removed_key(relay, home).await);
    assert_eq!(failure(app.call(conflicting).await), Failure::LinkInvalid);
    let retry = opened(app.call(call).await);
    retry.works().await;
    assert_eq!(home.store.approved().unwrap().len(), 1);
    retry
}

#[tokio::test]
async fn a_later_wrong_key_keeps_an_uncertain_or_accepted_invitation() {
    for accepted in [false, true] {
        let (relay, home, app, call, first) = before_welcome().await;
        let original = if accepted {
            relay.hold_first.send_replace(0);
            Some(opened(first.await).key)
        } else {
            expect_unanswered(first).await;
            None
        };
        let machine = home.at(&relay.hostname);
        assert!(matches!(
            app.call(Call::Close { machine }).await,
            Answer::Done
        ));
        let other = Home::new(&relay.hostname, || {}).await;
        relay.machine.send_replace(other.machine.clone());
        assert_eq!(failure(app.call(call.clone()).await), Failure::WrongKey);
        let retry = assert_original_key_kept(&relay, &home, &app, call).await;
        if let Some(original) = original {
            assert!(retry.key == original);
        }
    }
}

#[tokio::test]
async fn a_declined_upgrade_on_redial_keeps_the_unanswered_attempts_key() {
    let (relay, home, app, call, first) = before_welcome().await;
    relay.mood.refuse_upgrade.store(true, Ordering::SeqCst);
    assert!(matches!(app.call(Call::Redial).await, Answer::Done));
    let result = tokio::time::timeout(Duration::from_secs(3), first)
        .await
        .expect("the first network is still stalled");
    assert_eq!(failure(result), Failure::Unreachable);
    assert_eq!(relay.came(), 2);
    assert_original_key_kept(&relay, &home, &app, call).await;
}

#[tokio::test]
async fn a_wrong_key_on_redial_keeps_the_unanswered_attempts_key() {
    let (relay, home, app, call, first) = before_welcome().await;
    let other = Home::new(&relay.hostname, || {}).await;
    relay.machine.send_replace(other.machine.clone());
    assert!(matches!(app.call(Call::Redial).await, Answer::Done));
    let result = tokio::time::timeout(Duration::from_secs(3), first)
        .await
        .expect("the first network is still stalled");
    assert_eq!(failure(result), Failure::WrongKey);
    assert_original_key_kept(&relay, &home, &app, call).await;
}

#[tokio::test]
async fn a_saved_key_reopens_the_healthy_gateway_while_the_same_key_pairs_again() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let live = opened(by_link(&app, &machine, &home.link()).await);
    let mut socket = live.socket(&format!("{}ws", live.inside)).await.unwrap();
    socket.next().await.unwrap().unwrap();
    relay.mood.hold_next.store(true, Ordering::SeqCst);
    let pairing = app
        .ask(invitation(&machine, &home.link(), Some(live.key.clone())))
        .await;
    tokio::time::timeout(Duration::from_secs(3), relay.mood.held.notified())
        .await
        .expect("the new invitation never dialed");

    let same = tokio::time::timeout(Duration::from_secs(1), by_key(&app, &machine, &live.key))
        .await
        .expect("the saved key waited for a replacement");
    let same = opened(same);
    assert!(same.inside == live.inside && same.authority == live.authority);
    same.works().await;
    socket.send(Message::text("still here")).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::text("still here")
    );
    relay.mood.release.notify_one();
    let paired = opened(pairing.await);
    assert!(paired.key == live.key);
    paired.works().await;
}

#[tokio::test]
async fn a_gateway_opened_after_away_goes_quiet_until_back() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    assert!(matches!(app.call(Call::Away).await, Answer::Done));
    let address = opened(by_link(&app, &machine, &home.link()).await);
    idle_past_quiet().await;
    let closed = TcpStream::connect(&address.authority)
        .await
        .expect_err("the listener stayed open");
    assert_eq!(closed.kind(), io::ErrorKind::ConnectionRefused);
    assert!(matches!(app.call(Call::Back).await, Answer::Done));
    let same = opened(by_key(&app, &machine, &address.key).await);
    assert!(same.authority == address.authority && same.inside == address.inside);
    same.works().await;

    let new = opened(by_link(&app, &machine, &home.link()).await);
    idle_past_quiet().await;
    new.works().await;
}

/// Cross the quiet interval without letting the phone sleep for real.
async fn idle_past_quiet() {
    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(5)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn a_pending_gateway_observes_away_and_back() {
    for back_while_opening in [false, true] {
        let (relay, home, app, _call, first) = before_welcome().await;
        assert!(matches!(app.call(Call::Away).await, Answer::Done));
        if back_while_opening {
            assert!(matches!(app.call(Call::Back).await, Answer::Done));
        }
        relay.hold_first.send_replace(0);
        let address = opened(first.await);
        idle_past_quiet().await;
        if !back_while_opening {
            let closed = TcpStream::connect(&address.authority)
                .await
                .expect_err("the idle listener stayed open");
            assert_eq!(closed.kind(), io::ErrorKind::ConnectionRefused);
            assert!(matches!(app.call(Call::Back).await, Answer::Done));
        }
        let same = opened(by_key(&app, &home.at(&relay.hostname), &address.key).await);
        assert!(same.authority == address.authority && same.inside == address.inside);
        address.works().await;
    }
}

#[tokio::test]
async fn a_pending_gateway_observes_redial() {
    let (relay, _home, app, _call, first) = before_welcome().await;
    assert!(matches!(app.call(Call::Redial).await, Answer::Done));
    relay.hold_first.send_replace(0);
    let address = opened(first.await);
    let mut socket = address
        .socket(&format!("{}ws", address.inside))
        .await
        .unwrap();
    socket.next().await.unwrap().unwrap();
    address.works().await;
    assert_eq!(relay.came(), 3, "the next request reused the old network");
}

#[tokio::test]
async fn an_open_after_redial_does_not_wait_for_the_silent_old_network() {
    let (relay, home, app, call, first) = before_welcome().await;
    assert!(matches!(app.call(Call::Redial).await, Answer::Done));
    // Only the first connection is stalled. It will never answer.
    let second = app.ask(call).await;
    let retry = tokio::time::timeout(Duration::from_secs(3), second)
        .await
        .expect("the new open waited on the old network");
    let retry = opened(retry);
    let joined = tokio::time::timeout(Duration::from_secs(1), first)
        .await
        .expect("the first caller missed the shared result");
    let joined = opened(joined);
    assert!(retry.key == joined.key && retry.inside == joined.inside);
    assert_eq!(home.store.approved().unwrap().len(), 1);
    assert!(relay.came() >= 2);
    retry.works().await;
}

#[tokio::test]
async fn repeated_redials_keep_the_original_deadline_for_both_openers() {
    async fn expect_expiry(started: tokio::time::Instant, pending: impl Future<Output = Answer>) {
        assert_eq!(failure(pending.await), Failure::Unreachable);
        assert!(
            started.elapsed() >= Duration::from_secs(30),
            "Open ended early"
        );
    }

    let started = tokio::time::Instant::now();
    let (relay, home, app, call, first) = before_welcome().await;
    let latest = tokio::time::Instant::now() + Duration::from_secs(31);
    // The machine accepted the first key. Stall each replacement before TLS
    // and observe the new dial before advancing the clock again.
    let redial = async || {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::time::resume();
        relay.mood.hold_tls.store(true, Ordering::SeqCst);
        assert!(matches!(app.call(Call::Redial).await, Answer::Done));
        tokio::time::timeout(Duration::from_secs(3), relay.mood.held.notified())
            .await
            .expect("the replacement dial never arrived");
    };
    redial().await;
    let second = app.ask(call.clone()).await;
    redial().await;
    redial().await;

    // At 24s the newest dial still has 15s, but both callers have only 6s.
    tokio::time::pause();
    let both = async {
        tokio::join!(
            expect_expiry(started, first),
            expect_expiry(started, second)
        )
    };
    tokio::time::timeout_at(latest, both)
        .await
        .expect("Redial extended the shared Open deadline");
    tokio::time::resume();

    relay.mood.release.notify_waiters();
    relay.hold_first.send_replace(0);
    assert_original_key_kept(&relay, &home, &app, call).await;
}

#[tokio::test]
async fn two_opens_of_the_same_invitation_share_one_gateway() {
    let (relay, home, app, call, first) = before_welcome().await;
    let second = app.ask(call).await;
    // Let both calls have their turn while neither can have an answer.
    assert!(matches!(app.call(Call::Back).await, Answer::Done));
    relay.hold_first.send_replace(0);
    let (first, second) = tokio::join!(first, second);
    let (first, second) = (opened(first), opened(second));
    assert!(first.key == second.key);
    assert!(first.inside == second.inside && first.authority == second.authority);
    first.works().await;
    let mut socket = second
        .socket(&format!("{}ws", second.inside))
        .await
        .unwrap();
    socket.next().await.unwrap().unwrap();
    assert_eq!(relay.came(), 2);
    assert_eq!(home.store.approved().unwrap().len(), 1);
}

async fn expect_unanswered(first: impl Future<Output = Answer>) {
    // The peer has already accepted the link. Advance only the silent wait.
    tokio::time::pause();
    let answer = tokio::time::timeout(Duration::from_secs(16), first)
        .await
        .expect("the gateway never gave up on the welcome");
    tokio::time::resume();
    assert_eq!(failure(answer), Failure::Unreachable);
}

#[tokio::test]
async fn an_unanswered_welcome_expires_and_the_same_invitation_can_retry() {
    let (relay, home, app, call, first) = before_welcome().await;
    expect_unanswered(first).await;
    let before = relay.came();
    relay.hold_first.send_replace(0);
    opened(app.call(call).await).works().await;
    assert!(relay.came() > before);
    assert_eq!(home.store.approved().unwrap().len(), 1);
}

#[tokio::test]
async fn closing_during_open_cancels_it_before_the_welcome() {
    let (relay, home, app, call, first) = before_welcome().await;
    let second = app.ask(call.clone()).await;
    let machine = home.at(&relay.hostname);
    assert!(matches!(
        app.call(Call::Close { machine }).await,
        Answer::Done
    ));
    let waiting = async { tokio::join!(first, second) };
    let (first, second) = tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .expect("Close left an opener waiting for a welcome");
    assert_eq!(failure(first), Failure::Unreachable);
    assert_eq!(failure(second), Failure::Unreachable);
    relay.hold_first.send_replace(0);
    opened(app.call(call).await).works().await;
    assert_eq!(home.store.approved().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn it_comes_back_after_a_cut_and_a_bad_link_ends_nothing() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    for _ in 0..5 {
        relay.cut();
        let back = async {
            while !matches!(open.get("seen").await, Ok((head, _)) if head.contains(" 200 ")) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), back)
            .await
            .unwrap();
    }
    let bad = "A".repeat(43);
    assert_eq!(
        failure(by_link(&app, &machine, &bad).await),
        Failure::LinkInvalid
    );
    assert_eq!(
        failure(by_link(&app, &machine, "short").await),
        Failure::LinkInvalid
    );
    let still_open = opened(by_key(&app, &machine, &open.key).await);
    assert!(still_open.authority == open.authority && still_open.inside == open.inside);
    open.works().await;
    let put_away = Call::Close {
        machine: machine.clone(),
    };
    app.call(put_away).await;
    assert!(open.get("seen").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_address_closes_while_the_app_is_away() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    let mut socket = open.socket(&format!("{}ws", open.inside)).await.unwrap();
    socket.next().await.unwrap().unwrap();
    app.call(Call::Away).await;
    let closed = async {
        while TcpStream::connect(&open.authority).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(8), closed)
        .await
        .unwrap();
    assert_eq!(
        failure(by_key(&app, &machine, &open.key).await),
        Failure::Unreachable
    );
    // A look at another app, and back: nothing has to be opened again.
    let came = relay.came();
    app.call(Call::Back).await;
    let same = opened(by_key(&app, &machine, &open.key).await);
    assert_eq!(
        (&same.inside, &same.authority),
        (&open.inside, &open.authority)
    );
    same.works().await;
    socket.send(Message::text("still here")).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::text("still here")
    );
    assert_eq!(relay.came(), came);

    // Somebody else has the port when the app comes back.
    app.call(Call::Away).await;
    let squatter = async {
        loop {
            match TcpListener::bind(&open.authority).await {
                Ok(listener) => return listener,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    };
    let squatter = tokio::time::timeout(Duration::from_secs(8), squatter)
        .await
        .unwrap();
    app.call(Call::Back).await;
    let moved = opened(by_key(&app, &machine, &open.key).await);
    assert_ne!(moved.authority, open.authority);
    assert_ne!(moved.inside, open.inside);
    moved.works().await;
    // Only so that T3 Code asks for the new address.
    let ended = tokio::time::timeout(Duration::from_secs(2), socket.next()).await;
    assert!(!matches!(ended, Ok(Some(Ok(_))) | Err(_)));
    drop(squatter);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_absence_gives_a_new_address_and_new_connections() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    app.call(Call::Away).await;
    tokio::time::sleep(Duration::from_secs(11)).await;
    // What was open is dead by now, and nobody says so.
    relay.hold_first.send_replace(relay.came());
    let before = relay.came();
    app.call(Call::Back).await;
    relay.hold_first.send_replace(0);
    let began = Instant::now();
    let new = opened(by_key(&app, &machine, &open.key).await);
    assert!(began.elapsed() < Duration::from_secs(2));
    assert!(relay.came() > before);
    assert_ne!(new.inside, open.inside);
    new.works().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_aloud_goes_on_while_the_app_is_away() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    app.call(Call::Away).await;
    for _ in 0..12 {
        open.works().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    app.call(Call::Back).await;
    let same = opened(by_key(&app, &machine, &open.key).await);
    assert_eq!(same.inside, open.inside);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_network_costs_no_waiting() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let app = relay.app();
    let open = opened(by_link(&app, &machine, &home.link()).await);
    let mut socket = open.socket(&format!("{}ws", open.inside)).await.unwrap();
    socket.next().await.unwrap().unwrap();
    app.call(Call::Redial).await;
    let before = relay.came();
    let same = opened(by_key(&app, &machine, &open.key).await);
    assert_eq!(same.inside, open.inside);
    same.works().await;
    assert!(relay.came() > before);
    // The old one is not cut, for it may still work.
    socket.send(Message::text("still here")).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::text("still here")
    );
}

#[tokio::test]
async fn redial_during_a_recorded_post_returns_its_answer_without_repeating_it() {
    let (relay, home) = Relay::new().await;
    let app = relay.app();
    let open = opened(by_link(&app, &home.at(&relay.hostname), &home.link()).await);
    relay.wait_for_both_lanes().await;
    let before = relay.came();
    let head = format!(
        "POST {}record HTTP/1.1\r\nhost: {}",
        open.inside, open.authority
    );
    let post = send(&open.authority, &head, b"one operation");
    let redial = async {
        home.requests.waiting.notified().await;
        assert_eq!(home.requests.posts.load(Ordering::SeqCst), 1);
        assert!(matches!(app.call(Call::Redial).await, Answer::Done));
        // The old response is still withheld when a new connection works.
        open.works().await;
        assert!(relay.came() > before);
        home.requests.reply.notify_one();
    };
    let (response, ()) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(post, redial) })
            .await
            .expect("the outstanding POST or the new request never completed");
    let (head, body) = response.unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "recorded 1 one operation");
    assert_eq!(home.requests.posts.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_without_a_place_is_shown_a_ticket() {
    let (relay, home) = Relay::new().await;
    let machine = home.at(&relay.hostname);
    let kept = tempfile::tempdir().unwrap();
    let file = kept.path().join("tickets.json");
    relay.mood.full.store(true, Ordering::SeqCst);
    // Half of a link's secret is one.
    let app = relay.app_with(Some(file.clone()));
    let open = opened(by_link(&app, &machine, &home.link()).await);
    open.works().await;
    let id = format!("{}/{}", machine.hostname, machine.key);
    let tickets = || -> Vec<String> {
        let text = std::fs::read(&file).unwrap();
        let mut kept: std::collections::HashMap<String, Vec<String>> =
            serde_json::from_slice(&text).unwrap();
        kept.remove(&id).unwrap_or_default()
    };
    // A fresh instance with only the saved key definitely has no tickets.
    let cold = relay.app();
    assert_eq!(
        failure(by_key(&cold, &machine, &open.key).await),
        Failure::Unreachable
    );
    // Each welcome adds eight. The background WebSocket connection can
    // spend one from the first batch before its own batch reaches disk.
    let batch = async {
        loop {
            if file.try_exists().unwrap() {
                let saved = tickets();
                if saved.len() >= 8 {
                    return saved;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let given = tokio::time::timeout(Duration::from_secs(3), batch)
        .await
        .expect("the app did not save its tickets");
    assert!(matches!(app.call(Call::Redial).await, Answer::Done));
    opened(by_key(&app, &machine, &open.key).await)
        .works()
        .await;
    assert!(!tickets().contains(&given[0]));
    assert!(matches!(
        app.call(Call::Close { machine }).await,
        Answer::Done
    ));
    assert!(tickets().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_that_is_not_there_is_said_to_be_unreachable() {
    let (relay, home) = Relay::new().await;
    let secret = home.link();
    let nobody = Machine {
        hostname: "localhost:1".into(),
        ..home.at(&relay.hostname)
    };
    assert_eq!(
        failure(by_link(&relay.app(), &nobody, &secret).await),
        Failure::Unreachable
    );
    // One whose certificate nobody vouches for is no changed machine.
    let strict = App::start(&Config::default()).unwrap();
    let machine = home.at(&relay.hostname);
    assert_eq!(
        failure(by_link(&strict, &machine, &secret).await),
        Failure::Unreachable
    );
    assert_eq!(relay.came(), 0);
}
