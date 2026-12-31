//! HTTP CONNECT to a device of one's own: who may, to what, in which forms,
//! and when an open connection ends.

use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, Request, StatusCode, header};
use http_body_util::Empty;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_tungstenite::tungstenite::{self, Message, client::IntoClientRequest};
use tunnel_connector::{Capsules, Piece, Target, datagram};
use tunnel_exit_node::connector::{self, ForwardError, ForwardOptions, Forwarder, Sealing, SignIn};

use crate::{
    addresses::{add_home, join},
    cloudfront, sign_in,
    support::{Connector, DOMAIN, Deployment, Host, Tenant, free_port},
};
#[cfg(feature = "http3")]
use crate::{
    beside::OWN_LISTENERS,
    cluster::{Relays, boot, nodes},
    support::start_proxy,
};

const SOON: Duration = Duration::from_secs(5);
/// Longer than an open connection waits before it asks again.
const LATER: Duration = Duration::from_secs(16);

struct Silent;

impl connector::Observer for Silent {
    fn event(&self, _: &connector::Event) {}
}

/// Ann's laptop, which opens what `allow` says.
struct Laptop {
    deployment: Deployment,
    host: Host,
    token: String,
    running: Connector,
    connect_port: u16,
}

fn tcp(port: u16) -> Target {
    format!("tcp:localhost:{port}").parse().expect("a target")
}

/// A service that greets first, as VNC does, and then repeats what it hears.
async fn greeter() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                socket.write_all(b"RFB 003.008\n").await?;
                let (mut from, mut to) = socket.split();
                tokio::io::copy(&mut from, &mut to).await?;
                to.write_all(b"bye").await?;
                to.shutdown().await
            });
        }
    });
    port
}

/// A proxy to which every name is this machine, so that none has to resolve.
async fn any_name() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(client.read_u8().await?);
                }
                let head = String::from_utf8(head).expect("text");
                let to = head.split(' ').nth(1).expect("a target");
                let (_, port) = to.rsplit_once(':').expect("a port");
                let port: u16 = port.parse().expect("a number");
                let mut server = TcpStream::connect(("127.0.0.1", port)).await?;
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                tokio::io::copy_bidirectional(&mut client, &mut server).await
            });
        }
    });
    format!("http://{address}")
}

async fn udp_echo() -> u16 {
    let socket = tunnel_connector::bind_udp((std::net::Ipv4Addr::LOCALHOST, 0).into())
        .await
        .expect("bind");
    let port = socket.local_addr().expect("address").port();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            socket
                .send_to(&buffer[..length], from)
                .await
                .expect("echo UDP payload");
        }
    });
    port
}

impl Laptop {
    async fn start(allow: &[String]) -> Self {
        Self::shared("owner", allow).await
    }

    async fn shared(access: &str, allow: &[String]) -> Self {
        let connect_port = free_port();
        let table = format!("[public.connect]\nbind = \"127.0.0.1:{connect_port}\"\n");
        let deployment = Deployment::connecting(&table).await;
        add_home(&deployment).await;
        Self::of(deployment, connect_port, access, allow).await
    }

    async fn of(deployment: Deployment, connect_port: u16, access: &str, allow: &[String]) -> Self {
        let home = deployment.tenant("home");
        let host = Host::start(&home.relay_url).await;
        let (token, _) = join(&home, &host, ("laptop", access, None), ("ann", "yes"))
            .await
            .expect("an address");
        rules(&deployment, allow);
        let running = deployment.connect_host(&token);
        running.ready().await;
        Self {
            deployment,
            host,
            token,
            running,
            connect_port,
        }
    }

    fn home(&self) -> Tenant<'_> {
        self.deployment.tenant("home")
    }

    /// Someone's own computer, by the WebSocket or by CONNECT.
    async fn computer(&self, whose: &str, direct: bool) -> Forwarder {
        self.computer_at(self.deployment.address.port(), whose, direct)
            .await
    }

    /// The same, with the relay that listens at `port`.
    async fn computer_at(&self, port: u16, whose: &str, direct: bool) -> Forwarder {
        let options = ForwardOptions {
            address: format!("https://laptop--home.{DOMAIN}:{port}"),
            connect_to: direct.then(|| (Some("relay.invalid".to_owned()), self.connect_port)),
            state_dir: self.deployment.directory.join(whose),
            extra_ca_file: Some(self.deployment.directory.join("ca.pem")),
            proxy: Some(any_name().await),
        };
        Forwarder::new(options, &Silent).await.expect("a forwarder")
    }

    /// The same, signed in.
    async fn signed_in(&self, person: &str, direct: bool) -> Forwarder {
        let computer = self.computer(person, direct).await;
        self.signs_in(&computer, person).await;
        computer
    }

    async fn signs_in(&self, computer: &Forwarder, person: &str) {
        let (show, mut shown) = mpsc::unbounded_channel::<SignIn>();
        let show = move |asked: &SignIn| drop(show.send(asked.clone()));
        let approve = async {
            let asked = shown.recv().await.expect("a code to show");
            let home = self.home();
            let browser = sign_in::Attempt::for_device(&home, &asked.user_code).await;
            let page = browser.come_back(&browser.approved_by(person)).await;
            let text = page.text();
            assert!(text.contains("connect through your machines"), "{text}");
            let agreed = browser.answer(&page, "yes").await;
            assert_eq!(agreed.status, StatusCode::OK, "{}", agreed.text());
        };
        let (signed_in, ()) = tokio::join!(computer.sign_in(&show), approve);
        signed_in.expect("a sign-in");
    }

    async fn stop(self) {
        self.running.stop().await;
        self.host.stop();
        self.deployment.stop().await;
    }

    /// Send a head to the listener for CONNECT, and read the head of the
    /// answer.
    async fn asks(&self, head: &str) -> (tokio_rustls::client::TlsStream<TcpStream>, String) {
        let name = format!("laptop--home.{DOMAIN}");
        let address = ([127, 0, 0, 1], self.connect_port).into();
        let mut stream = self.deployment.dial_at(address, &name).await;
        stream.write_all(head.as_bytes()).await.expect("send");
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            let byte = tokio::time::timeout(SOON, stream.read_u8()).await;
            answer.push(byte.expect("in time").expect("an answer"));
        }
        let answer = String::from_utf8(answer).expect("text");
        (stream, answer.to_ascii_lowercase())
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_device_that_takes_only_what_the_relay_cannot_read_opens_nothing() {
    let port = greeter().await;
    let mut laptop = Laptop::start(&[format!("tcp:{port}")]).await;
    let computer = laptop.signed_in("ann", false).await;
    greeted(&mut computer.open(&tcp(port)).await.expect("a connection")).await;

    laptop.running.stop().await;
    let sealing = Sealing {
        origin: tunnel_connector::LoopbackOrigin::new("127.0.0.1", 9).expect("an origin"),
        only: true,
        direct: None,
        ask: false,
    };
    let running = laptop
        .deployment
        .connect_sealed(&laptop.token, "machine", Some(sealing));
    running.ready().await;
    laptop.running = running;
    match computer.open(&tcp(port)).await {
        Err(ForwardError::Failed(why)) => assert!(why.contains("does not open this"), "{why}"),
        other => panic!("{:?}", other.err()),
    }
    laptop.stop().await;
}

fn rules(deployment: &Deployment, allow: &[String]) {
    let file = deployment.directory.join("machine.toml");
    let rules = connector::Rules::parse(&format!("allow = {allow:?}")).expect("rules");
    rules.write(&file).expect("write");
}

async fn greeted(stream: &mut (impl AsyncReadExt + Unpin)) {
    let mut greeting = [0; 12];
    tokio::time::timeout(SOON, stream.read_exact(&mut greeting))
        .await
        .expect("in time")
        .expect("a greeting");
    assert_eq!(&greeting, b"RFB 003.008\n");
}

async fn repeats(stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin), text: &[u8]) {
    stream.write_all(text).await.expect("send");
    stream.flush().await.expect("flush");
    let mut back = vec![0; text.len()];
    tokio::time::timeout(SOON, stream.read_exact(&mut back))
        .await
        .expect("in time")
        .expect("an echo");
    assert!(back == text);
}

/// Wait until a connection that worked ends.
async fn ends(stream: &mut (impl AsyncReadExt + Unpin), within: Duration) {
    let mut buffer = [0; 16];
    let ended = tokio::time::timeout(within, stream.read(&mut buffer)).await;
    let ended = ended.expect("it ends in time");
    assert!(matches!(ended, Ok(0) | Err(_)), "{ended:?}");
}

/// A host can inject its own sign-in without making the forwarder read
/// another profile. Rejection refreshes a handshake at most once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_injected_sign_in_uses_the_same_forwarding_and_owner_checks() {
    use connector::oauth::{AccessToken, AccessTokenProvider, AuthError};

    struct Host {
        expected: String,
        calls: Vec<bool>,
        fresh: String,
    }

    impl AccessTokenProvider for Host {
        fn access_token<'a>(
            &'a mut self,
            origin: &'a str,
            rejected: bool,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<AccessToken, AuthError>> + Send + 'a>>
        {
            Box::pin(async move {
                assert_eq!(origin, self.expected);
                self.calls.push(rejected);
                AccessToken::new(if rejected {
                    self.fresh.clone()
                } else {
                    "stale".into()
                })
            })
        }
    }

    let port = greeter().await;
    let laptop = Laptop::start(&[format!("tcp:{port}")]).await;
    let owner = laptop.signed_in("ann", false).await;
    for direct in [false, true] {
        let computer = laptop.computer("isolated", direct).await;
        let at = if direct {
            laptop.connect_port
        } else {
            laptop.deployment.address.port()
        };
        let mut host = Host {
            expected: format!("https://laptop--home.{DOMAIN}:{at}"),
            calls: Vec::new(),
            fresh: owner.token(None).await.expect("a current grant"),
        };
        let mut connection = computer
            .open_with_auth(&tcp(port), &mut host)
            .await
            .expect("owner");
        greeted(&mut connection).await;
        assert_eq!(host.calls, [false, true]);
        drop(connection);
        host.calls.clear();
        host.fresh = "still-invalid".to_owned();
        assert_eq!(
            computer.open_with_auth(&tcp(port), &mut host).await.err(),
            Some(ForwardError::SignedOut)
        );
        assert_eq!(host.calls, [false, true]);
        assert_eq!(
            computer.token(None).await.err(),
            Some(ForwardError::SignedOut)
        );
    }
    laptop.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_owner_connects_to_what_the_device_allows() {
    let (allowed, other) = (greeter().await, greeter().await);
    let laptop = Laptop::start(&[format!("tcp:{allowed}"), "tcp:1".to_owned()]).await;
    let stranger = laptop.computer("nobody", false).await;
    let refused = stranger.open(&tcp(allowed)).await;
    assert_eq!(refused.err(), Some(ForwardError::SignedOut));

    for direct in [false, true] {
        let computer = laptop.signed_in("ann", direct).await;
        let mut stream = computer.open(&tcp(allowed)).await.expect("a connection");
        greeted(&mut stream).await;
        repeats(&mut stream, b"hello").await;
        let large: Vec<u8> = (0..3_000_000_u32).map(|n| (n % 251) as u8).collect();
        let (mut from, mut to) = tokio::io::split(stream);
        let sent = large.clone();
        let sending = tokio::spawn(async move {
            to.write_all(&sent).await?;
            to.flush().await?;
            Ok::<_, std::io::Error>(to)
        });
        let mut back = vec![0; large.len()];
        from.read_exact(&mut back).await.expect("all of it");
        assert!(back == large, "direct: {direct}");
        let mut to = sending.await.expect("join").expect("sent");
        if !direct {
            // Capsules say that one side is done, so the other can finish.
            to.shutdown().await.expect("shutdown");
            let mut rest = Vec::new();
            from.read_to_end(&mut rest).await.expect("an end");
            assert_eq!(rest, b"bye");
        }

        let refusal = async |target: &str| {
            let target = target.parse().expect("a target");
            match computer.open(&target).await {
                Err(ForwardError::Failed(why)) => why,
                other => panic!("{target}: {:?}", other.err()),
            }
        };
        for target in [
            &format!("tcp:localhost:{other}"),
            &format!("tcp:127.0.0.2:{other}"),
            "tcp:169.254.169.254:80",
            "tcp:example.com:443",
        ] {
            let why = refusal(target).await;
            assert!(why.contains("does not open this"), "{target}: {why}");
        }
        assert!(refusal("tcp:localhost:1").await.contains("nothing answers"));
    }

    // Bob signs in as well, and learns nothing of Ann's laptop.
    let bob = laptop.signed_in("bob", false).await;
    let refused = bob.open(&tcp(allowed)).await.err().expect("a refusal");
    assert!(refused.to_string().contains("no device"), "{refused}");
    laptop.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn connections_end_when_access_does() {
    let port = greeter().await;
    let allow = [format!("tcp:{port}")];
    // Anyone may open the address itself; connecting stays Ann's.
    let laptop = Laptop::shared("service", &allow).await;
    let computer = laptop.signed_in("ann", false).await;
    let open = async || {
        let mut stream = computer.open(&tcp(port)).await.expect("a connection");
        greeted(&mut stream).await;
        stream
    };

    let mut stream = open().await;
    rules(&laptop.deployment, &[]);
    ends(&mut stream, LATER).await;
    let refused = computer.open(&tcp(port)).await.err().expect("a refusal");
    assert!(refused.to_string().contains("does not open"), "{refused}");
    rules(&laptop.deployment, &allow);
    tokio::time::sleep(Duration::from_secs(3)).await;

    let (mut stream, mut direct) = (open().await, laptop.computer("ann", true).await);
    let mut other = direct.open(&tcp(port)).await.expect("a connection");
    greeted(&mut other).await;
    computer.sign_out().await.expect("signed out");
    ends(&mut stream, LATER).await;
    ends(&mut other, LATER).await;
    let refused = computer.open(&tcp(port)).await;
    assert_eq!(refused.err(), Some(ForwardError::SignedOut));

    // A device that is gone takes its connections with it, and one that is
    // back is connected to again without a new sign-in.
    direct = laptop.signed_in("ann", true).await;
    let mut stream = direct.open(&tcp(port)).await.expect("a connection");
    greeted(&mut stream).await;
    let Laptop {
        mut deployment,
        host,
        token,
        running,
        connect_port,
    } = laptop;
    deployment.restart().await;
    ends(&mut stream, SOON).await;
    running.ready().await;
    let laptop = Laptop {
        deployment,
        host,
        token,
        running,
        connect_port,
    };
    let mut stream = direct.open(&tcp(port)).await.expect("a connection");
    greeted(&mut stream).await;
    drop(stream);
    laptop.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn any_client_of_a_proxy_connects() {
    let port = greeter().await;
    let laptop = Laptop::start(&[format!("tcp:{port}")]).await;
    let token = laptop.signed_in("ann", true).await.token(None).await;
    let token = token.expect("a token");
    let to = format!("localhost:{port}");

    let without = format!("CONNECT {to} HTTP/1.1\r\nhost: {to}\r\n\r\n");
    let (_, answer) = laptop.asks(&without).await;
    assert!(answer.starts_with("http/1.1 407"), "{answer}");
    assert!(answer.contains("proxy-authenticate: bearer"), "{answer}");
    assert!(answer.contains("connection: close"), "{answer}");

    // Clients that know only names and passwords.  The device's own name is
    // the device.
    let basic = {
        use base64::{Engine, engine::general_purpose::STANDARD};
        STANDARD.encode(format!("token:{token}"))
    };
    for to in [&to, &format!("laptop--home.{DOMAIN}:{port}")] {
        let head = format!(
            "CONNECT {to} HTTP/1.1\r\nhost: {to}\r\nproxy-authorization: Basic {basic}\r\n\r\n"
        );
        let (mut stream, answer) = laptop.asks(&head).await;
        assert!(answer.starts_with("http/1.1 200"), "{answer}");
        assert!(!answer.contains("content-length"), "{answer}");
        assert!(!answer.contains("transfer-encoding"), "{answer}");
        greeted(&mut stream).await;
        repeats(&mut stream, b"hello").await;
    }

    // What was sent for a connection that was refused is no request of its
    // own.
    let smuggled = format!(
        "CONNECT localhost:1 HTTP/1.1\r\nhost: localhost:1\r\n\
         proxy-authorization: Bearer {token}\r\n\r\n\
         CONNECT {to} HTTP/1.1\r\nhost: {to}\r\nproxy-authorization: Bearer {token}\r\n\r\n"
    );
    let (mut stream, answer) = laptop.asks(&smuggled).await;
    assert!(answer.starts_with("http/1.1 403"), "{answer}");
    assert!(
        answer.contains("agent-uplink-error: not_allowed"),
        "{answer}"
    );
    assert!(
        answer.contains("proxy-status: agentuplink; error=destination_ip_prohibited"),
        "{answer}"
    );
    let mut rest = String::new();
    let _ = stream.read_to_string(&mut rest).await;
    assert!(!rest.contains("HTTP/1.1"), "{rest}");

    // connect-tcp, whose bytes are in capsules.
    let (mut stream, answer) = laptop
        .asks(&format!(
            "GET /.well-known/masque/tcp/localhost/{port}/ HTTP/1.1\r\n\
             host: laptop--home.{DOMAIN}\r\nconnection: upgrade\r\nupgrade: connect-tcp\r\n\
             capsule-protocol: ?1\r\nauthorization: Bearer {token}\r\n\r\n"
        ))
        .await;
    assert!(answer.starts_with("http/1.1 101"), "{answer}");
    assert!(answer.contains("upgrade: connect-tcp"), "{answer}");
    let mut capsules = Capsules::default();
    let mut said = Vec::new();
    while said.len() < 12 {
        let mut buffer = [0; 64];
        let length = stream.read(&mut buffer).await.expect("capsules");
        capsules.push(&buffer[..length]);
        while let Some(piece) = capsules.piece().expect("whole capsules") {
            let Piece::Data(data) = piece else {
                panic!("no data");
            };
            said.extend_from_slice(&data);
        }
    }
    assert_eq!(said, b"RFB 003.008\n");

    // Nothing but this is served there, and not the sign-in of another app.
    let page = Request::get("/seen").header(header::HOST, format!("laptop--home.{DOMAIN}"));
    let name = format!("laptop--home.{DOMAIN}");
    let address = ([127, 0, 0, 1], laptop.connect_port).into();
    let seen = laptop.deployment.send_to(address, &name, page, "").await;
    assert_eq!(seen.status, StatusCode::NOT_FOUND);
    let home = laptop.home();
    let seen = home
        .at(
            "laptop",
            Request::get("/seen").header(header::AUTHORIZATION, format!("Bearer {token}")),
        )
        .await;
    assert_eq!(seen.status, StatusCode::UNAUTHORIZED);
    laptop.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn many_connections_share_one_of_http_2() {
    let port = greeter().await;
    let laptop = Laptop::start(&[format!("tcp:{port}")]).await;
    let token = laptop.signed_in("ann", true).await.token(None).await;
    let token = token.expect("a token");
    let tls = laptop.deployment.client_tls(&[b"h2"]);
    let tcp = TcpStream::connect(("127.0.0.1", laptop.connect_port))
        .await
        .expect("dial");
    let name = format!("laptop--home.{DOMAIN}");
    let stream = tokio_rustls::TlsConnector::from(tls)
        .connect(name.clone().try_into().expect("name"), tcp)
        .await
        .expect("TLS");
    let (client, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .expect("HTTP/2");
    tokio::spawn(connection);
    let ask = async |to: &str| {
        let request = Request::connect(to)
            .header(header::PROXY_AUTHORIZATION, format!("Bearer {token}"))
            .body(Empty::<Bytes>::new())
            .expect("a request");
        client
            .clone()
            .send_request(request)
            .await
            .expect("an answer")
    };
    let mut open = Vec::new();
    for _ in 0..8 {
        let answer = ask(&format!("localhost:{port}")).await;
        assert_eq!(answer.status(), StatusCode::OK);
        let mut stream = TokioIo::new(hyper::upgrade::on(answer).await.expect("a tunnel"));
        greeted(&mut stream).await;
        repeats(&mut stream, b"hello").await;
        open.push(stream);
    }
    // One that is refused leaves the others as they are.
    assert_eq!(ask("localhost:1").await.status(), StatusCode::FORBIDDEN);
    for stream in &mut open {
        repeats(stream, b"again").await;
    }
    // A connection that nobody is connected through does not stay.
    assert!(!client.is_closed());
    drop(open);
    let gone = async {
        while !client.is_closed() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    let gone = tokio::time::timeout(Duration::from_secs(50), gone).await;
    gone.expect("it is closed");
    laptop.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn datagrams_reach_what_the_device_allows() {
    let port = udp_echo().await;
    let laptop = Laptop::start(&[format!("udp:{port}")]).await;
    let computer = laptop.signed_in("ann", false).await;
    let target: Target = format!("udp:localhost:{port}").parse().expect("a target");
    let mut exchange = computer.associate(&target).await.expect("an exchange");
    for length in [0, 1, 1200, 9000, 65_507] {
        let sent = vec![7; length];
        exchange.send(&sent).await.expect("send");
        let back = tokio::time::timeout(SOON, exchange.receive());
        let back = back
            .await
            .unwrap_or_else(|_| panic!("no reply to {length}-byte datagram"))
            .expect("no error");
        let back = back.expect("a datagram");
        assert!(back[..] == sent[..], "{length}");
    }
    // The rule is for UDP alone.
    let refused = computer.open(&tcp(port)).await.err().expect("a refusal");
    assert!(refused.to_string().contains("does not open"), "{refused}");

    // connect-udp of RFC 9298, as an upgrade.
    let token = computer.token(None).await.expect("a token");
    let (mut stream, answer) = laptop
        .asks(&format!(
            "GET /.well-known/masque/udp/127.0.0.1/{port}/ HTTP/1.1\r\n\
             host: laptop--home.{DOMAIN}\r\nconnection: upgrade\r\nupgrade: connect-udp\r\n\
             capsule-protocol: ?1\r\nauthorization: Bearer {token}\r\n\r\n"
        ))
        .await;
    assert!(answer.starts_with("http/1.1 101"), "{answer}");
    assert!(answer.contains("capsule-protocol: ?1"), "{answer}");
    let hello = datagram(b"hello");
    stream.write_all(&hello).await.expect("send");
    let mut back = vec![0; hello.len()];
    let read = tokio::time::timeout(SOON, stream.read_exact(&mut back)).await;
    read.expect("in time").expect("a datagram");
    assert_eq!(back[..], hello[..]);
    laptop.stop().await;
}

/// What a page in a browser can send: a cookie, and an `Origin` it cannot
/// choose.
async fn browser(
    laptop: &Laptop,
    port: u16,
    origin: &str,
    cookie: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
    StatusCode,
> {
    let name = format!("laptop--home.{DOMAIN}");
    let stream = laptop.deployment.dial(&name).await;
    let at = laptop.deployment.address.port();
    let mut request = format!("wss://{name}:{at}/.well-known/masque/tcp/localhost/{port}/")
        .into_client_request()
        .expect("a request");
    let headers = request.headers_mut();
    for (header, value) in [
        (header::ORIGIN, origin),
        (header::COOKIE, cookie),
        (header::SEC_WEBSOCKET_PROTOCOL, "binary"),
    ] {
        headers.insert(header, HeaderValue::try_from(value).expect("a value"));
    }
    match tokio_tungstenite::client_async(request, stream).await {
        Ok((socket, answer)) => {
            assert_eq!(answer.headers()["sec-websocket-protocol"], "binary");
            Ok(socket)
        }
        Err(tungstenite::Error::Http(answer)) => Err(answer.status()),
        Err(error) => panic!("{error}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_page_of_the_address_connects_and_no_other_page() {
    let port = greeter().await;
    let laptop = Laptop::start(&[format!("tcp:{port}")]).await;
    let home = laptop.home();
    let cookie = home.cookie("laptop", "ann").await;
    let own = home.own_origin("laptop");
    let mut socket = browser(&laptop, port, &own, &cookie).await.expect("open");
    let first = socket.next().await.expect("open").expect("a message");
    assert_eq!(first, Message::binary(&b"RFB 003.008\n"[..]));
    socket
        .send(Message::binary(&b"hello"[..]))
        .await
        .expect("send");
    let back = socket.next().await.expect("open").expect("a message");
    assert_eq!(back, Message::binary(&b"hello"[..]));

    let evil = browser(&laptop, port, "https://evil.test", &cookie).await;
    assert_eq!(evil.err(), Some(StatusCode::UNAUTHORIZED));
    let nobody = browser(&laptop, port, &own, "session=1").await;
    assert_eq!(nobody.err(), Some(StatusCode::UNAUTHORIZED));
    laptop.stop().await;
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_device_on_one_relay_is_connected_to_through_another() {
    let port = greeter().await;
    let mut deployment = Deployment::connecting_directly(OWN_LISTENERS).await;
    add_home(&deployment).await;
    let pair = Relays::start(&mut deployment, 2).await;
    deployment.until_status("home", StatusCode::OK).await;
    let laptop = Laptop::of(deployment, 0, "owner", &[format!("tcp:{port}")]).await;
    let mut open = Vec::new();
    for relay in &pair.addresses {
        let whose = format!("ann-{relay}");
        let computer = laptop.computer_at(relay.port(), &whose, false).await;
        laptop.signs_in(&computer, "ann").await;
        let mut stream = computer.open(&tcp(port)).await.expect("a connection");
        greeted(&mut stream).await;
        repeats(&mut stream, &vec![7; 300_000]).await;
        let refused = computer.open(&tcp(1)).await.err().expect("a refusal");
        assert!(refused.to_string().contains("does not open"), "{refused}");
        open.push(stream);
    }
    rules(&laptop.deployment, &[]);
    for stream in &mut open {
        ends(stream, LATER).await;
    }
    laptop.running.stop().await;
    laptop.host.stop();
    pair.stop().await;
    laptop.deployment.stop().await;
}

/// While a cluster is updated, a relay may carry requests for its devices and
/// no connections.  Those then go among the byte streams, as they did.
#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_relay_from_before_connections_carries_them_as_before() {
    let port = greeter().await;
    let mut deployment = Deployment::connecting_directly(OWN_LISTENERS).await;
    add_home(&deployment).await;
    let pair = Relays::start(&mut deployment, 2).await;
    let [asked, owner] = [0, 1];
    let (_, store) = deployment.shared().await;
    let node = &nodes(2)[owner];
    let said = store.key("http-proxy-relay", &[&format!("{node}/{}", boot(node))]);
    let mut redis = deployment.plain_redis().await;
    let older = tokio::spawn(async move {
        loop {
            let say = format!("SET {said} 1 EX 60\r\n");
            redis.write_all(say.as_bytes()).await.expect("said");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    deployment.proxy = start_proxy(vec![pair.addresses[owner].port()]).await;
    deployment.until_status("home", StatusCode::OK).await;
    let laptop = Laptop::of(deployment, 0, "owner", &[format!("tcp:{port}")]).await;
    let computer = async |relay: usize| {
        let whose = format!("ann-{relay}");
        let at = pair.addresses[relay].port();
        let computer = laptop.computer_at(at, &whose, false).await;
        laptop.signs_in(&computer, "ann").await;
        computer
    };
    let mut open = Vec::new();
    for relay in [asked, owner] {
        let computer = computer(relay).await;
        let mut stream = computer.open(&tcp(port)).await.expect("a connection");
        greeted(&mut stream).await;
        repeats(&mut stream, &vec![7; 300_000]).await;
        let refused = computer.open(&tcp(1)).await.err().expect("a refusal");
        assert!(refused.to_string().contains("does not open"), "{refused}");
        open.push(stream);
    }
    rules(&laptop.deployment, &[]);
    for stream in &mut open {
        ends(stream, LATER).await;
    }
    older.abort();
    laptop.running.stop().await;
    laptop.host.stop();
    pair.stop().await;
    laptop.deployment.stop().await;
}

/// Reads all that comes and says how it ended; answers only once it has ended.
async fn recorder() -> (
    u16,
    mpsc::UnboundedReceiver<Result<usize, std::io::ErrorKind>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (told, ends) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let told = told.clone();
            tokio::spawn(async move {
                let mut all = Vec::new();
                let read = socket.read_to_end(&mut all).await;
                let _ = told.send(read.map_err(|error| error.kind()));
                let _ = socket.write_all(&vec![5; 2_000_000]).await;
            });
        }
    });
    (port, ends)
}

/// A target can tell a connection that broke from one that is done.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_broken_connection_does_not_look_done() {
    let (port, mut ends) = recorder().await;
    let laptop = Laptop::start(&[format!("tcp:{port}")]).await;
    let through_websocket = laptop.signed_in("ann", false).await;
    let direct = laptop.computer("ann", true).await;
    let mut end = async || {
        let end = tokio::time::timeout(LATER, ends.recv()).await;
        end.expect("in time").expect("an end")
    };
    for computer in [&through_websocket, &direct] {
        for _ in 0..5 {
            let mut stream = computer.open(&tcp(port)).await.expect("a connection");
            stream.write_all(&[1; 100_000]).await.expect("send");
            stream.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(stream);
            assert_eq!(end().await, Err(std::io::ErrorKind::ConnectionReset));
        }
    }
    // One that is done gets its answer, however long that is.
    let mut stream = through_websocket.open(&tcp(port)).await.expect("open");
    stream.write_all(&[1; 100_000]).await.expect("send");
    stream.shutdown().await.expect("shutdown");
    assert_eq!(end().await, Ok(100_000));
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("an answer");
    assert_eq!(answer.len(), 2_000_000);
    laptop.stop().await;
}

/// CloudFront ends a WebSocket the origin says nothing on.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_silent_connection_outlives_cloudfronts_patience() {
    let port = greeter().await;
    let laptop = Laptop::start(&[format!("tcp:{port}")]).await;
    let computer = laptop.signed_in("ann", false).await;
    let mut stream = computer.open(&tcp(port)).await.expect("a connection");
    greeted(&mut stream).await;
    let quiet = cloudfront::SOCKET_IDLE + Duration::from_secs(10);
    let nothing = tokio::time::timeout(quiet, stream.read_u8()).await;
    assert!(nothing.is_err(), "{nothing:?}");
    repeats(&mut stream, b"still here").await;
    drop(stream);
    laptop.stop().await;
}

/// Without `[public.connect]` none of it exists.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_relay_connects_nobody_until_it_is_told_to() {
    let deployment = Deployment::direct("").await;
    deployment.add("home", "").await;
    let home = deployment.tenant("home");
    let client = [("client_id", tunnel_connector::CONNECT_CLIENT_ID)];
    let refused = home.form("/oauth/device_authorization", &client).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    let mut stream = deployment.dial(&home.host).await;
    stream
        .write_all(b"CONNECT localhost:22 HTTP/1.1\r\nhost: localhost:22\r\n\r\n")
        .await
        .expect("send");
    let mut answer = [0; 12];
    stream.read_exact(&mut answer).await.expect("an answer");
    assert_eq!(&answer, b"HTTP/1.1 405");
    deployment.stop().await;
}
