//! Sealed connections that come to the machine itself, over TCP and with no
//! relay (docs/end-to-end-encryption.md, "Without the relay").

use std::{
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use http::Request;
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_connector::LoopbackOrigin;
use tunnel_exit_node::connector::{Direct, Event, Observer, Sealing, run_directly};
use tunnel_sealed::{
    Fingerprint, Invite, Refusal, Store,
    app::{AppKey, Connection, connect_websocket, empty},
};

const SOON: Duration = Duration::from_secs(10);
const SECRET: &str = "the service's own words";

struct Told(mpsc::UnboundedSender<Event>);

impl Observer for Told {
    fn event(&self, event: &Event) {
        let _ = self.0.send(event.clone());
    }
}

/// Answers every request with [`SECRET`].
async fn service() -> LoopbackOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await?);
                }
                let length = SECRET.len();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{SECRET}"
                );
                socket.write_all(answer.as_bytes()).await
            });
        }
    });
    LoopbackOrigin::new("127.0.0.1", port).unwrap()
}

/// A machine that nobody but its own network knows.
struct Desk {
    home: tempfile::TempDir,
    at: String,
    stop: CancellationToken,
    events: mpsc::UnboundedReceiver<Event>,
    running: JoinHandle<Result<(), String>>,
}

impl Desk {
    async fn new() -> Self {
        Self::at("127.0.0.1:0", tempfile::tempdir().unwrap()).await
    }

    /// On the port of `at`, or on any that is free.
    async fn at(at: &str, home: tempfile::TempDir) -> Self {
        let free = TcpListener::bind(at).await.unwrap().local_addr().unwrap();
        let sealing = Sealing {
            origin: service().await,
            only: true,
            direct: Direct::parse(&free.to_string(), None, None),
        };
        let (told, events) = mpsc::unbounded_channel();
        let (stop, state) = (CancellationToken::new(), home.path().to_owned());
        let running = tokio::spawn({
            let stop = stop.clone();
            async move { run_directly(sealing, &state, Arc::new(Told(told)), stop).await }
        });
        let mut desk = Self {
            home,
            at: free.to_string(),
            stop,
            events,
            running,
        };
        let expected = Event::Direct {
            at: vec![desk.at.clone()],
        };
        while desk.event().await != expected {}
        desk
    }

    async fn event(&mut self) -> Event {
        timeout(SOON, self.events.recv()).await.unwrap().unwrap()
    }

    fn store(&self) -> Store {
        store(self.home.path())
    }

    fn invite(&self) -> Invite {
        self.store().invite(SOON).unwrap().unwrap()
    }

    /// Stop it, and give back what it keeps.
    async fn end(self) -> (String, tempfile::TempDir) {
        self.stop.cancel();
        timeout(SOON, self.running).await.unwrap().unwrap().unwrap();
        (self.at, self.home)
    }
}

fn store(home: &Path) -> Store {
    Store::in_state(home)
}

async fn open(
    at: &str,
    machine: Fingerprint,
    key: &AppKey,
    invite: Option<&Invite>,
) -> std::io::Result<Connection> {
    let socket = TcpStream::connect(at).await?;
    let invite = invite.map(|invite| (invite, "Phone"));
    connect_websocket(socket, at, machine, key, invite, None).await
}

async fn ask(app: &mut Connection) -> std::io::Result<String> {
    let request = Request::get("http://127.0.0.1/").body(empty()).unwrap();
    let answer = app.send(request).await?;
    let body = answer.into_body().collect().await?.to_bytes();
    Ok(String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_comes_in_with_no_relay_and_comes_back_after_a_restart() {
    let mut desk = Desk::new().await;
    let invite = Invite::decode(&desk.invite().encode()).unwrap();
    assert_eq!(
        (&*invite.hostname, &*invite.direct),
        ("", &[desk.at.clone()][..])
    );

    let key = AppKey::generate().unwrap();
    let mut app = open(&invite.direct[0], invite.machine, &key, Some(&invite))
        .await
        .unwrap();
    assert_eq!(ask(&mut app).await.unwrap(), SECRET);
    // What it is told later comes from the machine, over this connection.
    assert_eq!(app.direct(), Some(&[desk.at.clone()][..]));
    assert!(matches!(desk.event().await, Event::AppApproved { name, .. } if name == "Phone"));

    // The link is used, so it lets nobody else in.
    let other = AppKey::generate().unwrap();
    let mut second = open(&desk.at, invite.machine, &other, Some(&invite))
        .await
        .unwrap();
    assert!(ask(&mut second).await.is_err());
    assert_eq!(second.refusal(), Some(Refusal::InviteInvalid));

    let (at, home) = desk.end().await;
    let desk = Desk::at(&at, home).await;
    let mut app = open(&at, invite.machine, &key, None).await.unwrap();
    assert_eq!(ask(&mut app).await.unwrap(), SECRET);

    // And once it is removed, its open connection ends too.
    assert!(desk.store().remove(key.id()).unwrap());
    let gone = async { while ask(&mut app).await.is_ok() {} };
    timeout(SOON, gone).await.unwrap();
}

/// Everybody on a café's network can connect.
#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_on_the_network_reads_nothing_and_keeps_nobody_out() {
    let desk = Desk::new().await;
    for asked in [
        "GET / HTTP/1.1\r\nhost: a\r\n\r\n",
        "GET /agentuplink/sealed/0 HTTP/1.1\r\nhost: a\r\n\r\n",
        "\u{16}\u{3}\u{1}",
    ] {
        let mut stranger = TcpStream::connect(&desk.at).await.unwrap();
        stranger.write_all(asked.as_bytes()).await.unwrap();
        stranger.shutdown().await.unwrap();
        let mut answer = Vec::new();
        let _ = timeout(SOON, stranger.read_to_end(&mut answer))
            .await
            .unwrap();
        let answer = String::from_utf8_lossy(&answer);
        assert!(!answer.contains(SECRET), "{asked:?} got {answer:?}");
    }
    // An app's key that nobody approved.
    let (machine, key) = (desk.invite().machine, AppKey::generate().unwrap());
    let mut stranger = open(&desk.at, machine, &key, None).await.unwrap();
    assert!(ask(&mut stranger).await.is_err());
    assert_eq!(stranger.refusal(), Some(Refusal::NotApproved));

    // A crowd that keeps coming, silent or with half a request.
    let at: SocketAddr = desk.at.parse().unwrap();
    let crowd: Vec<_> = (0..50)
        .map(|number| {
            tokio::spawn(async move {
                let mut held = Vec::new();
                loop {
                    let Ok(mut one) = TcpStream::connect(at).await else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    };
                    if number % 2 == 0 {
                        let _ = one
                            .write_all(b"GET /agentuplink/sealed/0 HTTP/1.1\r\n")
                            .await;
                    }
                    held.push(one);
                    if held.len() > 8 {
                        held.remove(0);
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (began, mut failed) = (Instant::now(), 0);
    for _ in 0..20 {
        let (invite, key) = (desk.invite(), AppKey::generate().unwrap());
        let come = async {
            let mut app = open(&desk.at, machine, &key, Some(&invite)).await?;
            ask(&mut app).await
        };
        match timeout(SOON, come).await {
            Ok(Ok(said)) => assert_eq!(said, SECRET),
            _ => failed += 1,
        }
    }
    eprintln!(
        "20 apps in {:?}, {failed} had to try again",
        began.elapsed()
    );
    assert!(failed <= 1, "{failed} of 20 apps did not get in");
    crowd.iter().for_each(JoinHandle::abort);
}

/// Another network has a machine of its own at the same address.
#[tokio::test(flavor = "multi_thread")]
async fn another_machine_at_the_address_learns_nothing() {
    let desk = Desk::new().await;
    let elsewhere = Desk::new().await;
    let (invite, key) = (desk.invite(), AppKey::generate().unwrap());
    let error = open(&elsewhere.at, invite.machine, &key, Some(&invite))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("certificate"), "{error}");

    // Whatever listens there gets a request that names neither the machine,
    // nor the app, nor the link.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let seen = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        String::from_utf8(head).unwrap()
    });
    assert!(
        open(&at, invite.machine, &key, Some(&invite))
            .await
            .is_err()
    );
    let seen = timeout(SOON, seen).await.unwrap().unwrap();
    let link = invite.encode();
    let secret = link.split(['.', '?']).find(|it| it.len() == 43).unwrap();
    for private in [secret, &invite.machine.to_string(), &key.id().to_string()] {
        assert!(!seen.contains(private), "{private} in {seen}");
    }

    // The link still works where it belongs.
    let mut app = open(&desk.at, invite.machine, &key, Some(&invite))
        .await
        .unwrap();
    assert_eq!(ask(&mut app).await.unwrap(), SECRET);
}
