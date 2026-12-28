//! Sealed connections that come to the machine itself, over TCP and with no
//! relay (docs/end-to-end-encryption.md, "Without the relay").

use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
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
use tunnel_exit_node::connector::{
    ConnectorOptions, Direct, DirectRequests, Event, From, Observer, Sealing, run_directly,
    run_with_direct_requests,
};
use tunnel_sealed::{
    Fingerprint, Invite, Refusal, Store,
    app::{AppKey, Connection, connect_websocket, empty},
};

const SOON: Duration = Duration::from_secs(10);
const SECRET: &str = "the service's own words";
/// As many as the machine once remembered of all apps together.
const PASSES_REMEMBERED: usize = 4096;

struct Told(mpsc::UnboundedSender<Event>);

impl Observer for Told {
    fn event(&self, event: &Event) {
        let _ = self.0.send(event.clone());
    }
}

/// A downstream caller can still initialize, destructure and serialize all
/// three fixed-listener fields, including when test hooks are compiled.
#[test]
fn fixed_direct_callers_keep_their_socket_address_and_saved_shape() {
    let listen: SocketAddr = "127.0.0.1:7443".parse().unwrap();
    let direct = Direct {
        listen,
        from: From::Near,
        at: Vec::new(),
    };
    assert_eq!(DirectRequests::default(), DirectRequests::Off);
    assert_eq!(
        Direct::parse(&listen.to_string(), None, None),
        Some(direct.clone())
    );
    let saved = serde_json::json!({"listen":"127.0.0.1:7443","from":"near","at":[]});
    assert_eq!(serde_json::to_value(&direct).unwrap(), saved);
    let Direct {
        listen: bound,
        from,
        at,
    } = serde_json::from_value::<Direct>(saved).unwrap();
    assert_eq!((bound, from), (listen, From::Near));
    assert!(at.is_empty());
    assert!(serde_json::from_str::<Direct>(r#"{"listen":null}"#).is_err());
    assert!(Direct::parse("ask", None, None).is_none());
}

#[tokio::test]
async fn direct_requests_require_sealing_and_exclude_a_fixed_listener() {
    let home = tempfile::tempdir().unwrap();
    let fixed = Sealing {
        origin: LoopbackOrigin::new("127.0.0.1", 3000).unwrap(),
        only: false,
        direct: Direct::parse("127.0.0.1:7443", None, None),
    };
    for sealing in [None, Some(fixed)] {
        let options = ConnectorOptions {
            token: String::new(),
            state_dir: home.path().to_owned(),
            extra_ca_file: None,
            proxy: None,
            allow_file: None,
            sealing,
        };
        let (events, mut seen) = mpsc::unbounded_channel();
        let run = run_with_direct_requests(
            options,
            Arc::new(Told(events)),
            CancellationToken::new(),
            DirectRequests::On,
        );
        let result = timeout(SOON, run).await.unwrap();
        assert_eq!(
            result.unwrap_err(),
            "direct requests need sealing without a fixed listener"
        );
        assert!(seen.try_recv().is_err());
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
        // One of the many connections of another test can have taken the port in
        // between.  The program then tries again every five seconds.
        let listens = async { while desk.events.recv().await.unwrap() != expected {} };
        timeout(SOON * 3, listens).await.expect("its port");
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
    // It hears why, and so it does when it asks again, but not all the time.
    let mut heard = 0;
    for _ in 0..20 {
        if let Ok(mut app) = open(&at, invite.machine, &key, None).await {
            assert!(ask(&mut app).await.is_err());
            assert_eq!(app.refusal(), Some(Refusal::NotApproved));
            heard += 1;
        }
    }
    assert!((1..20).contains(&heard), "{heard} of 20");
}

/// What `asked` hears at the machine, until that ends the connection or says
/// nothing more.
async fn hears(at: &str, asked: &[u8]) -> Vec<u8> {
    let mut socket = TcpStream::connect(at).await.unwrap();
    socket.write_all(asked).await.unwrap();
    let mut heard = Vec::new();
    let read = async { while socket.read_buf(&mut heard).await.is_ok_and(|read| read > 0) {} };
    let _ = timeout(Duration::from_secs(1), read).await;
    heard
}

/// Reset it when it is dropped.  A port rests for a while after an orderly end,
/// and these tests come with more connections than macOS has ports, so there
/// would be none for whatever runs next.
fn leave_no_port(socket: &TcpStream) {
    // macOS refuses once the other end is gone.
    let _ = socket.set_zero_linger();
}

/// The request that `key` comes with, as somebody on the network reads it.
/// It goes on to the machine when `at` says where that is.
async fn read_on_the_way(
    at: Option<&str>,
    machine: Fingerprint,
    key: &AppKey,
    invite: Option<&Invite>,
) -> String {
    let between = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let here = between.local_addr().unwrap().to_string();
    let reading = async {
        let (mut app, _) = between.accept().await.unwrap();
        let mut asked = Vec::new();
        while !asked.ends_with(b"\r\n\r\n") {
            asked.push(app.read_u8().await.unwrap());
        }
        if at.is_none() {
            leave_no_port(&app);
        }
        if let Some(at) = at {
            let mut machine = TcpStream::connect(at).await.unwrap();
            machine.write_all(&asked).await.unwrap();
            tokio::spawn(
                async move { tokio::io::copy_bidirectional(&mut app, &mut machine).await },
            );
        }
        String::from_utf8(asked).unwrap()
    };
    // An app that cannot connect asks nothing, as when no port is left.
    let reading = timeout(SOON, reading);
    let (opened, asked) = tokio::join!(open(&here, machine, key, invite), reading);
    let opened = opened.map(drop);
    let asked = asked.unwrap_or_else(|_| panic!("nothing was asked: {opened:?}"));
    assert_eq!(opened.is_ok(), at.is_some());
    asked
}

fn header<'a>(asked: &'a str, name: &str) -> &'a str {
    let line = asked
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with(name));
    line.unwrap().split_once(": ").unwrap().1
}

/// Whoever is not expected hears not a byte, so nobody sees a certificate, and
/// with it the key that the machine could be known by in another place.
#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_hears_nothing_at_all() {
    let desk = Desk::new().await;
    let (invite, key) = (desk.invite(), AppKey::generate().unwrap());
    let (at, machine) = (desk.at.clone(), invite.machine);
    let mut app = open(&at, machine, &key, Some(&invite)).await.unwrap();
    assert_eq!(ask(&mut app).await.unwrap(), SECRET);
    let used = read_on_the_way(Some(&at), machine, &key, None).await;
    // Nobody has seen this one, so nothing but what is changed in it is wrong.
    let known = read_on_the_way(None, machine, &key, None).await;
    let not_known = read_on_the_way(None, machine, &AppKey::generate().unwrap(), None).await;
    let (first, pass) = (
        header(&known, "x-sealed-hello"),
        header(&known, "x-sealed-pass"),
    );
    let other_first = header(&not_known, "x-sealed-hello");
    let changed = format!(
        "{}{}",
        if first.ends_with('A') { "B" } else { "A" },
        &first[1..]
    );
    let hello = base64::Engine::decode(&base64::prelude::BASE64_URL_SAFE_NO_PAD, first).unwrap();
    for (what, asked) in [
        ("a browser", b"GET / HTTP/1.1\r\nhost: a\r\n\r\n".to_vec()),
        ("TLS with no request", hello),
        (
            "an app that is not approved",
            not_known.clone().into_bytes(),
        ),
        ("a repeated request", used.clone().into_bytes()),
        (
            "another path",
            known.replace("/sealed/0", "/sealed/1").into_bytes(),
        ),
        (
            "a web page",
            known
                .replacen("\r\n", "\r\nOrigin: https://a.test\r\n", 1)
                .into_bytes(),
        ),
        (
            "no pass",
            known.replace("x-sealed-pass", "x-other").into_bytes(),
        ),
        ("an empty pass", known.replace(pass, "").into_bytes()),
        (
            "no hello",
            known.replace("x-sealed-hello", "x-other").into_bytes(),
        ),
        (
            "a hello changed",
            known.replace(first, &changed).into_bytes(),
        ),
        (
            "a hello of their own",
            known.replace(first, other_first).into_bytes(),
        ),
        ("more than a request", format!("{known}more").into_bytes()),
        ("no end", vec![b'a'; 100_000]),
    ] {
        let heard = hears(&at, &asked).await;
        assert!(
            heard.is_empty(),
            "{what}: {}",
            String::from_utf8_lossy(&heard)
        );
    }

    // As it was, it is good, once.
    let heard = hears(&at, known.as_bytes()).await;
    assert!(heard.starts_with(b"HTTP/1.1 101 "));
    assert!(hears(&at, known.as_bytes()).await.is_empty());

    // One that forgot which passes it saw answers a repeated one, with what only
    // the app that began it can read.
    let (at, home) = desk.end().await;
    let _desk = Desk::at(&at, home).await;
    let heard = hears(&at, known.as_bytes()).await;
    assert!(heard.starts_with(b"HTTP/1.1 101 "));
    let mut app = open(&at, machine, &key, None).await.unwrap();
    assert_eq!(ask(&mut app).await.unwrap(), SECRET);
    let certificate_begins = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48];
    assert!(!heard.windows(9).any(|it| it == certificate_begins));
    // And only once.
    assert!(hears(&at, known.as_bytes()).await.is_empty());
}

/// Everybody on a café's network can connect.
#[tokio::test(flavor = "multi_thread")]
async fn strangers_on_the_network_keep_nobody_out() {
    let desk = Desk::new().await;
    let machine = desk.invite().machine;
    // A crowd that keeps coming: silent, with half a request, or with a pass
    // that the machine has to look up.
    let request = read_on_the_way(None, machine, &AppKey::generate().unwrap(), None).await;
    let at: SocketAddr = desk.at.parse().unwrap();
    let crowd: Vec<_> = (0..50)
        .map(|number| {
            let request = match number % 3 {
                0 => String::new(),
                1 => "GET /agentuplink/sealed/0 HTTP/1.1\r\n".to_owned(),
                _ => request.clone(),
            };
            tokio::spawn(async move {
                let mut held = Vec::new();
                loop {
                    let Ok(mut one) = TcpStream::connect(at).await else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    };
                    leave_no_port(&one);
                    let _ = one.write_all(request.as_bytes()).await;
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
    // On a busy computer a crowd can push one out before its request is read, so
    // an app may have to ask again.  It is in soon all the same.
    let mut slowest = Duration::ZERO;
    for _ in 0..20 {
        slowest = slowest.max(another_gets_in(&desk).await);
    }
    eprintln!("the slowest of 20 apps got in after {slowest:?}");
    crowd.iter().for_each(JoinHandle::abort);
}

/// How long until a new app with a link of its own is in, however often it has
/// to ask.
async fn another_gets_in(desk: &Desk) -> Duration {
    let (invite, key) = (desk.invite(), AppKey::generate().unwrap());
    let began = Instant::now();
    let come = async {
        loop {
            if let Ok(mut app) = open(&desk.at, invite.machine, &key, Some(&invite)).await
                && ask(&mut app).await.is_ok_and(|said| said == SECRET)
            {
                return began.elapsed();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(SOON, come)
        .await
        .expect("another app gets in, however many others ask")
}

/// One that the machine let in asks for far more than its share, and leaves
/// before it is its turn.
#[tokio::test(flavor = "multi_thread")]
async fn one_app_that_asks_all_the_time_holds_up_no_other() {
    let desk = Desk::new().await;
    let (invite, key) = (desk.invite(), AppKey::generate().unwrap());
    let machine = invite.machine;
    let mut app = open(&desk.at, machine, &key, Some(&invite)).await.unwrap();
    assert_eq!(ask(&mut app).await.unwrap(), SECRET);
    let mut requests = Vec::new();
    for _ in 0..1_000 {
        requests.push(read_on_the_way(None, machine, &key, None).await);
    }

    let (at, asked) = (desk.at.clone(), Arc::new(AtomicUsize::new(0)));
    let flood = tokio::spawn({
        let asked = asked.clone();
        async move {
            for request in requests {
                let mut one = TcpStream::connect(&at).await.unwrap();
                let _ = one.write_all(request.as_bytes()).await;
                asked.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    });
    while asked.load(Ordering::SeqCst) < 200 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let during = another_gets_in(&desk).await;
    assert!(!flood.is_finished(), "the flood was over before");
    // Its thousand pauses of 1 ms are 15 ms each on Windows.
    timeout(SOON * 3, flood).await.unwrap().unwrap();
    let after = another_gets_in(&desk).await;
    eprintln!("another app got in after {during:?}, and {after:?} once it was over");
    assert!(
        during.max(after) < Duration::from_secs(2),
        "{during:?} {after:?}"
    );
    // The one that asked too much gets in too, once it does so no more.
    let back = async {
        while open(&desk.at, machine, &key, None).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(Duration::from_secs(3), back).await.unwrap();
}

/// One that the machine let in takes turns, and says nothing in them.
#[tokio::test(flavor = "multi_thread")]
async fn one_app_that_says_nothing_holds_up_no_other() {
    let desk = Desk::new().await;
    let (invite, key) = (desk.invite(), AppKey::generate().unwrap());
    let machine = invite.machine;
    let mut app = open(&desk.at, machine, &key, Some(&invite)).await.unwrap();
    assert_eq!(ask(&mut app).await.unwrap(), SECRET);
    let mut silent = Vec::new();
    for _ in 0..12 {
        let request = read_on_the_way(None, machine, &key, None).await;
        let mut one = TcpStream::connect(&desk.at).await.unwrap();
        one.write_all(request.as_bytes()).await.unwrap();
        silent.push(one);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let took = another_gets_in(&desk).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
}

/// The same of several, each with all the turns that it may have.
#[tokio::test(flavor = "multi_thread")]
async fn several_apps_that_say_nothing_hold_up_no_other() {
    let desk = Desk::new().await;
    let mut silent = Vec::new();
    for _ in 0..12 {
        let invite = desk.invite();
        let key = AppKey::generate().unwrap();
        for _ in 0..3 {
            let request = read_on_the_way(None, invite.machine, &key, Some(&invite)).await;
            let mut one = TcpStream::connect(&desk.at).await.unwrap();
            one.write_all(request.as_bytes()).await.unwrap();
            silent.push(one);
        }
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let took = another_gets_in(&desk).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
}

/// Two apps with as many connections as they get leave room for others.
#[tokio::test(flavor = "multi_thread")]
async fn apps_with_many_connections_leave_places_for_others() {
    let desk = Desk::new().await;
    let mut held = Vec::new();
    // Both before anybody comes: the machine looks for new links only a few
    // times a second.
    for invite in [desk.invite(), desk.invite()] {
        let key = AppKey::generate().unwrap();
        let mut app = open(&desk.at, invite.machine, &key, Some(&invite))
            .await
            .unwrap();
        ask(&mut app).await.unwrap();
        held.push(app);
        let mut inside = 1;
        for _ in 0..12 {
            // At the pace that the machine allows one app.
            tokio::time::sleep(Duration::from_millis(260)).await;
            if let Ok(mut app) = open(&desk.at, invite.machine, &key, None).await
                && ask(&mut app).await.is_ok()
            {
                inside += 1;
                held.push(app);
            }
        }
        assert_eq!(inside, 8);
    }
    let took = another_gets_in(&desk).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
}

/// Somebody with an old link makes the machine forget nobody's requests.
#[tokio::test(flavor = "multi_thread")]
async fn a_crowd_with_an_old_link_makes_no_request_good_again() {
    let desk = Desk::new().await;
    let (invite, key, gone) = (
        desk.invite(),
        AppKey::generate().unwrap(),
        AppKey::generate().unwrap(),
    );
    let machine = invite.machine;
    let mut app = open(&desk.at, machine, &key, Some(&invite)).await.unwrap();
    assert_eq!(ask(&mut app).await.unwrap(), SECRET);
    let old = desk.invite();
    let mut other = open(&desk.at, machine, &gone, Some(&old)).await.unwrap();
    assert_eq!(ask(&mut other).await.unwrap(), SECRET);

    let request = read_on_the_way(None, machine, &key, None).await;
    let heard = hears(&desk.at, request.as_bytes()).await;
    assert!(heard.starts_with(b"HTTP/1.1 101 "));
    // Those of an app that is removed meanwhile are known too, and many.
    assert!(desk.store().remove(gone.id()).unwrap());
    for _ in 0..PASSES_REMEMBERED {
        let request = read_on_the_way(None, machine, &gone, None).await;
        let mut one = TcpStream::connect(&desk.at).await.unwrap();
        leave_no_port(&one);
        let _ = one.write_all(request.as_bytes()).await;
        // Until it was read.
        let _ = one.read(&mut [0; 16]).await;
    }
    assert!(hears(&desk.at, request.as_bytes()).await.is_empty());
}

/// The program itself, with as few files as macOS gives it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_leaves_the_program_most_of_its_files() {
    let home = tempfile::tempdir().unwrap();
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = free.local_addr().unwrap().to_string();
    drop(free);
    let to = service().await.socket_addr().to_string();
    let mut program = tokio::process::Command::new("sh")
        .args(["-c", "ulimit -n 256 && exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_tunnel-exit-node"))
        .args(["direct", &at, "--to", &to, "--name", "desk"])
        .env("AGENT_UPLINK_HOME", home.path())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let files = format!("/proc/{}/fd", program.id().unwrap());
    let files = || std::fs::read_dir(&files).unwrap().count();
    let ready = async {
        while TcpStream::connect(&at).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(SOON, ready).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let quiet = files();

    let (machine, key) = (Fingerprint::of(b"any"), AppKey::generate().unwrap());
    let asks = read_on_the_way(None, machine, &key, None).await;
    for asked in ["", "GET /agentuplink/sealed/0 HTTP/1.1\r\n", &asks] {
        let (mut held, mut most) = (Vec::new(), 0);
        for _ in 0..600 {
            let one = timeout(Duration::from_millis(20), TcpStream::connect(&at));
            if let Ok(Ok(mut one)) = one.await {
                let _ = one.write_all(asked.as_bytes()).await;
                held.push(one);
            }
            most = most.max(files());
        }
        assert!(held.len() > 300, "{} came", held.len());
        // Those it may take, and one that is on its way out.
        assert!(most <= quiet + 82, "{most} after {quiet}: {asked:?}");
    }
    let all_gone = async {
        while files() > quiet + 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(SOON, all_gone).await.unwrap();
    program.kill().await.unwrap();
}

/// Another network has a machine of its own at the same address.
#[tokio::test(flavor = "multi_thread")]
async fn another_machine_at_the_address_learns_nothing() {
    let desk = Desk::new().await;
    let elsewhere = Desk::new().await;
    let (invite, key) = (desk.invite(), AppKey::generate().unwrap());
    // It is not expected there, so that one doesn't even show its own key.
    assert!(
        open(&elsewhere.at, invite.machine, &key, Some(&invite))
            .await
            .is_err()
    );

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
