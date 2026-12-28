use super::*;

#[cfg(feature = "transport")]
use transport::{Endpoint, Factory, Login, Stage};

#[cfg(feature = "transport")]
fn dial(server: &Redis) -> Endpoint {
    Endpoint::new("127.0.0.1", server.addr.port(), None).unwrap()
}

#[cfg(feature = "transport")]
pub(super) async fn connect(
    server: &Redis,
    name: &str,
    pw: &str,
    database: u32,
) -> Result<Lane, Error> {
    let login = Login {
        user: (!name.is_empty()).then(|| name.to_owned()),
        password: (!pw.is_empty()).then(|| pw.to_owned()),
        database,
    };
    let factory = Factory::new(dial(server), login, transaction::Ping, Default::default());
    match factory.connect(end()).await {
        Ok(verified) => Ok(Lane(verified.share(Default::default()).0)),
        Err(err) => {
            if !pw.is_empty() {
                assert!(!format!("{factory:?} {err:?} {err}").contains(pw));
            }
            if let Some(server) = err.server() {
                match server.code() {
                    Some("WRONGPASS") => {
                        assert_eq!(err.stage(), Stage::Setup);
                        assert!(
                            server.line().text()
                                == b"WRONGPASS invalid username-password pair or user is disabled."
                        );
                    }
                    Some("ERR") if database == 100_000 => {
                        assert_eq!(err.stage(), Stage::Setup);
                        assert!(server.line().text() == b"ERR DB index is out of range");
                    }
                    Some("NOPERM") => assert_eq!(err.stage(), Stage::Verify(0)),
                    _ => {}
                }
            }
            Err(failure(err))
        }
    }
}

#[cfg(not(feature = "transport"))]
pub(super) async fn connect(
    server: &Redis,
    name: &str,
    pw: &str,
    database: u32,
) -> Result<Lane, Error> {
    let mut session = fixture::Session::new(server.stream().await);
    if !pw.is_empty() {
        let mut fields = vec![b"AUTH".to_vec()];
        if !name.is_empty() {
            fields.push(name.as_bytes().to_vec());
        }
        fields.push(pw.as_bytes().to_vec());
        assert_eq!(session.initialize(&fields, end()).await?, ok());
    }
    if database != 0 {
        assert_eq!(
            session
                .initialize(&args(&format!("SELECT {database}")), end())
                .await?,
            ok()
        );
    }
    assert_eq!(
        session.initialize(&args("PING"), end()).await?,
        Simple(b"PONG".to_vec())
    );
    session.into_lane()
}

pub(super) fn synthetic() -> String {
    format!(
        "local-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

pub(super) async fn login_error(server: &Redis, name: &str, pw: &str, database: u32, code: &str) {
    let Err(e) = connect(server, name, pw, database).await else {
        panic!("unexpected login success");
    };
    assert_eq!(e, Error::Server(code.into()));
    if !pw.is_empty() {
        assert!(!format!("{e:?} {e}").contains(pw));
    }
}

#[tokio::test]
async fn acl_login() {
    let pw = synthetic();
    let pass_rule = format!(">{pw}");
    let server = Redis::with(&[
        "--user",
        "default",
        "off",
        "--user",
        "reader",
        "on",
        &pass_rule,
        "~owned:*",
        "+get",
        "+set",
        "+ping",
        "+select",
        "+acl|whoami",
        "--user",
        "no-ping",
        "on",
        &pass_rule,
        "~owned:*",
        "+get",
    ])
    .await;
    let session = connect(&server, "reader", &pw, 5).await.unwrap();
    #[cfg(feature = "transport")]
    assert_eq!(run(&session, "ACL WHOAMI").await, bulk("reader"));
    check(
        &session,
        &[
            ("SET owned:key item", ok()),
            ("GET owned:key", bulk("item")),
        ],
    )
    .await;
    expect_error(&session, "DEL owned:key", "NOPERM").await;
    expect_error(&session, "GET outside", "NOPERM").await;
    assert_eq!(run(&session, "GET owned:key").await, bulk("item"));
    let other = connect(&server, "reader", &pw, 5).await.unwrap();
    assert_eq!(run(&other, "GET owned:key").await, bulk("item"));
    login_error(&server, "reader", &synthetic(), 5, "WRONGPASS").await;
    login_error(&server, "no-ping", &pw, 0, "NOPERM").await;
    login_error(&server, "", &pw, 0, "WRONGPASS").await;

    let password_only = Redis::with(&["--requirepass", &pw]).await;
    let plain = connect(&password_only, "", &pw, 0).await.unwrap();
    assert_eq!(run(&plain, "PING").await, Simple(b"PONG".to_vec()));
    login_error(&password_only, "", &synthetic(), 0, "WRONGPASS").await;
}

#[tokio::test]
async fn database() {
    let server = Redis::start().await;
    let zero = connect(&server, "", "", 0).await.unwrap();
    let five = connect(&server, "", "", 5).await.unwrap();
    check(
        &zero,
        &[("PING", Simple(b"PONG".to_vec())), ("SET k zero", ok())],
    )
    .await;
    check(&five, &[("GET k", Bulk(None)), ("SET k five", ok())]).await;
    assert_eq!(run(&zero, "GET k").await, bulk("zero"));
    let another = connect(&server, "", "", 5).await.unwrap();
    assert_eq!(run(&another, "GET k").await, bulk("five"));
    login_error(&server, "", "", 100_000, "ERR").await;
    #[cfg(feature = "transport")]
    {
        let info = bytes(run(&five, "CLIENT INFO").await);
        assert!(
            info.split(|b| b.is_ascii_whitespace())
                .any(|pair| pair == b"db=5")
        );
        assert_eq!(run(&five, "CLIENT GETNAME").await, Bulk(None));
    }
    for cmd in [
        "SELECT 1",
        "CLIENT SETNAME demo",
        "CLIENT SETINFO LIB-NAME demo",
    ] {
        assert_eq!(command(&five, cmd).await, Err(Error::NotDispatched));
    }
    assert_eq!(run(&five, "GET k").await, bulk("five"));
}

#[tokio::test]
async fn server_info() {
    let server = Redis::start().await;
    #[cfg(feature = "transport")]
    let info = run(&server.lane().await, "INFO").await;
    #[cfg(not(feature = "transport"))]
    let info = fixture::Session::new(server.stream().await)
        .initialize(&args("INFO"), end())
        .await
        .unwrap();
    let text = String::from_utf8(bytes(info)).unwrap();
    for field in ["role:master", "loading:0"] {
        assert!(text.lines().any(|line| line == field));
    }
    assert!(
        !text
            .lines()
            .any(|s| s.starts_with("module:name=uninstalled-test-module,"))
    );
    let version = text
        .lines()
        .find_map(|s| s.strip_prefix("redis_version:"))
        .unwrap();
    let parts = version
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(
        parts.len() >= 3 && parts[..2] >= [6, 0][..],
        "expected the upstream minimum server version"
    );
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn roles() {
    let primary = Redis::with(&["--repl-diskless-sync-delay", "60"]).await;
    let initial = array(run(&primary.lane().await, "ROLE").await);
    assert!(
        matches!(&initial[..],[v,Int(_),Array(replicas)] if *v==bulk("master") && replicas.is_empty())
    );
    // Withhold the first full sync. The held endpoint is another disposable
    // Redis, so replication can never connect to somebody else's listener.
    let replica =
        Redis::with(&["--replicaof", "127.0.0.1", &primary.addr.port().to_string()]).await;
    let reply = array(run(&replica.lane().await, "ROLE").await);
    assert!(matches!(&reply[..],[role,host,Int(port),state,Int(-1)]
        if *role==bulk("slave") && *host==bulk("127.0.0.1")
         && *port==i64::from(primary.addr.port()) && *state!=bulk("connected")));
}

#[cfg(feature = "transport")]
#[test]
fn urls() {
    let read = |url: &str| Endpoint::from_url(url, None).map(|(_, login)| login);
    for url in [
        "redis://127.0.0.1",
        "redis://[::1]",
        "redis://127.0.0.1:1234/0",
        "valkey://127.0.0.1",
        "valkey://[::1]",
    ] {
        assert_eq!(read(url).unwrap(), Login::default());
    }
    let escaped = format!("redis://%25case%25:%23%40%3C%3E%24{}127.0.0.1/2", '@');
    let login = read(&escaped).unwrap();
    assert_eq!(login.user.as_deref(), Some("%case%"));
    assert!(login.password.as_deref() == Some("#@<>$"));
    assert_eq!(login.database, 2);
    let debug = format!("{login:?}");
    assert!(!debug.contains("%case%") && !debug.contains("#@<>$"));
    for bad in [
        "127.0.0.1",
        "redis://",
        "http://127.0.0.1",
        "tcp://127.0.0.1",
        "redis://127.0.0.1/db",
        "redis://127.0.0.1/?protocol=4",
        "redis://127.0.0.1/?protocol=2",
        "redis://[::1",
        "unix:///local.sock",
        "redis+unix:///local.sock",
        "valkey+unix:///local.sock",
        "redis://%ff@127.0.0.1",
        "redis://:%ff@127.0.0.1",
        "rediss://127.0.0.1",
        "valkeys://[::1]",
    ] {
        let err = read(bad).unwrap_err();
        assert_eq!(
            (err.stage(), err.sent()),
            (Stage::Check, transport::Sent::No)
        );
    }
    assert!(Endpoint::new("fe80::1%lo0", 6379, None).is_err());
}

#[cfg(feature = "transport")]
pub(super) struct TestDial(pub(super) tokio::sync::mpsc::Sender<tokio::io::DuplexStream>);
#[cfg(feature = "transport")]
impl transport::Dial for TestDial {
    type Stream = tokio::io::DuplexStream;
    async fn dial(&self, _: Instant) -> Result<Self::Stream, transport::Error> {
        let (client, peer) = tokio::io::duplex(256);
        self.0.try_send(peer).unwrap();
        Ok(client)
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_setup() {
    let deadline = Instant::now() + Duration::from_millis(50);
    #[cfg(feature = "transport")]
    let mut peer = {
        let (send, mut recv) = tokio::sync::mpsc::channel(1);
        let login = Login {
            database: 5,
            ..Default::default()
        };
        let factory = Factory::new(TestDial(send), login, transaction::Ping, Default::default());
        let err = factory.connect(deadline).await.unwrap_err();
        assert_eq!(err.stage(), Stage::Setup);
        assert!(err.timed_out());
        recv.recv().await.unwrap()
    };
    #[cfg(not(feature = "transport"))]
    let mut peer = {
        let (io, peer) = tokio::io::duplex(256);
        let mut session = fixture::Session::new(io);
        assert_eq!(
            session.initialize(&args("SELECT 5"), deadline).await,
            Err(Error::OutcomeUnknown)
        );
        assert!(!session.is_reusable());
        peer
    };
    assert!(Instant::now() >= deadline);
    wire::receive(&mut peer, b"*2\r\n$6\r\nSELECT\r\n$1\r\n5\r\n").await;
    use tokio::io::AsyncReadExt;
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn auth_answers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (code, line) in [
        (
            "WRONGPASS",
            "WRONGPASS invalid username-password pair or user is disabled.",
        ),
        ("ERR", "ERR (ERR_IAM_EXHAUSTED) synthetic quota reached"),
        ("WRONGPASS", "WRONGPASS"),
        ("ERR", "ERR wrong number of arguments for 'auth' command"),
    ] {
        let (send, mut recv) = tokio::sync::mpsc::channel::<tokio::io::DuplexStream>(1);
        let peer = tokio::spawn(async move {
            let mut peer = recv.recv().await.unwrap();
            wire::receive(
                &mut peer,
                b"*3\r\n$4\r\nAUTH\r\n$6\r\nclient\r\n$4\r\nmock\r\n",
            )
            .await;
            peer.write_all(format!("-{line}\r\n").as_bytes())
                .await
                .unwrap();
            // Never silently retry using another identity.
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        });
        #[cfg(feature = "transport")]
        {
            let login = Login {
                user: Some("client".into()),
                password: Some("mock".into()),
                database: 0,
            };
            let factory =
                Factory::new(TestDial(send), login, transaction::Ping, Default::default());
            let err = factory.connect(end()).await.unwrap_err();
            let server = err.server().unwrap();
            assert_eq!(server.code(), Some(code));
            assert!(server.line().text() == line.as_bytes());
            assert!(!format!("{err:?} {err} {factory:?}").contains("mock"));
        }
        #[cfg(not(feature = "transport"))]
        {
            let (io, stream) = tokio::io::duplex(256);
            send.try_send(stream).unwrap();
            let mut session = fixture::Session::new(io);
            let err = session
                .initialize(&args("AUTH client mock"), end())
                .await
                .unwrap_err();
            assert_eq!(err, Error::Server(code.into()));
            assert!(!format!("{err:?} {err}").contains("mock"));
            assert!(!session.is_reusable());
        }
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn removed_user() {
    let server = Redis::with(&["--user", "temporary", "on", "nopass", "+get", "+ping", "~*"]).await;
    let member = connect(&server, "temporary", &synthetic(), 0)
        .await
        .unwrap();
    assert_eq!(run(&member, "GET key").await, Bulk(None));
    #[cfg(feature = "transport")]
    assert_eq!(
        run(&server.lane().await, "ACL DELUSER temporary").await,
        Int(1)
    );
    #[cfg(not(feature = "transport"))]
    {
        // A separate fixture connection administers the test server. Twin
        // itself neither accepts ACL commands nor manages user lifetimes.
        server
            .control()
            .await
            .check("ACL DELUSER temporary", Int(1))
            .await;
    }
    super::runtime::ended(&member).await;
    assert_eq!(command(&member, "GET key").await, Err(Error::NotDispatched));
    login_error(&server, "temporary", &synthetic(), 0, "WRONGPASS").await;
}

// Metadata can already exist on an externally initialized stream. Exercise
// both getters through the transport, whose public Login has no setters.
#[cfg(feature = "transport")]
#[tokio::test]
async fn present_metadata() {
    let server = Redis::start().await;
    let mut control = server.control().await;
    for command in [
        "CLIENT SETNAME contract-connection",
        "CLIENT SETINFO LIB-NAME contract-probe",
        "CLIENT SETINFO LIB-VER 12.34",
    ] {
        control.check(command, ok()).await;
    }
    let lane = control.into_lane();
    assert_eq!(
        run(&lane, "CLIENT GETNAME").await,
        bulk("contract-connection")
    );
    let info = bytes(run(&lane, "CLIENT INFO").await);
    for value in [
        "name=contract-connection",
        "lib-name=contract-probe",
        "lib-ver=12.34",
    ] {
        assert!(
            info.split(u8::is_ascii_whitespace)
                .any(|v| v == value.as_bytes())
        );
    }
    assert_eq!(
        command(&lane, "CLIENT SETNAME other").await,
        Err(Error::NotDispatched)
    );
    assert_eq!(
        run(&lane, "CLIENT GETNAME").await,
        bulk("contract-connection")
    );
}
