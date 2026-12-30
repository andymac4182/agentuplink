//! What a connection goes through before anybody uses it.

use std::time::Duration;

use redis_transport::{
    ConnectConfig, Dial, Endpoint, Error, Factory, Fresh, Kind, Login, Request, Sent, SharedConfig,
    Stage, Value, Verify,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    time::{Instant, sleep},
};

const SECOND: Duration = Duration::from_secs(1);

/// Each connection's other side goes to the test.
struct Door(UnboundedSender<DuplexStream>);

impl Dial for Door {
    type Stream = DuplexStream;

    async fn dial(&self, _: Instant) -> Result<DuplexStream, Error> {
        let (ours, theirs) = duplex(4096);
        self.0.send(theirs).unwrap();
        Ok(ours)
    }
}

/// Wants one certain server, by the first word it says of itself.
struct Named(&'static str);

impl Verify for Named {
    type Identity = String;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<String, Error> {
        let secret = connection.run(Request::new("AUTH").arg("x")).await;
        assert!(matches!(secret.unwrap_err().kind(), Kind::Refused(_)));
        let reply = connection.run(Request::new("ID")).await?;
        match reply.value() {
            Value::Bulk(name) if name == self.0.as_bytes() => Ok(self.0.to_owned()),
            _ => Err(Error::refused("another server")),
        }
    }
}

/// Negotiates the supported protocol before the check uses the connection.
struct Resp2Named(&'static str);

impl Verify for Resp2Named {
    type Identity = String;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<String, Error> {
        let shared_path = connection
            .run(Request::new("HELLO").arg("2"))
            .await
            .expect_err("setup commands must not use the shared check path");
        assert!(matches!(shared_path.kind(), Kind::Refused(_)));
        assert_eq!(shared_path.sent(), Sent::No);

        let hello = connection.setup(Request::new("HELLO")).await?;
        assert!(matches!(hello.value(), Value::Array(_)));
        let hello = connection.setup(Request::new("HELLO").arg("2")).await?;
        let Value::Array(mut fields) = hello.value() else {
            return Err(Error::refused("HELLO 2 did not return a RESP2 array"));
        };
        let mut protocol_two = false;
        while let Some(key) = fields.next() {
            let Some(value) = fields.next() else {
                return Err(Error::refused("HELLO 2 returned an incomplete field pair"));
            };
            if matches!(key, Value::Bulk(name) if name == b"proto") {
                protocol_two = matches!(value, Value::Integer(2))
                    || matches!(value, Value::Bulk(number) if number == b"2");
                break;
            }
        }
        if !protocol_two {
            return Err(Error::refused("HELLO 2 did not select RESP2"));
        }

        let leased = connection
            .setup(Request::new("WATCH").arg("key"))
            .await
            .expect_err("leased commands must not use the setup path");
        assert!(matches!(leased.kind(), Kind::Refused(_)));
        assert_eq!(leased.sent(), Sent::No);

        let refused = connection
            .setup(Request::new("HELLO").arg("3"))
            .await
            .expect_err("RESP3 negotiation must be refused before dispatch");
        assert!(matches!(refused.kind(), Kind::Refused(_)));
        assert_eq!(refused.sent(), Sent::No);

        let reply = connection.run(Request::new("ID")).await?;
        match reply.value() {
            Value::Bulk(name) if name == self.0.as_bytes() => Ok(self.0.to_owned()),
            _ => Err(Error::refused("another server")),
        }
    }
}

fn factory(login: Login) -> (Factory<Named, Door>, UnboundedReceiver<DuplexStream>) {
    let (sender, peers) = unbounded_channel();
    let config = ConnectConfig::default();
    (
        Factory::new(Door(sender), login, Named("one"), config),
        peers,
    )
}

fn far() -> Instant {
    Instant::now() + 3600 * SECOND
}

fn login() -> Login {
    Login {
        user: Some("relay".into()),
        password: Some("hunter2".into()),
        database: 3,
    }
}

const LOGIN: &str =
    "*3\r\n$4\r\nAUTH\r\n$5\r\nrelay\r\n$7\r\nhunter2\r\n*2\r\n$6\r\nSELECT\r\n$1\r\n3\r\n";
const HELLO2: &str = "*2\r\n$5\r\nHELLO\r\n$1\r\n2\r\n";
const ID: &str = "*1\r\n$2\r\nID\r\n";

async fn expect(peer: &mut DuplexStream, wire: &str) {
    let mut got = vec![0; wire.len()];
    peer.read_exact(&mut got).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&got), wire);
}

#[tokio::test(start_paused = true)]
async fn a_connection_logs_in_and_is_checked_before_its_first_use() {
    let (sender, mut peers) = unbounded_channel();
    let factory = Factory::new(
        Door(sender),
        login(),
        Resp2Named("one"),
        ConnectConfig::default(),
    );
    tokio::spawn(async move {
        for _ in 0..2 {
            let mut peer = peers.recv().await.unwrap();
            tokio::spawn(async move {
                expect(&mut peer, LOGIN).await;
                peer.write_all(b"+OK\r\n+OK\r\n").await.unwrap();
                expect(&mut peer, "*1\r\n$5\r\nHELLO\r\n").await;
                peer.write_all(b"*2\r\n$5\r\nproto\r\n:2\r\n")
                    .await
                    .unwrap();
                expect(&mut peer, HELLO2).await;
                peer.write_all(b"*2\r\n$5\r\nproto\r\n:2\r\n")
                    .await
                    .unwrap();
                expect(&mut peer, ID).await;
                peer.write_all(b"$3\r\none\r\n").await.unwrap();
                expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
                peer.write_all(b"+PONG\r\n").await.unwrap();
                let _ = peer.read_u8().await;
            });
        }
    });
    for generation in 1..3 {
        let connection = factory.connect(far()).await.unwrap();
        assert_eq!(connection.identity(), "one");
        assert_eq!(connection.generation(), generation);
        // The very connection that was checked is the one that is used.
        let (shared, identity) = connection.share(SharedConfig::default());
        assert_eq!(identity, "one");
        shared.run(Request::new("PING"), far()).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_on_the_way_says_where_and_nothing_secret() {
    for (login_answer, id_answer, stage, code) in [
        (
            "-WRONGPASS bad hunter2\r\n+OK\r\n",
            "",
            Stage::Setup,
            Some("WRONGPASS"),
        ),
        ("+OK\r\n-ERR DB index\r\n", "", Stage::Setup, Some("ERR")),
        (
            "+OK\r\n+OK\r\n",
            "-NOPERM hunter2\r\n",
            Stage::Verify(0),
            Some("NOPERM"),
        ),
        ("+OK\r\n+OK\r\n", "$3\r\ntwo\r\n", Stage::Verify(1), None),
        ("+OK\r\n+OK\r\n", "!what\r\n", Stage::Verify(0), None),
        ("+OK\r\n+OK\r\n+more\r\n", "", Stage::Setup, None),
    ] {
        let (factory, mut peers) = factory(login());
        let peer = tokio::spawn(async move {
            let mut peer = peers.recv().await.unwrap();
            expect(&mut peer, LOGIN).await;
            peer.write_all(login_answer.as_bytes()).await.unwrap();
            if !id_answer.is_empty() {
                expect(&mut peer, ID).await;
                peer.write_all(id_answer.as_bytes()).await.unwrap();
            }
            // It is closed, and nothing else was asked.
            assert_eq!(peer.read(&mut [0; 8]).await.unwrap(), 0);
        });
        let error = factory.connect(far()).await.unwrap_err();
        assert_eq!(error.stage(), stage, "{error}");
        assert_eq!(error.server().and_then(|error| error.code()), code);
        let shown = format!("{error} {error:?} {factory:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("relay"),
            "{shown}"
        );
        peer.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_server_costs_a_step_and_a_slow_one_the_budget() {
    // Nothing comes for the first request.
    let (factory, mut peers) = factory(login());
    let start = Instant::now();
    let error = factory.connect(far()).await.unwrap_err();
    assert_eq!(
        (error.kind(), error.stage(), error.sent()),
        (&Kind::TimedOut, Stage::Setup, Sent::Unknown)
    );
    assert_eq!(start.elapsed().as_secs(), 2);
    drop(peers.recv().await);

    // The caller has less time than that.
    let start = Instant::now();
    let error = factory.connect(start + SECOND).await.unwrap_err();
    assert!(error.timed_out() && start.elapsed().as_secs() == 1);
    drop(peers.recv().await);

    // A check that never ends, on a server that always answers.
    struct Endless;
    impl Verify for Endless {
        type Identity = ();
        async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), Error> {
            loop {
                connection.run(Request::new("PING")).await?;
            }
        }
    }
    let (sender, mut peers) = unbounded_channel();
    let config = ConnectConfig::default();
    let factory = Factory::new(Door(sender), Login::default(), Endless, config);
    tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        while peer.read_exact(&mut [0; 14]).await.is_ok() {
            sleep(SECOND + SECOND / 2).await;
            let _ = peer.write_all(b"+PONG\r\n").await;
        }
    });
    let start = Instant::now();
    let error = factory.connect(far()).await.unwrap_err();
    assert_eq!((error.timed_out(), error.stage()), (true, Stage::Verify(6)));
    assert_eq!(start.elapsed().as_secs(), 10);
}

#[test]
fn a_url_is_read_whole_or_refused() {
    let read = |url: &str| Endpoint::from_url(url, None).map(|(_, login)| login);
    let of = |user: Option<&str>, password: Option<&str>, database| Login {
        user: user.map(Into::into),
        password: password.map(Into::into),
        database,
    };
    // Addresses with a password are in two parts, or the release's search for
    // secrets takes these made-up ones for real.
    for (url, login) in [
        ("redis://localhost", of(None, None, 0)),
        ("valkey://localhost:1/", of(None, None, 0)),
        ("redis://10.0.0.1:65535/15", of(None, None, 15)),
        ("redis://[::1]:6379/2", of(None, None, 2)),
        ("redis://[::1]", of(None, None, 0)),
        (
            concat!("redis://:p%40ss%3a", "@h.example"),
            of(None, Some("p@ss:"), 0),
        ),
        ("redis://us%65r:a:b@h", of(Some("user"), Some("a:b"), 0)),
        (
            concat!("redis://u:p", "@ss@h/1"),
            of(Some("u"), Some("p@ss"), 1),
        ),
    ] {
        assert_eq!(read(url).unwrap(), login, "{url}");
    }
    for url in [
        "",
        "localhost:6379",
        "http://h",
        "unix:///tmp/redis.sock",
        "redis://",
        "redis://:6379",
        "redis://h:0",
        "redis://h:65536",
        "redis://h:+1",
        "redis://h:",
        "redis://h:1:2",
        "redis://::1",
        "redis://[::1]x",
        "redis://h/x",
        "redis://h/1/2",
        "redis://h/99999999999",
        "redis://h?protocol=resp3",
        "redis://h/#insecure",
        "redis://hunter2@h",
        concat!("redis://u:hunter2%4", "@h"),
        concat!("redis://u:hunter2%ff", "@h"),
        concat!("redis://u:hunter2\r\nFLUSHALL", "@h"),
        "redis://a b",
        // It asks for encryption, and there is no configuration for that.
        concat!("rediss://u:hunter2", "@h"),
    ] {
        let error = read(url).unwrap_err();
        assert!(matches!(error.kind(), Kind::Refused(_)), "{url}");
        assert_eq!((error.stage(), error.sent()), (Stage::Check, Sent::No));
        assert!(!format!("{error:?}").contains("hunter2"), "{url}");
    }
}

#[tokio::test(start_paused = true)]
async fn terminal_verified_commands_require_their_exact_acknowledgements() {
    for (reset, response, accepted) in [
        (false, b"+OK\r\n".as_slice(), true),
        (true, b"+RESET\r\n".as_slice(), true),
        (false, b"+RESET\r\n".as_slice(), false),
        (true, b"+OK\r\n".as_slice(), false),
    ] {
        let (factory, mut peers) = factory(Login::default());
        let server = tokio::spawn(async move {
            let mut peer = peers.recv().await.unwrap();
            expect(&mut peer, ID).await;
            peer.write_all(b"$3\r\none\r\n").await.unwrap();
            let command = if reset {
                "*1\r\n$5\r\nRESET\r\n"
            } else {
                "*1\r\n$4\r\nQUIT\r\n"
            };
            expect(&mut peer, command).await;
            peer.write_all(response).await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            peers
        });
        let verified = factory.connect(far()).await.unwrap();
        let result = if reset {
            verified.reset(far()).await
        } else {
            verified.quit(far()).await
        };
        if accepted {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.kind(),
                &Kind::Protocol(redis_transport::Violation::Framing)
            );
            assert_eq!(error.sent(), Sent::Unknown);
        }
        assert!(server.await.unwrap().try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_confirmation_is_possible_only_for_an_acknowledged_abort() {
    use redis_transport::{Shutdown, ShutdownOutcome, ShutdownSave};

    let stop = Shutdown::Stop {
        save: ShutdownSave::ServerDefault,
        now: false,
        force: false,
    };
    let save = Shutdown::Stop {
        save: ShutdownSave::Save,
        now: false,
        force: false,
    };
    let no_save = Shutdown::Stop {
        save: ShutdownSave::NoSave,
        now: true,
        force: true,
    };
    const STOP: &str = "*1\r\n$8\r\nSHUTDOWN\r\n";
    const SAVE: &str = "*2\r\n$8\r\nSHUTDOWN\r\n$4\r\nSAVE\r\n";
    const NO_SAVE: &str = "*4\r\n$8\r\nSHUTDOWN\r\n$6\r\nNOSAVE\r\n$3\r\nNOW\r\n$5\r\nFORCE\r\n";
    const ABORT: &str = "*2\r\n$8\r\nSHUTDOWN\r\n$5\r\nABORT\r\n";

    for (command, frame, response, expected) in [
        (stop, STOP, "", Ok(ShutdownOutcome::Unconfirmed)),
        (save, SAVE, "", Ok(ShutdownOutcome::Unconfirmed)),
        (no_save, NO_SAVE, "", Ok(ShutdownOutcome::Unconfirmed)),
        (stop, STOP, "+OK\r\n", Err(Sent::Unknown)),
        (stop, STOP, "-ERR refused\r\n", Err(Sent::Answered)),
        (
            Shutdown::Abort,
            ABORT,
            "+OK\r\n",
            Ok(ShutdownOutcome::Aborted),
        ),
        (Shutdown::Abort, ABORT, "+RESET\r\n", Err(Sent::Unknown)),
        (Shutdown::Abort, ABORT, "", Err(Sent::Unknown)),
        (
            Shutdown::Abort,
            ABORT,
            "-ERR not stopping\r\n",
            Err(Sent::Answered),
        ),
    ] {
        let (factory, mut peers) = factory(Login::default());
        let server = tokio::spawn(async move {
            let mut peer = peers.recv().await.unwrap();
            expect(&mut peer, ID).await;
            peer.write_all(b"$3\r\none\r\n").await.unwrap();
            expect(&mut peer, frame).await;
            peer.write_all(response.as_bytes()).await.unwrap();
            peer.shutdown().await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            peers
        });
        let verified = factory.connect(far()).await.unwrap();
        let outcome = verified
            .shutdown(command, far())
            .await
            .map_err(|error| error.sent());
        assert_eq!(outcome, expected, "{command:?}");
        assert!(server.await.unwrap().try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_deadlines_distinguish_unsent_from_dispatched() {
    use redis_transport::Shutdown;
    for expired in [true, false] {
        let (factory, mut peers) = factory(Login::default());
        let server = tokio::spawn(async move {
            let mut peer = peers.recv().await.unwrap();
            expect(&mut peer, ID).await;
            peer.write_all(b"$3\r\none\r\n").await.unwrap();
            if !expired {
                expect(&mut peer, "*2\r\n$8\r\nSHUTDOWN\r\n$5\r\nABORT\r\n").await;
            }
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            peers
        });
        let verified = factory.connect(far()).await.unwrap();
        let deadline = if expired { Instant::now() } else { far() };
        let error = verified
            .shutdown(Shutdown::Abort, deadline)
            .await
            .unwrap_err();
        assert!(error.timed_out());
        assert_eq!(error.sent(), if expired { Sent::No } else { Sent::Unknown });
        assert!(server.await.unwrap().try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn canceling_a_terminal_request_closes_the_original_socket() {
    let (factory, mut peers) = factory(Login::default());
    let (arrived, wire_seen) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        expect(&mut peer, ID).await;
        peer.write_all(b"$3\r\none\r\n").await.unwrap();
        expect(&mut peer, "*1\r\n$5\r\nRESET\r\n").await;
        arrived.send(()).unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    });
    let verified = factory.connect(far()).await.unwrap();
    let terminal = tokio::spawn(verified.reset(far()));
    wire_seen.await.unwrap();
    terminal.abort();
    assert!(terminal.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}
