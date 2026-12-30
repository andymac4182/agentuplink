//! Dedicated RESP2 connection modes against a scripted in-memory peer.

use std::time::Duration;

use redis_transport::{
    ClientMode, ConnectConfig, Dial, Error, Factory, Fresh, Kind, Login, Place, Request,
    ScriptDebugConfig, ScriptDebugEvent, ScriptDebugMode, ScriptDebugPersistence, ScriptDebugPhase,
    ScriptDebugStatus, Sent, Value, Verify,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::{
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
        oneshot,
    },
    time::Instant,
};

struct Door(UnboundedSender<DuplexStream>);

impl Dial for Door {
    type Stream = DuplexStream;

    async fn dial(&self, _: Instant) -> Result<DuplexStream, Error> {
        let (ours, theirs) = duplex(4096);
        self.0.send(theirs).unwrap();
        Ok(ours)
    }
}

struct CheckServer;

impl Verify for CheckServer {
    type Identity = &'static str;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        match connection.run(Request::new("PING")).await?.value() {
            Value::Status(b"PONG") => Ok("checked server"),
            _ => Err(Error::refused("another server")),
        }
    }
}

fn factory() -> (Factory<CheckServer, Door>, UnboundedReceiver<DuplexStream>) {
    let (sender, peers) = unbounded_channel();
    (
        Factory::new(
            Door(sender),
            Login::default(),
            CheckServer,
            ConnectConfig::default(),
        ),
        peers,
    )
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

async fn expect(peer: &mut DuplexStream, wire: &[u8]) {
    let mut received = vec![0; wire.len()];
    peer.read_exact(&mut received).await.unwrap();
    assert_eq!(received, wire);
}

async fn checked(peer: &mut DuplexStream) {
    expect(peer, b"*1\r\n$4\r\nPING\r\n").await;
    peer.write_all(b"+PONG\r\n").await.unwrap();
}

#[tokio::test]
async fn read_only_and_read_write_use_the_verified_exclusive_line() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$8\r\nREADONLY\r\n").await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(
            &mut peer,
            b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n",
        )
        .await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut peer, b"*1\r\n$9\r\nREADWRITE\r\n").await;
        peer.write_all(b"+OK\r\n").await.unwrap();
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    assert_eq!(connection.identity(), &"checked server");
    assert!(matches!(
        connection.read_only(deadline()).await.unwrap().value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .run(Request::new("SET").arg("key").arg("value"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection.read_write(deadline()).await.unwrap().value(),
        Value::Status(b"OK")
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn client_no_evict_and_no_touch_toggle_in_order_on_the_verified_line() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        for (subcommand, state) in [
            ("NO-EVICT", "ON"),
            ("NO-TOUCH", "ON"),
            ("NO-TOUCH", "OFF"),
            ("NO-EVICT", "OFF"),
        ] {
            let command = format!(
                "*3\r\n$6\r\nCLIENT\r\n${}\r\n{subcommand}\r\n${}\r\n{state}\r\n",
                subcommand.len(),
                state.len()
            );
            expect(&mut peer, command.as_bytes()).await;
            peer.write_all(b"+OK\r\n").await.unwrap();
        }
        expect(&mut peer, b"*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    assert!(matches!(
        connection
            .client_no_evict(ClientMode::On, deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .client_no_touch(ClientMode::On, deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .client_no_touch(ClientMode::Off, deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .client_no_evict(ClientMode::Off, deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn valkey_redirect_stays_answered_on_the_same_exclusive_line() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$4\r\nCAPA\r\n$8\r\nredirect\r\n",
        )
        .await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut peer, b"*2\r\n$4\r\nINCR\r\n$1\r\nk\r\n").await;
        peer.write_all(b"-REDIRECT 127.0.0.1:1\r\n").await.unwrap();
        // Neither the advertised capability nor the mutation is replayed.
        for state in ["ON", "OFF"] {
            let command = format!(
                "*3\r\n$6\r\nCLIENT\r\n$13\r\nIMPORT-SOURCE\r\n${}\r\n{state}\r\n",
                state.len()
            );
            expect(&mut peer, command.as_bytes()).await;
            peer.write_all(b"+OK\r\n").await.unwrap();
        }
    });
    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    assert!(matches!(
        connection
            .client_capa_redirect(deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    let error = connection
        .run(Request::new("INCR").arg("k"), deadline())
        .await
        .unwrap_err();
    assert_eq!(error.sent(), Sent::Answered);
    assert_eq!(error.server().unwrap().code(), Some("REDIRECT"));
    for state in [ClientMode::On, ClientMode::Off] {
        assert!(matches!(
            connection
                .client_import_source(state, deadline())
                .await
                .unwrap()
                .value(),
            Value::Status(b"OK")
        ));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn a_complete_client_mode_error_keeps_the_reply_order_aligned() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$8\r\nNO-EVICT\r\n$2\r\nON\r\n",
        )
        .await;
        peer.write_all(b"-ERR unknown command\r\n").await.unwrap();
        expect(&mut peer, b"*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    let error = connection
        .client_no_evict(ClientMode::On, deadline())
        .await
        .unwrap_err();
    assert_eq!(error.server().unwrap().code(), Some("ERR"));
    assert_eq!(error.sent(), Sent::Answered);
    assert!(matches!(
        connection
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn an_unexpected_client_mode_acknowledgement_retires_the_connection() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$8\r\nNO-TOUCH\r\n$2\r\nON\r\n",
        )
        .await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    assert!(matches!(
        connection
            .client_no_touch(ClientMode::On, deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    let error = connection
        .run(Request::new("PING"), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), Kind::Closed));
    assert_eq!(error.sent(), Sent::No);
    server.await.unwrap();
}

#[tokio::test]
async fn asking_hides_its_ack_and_returns_the_single_target_reply() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$6\r\nASKING\r\n").await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut peer, b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n").await;
        peer.write_all(b"$5\r\nvalue\r\n").await.unwrap();
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    let reply = connection
        .asking(Request::new("GET").arg("key"), deadline())
        .await
        .unwrap();
    assert!(matches!(reply.value(), Value::Bulk(b"value")));
    server.await.unwrap();
}

#[tokio::test]
async fn asking_rejects_a_pipeline_before_writing_and_keeps_the_line() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    let error = connection
        .asking(
            Request::new("SET")
                .arg("key")
                .arg("value")
                .and("GET")
                .arg("key"),
            deadline(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), Kind::Refused(_)));
    assert_eq!(error.sent(), Sent::No);
    assert!(matches!(
        connection
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn asking_rejects_a_connection_mode_target_before_writing() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    let error = connection
        .asking(Request::new("READONLY"), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), Kind::Refused(_)));
    assert_eq!(error.sent(), Sent::No);
    assert!(matches!(
        connection
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    server.await.unwrap();
}

#[test]
fn generic_shared_and_leased_requests_still_refuse_connection_modes() {
    for command in ["ASKING", "READONLY", "READWRITE"] {
        assert_eq!(Request::new(command).place(), Place::Refused);
    }
    for request in [
        Request::new("CLIENT").arg("NO-EVICT").arg("ON"),
        Request::new("CLIENT").arg("NO-EVICT").arg("OFF"),
        Request::new("CLIENT").arg("NO-TOUCH").arg("ON"),
        Request::new("CLIENT").arg("NO-TOUCH").arg("OFF"),
        Request::new("CLIENT").arg("CAPA").arg("redirect"),
        Request::new("CLIENT").arg("IMPORT-SOURCE").arg("ON"),
        Request::new("CLIENT").arg("IMPORT-SOURCE").arg("OFF"),
        Request::new("CLIENT").arg("TRACKING").arg("ON"),
        Request::new("CLIENT").arg("CACHING").arg("YES"),
        Request::new("SCRIPT").arg("DEBUG").arg("YES"),
    ] {
        assert_eq!(request.place(), Place::Refused);
    }
}

#[tokio::test]
async fn non_ok_asking_retires_the_line_without_sending_the_target() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$6\r\nASKING\r\n").await;
        peer.write_all(b"+NO\r\n").await.unwrap();
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    let error = connection
        .asking(Request::new("GET").arg("key"), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), Kind::Refused(_)));
    assert_eq!(error.sent(), Sent::No);
    server.await.unwrap();
    assert!(matches!(
        connection
            .run(Request::new("PING"), deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Closed
    ));
}

#[tokio::test(start_paused = true)]
async fn asking_preserves_the_original_deadline_for_the_target_reply() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$6\r\nASKING\r\n").await;
        tokio::time::sleep(Duration::from_millis(900)).await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut peer, b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    let limit = Instant::now() + Duration::from_secs(1);
    let error = connection
        .asking(Request::new("GET").arg("key"), limit)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), &Kind::TimedOut);
    assert_eq!(error.sent(), Sent::Unknown);
    server.await.unwrap();
}

#[tokio::test]
async fn cancellation_drops_the_exclusive_line_without_replay() {
    let (factory, mut peers) = factory();
    let (sent, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$6\r\nASKING\r\n").await;
        let _ = sent.send(());
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let connection = factory.connect_exclusive(deadline()).await.unwrap();
    let operation = tokio::spawn(async move {
        let mut connection = connection;
        connection
            .asking(Request::new("GET").arg("key"), deadline())
            .await
    });
    wait.await.unwrap();
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn uncertain_target_is_not_replayed_and_retires_the_line() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$6\r\nASKING\r\n").await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(
            &mut peer,
            b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n",
        )
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    let limit = Instant::now() + Duration::from_secs(1);
    let error = connection
        .asking(Request::new("SET").arg("key").arg("value"), limit)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), &Kind::TimedOut);
    assert_eq!(error.sent(), Sent::Unknown);
    server.await.unwrap();
}

#[tokio::test]
async fn factory_exclusive_connection_never_uses_the_shared_pool() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$8\r\nREADONLY\r\n").await;
        peer.write_all(b"+OK\r\n").await.unwrap();
    });
    let mut exclusive = factory.connect_exclusive(deadline()).await.unwrap();
    let _ = exclusive.read_only(deadline()).await.unwrap();
    drop(exclusive);
    server.await.unwrap();
}

#[tokio::test]
async fn a_cancelled_mode_change_does_not_leave_a_reusable_socket() {
    let (factory, mut peers) = factory();
    let (sent, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(&mut peer, b"*1\r\n$8\r\nREADONLY\r\n").await;
        let _ = sent.send(());
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });
    let connection = factory.connect_exclusive(deadline()).await.unwrap();
    let operation = tokio::spawn(async move {
        let mut connection = connection;
        connection.read_only(deadline()).await
    });
    wait.await.unwrap();
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}

#[tokio::test]
async fn cancelled_client_mode_change_retires_the_owned_socket_without_replay() {
    let (factory, mut peers) = factory();
    let (sent, observed) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$8\r\nNO-TOUCH\r\n$3\r\nOFF\r\n",
        )
        .await;
        let _ = sent.send(());
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    {
        let operation = connection.client_no_touch(ClientMode::Off, deadline());
        tokio::pin!(operation);
        tokio::select! {
            _ = observed => {},
            result = &mut operation => panic!("client mode unexpectedly completed: {result:?}"),
        }
    }
    let error = connection
        .client_no_evict(ClientMode::On, deadline())
        .await
        .unwrap_err();
    assert_eq!((error.kind(), error.sent()), (&Kind::Closed, Sent::No));
    server.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn client_mode_reply_wait_uses_the_original_deadline() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$8\r\nNO-EVICT\r\n$2\r\nON\r\n",
        )
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    let limit = Instant::now() + Duration::from_secs(1);
    let error = connection
        .client_no_evict(ClientMode::On, limit)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), &Kind::TimedOut);
    assert_eq!(error.sent(), Sent::Unknown);
    server.await.unwrap();
}

#[tokio::test]
async fn lua_debug_yes_and_sync_read_the_marker_then_the_separate_eval_reply() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        for word in ["YES", "SYNC"] {
            let mut peer = peers.recv().await.unwrap();
            checked(&mut peer).await;
            let mode_command = format!(
                "*3\r\n$6\r\nSCRIPT\r\n$5\r\nDEBUG\r\n${}\r\n{word}\r\n",
                word.len()
            );
            expect(&mut peer, mode_command.as_bytes()).await;
            peer.write_all(b"+OK\r\n").await.unwrap();
            expect(
                &mut peer,
                b"*3\r\n$4\r\nEVAL\r\n$12\r\nreturn 1 + 2\r\n$1\r\n0\r\n",
            )
            .await;
            peer.write_all(b"*1\r\n+-> 1 return 1 + 2\r\n")
                .await
                .unwrap();
            expect(&mut peer, b"*1\r\n$8\r\ncontinue\r\n").await;
            // The end marker is one debugger array; the integer is the distinct EVAL reply.
            peer.write_all(b"*2\r\n+synthetic final log\r\n+<endsession>\r\n:3\r\n")
                .await
                .unwrap();
            let mut byte = [0; 1];
            assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
        }
    });

    for mode in [ScriptDebugMode::Yes, ScriptDebugMode::Sync] {
        let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
        connection.script_debug(mode, deadline()).await.unwrap();
        assert_eq!(
            connection.script_debug_status(),
            ScriptDebugStatus::Enabled(mode)
        );
        let refused = connection
            .run(Request::new("PING"), deadline())
            .await
            .unwrap_err();
        assert!(matches!(refused.kind(), Kind::Refused(_)));
        assert_eq!(refused.sent(), Sent::No);
        let refused = connection
            .eval_debug(
                Request::new("PING"),
                ScriptDebugConfig::default(),
                deadline(),
            )
            .await
            .err()
            .expect("ordinary commands cannot start an LDB session");
        assert_eq!(refused.mode(), Some(mode));
        assert_eq!(refused.error().sent(), Sent::No);

        let config = ScriptDebugConfig {
            max_command_bytes: 64,
            max_reply_bytes: b"*1\r\n+-> 1 return 1 + 2\r\n".len()
                + b"*2\r\n+synthetic final log\r\n+<endsession>\r\n".len()
                + b":3\r\n".len(),
            ..ScriptDebugConfig::default()
        };
        let mut session = connection
            .eval_debug(
                Request::new("EVAL").arg("return 1 + 2").arg("0"),
                config,
                deadline(),
            )
            .await
            .unwrap();
        let ScriptDebugEvent::Logs(frame) = session.next(deadline()).await.unwrap() else {
            panic!("expected initial debugger logs");
        };
        assert!(matches!(
            frame.messages().next(),
            Some(Value::Status(b"-> 1 return 1 + 2"))
        ));
        let too_large = session
            .command(Request::new("continue").arg("x".repeat(64)), deadline())
            .await
            .unwrap_err();
        assert_eq!(too_large.mode(), Some(mode));
        assert_eq!(too_large.error().sent(), Sent::No);
        assert_eq!(session.status(), ScriptDebugStatus::AwaitingCommand(mode));
        session
            .command(Request::new("continue"), deadline())
            .await
            .unwrap();
        let ScriptDebugEvent::Finished {
            mode: finished_mode,
            terminal,
            reply,
        } = session.next(deadline()).await.unwrap()
        else {
            panic!("expected final EVAL reply");
        };
        assert_eq!(finished_mode, mode);
        let mut messages = terminal.messages();
        assert!(matches!(
            messages.next(),
            Some(Value::Status(b"synthetic final log"))
        ));
        assert!(matches!(
            messages.next(),
            Some(Value::Status(b"<endsession>"))
        ));
        assert!(messages.next().is_none());
        assert!(matches!(reply.value(), Value::Integer(3)));
        assert_eq!(
            mode.persistence(),
            Some(match mode {
                ScriptDebugMode::Yes => ScriptDebugPersistence::ForkedRollback,
                ScriptDebugMode::Sync => ScriptDebugPersistence::SynchronousRetained,
                ScriptDebugMode::No => unreachable!(),
            })
        );
        assert_eq!(session.status(), ScriptDebugStatus::Complete(mode));
        drop(session);
        let refused = connection
            .script_debug(ScriptDebugMode::No, deadline())
            .await
            .unwrap_err();
        assert_eq!(refused.sent(), Sent::No);
        assert_eq!(
            connection.script_debug_status(),
            ScriptDebugStatus::Complete(mode)
        );
    }
    server.await.unwrap();
}

#[tokio::test]
async fn lua_debug_no_is_explicit_and_restores_generic_exclusive_use() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nSCRIPT\r\n$5\r\nDEBUG\r\n$2\r\nNO\r\n",
        )
        .await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(
            &mut peer,
            b"*3\r\n$4\r\nEVAL\r\n$12\r\nreturn 1 + 2\r\n$1\r\n0\r\n",
        )
        .await;
        peer.write_all(b":3\r\n").await.unwrap();
        expect(&mut peer, b"*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    connection
        .script_debug(ScriptDebugMode::No, deadline())
        .await
        .unwrap();
    assert_eq!(
        connection.script_debug_status(),
        ScriptDebugStatus::Disabled
    );
    assert!(matches!(
        connection
            .run(
                Request::new("EVAL").arg("return 1 + 2").arg("0"),
                deadline(),
            )
            .await
            .unwrap()
            .value(),
        Value::Integer(3)
    ));
    assert!(matches!(
        connection
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn lua_debug_cancellation_at_final_reply_preserves_sync_uncertainty() {
    let (factory, mut peers) = factory();
    let (marker_sent, marker_ready) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nSCRIPT\r\n$5\r\nDEBUG\r\n$4\r\nSYNC\r\n",
        )
        .await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(
            &mut peer,
            b"*3\r\n$4\r\nEVAL\r\n$12\r\nreturn 1 + 2\r\n$1\r\n0\r\n",
        )
        .await;
        peer.write_all(b"*1\r\n+-> 1 return 1 + 2\r\n")
            .await
            .unwrap();
        expect(&mut peer, b"*1\r\n$8\r\ncontinue\r\n").await;
        peer.write_all(b"*1\r\n+<endsession>\r\n").await.unwrap();
        let _ = marker_sent.send(());
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    connection
        .script_debug(ScriptDebugMode::Sync, deadline())
        .await
        .unwrap();
    let mut session = connection
        .eval_debug(
            Request::new("EVAL").arg("return 1 + 2").arg("0"),
            ScriptDebugConfig::default(),
            deadline(),
        )
        .await
        .unwrap();
    assert!(matches!(
        session.next(deadline()).await.unwrap(),
        ScriptDebugEvent::Logs(_)
    ));
    session
        .command(Request::new("continue"), deadline())
        .await
        .unwrap();
    marker_ready.await.unwrap();
    let mut next = Box::pin(session.next(deadline()));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        std::future::Future::poll(next.as_mut(), &mut context),
        std::task::Poll::Pending
    ));
    drop(next);
    assert_eq!(
        session.status(),
        ScriptDebugStatus::Uncertain {
            mode: ScriptDebugMode::Sync,
            phase: ScriptDebugPhase::FinalReply,
        }
    );
    drop(session);
    server.await.unwrap();
}

#[tokio::test]
async fn lua_debug_lost_final_reply_reports_yes_rollback_mode() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        checked(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nSCRIPT\r\n$5\r\nDEBUG\r\n$3\r\nYES\r\n",
        )
        .await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(
            &mut peer,
            b"*3\r\n$4\r\nEVAL\r\n$12\r\nreturn 1 + 2\r\n$1\r\n0\r\n",
        )
        .await;
        peer.write_all(b"*1\r\n+-> 1 return 1 + 2\r\n")
            .await
            .unwrap();
        expect(&mut peer, b"*1\r\n$8\r\ncontinue\r\n").await;
        peer.write_all(b"*1\r\n+<endsession>\r\n").await.unwrap();
    });

    let mut connection = factory.connect_exclusive(deadline()).await.unwrap();
    connection
        .script_debug(ScriptDebugMode::Yes, deadline())
        .await
        .unwrap();
    let mut session = connection
        .eval_debug(
            Request::new("EVAL").arg("return 1 + 2").arg("0"),
            ScriptDebugConfig::default(),
            deadline(),
        )
        .await
        .unwrap();
    assert!(matches!(
        session.next(deadline()).await.unwrap(),
        ScriptDebugEvent::Logs(_)
    ));
    session
        .command(Request::new("continue"), deadline())
        .await
        .unwrap();
    let error = session.next(deadline()).await.unwrap_err();
    assert_eq!(error.mode(), Some(ScriptDebugMode::Yes));
    assert_eq!(
        error.persistence(),
        Some(ScriptDebugPersistence::ForkedRollback)
    );
    assert_eq!(error.phase(), ScriptDebugPhase::FinalReply);
    assert_eq!(error.error().sent(), Sent::Unknown);
    assert_eq!(
        session.status(),
        ScriptDebugStatus::Uncertain {
            mode: ScriptDebugMode::Yes,
            phase: ScriptDebugPhase::FinalReply,
        }
    );
    server.await.unwrap();
}
