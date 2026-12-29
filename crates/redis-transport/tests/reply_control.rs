//! Synthetic CLIENT REPLY mode changes on caller-owned verified sockets.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Kind, Login, ReplyControlConfig,
    ReplyControlOutcome, ReplyMode, ReplyUnconfirmed, Request, SharedConfig, Value, Verify,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::mpsc::{Receiver, Sender, channel},
    time::Instant,
};

const SECOND: Duration = Duration::from_secs(1);

struct Door {
    peers: Sender<DuplexStream>,
    dials: Arc<AtomicUsize>,
}

impl Dial for Door {
    type Stream = DuplexStream;

    async fn dial(&self, _: Instant) -> Result<DuplexStream, Error> {
        let (ours, theirs) = duplex(128);
        self.dials.fetch_add(1, Ordering::Relaxed);
        self.peers.send(theirs).await.unwrap();
        Ok(ours)
    }
}

struct Ping;

impl Verify for Ping {
    type Identity = &'static str;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        let reply = connection.run(Request::new("PING")).await?;
        if matches!(reply.value(), Value::Status(b"PONG")) {
            Ok("verified synthetic Redis")
        } else {
            Err(Error::refused("the synthetic endpoint did not answer PONG"))
        }
    }
}

fn factory() -> (
    Arc<Factory<Ping, Door>>,
    Receiver<DuplexStream>,
    Arc<AtomicUsize>,
) {
    let (sender, peers) = channel(2);
    let dials = Arc::new(AtomicUsize::new(0));
    (
        Arc::new(Factory::new(
            Door {
                peers: sender,
                dials: Arc::clone(&dials),
            },
            Login::default(),
            Ping,
            ConnectConfig::default(),
        )),
        peers,
        dials,
    )
}

fn deadline() -> Instant {
    Instant::now() + 10 * SECOND
}

async fn expect(peer: &mut DuplexStream, wire: &[u8]) {
    let mut got = vec![0; wire.len()];
    peer.read_exact(&mut got).await.unwrap();
    assert_eq!(got, wire);
}

async fn verify(peer: &mut DuplexStream) {
    expect(peer, b"*1\r\n$4\r\nPING\r\n").await;
    peer.write_all(b"+PONG\r\n").await.unwrap();
}

#[tokio::test]
async fn off_has_no_reply_and_on_requires_its_exact_acknowledgement() {
    let (factory, mut peers, dials) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verify(&mut peer).await;
        expect(&mut peer, b"*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$5\r\nREPLY\r\n$3\r\nOFF\r\n",
        )
        .await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$5\r\nREPLY\r\n$2\r\nON\r\n",
        )
        .await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut peer, b"*1\r\n$4\r\nPING\r\n").await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    });

    let mut control = factory
        .connect(deadline())
        .await
        .unwrap()
        .reply_control(ReplyControlConfig::default());
    assert_eq!(control.identity(), &"verified synthetic Redis");
    assert!(matches!(
        control
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    let refused = control
        .skip(
            Request::new("SET")
                .arg("key")
                .arg("value")
                .and("GET")
                .arg("key"),
            deadline(),
        )
        .await
        .unwrap_err();
    assert!(matches!(refused.kind(), Kind::Refused(_)));
    assert_eq!(
        control.set_mode(ReplyMode::Off, deadline()).await.unwrap(),
        ReplyControlOutcome::Unconfirmed(ReplyUnconfirmed::ModeOff)
    );
    assert!(matches!(
        control
            .run(Request::new("PING"), deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Refused(_)
    ));
    assert!(matches!(
        control
            .skip(Request::new("PING"), deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Refused(_)
    ));
    assert_eq!(
        control.set_mode(ReplyMode::On, deadline()).await.unwrap(),
        ReplyControlOutcome::ConfirmedOn
    );
    assert!(matches!(
        control
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    drop(control);
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn on_preserves_a_typed_server_error_and_retires_the_socket() {
    let (factory, mut peers, dials) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verify(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$5\r\nREPLY\r\n$2\r\nON\r\n",
        )
        .await;
        peer.write_all(b"-NOPERM reply control disabled\r\n")
            .await
            .unwrap();
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    });

    let mut control = factory
        .connect(deadline())
        .await
        .unwrap()
        .reply_control(ReplyControlConfig::default());
    let error = control
        .set_mode(ReplyMode::On, deadline())
        .await
        .unwrap_err();
    assert!(matches!(
        error.kind(),
        Kind::Server(server)
            if server.code() == Some("NOPERM")
                && server.line().text() == b"NOPERM reply control disabled"
    ));
    assert_eq!(error.sent(), redis_transport::Sent::Answered);
    assert!(matches!(
        control
            .set_mode(ReplyMode::On, deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Closed
    ));
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn off_suppresses_one_command_and_retires_without_replay() {
    let (factory, mut peers, dials) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verify(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$5\r\nREPLY\r\n$3\r\nOFF\r\n",
        )
        .await;
        expect(
            &mut peer,
            b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n",
        )
        .await;
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    });

    let mut control = factory
        .connect(deadline())
        .await
        .unwrap()
        .reply_control(ReplyControlConfig::default());
    assert_eq!(
        control.set_mode(ReplyMode::Off, deadline()).await.unwrap(),
        ReplyControlOutcome::Unconfirmed(ReplyUnconfirmed::ModeOff)
    );
    assert_eq!(
        control
            .suppress(Request::new("SET").arg("key").arg("value"), deadline())
            .await
            .unwrap(),
        ReplyControlOutcome::Unconfirmed(ReplyUnconfirmed::SuppressedCommand)
    );
    assert!(matches!(
        control
            .set_mode(ReplyMode::On, deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Closed
    ));
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn skip_and_its_following_command_are_both_replyless() {
    let (factory, mut peers, dials) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verify(&mut peer).await;
        expect(
            &mut peer,
            b"*3\r\n$6\r\nCLIENT\r\n$5\r\nREPLY\r\n$4\r\nSKIP\r\n",
        )
        .await;
        expect(&mut peer, b"*2\r\n$4\r\nINCR\r\n$3\r\nkey\r\n").await;
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    });

    let mut control = factory
        .connect(deadline())
        .await
        .unwrap()
        .reply_control(ReplyControlConfig::default());
    assert_eq!(
        control
            .skip(Request::new("INCR").arg("key"), deadline())
            .await
            .unwrap(),
        ReplyControlOutcome::Unconfirmed(ReplyUnconfirmed::SkippedCommand)
    );
    assert!(matches!(
        control
            .set_mode(ReplyMode::On, deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Closed
    ));
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn cancellation_while_writing_skip_retires_the_socket() {
    let (factory, mut peers, dials) = factory();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verify(&mut peer).await;
        let mut first = [0];
        peer.read_exact(&mut first).await.unwrap();
        assert_eq!(first, [b'*']);
        let _ = seen_tx.send(());
        let _ = cancel_rx.await;
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
    });

    let mut control = factory
        .connect(deadline())
        .await
        .unwrap()
        .reply_control(ReplyControlConfig::default());
    let request = Request::new("SET").arg("key").arg(vec![b'x'; 16 * 1024]);
    let mut operation = Box::pin(control.skip(request, deadline()));
    tokio::select! {
        result = &mut operation => panic!("large skip unexpectedly finished: {result:?}"),
        seen = seen_rx => seen.unwrap(),
    }
    drop(operation);
    let _ = cancel_tx.send(());
    assert!(matches!(
        control
            .set_mode(ReplyMode::On, deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Closed
    ));
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn generic_shared_lane_refuses_all_client_reply_actions() {
    let (factory, mut peers, _) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verify(&mut peer).await;
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    });

    let (shared, _) = factory
        .connect(deadline())
        .await
        .unwrap()
        .share(SharedConfig::default());
    for mode in ["ON", "OFF", "SKIP"] {
        let error = shared
            .run(Request::new("CLIENT").arg("REPLY").arg(mode), deadline())
            .await
            .unwrap_err();
        assert!(matches!(error.kind(), Kind::Refused(_)), "{mode}");
    }
    drop(shared);
    server.await.unwrap();
}
