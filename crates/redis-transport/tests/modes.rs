//! Dedicated RESP2 connection modes against a scripted in-memory peer.

use std::time::Duration;

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Kind, Login, Place, Request, Sent, Value, Verify,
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
