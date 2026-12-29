//! Synthetic RESP2 MONITOR streams over verified duplex connections.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Kind, LeaseConfig, Leases, Login, MonitorConfig,
    ReplyLimits, Request, SharedConfig, Value, Verify, Violation,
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
        let (ours, theirs) = duplex(4096);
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

async fn verified(peer: &mut DuplexStream) {
    expect(peer, b"*1\r\n$4\r\nPING\r\n").await;
    peer.write_all(b"+PONG\r\n").await.unwrap();
}

async fn monitor(peer: &mut DuplexStream) {
    expect(peer, b"*1\r\n$7\r\nMONITOR\r\n").await;
}

#[tokio::test]
async fn monitor_reuses_the_verified_socket_and_pulls_one_status_at_a_time() {
    let (factory, mut peers, dials) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verified(&mut peer).await;
        monitor(&mut peer).await;
        peer.write_all(
            b"+OK\r\n+1700000000.0 [0 127.0.0.1:6379] \"PING\"\r\n+1700000001.0 [0 127.0.0.1:6379] \"GET key\"\r\n",
        )
        .await
        .unwrap();
    });

    let mut monitor = factory
        .connect(deadline())
        .await
        .unwrap()
        .monitor(MonitorConfig::default());
    assert_eq!(monitor.identity(), &"verified synthetic Redis");
    monitor.start(deadline()).await.unwrap();

    let first = monitor.next(deadline()).await.unwrap();
    assert!(matches!(first.value(), Value::Status(status) if status.ends_with(b"\"PING\"")));
    assert!(!format!("{first:?}").contains("127.0.0.1"));

    let second = monitor.next(deadline()).await.unwrap();
    assert!(matches!(second.value(), Value::Status(status) if status.ends_with(b"\"GET key\"")));
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn monitor_preserves_typed_server_error_from_startup() {
    let (factory, mut peers, dials) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verified(&mut peer).await;
        monitor(&mut peer).await;
        peer.write_all(b"-NOPERM this user cannot run MONITOR\r\n")
            .await
            .unwrap();
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let mut monitor = factory
        .connect(deadline())
        .await
        .unwrap()
        .monitor(MonitorConfig::default());
    let error = monitor.start(deadline()).await.unwrap_err();
    assert!(
        matches!(error.kind(), Kind::Server(server) if server.code() == Some("NOPERM") && server.line().text() == b"NOPERM this user cannot run MONITOR")
    );
    assert_eq!(error.sent(), redis_transport::Sent::Answered);
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    assert!(matches!(
        monitor.start(deadline()).await.unwrap_err().kind(),
        Kind::Closed
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn monitor_rejects_non_status_and_oversized_records_and_retires_the_socket() {
    for (reply, limits, expected) in [
        (
            b":1\r\n".as_slice(),
            ReplyLimits {
                bytes: 64,
                line: 64,
                depth: 1,
                values: 1,
            },
            Violation::Framing,
        ),
        (
            b"+record-too-long\r\n".as_slice(),
            ReplyLimits {
                bytes: 64,
                line: 8,
                depth: 1,
                values: 1,
            },
            Violation::Limit,
        ),
        (
            b"+123456\r\n".as_slice(),
            ReplyLimits {
                bytes: 8,
                line: 64,
                depth: 1,
                values: 1,
            },
            Violation::Limit,
        ),
    ] {
        let (factory, mut peers, dials) = factory();
        let reply = reply.to_vec();
        let server = tokio::spawn(async move {
            let mut peer = peers.recv().await.unwrap();
            verified(&mut peer).await;
            monitor(&mut peer).await;
            peer.write_all(&[b"+OK\r\n".as_slice(), &reply].concat())
                .await
                .unwrap();
            let mut byte = [0];
            assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
        });

        let mut monitor = factory
            .connect(deadline())
            .await
            .unwrap()
            .monitor(MonitorConfig { reply: limits });
        monitor.start(deadline()).await.unwrap();
        let error = monitor.next(deadline()).await.unwrap_err();
        assert!(matches!(error.kind(), Kind::Protocol(found) if *found == expected));
        assert_eq!(dials.load(Ordering::Relaxed), 1);
        assert!(matches!(
            monitor.next(deadline()).await.unwrap_err().kind(),
            Kind::Closed
        ));
        server.await.unwrap();
    }
}

#[tokio::test]
async fn cancelling_monitor_start_drops_its_owned_socket() {
    let (factory, mut peers, dials) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verified(&mut peer).await;
        monitor(&mut peer).await;
        let mut byte = [0];
        let read = tokio::time::timeout(SECOND, peer.read(&mut byte)).await;
        assert_eq!(read.unwrap().unwrap(), 0);
    });

    let mut monitor = factory
        .connect(deadline())
        .await
        .unwrap()
        .monitor(MonitorConfig::default());
    tokio::select! {
        biased;
        result = monitor.start(deadline()) => panic!("start unexpectedly completed: {result:?}"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    assert!(matches!(
        monitor.start(deadline()).await.unwrap_err().kind(),
        Kind::Closed
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn cancelling_monitor_read_drops_its_owned_socket_without_redial() {
    let (factory, mut peers, dials) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verified(&mut peer).await;
        monitor(&mut peer).await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        let mut byte = [0];
        let read = tokio::time::timeout(SECOND, peer.read(&mut byte)).await;
        assert_eq!(read.unwrap().unwrap(), 0);
    });

    let mut monitor = factory
        .connect(deadline())
        .await
        .unwrap()
        .monitor(MonitorConfig::default());
    monitor.start(deadline()).await.unwrap();
    tokio::select! {
        biased;
        result = monitor.next(deadline()) => panic!("next unexpectedly completed: {result:?}"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    assert!(matches!(
        monitor.next(deadline()).await.unwrap_err().kind(),
        Kind::Closed
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn generic_shared_and_leased_requests_continue_to_refuse_monitor() {
    let (factory, mut peers, _) = factory();
    let server = tokio::spawn(async move {
        let mut shared = peers.recv().await.unwrap();
        verified(&mut shared).await;
        expect(&mut shared, b"*1\r\n$4\r\nPING\r\n").await;
        shared.write_all(b"+PONG\r\n").await.unwrap();

        let mut leased = peers.recv().await.unwrap();
        verified(&mut leased).await;
        expect(&mut leased, b"*1\r\n$4\r\nPING\r\n").await;
        leased.write_all(b"+PONG\r\n").await.unwrap();
    });

    let (shared, _) = factory
        .connect(deadline())
        .await
        .unwrap()
        .share(SharedConfig::default());
    assert!(matches!(
        shared
            .run(Request::new("MONITOR"), deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Refused(_)
    ));
    assert!(matches!(
        shared
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));

    let leases = Leases::new(Arc::clone(&factory), LeaseConfig::default());
    let mut lease = leases.lease(deadline()).await.unwrap();
    assert!(matches!(
        lease
            .run(Request::new("MONITOR"), deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Refused(_)
    ));
    assert!(matches!(
        lease
            .run(Request::new("PING"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    drop(lease);
    server.await.unwrap();
}
