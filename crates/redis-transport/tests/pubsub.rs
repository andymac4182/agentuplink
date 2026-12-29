//! Synthetic RESP2 subscription streams over verified duplex connections.

use std::time::Duration;

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Kind, Login, PubSubConfig, PubSubFrameKind,
    PubSubMode, Request, SharedConfig, Value, Verify,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    time::Instant,
};

const SECOND: Duration = Duration::from_secs(1);

struct Door(UnboundedSender<DuplexStream>);

impl Dial for Door {
    type Stream = DuplexStream;

    async fn dial(&self, _: Instant) -> Result<DuplexStream, Error> {
        let (ours, theirs) = duplex(4096);
        self.0.send(theirs).unwrap();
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

fn factory() -> (Factory<Ping, Door>, UnboundedReceiver<DuplexStream>) {
    let (sender, peers) = unbounded_channel();
    (
        Factory::new(
            Door(sender),
            Login::default(),
            Ping,
            ConnectConfig::default(),
        ),
        peers,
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

fn encode_subscription(command: &[u8], subject: &[u8]) -> Vec<u8> {
    let mut wire = format!("*2\r\n${}\r\n", command.len()).into_bytes();
    wire.extend_from_slice(command);
    wire.extend_from_slice(format!("\r\n${}\r\n", subject.len()).as_bytes());
    wire.extend_from_slice(subject);
    wire.extend_from_slice(b"\r\n");
    wire
}

async fn verified(peer: &mut DuplexStream) {
    expect(peer, b"*1\r\n$4\r\nPING\r\n").await;
    peer.write_all(b"+PONG\r\n").await.unwrap();
}

#[tokio::test]
async fn publish_stays_shared_while_subscribers_use_an_exclusive_socket() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut subscriber = peers.recv().await.unwrap();
        verified(&mut subscriber).await;
        expect(
            &mut subscriber,
            b"*2\r\n$9\r\nSUBSCRIBE\r\n$6\r\nevents\r\n",
        )
        .await;
        subscriber
            .write_all(b"*3\r\n$9\r\nsubscribe\r\n$6\r\nevents\r\n:1\r\n")
            .await
            .unwrap();

        let mut producer = peers.recv().await.unwrap();
        verified(&mut producer).await;
        expect(
            &mut producer,
            b"*3\r\n$7\r\nPUBLISH\r\n$6\r\nevents\r\n$7\r\npayload\r\n",
        )
        .await;
        producer.write_all(b":1\r\n").await.unwrap();
        subscriber
            .write_all(b"*3\r\n$7\r\nmessage\r\n$6\r\nevents\r\n$7\r\npayload\r\n")
            .await
            .unwrap();

        expect(
            &mut subscriber,
            b"*2\r\n$11\r\nUNSUBSCRIBE\r\n$6\r\nevents\r\n",
        )
        .await;
        subscriber
            .write_all(b"*3\r\n$11\r\nunsubscribe\r\n$6\r\nevents\r\n:0\r\n")
            .await
            .unwrap();
    });

    let mut subscriber = factory
        .connect(deadline())
        .await
        .unwrap()
        .pubsub(PubSubConfig::default());
    assert_eq!(subscriber.identity(), &"verified synthetic Redis");
    subscriber
        .subscribe(PubSubMode::Channels, &[b"events".as_slice()], deadline())
        .await
        .unwrap();
    let ack = subscriber.next(deadline()).await.unwrap();
    assert_eq!(
        ack.kind(),
        PubSubFrameKind::Subscribed(PubSubMode::Channels)
    );

    let (producer, _) = factory
        .connect(deadline())
        .await
        .unwrap()
        .share(SharedConfig::default());
    let reply = producer
        .run(
            Request::new("PUBLISH").arg("events").arg("payload"),
            deadline(),
        )
        .await
        .unwrap();
    assert!(matches!(reply.value(), Value::Integer(1)));

    let message = subscriber.next(deadline()).await.unwrap();
    assert_eq!(
        message.kind(),
        PubSubFrameKind::Message(PubSubMode::Channels)
    );
    let Value::Array(mut fields) = message.value() else {
        panic!("message must be a RESP2 array")
    };
    assert!(matches!(fields.next(), Some(Value::Bulk(b"message"))));
    assert!(matches!(fields.next(), Some(Value::Bulk(b"events"))));
    assert!(matches!(fields.next(), Some(Value::Bulk(b"payload"))));

    subscriber
        .unsubscribe(PubSubMode::Channels, &[b"events".as_slice()], deadline())
        .await
        .unwrap();
    let ack = subscriber.next(deadline()).await.unwrap();
    assert_eq!(
        ack.kind(),
        PubSubFrameKind::Unsubscribed(PubSubMode::Channels)
    );
    assert_eq!(subscriber.active_subscriptions(), 0);
    server.await.unwrap();
}

#[tokio::test]
async fn pattern_and_shard_subscriptions_use_their_resp2_wire_shapes() {
    for (mode, command, subject, ack, message, frame, unsubscribe, unsub_ack) in [
        (
            PubSubMode::Patterns,
            b"PSUBSCRIBE".as_slice(),
            b"news:*".as_slice(),
            b"*3\r\n$10\r\npsubscribe\r\n$6\r\nnews:*\r\n:1\r\n".as_slice(),
            b"*4\r\n$8\r\npmessage\r\n$6\r\nnews:*\r\n$5\r\nnews1\r\n$2\r\nhi\r\n".as_slice(),
            PubSubFrameKind::Message(PubSubMode::Patterns),
            b"PUNSUBSCRIBE".as_slice(),
            b"*3\r\n$12\r\npunsubscribe\r\n$6\r\nnews:*\r\n:0\r\n".as_slice(),
        ),
        (
            PubSubMode::Shards,
            b"SSUBSCRIBE".as_slice(),
            b"shard-a".as_slice(),
            b"*3\r\n$10\r\nssubscribe\r\n$7\r\nshard-a\r\n:1\r\n".as_slice(),
            b"*3\r\n$8\r\nsmessage\r\n$7\r\nshard-a\r\n$2\r\nhi\r\n".as_slice(),
            PubSubFrameKind::Message(PubSubMode::Shards),
            b"SUNSUBSCRIBE".as_slice(),
            b"*3\r\n$12\r\nsunsubscribe\r\n$7\r\nshard-a\r\n:0\r\n".as_slice(),
        ),
    ] {
        let (factory, mut peers) = factory();
        let server = tokio::spawn(async move {
            let mut peer = peers.recv().await.unwrap();
            verified(&mut peer).await;
            let request = encode_subscription(command, subject);
            expect(&mut peer, &request).await;
            let frames = [ack, message].concat();
            peer.write_all(&frames).await.unwrap();

            let request = encode_subscription(unsubscribe, subject);
            expect(&mut peer, &request).await;
            peer.write_all(unsub_ack).await.unwrap();
        });

        let mut subscriber = factory
            .connect(deadline())
            .await
            .unwrap()
            .pubsub(PubSubConfig::default());
        subscriber
            .subscribe(mode, &[subject], deadline())
            .await
            .unwrap();
        assert_eq!(
            subscriber.next(deadline()).await.unwrap().kind(),
            match mode {
                PubSubMode::Patterns => PubSubFrameKind::Subscribed(PubSubMode::Patterns),
                PubSubMode::Shards => PubSubFrameKind::Subscribed(PubSubMode::Shards),
                PubSubMode::Channels => unreachable!(),
            }
        );
        assert_eq!(subscriber.next(deadline()).await.unwrap().kind(), frame);
        subscriber
            .unsubscribe(mode, &[subject], deadline())
            .await
            .unwrap();
        assert_eq!(
            subscriber.next(deadline()).await.unwrap().kind(),
            PubSubFrameKind::Unsubscribed(mode)
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn a_cancelled_subscription_read_retires_the_socket() {
    let (factory, mut peers) = factory();
    let server = tokio::spawn(async move {
        let mut peer = peers.recv().await.unwrap();
        verified(&mut peer).await;
        expect(&mut peer, &encode_subscription(b"SUBSCRIBE", b"events")).await;
        peer.write_all(b"*3\r\n$9\r\nsubscribe\r\n$6\r\nevents\r\n:1\r\n")
            .await
            .unwrap();
        let mut byte = [0];
        let read = tokio::time::timeout(SECOND, peer.read(&mut byte)).await;
        assert_eq!(
            read.expect("cancelled read left the socket open").unwrap(),
            0
        );
    });

    let mut subscriber = factory
        .connect(deadline())
        .await
        .unwrap()
        .pubsub(PubSubConfig::default());
    subscriber
        .subscribe(PubSubMode::Channels, &[b"events"], deadline())
        .await
        .unwrap();
    subscriber.next(deadline()).await.unwrap();
    tokio::select! {
        biased;
        unexpected = subscriber.next(deadline()) => panic!("unexpected frame: {unexpected:?}"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(subscriber.active_subscriptions(), 0);
    assert!(matches!(
        subscriber.next(deadline()).await.unwrap_err().kind(),
        Kind::Closed
    ));
    server.await.unwrap();
}

#[test]
fn pubsub_requests_remain_refused_on_generic_shared_classification() {
    for name in [
        "SUBSCRIBE",
        "UNSUBSCRIBE",
        "PSUBSCRIBE",
        "PUNSUBSCRIBE",
        "SSUBSCRIBE",
        "SUNSUBSCRIBE",
    ] {
        assert_eq!(Request::new(name).place(), redis_transport::Place::Refused);
    }
    for name in ["MONITOR", "SYNC", "PSYNC", "READONLY", "READWRITE"] {
        assert_eq!(Request::new(name).place(), redis_transport::Place::Refused);
    }
    assert_eq!(
        Request::new("PUBLISH").place(),
        redis_transport::Place::Shared
    );
}
