//! Synthetic RESP2 client tracking over two verified exclusive sockets.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Invalidation, InvalidationLifecycle,
    InvalidationReader, Kind, Login, Place, Request, TrackingConfig, TrackingData, TrackingMode,
    TrackingOptions, Value, Verify,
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

struct Ping(&'static str);

impl Verify for Ping {
    type Identity = &'static str;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        let reply = connection.run(Request::new("PING")).await?;
        if matches!(reply.value(), Value::Status(b"PONG")) {
            Ok(self.0)
        } else {
            Err(Error::refused("the synthetic endpoint did not answer PONG"))
        }
    }
}

fn factory(
    identity: &'static str,
) -> (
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
            Ping(identity),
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

async fn subscribe(peer: &mut DuplexStream, client_id: &[u8]) {
    verify(peer).await;
    expect(peer, b"*2\r\n$6\r\nCLIENT\r\n$2\r\nID\r\n").await;
    let mut reply = b":".to_vec();
    reply.extend_from_slice(client_id);
    reply.extend_from_slice(b"\r\n");
    peer.write_all(&reply).await.unwrap();
    expect(
        peer,
        b"*2\r\n$9\r\nSUBSCRIBE\r\n$20\r\n__redis__:invalidate\r\n",
    )
    .await;
    peer.write_all(b"*3\r\n$9\r\nsubscribe\r\n$20\r\n__redis__:invalidate\r\n:1\r\n")
        .await
        .unwrap();
}

async fn setup_pair(
    factory: &Factory<Ping, Door>,
    config: TrackingConfig,
) -> (
    TrackingData<DuplexStream, &'static str>,
    InvalidationReader<DuplexStream>,
) {
    let invalidations = factory
        .connect(deadline())
        .await
        .unwrap()
        .client_invalidations(config, deadline())
        .await
        .unwrap();
    factory
        .connect(deadline())
        .await
        .unwrap()
        .client_tracking(invalidations, config, deadline())
        .await
        .unwrap()
        .split()
}

async fn setup_pair_with_options(
    factory: &Factory<Ping, Door>,
    config: TrackingConfig,
    options: TrackingOptions,
) -> (
    TrackingData<DuplexStream, &'static str>,
    InvalidationReader<DuplexStream>,
) {
    let invalidations = factory
        .connect(deadline())
        .await
        .unwrap()
        .client_invalidations(config, deadline())
        .await
        .unwrap();
    factory
        .connect(deadline())
        .await
        .unwrap()
        .client_tracking_with_options(invalidations, config, options, deadline())
        .await
        .unwrap()
        .split()
}

#[tokio::test]
async fn redirects_to_the_subscribed_client_and_caches_one_same_socket_command() {
    let (factory, mut peers, dials) = factory("verified synthetic Redis");
    let server = tokio::spawn(async move {
        let mut invalidation_peer = peers.recv().await.unwrap();
        verify(&mut invalidation_peer).await;
        expect(
            &mut invalidation_peer,
            b"*2\r\n$6\r\nCLIENT\r\n$2\r\nID\r\n",
        )
        .await;
        invalidation_peer.write_all(b":41\r\n").await.unwrap();
        expect(
            &mut invalidation_peer,
            b"*2\r\n$9\r\nSUBSCRIBE\r\n$20\r\n__redis__:invalidate\r\n",
        )
        .await;
        invalidation_peer
            .write_all(b"*3\r\n$9\r\nsubscribe\r\n$20\r\n__redis__:invalidate\r\n:1\r\n")
            .await
            .unwrap();

        let mut data_peer = peers.recv().await.unwrap();
        verify(&mut data_peer).await;
        expect(
            &mut data_peer,
            b"*6\r\n$6\r\nCLIENT\r\n$8\r\nTRACKING\r\n$2\r\nON\r\n$8\r\nREDIRECT\r\n$2\r\n41\r\n$5\r\nOPTIN\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();
        expect(
            &mut data_peer,
            b"*3\r\n$6\r\nCLIENT\r\n$7\r\nCACHING\r\n$3\r\nYES\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut data_peer, b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n").await;
        data_peer.write_all(b"$1\r\nv\r\n").await.unwrap();

        invalidation_peer
            .write_all(
                b"*3\r\n$7\r\nmessage\r\n$20\r\n__redis__:invalidate\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n*3\r\n$7\r\nmessage\r\n$20\r\n__redis__:invalidate\r\n$-1\r\n",
            )
            .await
            .unwrap();
    });

    let config = TrackingConfig {
        max_invalidated_keys: 2,
        ..TrackingConfig::default()
    };
    let (mut data, mut invalidations) = setup_pair(&factory, config).await;
    assert_eq!(data.identity(), &"verified synthetic Redis");
    let refused = data
        .cache_next(Request::new("GET").arg("k").and("GET").arg("k"), deadline())
        .await
        .unwrap_err();
    assert!(matches!(refused.kind(), Kind::Refused(_)));
    assert!(matches!(
        data.cache_next(Request::new("GET").arg("k"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"v")
    ));
    assert_eq!(
        invalidations.next(deadline()).await.unwrap(),
        Invalidation::Keys(vec![b"a".to_vec(), b"b".to_vec()])
    );
    assert_eq!(
        invalidations.next(deadline()).await.unwrap(),
        Invalidation::All
    );
    assert_eq!(dials.load(Ordering::Relaxed), 2);
    server.await.unwrap();
}

#[tokio::test]
async fn default_tracking_uses_the_owned_socket_and_off_wakes_the_invalidation_reader() {
    let (factory, mut peers, _) = factory("verified synthetic Redis");
    let server = tokio::spawn(async move {
        let mut invalidation_peer = peers.recv().await.unwrap();
        subscribe(&mut invalidation_peer, b"23").await;

        let mut data_peer = peers.recv().await.unwrap();
        verify(&mut data_peer).await;
        expect(
            &mut data_peer,
            b"*5\r\n$6\r\nCLIENT\r\n$8\r\nTRACKING\r\n$2\r\nON\r\n$8\r\nREDIRECT\r\n$2\r\n23\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut data_peer, b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n").await;
        data_peer.write_all(b"$1\r\nv\r\n").await.unwrap();
        expect(
            &mut data_peer,
            b"*3\r\n$6\r\nCLIENT\r\n$8\r\nTRACKING\r\n$3\r\nOFF\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();
        let mut byte = [0];
        assert_eq!(data_peer.read(&mut byte).await.unwrap(), 0);
        assert_eq!(invalidation_peer.read(&mut byte).await.unwrap(), 0);
    });

    let options = TrackingOptions::new(TrackingMode::Default);
    let (mut data, mut invalidations) =
        setup_pair_with_options(&factory, TrackingConfig::default(), options).await;
    assert_eq!(data.invalidation_lifecycle(), InvalidationLifecycle::Active);
    assert!(matches!(
        data.run(Request::new("GET").arg("k"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"v")
    ));

    let mut pending = Box::pin(invalidations.next(deadline()));
    tokio::select! {
        biased;
        result = &mut pending => panic!("invalidation read was not pending: {result:?}"),
        () = tokio::task::yield_now() => {}
    }
    data.disable(deadline()).await.unwrap();
    assert_eq!(
        data.invalidation_lifecycle(),
        InvalidationLifecycle::Disabled
    );
    assert!(matches!(pending.await.unwrap_err().kind(), Kind::Closed));
    assert_eq!(invalidations.lifecycle(), InvalidationLifecycle::Disabled);
    server.await.unwrap();
}

#[tokio::test]
async fn optout_caching_no_applies_to_exactly_the_following_command() {
    let (factory, mut peers, _) = factory("verified synthetic Redis");
    let server = tokio::spawn(async move {
        let mut invalidation_peer = peers.recv().await.unwrap();
        subscribe(&mut invalidation_peer, b"31").await;
        let mut data_peer = peers.recv().await.unwrap();
        verify(&mut data_peer).await;
        expect(
            &mut data_peer,
            b"*6\r\n$6\r\nCLIENT\r\n$8\r\nTRACKING\r\n$2\r\nON\r\n$8\r\nREDIRECT\r\n$2\r\n31\r\n$6\r\nOPTOUT\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();
        expect(
            &mut data_peer,
            b"*3\r\n$6\r\nCLIENT\r\n$7\r\nCACHING\r\n$2\r\nNO\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut data_peer, b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n").await;
        data_peer.write_all(b"$1\r\nv\r\n").await.unwrap();
    });

    let options = TrackingOptions::new(TrackingMode::OptOut);
    let (mut data, _invalidations) =
        setup_pair_with_options(&factory, TrackingConfig::default(), options).await;
    assert!(matches!(
        data.cache_next(Request::new("GET").arg("wrong"), deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Refused(_)
    ));
    assert!(matches!(
        data.do_not_cache_next(Request::new("GET").arg("k"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"v")
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn broadcast_tracking_preserves_binary_prefixes_and_noloop_on_wire() {
    let (factory, mut peers, _) = factory("verified synthetic Redis");
    let server = tokio::spawn(async move {
        let mut invalidation_peer = peers.recv().await.unwrap();
        subscribe(&mut invalidation_peer, b"32").await;
        let mut data_peer = peers.recv().await.unwrap();
        verify(&mut data_peer).await;
        expect(
            &mut data_peer,
            b"*9\r\n$6\r\nCLIENT\r\n$8\r\nTRACKING\r\n$2\r\nON\r\n$8\r\nREDIRECT\r\n$2\r\n32\r\n$5\r\nBCAST\r\n$6\r\nPREFIX\r\n$3\r\n\0a\xff\r\n$6\r\nNOLOOP\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();
        expect(&mut data_peer, b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n").await;
        data_peer.write_all(b"$1\r\nv\r\n").await.unwrap();
    });

    let options = TrackingOptions::new(TrackingMode::Broadcast {
        prefixes: vec![vec![0, b'a', 0xff]],
    })
    .no_loop();
    let (mut data, _invalidations) =
        setup_pair_with_options(&factory, TrackingConfig::default(), options).await;
    assert!(matches!(
        data.run(Request::new("GET").arg("k"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"v")
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn oversized_broadcast_prefixes_are_refused_before_tracking_bytes_are_written() {
    let (factory, mut peers, _) = factory("verified synthetic Redis");
    let server = tokio::spawn(async move {
        let mut invalidation_peer = peers.recv().await.unwrap();
        subscribe(&mut invalidation_peer, b"34").await;
        let mut data_peer = peers.recv().await.unwrap();
        verify(&mut data_peer).await;
        let mut byte = [0];
        assert_eq!(data_peer.read(&mut byte).await.unwrap(), 0);
        assert_eq!(invalidation_peer.read(&mut byte).await.unwrap(), 0);
    });

    let config = TrackingConfig {
        max_command_bytes: 128,
        ..TrackingConfig::default()
    };
    let invalidations = factory
        .connect(deadline())
        .await
        .unwrap()
        .client_invalidations(config, deadline())
        .await
        .unwrap();
    let error = factory
        .connect(deadline())
        .await
        .unwrap()
        .client_tracking_with_options(
            invalidations,
            config,
            TrackingOptions::new(TrackingMode::Broadcast {
                prefixes: vec![vec![0; 4096]],
            }),
            deadline(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), Kind::TooLarge));
    server.await.unwrap();
}

#[tokio::test]
async fn cancelling_a_data_exchange_retires_both_handles_without_replay() {
    let (factory, mut peers, dials) = factory("verified synthetic Redis");
    let server = tokio::spawn(async move {
        let mut invalidation_peer = peers.recv().await.unwrap();
        verify(&mut invalidation_peer).await;
        expect(
            &mut invalidation_peer,
            b"*2\r\n$6\r\nCLIENT\r\n$2\r\nID\r\n",
        )
        .await;
        invalidation_peer.write_all(b":7\r\n").await.unwrap();
        expect(
            &mut invalidation_peer,
            b"*2\r\n$9\r\nSUBSCRIBE\r\n$20\r\n__redis__:invalidate\r\n",
        )
        .await;
        invalidation_peer
            .write_all(b"*3\r\n$9\r\nsubscribe\r\n$20\r\n__redis__:invalidate\r\n:1\r\n")
            .await
            .unwrap();

        let mut data_peer = peers.recv().await.unwrap();
        verify(&mut data_peer).await;
        expect(
            &mut data_peer,
            b"*6\r\n$6\r\nCLIENT\r\n$8\r\nTRACKING\r\n$2\r\nON\r\n$8\r\nREDIRECT\r\n$1\r\n7\r\n$5\r\nOPTIN\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();
        expect(
            &mut data_peer,
            b"*3\r\n$6\r\nCLIENT\r\n$7\r\nCACHING\r\n$3\r\nYES\r\n",
        )
        .await;

        let mut byte = [0];
        assert_eq!(data_peer.read(&mut byte).await.unwrap(), 0);
        assert_eq!(invalidation_peer.read(&mut byte).await.unwrap(), 0);
    });

    let (mut data, mut invalidations) = setup_pair(&factory, TrackingConfig::default()).await;
    let mut pending = Box::pin(data.cache_next(Request::new("GET").arg("k"), deadline()));
    tokio::select! {
        biased;
        reply = &mut pending => panic!("uncancelled data command returned: {reply:?}"),
        () = tokio::task::yield_now() => {}
    }
    drop(pending);
    assert_eq!(data.invalidation_lifecycle(), InvalidationLifecycle::Lost);
    assert!(matches!(
        invalidations.next(deadline()).await.unwrap_err().kind(),
        Kind::Closed
    ));
    assert!(matches!(
        data.cache_next(Request::new("GET").arg("k"), deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Closed
    ));
    assert_eq!(dials.load(Ordering::Relaxed), 2);
    server.await.unwrap();
}

#[tokio::test]
async fn cancelling_an_invalidation_read_disables_cached_reads() {
    let (factory, mut peers, dials) = factory("verified synthetic Redis");
    let server = tokio::spawn(async move {
        let mut invalidation_peer = peers.recv().await.unwrap();
        verify(&mut invalidation_peer).await;
        expect(
            &mut invalidation_peer,
            b"*2\r\n$6\r\nCLIENT\r\n$2\r\nID\r\n",
        )
        .await;
        invalidation_peer.write_all(b":8\r\n").await.unwrap();
        expect(
            &mut invalidation_peer,
            b"*2\r\n$9\r\nSUBSCRIBE\r\n$20\r\n__redis__:invalidate\r\n",
        )
        .await;
        invalidation_peer
            .write_all(b"*3\r\n$9\r\nsubscribe\r\n$20\r\n__redis__:invalidate\r\n:1\r\n")
            .await
            .unwrap();

        let mut data_peer = peers.recv().await.unwrap();
        verify(&mut data_peer).await;
        expect(
            &mut data_peer,
            b"*6\r\n$6\r\nCLIENT\r\n$8\r\nTRACKING\r\n$2\r\nON\r\n$8\r\nREDIRECT\r\n$1\r\n8\r\n$5\r\nOPTIN\r\n",
        )
        .await;
        data_peer.write_all(b"+OK\r\n").await.unwrap();

        let mut byte = [0];
        assert_eq!(invalidation_peer.read(&mut byte).await.unwrap(), 0);
        assert_eq!(data_peer.read(&mut byte).await.unwrap(), 0);
    });

    let (mut data, mut invalidations) = setup_pair(&factory, TrackingConfig::default()).await;
    let mut pending = Box::pin(invalidations.next(deadline()));
    tokio::select! {
        biased;
        reply = &mut pending => panic!("uncancelled invalidation read returned: {reply:?}"),
        () = tokio::task::yield_now() => {}
    }
    drop(pending);
    assert_eq!(invalidations.lifecycle(), InvalidationLifecycle::Lost);
    assert!(matches!(
        data.cache_next(Request::new("GET").arg("k"), deadline())
            .await
            .unwrap_err()
            .kind(),
        Kind::Closed
    ));
    assert_eq!(dials.load(Ordering::Relaxed), 2);
    server.await.unwrap();
}

#[tokio::test]
async fn verified_redirect_identity_must_match() {
    let (invalidation_factory, mut invalidation_peers, _) = factory("redis one");
    let (data_factory, mut data_peers, _) = factory("redis two");
    let invalidation_server = tokio::spawn(async move {
        let mut peer = invalidation_peers.recv().await.unwrap();
        verify(&mut peer).await;
        expect(&mut peer, b"*2\r\n$6\r\nCLIENT\r\n$2\r\nID\r\n").await;
        peer.write_all(b":9\r\n").await.unwrap();
        expect(
            &mut peer,
            b"*2\r\n$9\r\nSUBSCRIBE\r\n$20\r\n__redis__:invalidate\r\n",
        )
        .await;
        peer.write_all(b"*3\r\n$9\r\nsubscribe\r\n$20\r\n__redis__:invalidate\r\n:1\r\n")
            .await
            .unwrap();
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });
    let data_server = tokio::spawn(async move {
        let mut peer = data_peers.recv().await.unwrap();
        verify(&mut peer).await;
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    });

    let invalidations = invalidation_factory
        .connect(deadline())
        .await
        .unwrap()
        .client_invalidations(TrackingConfig::default(), deadline())
        .await
        .unwrap();
    let error = data_factory
        .connect(deadline())
        .await
        .unwrap()
        .client_tracking(invalidations, TrackingConfig::default(), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), Kind::Refused(_)));
    invalidation_server.await.unwrap();
    data_server.await.unwrap();
}

#[test]
fn tracking_and_adjacent_connection_modes_stay_refused_on_generic_lanes() {
    for request in [
        Request::new("CLIENT")
            .arg("TRACKING")
            .arg("ON")
            .arg("REDIRECT")
            .arg("1"),
        Request::new("CLIENT").arg("CACHING").arg("YES"),
        Request::new("CLIENT").arg("CACHING").arg("NO"),
        Request::new("CLIENT").arg("TRACKING").arg("OFF"),
        Request::new("CLIENT").arg("NO-EVICT").arg("ON"),
        Request::new("CLIENT").arg("NO-TOUCH").arg("ON"),
        Request::new("SCRIPT").arg("DEBUG").arg("SYNC"),
    ] {
        assert_eq!(request.place(), Place::Refused);
    }
}
