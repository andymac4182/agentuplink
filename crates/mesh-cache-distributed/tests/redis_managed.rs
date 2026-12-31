//! Deterministic cache/Owner recovery cases over synthetic RESP2 duplex peers.
use mesh_cache::store::Store;
use meshmallow_cache_distributed::redis::{RedisError, RedisStore, TransportError};
use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Login, Owner, OwnerConfig, Request, SharedConfig,
    Value, Verify,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::{Notify, mpsc},
    time::{Instant, advance, sleep},
};

const RESP_QUEUE: usize = 2 << 20;

struct Door {
    peers: mpsc::UnboundedSender<DuplexStream>,
    dials: Arc<AtomicUsize>,
    hold_replacement: bool,
    replacement_started: Arc<Notify>,
    release_replacement: Arc<Notify>,
}

impl Dial for Door {
    type Stream = DuplexStream;

    async fn dial(&self, deadline: Instant) -> Result<DuplexStream, Error> {
        let dial = self.dials.fetch_add(1, Ordering::SeqCst) + 1;
        if dial == 2 && self.hold_replacement {
            self.replacement_started.notify_one();
            tokio::select! {
                () = self.release_replacement.notified() => {}
                () = tokio::time::sleep_until(deadline) => {
                    return Err(Error::refused("synthetic replacement held past deadline"));
                }
            }
        }
        if deadline <= Instant::now() {
            return Err(Error::refused("synthetic dial deadline"));
        }
        let (client, peer) = duplex(RESP_QUEUE);
        self.peers
            .send(peer)
            .map_err(|_| Error::refused("synthetic test ended"))?;
        Ok(client)
    }
}

struct Ready;

impl Verify for Ready {
    type Identity = ();

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), Error> {
        let reply = connection.run(Request::new("PING")).await?;
        match reply.value() {
            Value::Status(b"PONG") => Ok(()),
            _ => Err(Error::refused("synthetic peer did not answer PONG")),
        }
    }
}

fn owner(
    hold_replacement: bool,
    retries: usize,
) -> (
    Owner,
    mpsc::UnboundedReceiver<DuplexStream>,
    Arc<AtomicUsize>,
    Arc<Notify>,
    Arc<Notify>,
) {
    let (sender, peers) = mpsc::unbounded_channel();
    let dials = Arc::new(AtomicUsize::new(0));
    let replacement_started = Arc::new(Notify::new());
    let release_replacement = Arc::new(Notify::new());
    let factory = Arc::new(Factory::new(
        Door {
            peers: sender,
            dials: Arc::clone(&dials),
            hold_replacement,
            replacement_started: Arc::clone(&replacement_started),
            release_replacement: Arc::clone(&release_replacement),
        },
        Login::default(),
        Ready,
        ConnectConfig::default(),
    ));
    let owner = Owner::new(
        factory,
        OwnerConfig {
            lanes: 1,
            waiting: 32,
            retries,
            shared: SharedConfig {
                batches: 1,
                far_batches: 1,
                queue_bytes: RESP_QUEUE,
                ..SharedConfig::default()
            },
            ..OwnerConfig::default()
        },
    );
    (
        owner,
        peers,
        dials,
        replacement_started,
        release_replacement,
    )
}

async fn ready_peer(peers: &mut mpsc::UnboundedReceiver<DuplexStream>) -> DuplexStream {
    let mut peer = peers.recv().await.expect("owner did not dial");
    assert_eq!(command(&mut peer).await, [b"PING".to_vec()]);
    peer.write_all(b"+PONG\r\n").await.unwrap();
    peer
}

async fn command(peer: &mut DuplexStream) -> Vec<Vec<u8>> {
    assert_eq!(peer.read_u8().await.unwrap(), b'*');
    let count = number_line(peer).await;
    let mut words = Vec::with_capacity(count);
    for _ in 0..count {
        assert_eq!(peer.read_u8().await.unwrap(), b'$');
        let len = number_line(peer).await;
        let mut word = vec![0; len];
        peer.read_exact(&mut word).await.unwrap();
        let mut ending = [0; 2];
        peer.read_exact(&mut ending).await.unwrap();
        assert_eq!(ending, *b"\r\n");
        words.push(word);
    }
    words
}

async fn number_line(peer: &mut DuplexStream) -> usize {
    let mut line = Vec::new();
    loop {
        let byte = peer.read_u8().await.unwrap();
        if byte == b'\n' {
            assert_eq!(line.pop(), Some(b'\r'));
            return std::str::from_utf8(&line).unwrap().parse().unwrap();
        }
        line.push(byte);
    }
}

fn physical(namespace: &[u8], key: &[u8]) -> Vec<u8> {
    let mut physical = b"mesh-cache\x01".to_vec();
    physical.extend_from_slice(&(namespace.len() as u32).to_be_bytes());
    physical.extend_from_slice(namespace);
    physical.extend_from_slice(key);
    physical
}

const READ_SCRIPT: &[u8] = br#"local t=redis.call('PTTL',KEYS[1])
if t<=0 then return false end
local v=redis.call('GETRANGE',KEYS[1],0,ARGV[1])
if #v>tonumber(ARGV[1]) then return -1 end
return {t,v}"#;

#[tokio::test(start_paused = true)]
async fn concurrent_managed_reads_share_one_bounded_replacement() {
    let (owner, mut peers, dials, _, _) = owner(false, 1);
    let store = RedisStore::with_owner(owner, b"managed", 32, 8).unwrap();
    let keys = [b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()];
    let tasks: Vec<_> = keys
        .iter()
        .cloned()
        .map(|key| {
            let store = store.clone();
            tokio::spawn(async move { store.get(&key).await })
        })
        .collect();

    let mut first = ready_peer(&mut peers).await;
    for _ in &keys {
        let read = command(&mut first).await;
        assert_eq!(read[0], b"EVAL");
    }
    drop(first);

    let mut replacement = ready_peer(&mut peers).await;
    let mut seen = Vec::new();
    for _ in &keys {
        let read = command(&mut replacement).await;
        assert_eq!(read[0], b"EVAL");
        seen.push(read[3].clone());
        replacement
            .write_all(b"*2\r\n:10000\r\n$1\r\nv\r\n")
            .await
            .unwrap();
    }
    let mut expected: Vec<_> = keys.iter().map(|key| physical(b"managed", key)).collect();
    expected.sort();
    seen.sort();
    assert_eq!(seen, expected);

    for task in tasks {
        assert_eq!(task.await.unwrap().unwrap().unwrap().value.as_ref(), b"v");
    }
    assert_eq!(dials.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn cancelled_waiter_is_not_sent_after_a_managed_replacement() {
    let (owner, mut peers, dials, replacement_started, release_replacement) = owner(true, 1);
    let diagnostics = owner.diagnostics();
    let store = RedisStore::with_owner(owner, b"cancel", 32, 8).unwrap();
    let first_store = store.clone();
    let first_task = tokio::spawn(async move { first_store.get(b"retry").await });

    let mut first = ready_peer(&mut peers).await;
    assert_eq!(command(&mut first).await[0], b"EVAL");
    drop(first);
    replacement_started.notified().await;

    let active_before = diagnostics.snapshot().active_requests.current;
    let cancelled_store = store.clone();
    let cancelled = tokio::spawn(async move { cancelled_store.get(b"cancelled").await });
    let mut admitted = false;
    for _ in 0..16 {
        if diagnostics.snapshot().active_requests.current > active_before {
            admitted = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(admitted, "cancelled caller did not reach Owner admission");
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    release_replacement.notify_one();

    let mut replacement = ready_peer(&mut peers).await;
    let read = command(&mut replacement).await;
    assert_eq!(read[0], b"EVAL");
    assert_eq!(read[3], physical(b"cancel", b"retry"));
    replacement
        .write_all(b"*2\r\n:1000\r\n$1\r\nr\r\n")
        .await
        .unwrap();
    assert_eq!(
        first_task.await.unwrap().unwrap().unwrap().value.as_ref(),
        b"r"
    );

    tokio::select! {
        unexpected = command(&mut replacement) => {
            panic!("cancelled read reached the replacement: {unexpected:?}");
        }
        () = sleep(Duration::from_millis(1)) => {}
    }
    assert_eq!(dials.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn uncertain_put_and_invalidation_each_have_one_effect() {
    let (owner, mut peers, dials, _, _) = owner(false, 1);
    let store = RedisStore::with_owner(owner, b"writes", 32, 8).unwrap();
    let sets = Arc::new(AtomicUsize::new(0));
    let deletes = Arc::new(AtomicUsize::new(0));

    let put_store = store.clone();
    let put = tokio::spawn(async move { put_store.put(b"k", b"v", Duration::from_secs(10)).await });
    let mut first = ready_peer(&mut peers).await;
    let set = command(&mut first).await;
    assert_eq!(set[0], b"SET");
    assert_eq!(set[1], physical(b"writes", b"k"));
    assert_eq!(set[2], b"v");
    assert_eq!(set[3], b"PX");
    sets.fetch_add(1, Ordering::SeqCst);
    drop(first); // The synthetic server committed SET and lost its reply.
    assert_eq!(
        put.await.unwrap(),
        Err(RedisError::Transport(TransportError::OutcomeUnknown))
    );
    assert_eq!(sets.load(Ordering::SeqCst), 1);

    let get_store = store.clone();
    let get = tokio::spawn(async move { get_store.get(b"k").await });
    let mut second = ready_peer(&mut peers).await;
    let read = command(&mut second).await;
    assert_eq!(read[0], b"EVAL");
    assert_eq!(read[3], physical(b"writes", b"k"));
    assert_eq!(sets.load(Ordering::SeqCst), 1);
    second
        .write_all(b"*2\r\n:10000\r\n$1\r\nv\r\n")
        .await
        .unwrap();
    assert_eq!(get.await.unwrap().unwrap().unwrap().value.as_ref(), b"v");

    let invalidate_store = store.clone();
    let invalidate = tokio::spawn(async move { invalidate_store.invalidate(b"k").await });
    let del = command(&mut second).await;
    assert_eq!(del, [b"DEL".to_vec(), physical(b"writes", b"k")]);
    deletes.fetch_add(1, Ordering::SeqCst);
    drop(second); // The synthetic server committed DEL and lost its reply.
    assert_eq!(
        invalidate.await.unwrap(),
        Err(RedisError::Transport(TransportError::OutcomeUnknown))
    );
    assert_eq!(deletes.load(Ordering::SeqCst), 1);

    let final_store = store.clone();
    let final_get = tokio::spawn(async move { final_store.get(b"k").await });
    let mut third = ready_peer(&mut peers).await;
    let read = command(&mut third).await;
    assert_eq!(read[0], b"EVAL");
    assert_eq!(read[3], physical(b"writes", b"k"));
    assert_eq!(sets.load(Ordering::SeqCst), 1);
    assert_eq!(deletes.load(Ordering::SeqCst), 1);
    third.write_all(b"$-1\r\n").await.unwrap();
    assert!(final_get.await.unwrap().unwrap().is_none());
    assert_eq!(dials.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn managed_prepared_read_retries_an_unknown_read_once() {
    let (owner, mut peers, dials, _, _) = owner(false, 1);
    let store = RedisStore::with_owner(owner, b"prepared", 32, 8)
        .unwrap()
        .with_prepared_scripts();
    let task = tokio::spawn(async move { store.get(b"k").await });

    let mut first = ready_peer(&mut peers).await;
    let first_read = command(&mut first).await;
    assert_eq!(first_read[0], b"EVALSHA");
    assert_eq!(first_read[3], physical(b"prepared", b"k"));
    drop(first); // The pure cache read may have run, but its reply was lost.

    let mut replacement = ready_peer(&mut peers).await;
    let retry = command(&mut replacement).await;
    assert_eq!(retry[0], b"EVALSHA");
    assert_eq!(retry[1], first_read[1]);
    assert_eq!(retry[3], physical(b"prepared", b"k"));
    replacement
        .write_all(b"*2\r\n:1000\r\n$1\r\nv\r\n")
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap().unwrap().value.as_ref(), b"v");
    assert_eq!(dials.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn managed_prepared_read_keeps_one_deadline_through_fallback() {
    let (owner, mut peers, dials, _, _) = owner(false, 0);
    let store = RedisStore::with_owner(owner, b"prepared", 32, 8)
        .unwrap()
        .with_prepared_scripts();
    let task = tokio::spawn(async move { store.get(b"k").await });

    let mut peer = ready_peer(&mut peers).await;
    let evalsha = command(&mut peer).await;
    assert_eq!(evalsha[0], b"EVALSHA");
    assert_eq!(evalsha[1].len(), 40);
    assert_eq!(evalsha[2], b"1");
    assert_eq!(evalsha[3], physical(b"prepared", b"k"));

    advance(Duration::from_millis(1_750)).await;
    peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
    let fallback = command(&mut peer).await;
    assert_eq!(fallback[0], b"EVAL");
    assert_eq!(fallback[1], READ_SCRIPT);
    assert_eq!(fallback[2], b"1");
    assert_eq!(fallback[3], physical(b"prepared", b"k"));

    advance(Duration::from_millis(250)).await;
    let outcome = tokio::time::timeout(Duration::from_millis(10), task)
        .await
        .expect("fallback exceeded the original read deadline")
        .unwrap();
    assert!(matches!(
        outcome,
        Err(RedisError::Transport(TransportError::OutcomeUnknown))
    ));
    assert_eq!(dials.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn managed_prepared_read_falls_back_only_after_noscript_and_keeps_ttl_age() {
    let (owner, mut peers, dials, _, _) = owner(false, 1);
    let store = RedisStore::with_owner(owner, b"prepared", 32, 8)
        .unwrap()
        .with_prepared_scripts();
    let started = Instant::now();
    let task = tokio::spawn(async move { store.get(b"k").await });

    let mut peer = ready_peer(&mut peers).await;
    let evalsha = command(&mut peer).await;
    assert_eq!(evalsha[0], b"EVALSHA");
    peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
    let fallback = command(&mut peer).await;
    assert_eq!(fallback[0], b"EVAL");
    assert_eq!(fallback[1], READ_SCRIPT);

    advance(Duration::from_millis(100)).await;
    peer.write_all(b"*2\r\n:1000\r\n$1\r\nv\r\n").await.unwrap();
    let hit = task.await.unwrap().unwrap().unwrap();
    assert_eq!(hit.value.as_ref(), b"v");
    assert_eq!(hit.expires_at, started + Duration::from_secs(1));
    assert_eq!(dials.load(Ordering::SeqCst), 1);
}
