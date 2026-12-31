//! Deterministic interleavings. A follower can be notified yet not polled
//! while another caller completes a read or invalidation on the same runtime.
use bytes::Bytes;
use meshmallow_cache_distributed::{
    Hit, MemoryStore, Store,
    layers::{Error, Layered, Limits},
};
use std::{
    future::{Future, pending},
    io,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, advance},
};

const AGE: Duration = Duration::from_millis(50);
const TIMEOUT: Duration = Duration::from_secs(1);
const KEY: &[u8] = b"key";
type Reply = oneshot::Sender<io::Result<Option<Hit>>>;
type Reads = mpsc::UnboundedReceiver<Reply>;

struct Source(mpsc::UnboundedSender<Reply>);

impl Store for Source {
    type Error = io::Error;

    async fn get(&self, _: &[u8]) -> io::Result<Option<Hit>> {
        let (sender, response) = oneshot::channel();
        self.0.send(sender).unwrap();
        response.await.unwrap()
    }

    async fn put(&self, _: &[u8], _: &[u8], _: Duration) -> io::Result<()> {
        pending().await
    }

    async fn invalidate(&self, _: &[u8]) -> io::Result<()> {
        pending().await
    }
}

fn fixture(max_readers: usize, max_per_key: usize) -> (Layered<Source>, Reads) {
    let (backend, reads) = mpsc::unbounded_channel();
    let limits = Limits {
        max_readers,
        max_per_key,
        max_age: AGE,
        timeout: TIMEOUT,
        ..Default::default()
    };
    let memory = MemoryStore::new(1, 8, 1024).unwrap();
    (
        Layered::new(memory, Source(backend), limits).unwrap(),
        reads,
    )
}

fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn hit(value: &'static [u8]) -> Option<Hit> {
    Some(Hit {
        value: Bytes::from_static(value),
        expires_at: Instant::now() + Duration::from_secs(30),
    })
}

#[tokio::test(start_paused = true)]
async fn parked_follower_does_not_pin_a_noncompact_backing_allocation() {
    use std::sync::Arc;

    struct Slab {
        bytes: Vec<u8>,
        _lease: Arc<()>,
    }
    impl AsRef<[u8]> for Slab {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    for invalidate in [false, true] {
        let (cache, mut reads) = fixture(8, 8);
        let mut leader = Box::pin(cache.get(KEY));
        let mut follower = Box::pin(cache.get(KEY));
        assert!(poll(leader.as_mut()).is_pending());
        assert!(poll(follower.as_mut()).is_pending());
        if invalidate {
            cache.invalidate_local(KEY);
        }

        let lease = Arc::new(());
        let marker = Arc::downgrade(&lease);
        let value = Bytes::from_owner(Slab {
            bytes: vec![b'x'; 1024 * 1024],
            _lease: lease,
        })
        .slice(100..101);
        let expires_at = Instant::now() + TIMEOUT;
        reads
            .try_recv()
            .unwrap()
            .send(Ok(Some(Hit { value, expires_at })))
            .unwrap();
        let original = leader.await.unwrap().unwrap();
        assert_eq!(original.expires_at, expires_at);
        if !invalidate {
            let local = cache.get(KEY).await.unwrap().unwrap();
            assert_eq!(local.value.as_ptr(), original.value.as_ptr());
            assert!(local.expires_at < expires_at);
        }
        drop(original);
        cache.invalidate_local(KEY);
        assert!(
            marker.upgrade().is_none(),
            "a parked follower pinned the source slab"
        );

        let answer = follower.await.unwrap().unwrap();
        assert_eq!(answer.value.as_ref(), b"x");
        assert_eq!(answer.expires_at, expires_at);
    }
}

async fn stale_observation(result: io::Result<Option<Hit>>) {
    let (cache, mut reads) = fixture(8, 8);
    let mut leader = Box::pin(cache.get(KEY));
    let mut follower = Box::pin(cache.get(KEY));
    assert!(poll(leader.as_mut()).is_pending());
    assert!(poll(follower.as_mut()).is_pending());
    reads.try_recv().unwrap().send(result).unwrap();
    let expected = leader.await;
    // The delayed follower keeps the old observation alive. Only it and the
    // original leader should be able to consume that observation.
    advance(AGE + Duration::from_millis(1)).await;
    let mut fresh = Box::pin(cache.get(KEY));
    let first_poll = poll(fresh.as_mut());
    assert!(
        first_poll.is_pending(),
        "a late reader reused {first_poll:?}"
    );
    reads.try_recv().unwrap().send(Ok(hit(b"new"))).unwrap();
    assert_eq!(fresh.await.unwrap().unwrap().value, b"new"[..]);
    match (expected, follower.await) {
        (Ok(a), Ok(b)) => assert_eq!(a, b),
        (Err(Error::Backend(a)), Err(Error::Backend(b))) => {
            assert!(std::sync::Arc::ptr_eq(&a, &b));
        }
        other => panic!("original callers did not share their outcome: {other:?}"),
    }
    assert!(reads.is_empty());
}

#[tokio::test(start_paused = true)]
async fn parked_follower_does_not_extend_the_local_max_age() {
    stale_observation(Ok(hit(b"old"))).await;
}

#[tokio::test(start_paused = true)]
async fn parked_follower_does_not_create_a_negative_cache() {
    stale_observation(Ok(None)).await;
}

#[tokio::test(start_paused = true)]
async fn parked_follower_does_not_pin_a_backend_error() {
    stale_observation(Err(io::Error::other("offline"))).await;
}

#[tokio::test(start_paused = true)]
async fn expired_follower_cannot_start_a_read_when_the_leader_is_cancelled() {
    let (cache, mut reads) = fixture(8, 8);
    let mut leader = Box::pin(cache.get(KEY));
    let mut expired = Box::pin(cache.get(KEY));
    assert!(poll(leader.as_mut()).is_pending());
    assert!(poll(expired.as_mut()).is_pending());
    let abandoned = reads.try_recv().unwrap();
    advance(TIMEOUT / 2).await;
    let mut live = Box::pin(cache.get(KEY));
    assert!(poll(live.as_mut()).is_pending());
    advance(TIMEOUT / 2 + Duration::from_millis(1)).await;
    drop(leader);
    assert!(abandoned.is_closed());
    assert!(matches!(expired.await, Err(Error::Timeout)));
    assert!(
        reads.is_empty(),
        "expired follower restarted the backend read"
    );
    assert!(poll(live.as_mut()).is_pending());
    reads.try_recv().unwrap().send(Ok(hit(b"live"))).unwrap();
    assert_eq!(live.await.unwrap().unwrap().value, b"live"[..]);
}

#[tokio::test(start_paused = true)]
async fn late_completion_after_cancelled_write_does_not_replace_a_new_flight() {
    let (cache, mut reads) = fixture(8, 8);
    let mut old = Box::pin(cache.get(KEY));
    assert!(poll(old.as_mut()).is_pending());
    let stale = reads.try_recv().unwrap();
    let mut write = Box::pin(cache.put(KEY, b"new", TIMEOUT));
    assert!(poll(write.as_mut()).is_pending());
    drop(write);
    let mut fresh = Box::pin(cache.get(KEY));
    assert!(poll(fresh.as_mut()).is_pending());
    let current = reads.try_recv().unwrap();
    stale.send(Ok(hit(b"old"))).unwrap();
    assert_eq!(old.await.unwrap().unwrap().value, b"old"[..]);
    let mut follower = Box::pin(cache.get(KEY));
    assert!(poll(follower.as_mut()).is_pending());
    assert!(reads.is_empty(), "an old completion retired the new flight");
    current.send(Ok(hit(b"new"))).unwrap();
    assert_eq!(fresh.await.unwrap().unwrap().value, b"new"[..]);
    assert_eq!(follower.await.unwrap().unwrap().value, b"new"[..]);
    assert_eq!(cache.get(KEY).await.unwrap().unwrap().value, b"new"[..]);
}

#[tokio::test(start_paused = true)]
async fn dropped_followers_return_both_admissions() {
    let (cache, mut reads) = fixture(2, 2);
    let mut leader = Box::pin(cache.get(KEY));
    assert!(poll(leader.as_mut()).is_pending());
    let first = reads.try_recv().unwrap();
    for _ in 0..32 {
        let mut cancelled = Box::pin(cache.get(KEY));
        assert!(poll(cancelled.as_mut()).is_pending());
    }
    let mut last = Box::pin(cache.get(KEY));
    assert!(poll(last.as_mut()).is_pending());
    assert!(reads.is_empty());
    drop(leader);
    assert!(first.is_closed());
    assert!(poll(last.as_mut()).is_pending());
    reads.try_recv().unwrap().send(Ok(hit(b"retry"))).unwrap();
    assert_eq!(last.await.unwrap().unwrap().value, b"retry"[..]);
}

#[tokio::test(start_paused = true)]
async fn invalidating_a_busy_key_keeps_capacity_for_other_keys() {
    let (cache, mut reads) = fixture(2, 1);
    let mut hot = Box::pin(cache.get(KEY));
    assert!(poll(hot.as_mut()).is_pending());
    let original = reads.try_recv().unwrap();
    cache.invalidate_local(KEY);
    let mut next_generation = Box::pin(cache.get(KEY));
    let second = poll(next_generation.as_mut());
    let mut unrelated = Box::pin(cache.get(b"other"));
    let admission = poll(unrelated.as_mut());
    assert!(
        admission.is_pending(),
        "unrelated key got {admission:?} while same key got {second:?}"
    );
    assert!(matches!(second, Poll::Ready(Err(Error::Busy))));
    assert!(reads.try_recv().is_ok());
    drop(hot);
    assert!(original.is_closed());
}
