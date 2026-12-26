use super::{Meter, TOTAL};
use bytes::Bytes;
use mesh_cache::{
    budget,
    flights::{Flights, PROBES},
};
use mesh_cache_distributed::{
    Hit, MemoryStore, Store,
    layers::{Error, Layered, Limits},
    read,
};
use std::{
    convert::Infallible,
    future::poll_fn,
    hint::black_box,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::Instant;

const HOT: &[u8] = b"cache\0hot";
const MISS: &[u8] = b"cache\0absent";
const WAIT: &[u8] = b"cache\0paused";
const AGE: Duration = Duration::from_secs(3600);
const BYTE: u8 = 0x57;

fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn ready<F: Future>(future: F) -> F::Output {
    let Poll::Ready(value) = poll(pin!(future)) else {
        panic!("expected an immediate result");
    };
    value
}

fn check(hit: Option<Hit>, size: usize) {
    let hit = black_box(hit).expect("expected hit");
    assert_eq!(hit.value.len(), size);
    assert_eq!(hit.value[0], BYTE);
    assert_eq!(hit.value[size - 1], BYTE);
    drop(black_box(hit));
}

// This backend never spawns or allocates a channel. WAIT pauses exactly once
// so the caller can invalidate the key before the original fill completes.
struct Source {
    calls: AtomicUsize,
    hit: Hit,
}

impl Source {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Store for Source {
    type Error = Infallible;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Infallible> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if key == MISS {
            return Ok(None);
        }
        if key == WAIT {
            let mut first = true;
            poll_fn(|cx| {
                if std::mem::take(&mut first) {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        }
        Ok(Some(self.hit.clone()))
    }

    async fn put(&self, _: &[u8], _: &[u8], _: Duration) -> Result<(), Infallible> {
        unreachable!("read probe")
    }

    async fn invalidate(&self, _: &[u8]) -> Result<(), Infallible> {
        unreachable!("only local invalidation is under test")
    }
}

fn layered(size: usize, readers: usize, per_key: usize) -> (Layered<Arc<Source>>, Arc<Source>) {
    let source = Arc::new(Source {
        calls: AtomicUsize::new(0),
        hit: Hit {
            value: Bytes::from(vec![BYTE; size]),
            expires_at: Instant::now() + AGE,
        },
    });
    let limits = Limits {
        slots: PROBES,
        max_readers: readers,
        max_per_key: per_key,
        max_age: AGE,
        timeout: AGE,
        ..Limits::default()
    };
    let cache = Layered::new(
        MemoryStore::new(1, 8, 64 * 1024).unwrap(),
        source.clone(),
        limits,
    )
    .unwrap();
    (cache, source)
}

fn hits(meter: &mut Meter, size: usize) {
    let payload = vec![BYTE; size];
    let memory = MemoryStore::new(1, 8, 64 * 1024).unwrap();
    ready(memory.put(HOT, &payload, AGE)).unwrap();
    assert_eq!(
        ready(memory.get(HOT)).unwrap().unwrap().value.as_ref(),
        payload
    );
    meter.measure("memory_hit", size, 0, || {
        check(ready(memory.get(black_box(HOT))).unwrap(), size);
    });
    if size == 64 {
        meter.measure("memory_miss", MISS.len(), 0, || {
            assert!(black_box(ready(memory.get(black_box(MISS))).unwrap()).is_none());
        });
    }

    let (cache, source) = layered(size, 8, 4);
    assert_eq!(
        ready(cache.get(HOT)).unwrap().unwrap().value.as_ref(),
        payload
    );
    assert_eq!(source.calls(), 1);
    meter.measure("layered_hit", size, 0, || {
        check(ready(cache.get(black_box(HOT))).unwrap(), size);
    });
    assert_eq!(
        source.calls(),
        1,
        "an L1 hit unexpectedly read the backing store"
    );
}

fn misses(meter: &mut Meter) {
    let (cache, source) = layered(64, 8, 4);
    // Short keys fit inside the flight allocation.
    meter.measure("layered_miss", MISS.len(), 1, || {
        assert!(black_box(ready(cache.get(black_box(MISS))).unwrap()).is_none());
    });
    assert_eq!(source.calls(), TOTAL);

    // No local entry exists. Invalidation allocates one replacement snapshot.
    meter.measure("invalidated_fill", 64, 2, || {
        let mut request = pin!(cache.get(black_box(WAIT)));
        assert!(poll(request.as_mut()).is_pending());
        cache.invalidate_local(black_box(WAIT));
        check(ready(request.as_mut()).unwrap(), 64);
    });
    assert_eq!(source.calls(), 2 * TOTAL, "stale data was promoted");
    // Also check the final sample, independent of the next timed operation.
    {
        let mut next = pin!(cache.get(WAIT));
        assert!(poll(next.as_mut()).is_pending());
    }

    check(ready(cache.get(HOT)).unwrap(), 64);
    let before = source.calls();
    // Evict a populated bucket, start a flight and install a new row.
    // One flight, two snapshots, one pointer vector, value and row.
    meter.measure("evict_refill", 64, 6, || {
        cache.invalidate_local(black_box(HOT));
        check(ready(cache.get(black_box(HOT))).unwrap(), 64);
    });
    check(ready(cache.get(HOT)).unwrap(), 64);
    assert_eq!(source.calls(), before + TOTAL);
}

fn pressure(meter: &mut Meter) {
    // Invalidation retires the flight. The still-live request continues to
    // hold both admissions until cancellation. Probe each limit separately.
    for (name, readers, per_key, probe) in
        [("per_key_busy", 2, 1, WAIT), ("global_busy", 1, 2, MISS)]
    {
        let (cache, source) = layered(64, readers, per_key);
        {
            let mut head = pin!(cache.get(WAIT));
            assert!(poll(head.as_mut()).is_pending());
            cache.invalidate_local(WAIT);
            meter.measure(name, 1, 0, || {
                assert!(matches!(
                    black_box(ready(cache.get(black_box(probe)))),
                    Err(Error::Busy)
                ));
            });
            assert_eq!(source.calls(), 1);
        }
        let mut recovered = pin!(cache.get(WAIT));
        assert!(poll(recovered.as_mut()).is_pending());
        check(ready(recovered.as_mut()).unwrap(), 64);
        assert_eq!(source.calls(), 2, "cancellation did not restore admission");
    }
}

fn flights(meter: &mut Meter) {
    let table = Flights::<Vec<u8>, AtomicUsize>::new(PROBES);
    let held: [_; PROBES] = std::array::from_fn(|i| {
        let share = table.join_at([i as u8].as_slice(), 0).unwrap();
        share.state().store(i, Ordering::Relaxed);
        share
    });
    assert_eq!(table.capacity(), PROBES);
    let last = [(PROBES - 1) as u8];
    meter.measure("flight_join_last", PROBES, 0, || {
        let share = table.join_at(black_box(last.as_slice()), 0).unwrap();
        assert!(std::ptr::eq(share.state(), held[PROBES - 1].state()));
    });
    meter.measure("flight_full", PROBES, 0, || {
        assert!(black_box(table.join_at(black_box(b"x".as_slice()), 0)).is_none());
    });
    drop(held);
    assert!(table.is_empty());
}

fn admission(meter: &mut Meter) {
    const CHARGE: usize = 4096;
    let used = AtomicUsize::new(0);
    meter.measure("budget_reserve_release", CHARGE, 0, || {
        budget::try_reserve(black_box(&used), black_box(CHARGE), CHARGE).unwrap();
        assert_eq!(used.fetch_sub(CHARGE, Ordering::Relaxed), CHARGE);
    });
    assert_eq!(used.load(Ordering::Relaxed), 0);
    used.store(CHARGE, Ordering::Relaxed);
    meter.measure("budget_full", CHARGE, 0, || {
        assert_eq!(
            budget::try_reserve(black_box(&used), black_box(1), CHARGE),
            Err(CHARGE)
        );
    });
    assert_eq!(used.load(Ordering::Relaxed), CHARGE);

    let pool = Arc::new(budget::Capacity::new(CHARGE));
    meter.measure("capacity_charge_drop", CHARGE, 0, || {
        let charge = pool.try_charge(black_box(CHARGE)).unwrap();
        assert_eq!(pool.available(), 0);
        drop(black_box(charge));
    });
    let held = pool.try_charge(CHARGE).unwrap();
    meter.measure("capacity_full", CHARGE, 0, || {
        assert!(black_box(pool.try_charge(black_box(1))).is_none());
    });
    drop(held);
    assert_eq!(pool.available(), CHARGE);
}

pub(super) fn run(meter: &mut Meter) {
    for size in [64, 16 * 1024] {
        hits(meter, size);
    }
    misses(meter);
    pressure(meter);
    flights(meter);
    admission(meter);

    let ids: [u64; 64] = std::array::from_fn(|i| ((63 - i) % 29) as u64);
    for width in [8, 64] {
        meter.measure("preferred_pair", width, 0, || {
            let best = read::preferred_pair(black_box(&ids[..width]), |id| *id % 3);
            assert_eq!(black_box(best), [Some(&0), Some(&3)]);
        });
    }

    // Reuse the input allocation on ordinary short discovery lists.
    let mut peers = Vec::with_capacity(8);
    meter.measure("peer_candidates", 8, 0, || {
        peers.clear();
        peers.extend_from_slice(black_box(&[0u64, 4, 2, 4, 0, 7, 6, 8]));
        peers = read::unique(std::mem::take(&mut peers), black_box(&0), 4);
        assert_eq!(black_box(peers.as_slice()), [4, 2, 7, 6]);
    });
}

// Diagnostic references isolate the original cold miss state even if the
// implementation later changes. Each iteration gets a fresh cell or lock.
pub(super) fn diagnose(report: &mut super::Report) {
    use super::{COUNT, DRIVER, Limit, Start, WARM};
    use tokio::sync::{OnceCell, Semaphore};
    type State = OnceCell<Result<Option<Hit>, Arc<Infallible>>>;
    fn row(report: &mut super::Report, case: &str, mut work: impl FnMut()) {
        for _ in 0..WARM {
            work();
        }
        report.row(
            DRIVER,
            case,
            MISS.len(),
            "operation",
            COUNT,
            None::<Limit>,
            || {
                let start = Start::now();
                for _ in 0..COUNT {
                    work();
                }
                start.finish()
            },
        );
    }
    fn initialize(state: &State) {
        let value =
            ready(state.get_or_try_init(|| async { Ok::<_, Infallible>(Ok(black_box(None))) }))
                .unwrap();
        assert!(matches!(black_box(value), Ok(None)));
    }
    let flights = Flights::<Vec<u8>, State>::new(PROBES);
    row(report, "key_copy", || {
        drop(black_box(black_box(MISS).to_owned()))
    });
    row(report, "flight_created", || {
        let share = flights.join_at(black_box(MISS), 0).unwrap();
        black_box(share.state());
    });
    row(report, "flight_initialized", || {
        let share = flights.join_at(black_box(MISS), 0).unwrap();
        initialize(share.state());
    });
    assert!(flights.is_empty());
    row(report, "oncecell_new", || drop(black_box(State::new())));
    row(report, "oncecell_initialized", || initialize(&State::new()));
    row(report, "semaphore_close", || {
        let gate = Semaphore::new(black_box(1));
        gate.close();
        assert!(black_box(gate.is_closed()));
    });
}
