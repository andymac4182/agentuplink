//! When a relay may start one more TLS handshake (M6-C924).
//!
//! Each takes a millisecond or more of the processor, and whoever dials gives
//! up after a few seconds.  Started all at once, thousands of handshakes share
//! the processor, every one of them takes longer than that, and the relay is
//! busy with work that nobody waits for any more.
//!
//! So each asks for a time to start.  While tasks run when they are due the
//! times come closer together, and while they run late they move apart.  Only
//! the relay's own delay counts: a distant device is slow without the relay
//! being busy, and a stranger that never answers takes no time from anyone.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use mesh_cache::expiry::ExpiryHint;
use tokio::{sync::watch, time::Instant};

pub mod threads;

/// So many start at any moment without a wait.
const AT_ONCE: u64 = 64;
/// The time between two handshakes, at first and at least.
const FIRST: u64 = 1_000_000;
const SHORTEST: u64 = 50_000;
/// It is never longer than the processor needs for this many TLS handshakes.
/// A connection costs about five with all that follows, so this is half of
/// what the relay can do.  One that turns too many away is worse off than one
/// that starts too many: they ask again, and asking costs both sides.
const NEVER_SLOWER: u64 = 10;
/// What a handshake is taken to cost before the first is over, and at most.
/// Nobody learns it from those over QUIC, whose work is done elsewhere.
const COSTS: u64 = 300_000;
const MOST: u64 = 1_000_000;
/// A task that runs this much after it was due shows that the relay is behind.
const LATE: Duration = Duration::from_millis(100);
/// Between two changes, so that a thousand late tasks count as one.
const CHANGE: u64 = 50_000_000;
/// How long whoever dials over TCP waits for its time: the same on every
/// listener, because a crowd at one with more takes all times of the others.
pub const PATIENCE: Duration = Duration::from_secs(3);
/// No caller waits longer for its time.
const LONGEST_WAIT: Duration = Duration::from_secs(10);
/// As long as a relay waits for the second connection.
const EXPECTED_FOR: Duration = Duration::from_secs(10);
/// From here on remove expired addresses as soon as any can be due.
const MOST_ADDRESSES: usize = 4_096;

/// The handshakes of this process, whichever listener they come through.
pub static HANDSHAKES: LazyLock<Rush> = LazyLock::new(Rush::new);

/// The times that the handshakes of a process start at.
#[derive(Debug)]
pub struct Rush {
    since: Instant,
    /// All in nanoseconds, the times counted from `since`.
    next: AtomicU64,
    between: AtomicU64,
    changed: AtomicU64,
    /// What one costs the processor.
    costs: AtomicU64,
    cores: u64,
}

impl Rush {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            next: AtomicU64::new(0),
            between: AtomicU64::new(FIRST),
            changed: AtomicU64::new(0),
            costs: AtomicU64::new(COSTS),
            cores: std::thread::available_parallelism().map_or(1, |cores| cores.get() as u64),
        }
    }

    fn time(&self, at: Instant) -> u64 {
        let since = at.saturating_duration_since(self.since).as_nanos();
        // So that the first few find times that were not used.
        u64::try_from(since)
            .unwrap_or(u64::MAX)
            .saturating_add(AT_ONCE * MOST * NEVER_SLOWER)
    }

    /// Wait for the time to start a handshake that came at `came`.  `false`,
    /// mostly at once, when that is more than `patience` away: the caller is
    /// better off asking again than waiting for an answer that comes too late.
    ///
    /// Called where the connection goes on after its handshake: most of the
    /// work of a join is done there, so how late that runtime is counts.
    pub async fn may_start(&self, came: Instant, patience: Duration) -> bool {
        let mut due = came;
        loop {
            let now = Instant::now();
            let late = now.saturating_duration_since(due) >= LATE;
            let Some(wait) = self.reserve(now, came + patience, late) else {
                return false;
            };
            if wait.is_zero() && !late {
                return true;
            }
            due = now + wait;
            tokio::time::sleep_until(due).await;
            if due.elapsed() < LATE {
                self.change(Instant::now(), false);
                return true;
            }
        }
    }

    /// One starts now without asking.  Those that ask start later for it.
    pub fn started(&self) {
        let now = Instant::now();
        let _ = self.reserve(now, now + LONGEST_WAIT, false);
    }

    /// How long until the next free time, which is taken, if it is not after
    /// `last`.
    fn reserve(&self, now: Instant, last: Instant, late: bool) -> Option<Duration> {
        if late {
            self.change(now, true);
        }
        let (at, last) = (self.time(now), self.time(last));
        let between = self.between.load(Relaxed);
        // What was not used is kept for a moment, for as many as may start at
        // once.
        let earliest = at.saturating_sub(AT_ONCE * between);
        let taken = self
            .next
            .try_update(Relaxed, Relaxed, |next| {
                let mine = next.max(earliest);
                (mine <= last && at <= last).then(|| mine + between)
            })
            .ok()?;
        Some(Duration::from_nanos(taken.max(earliest).saturating_sub(at)))
    }

    fn longest(&self) -> u64 {
        let costs = self.costs.load(Relaxed);
        (costs * NEVER_SLOWER / self.cores).max(SHORTEST)
    }

    /// Run one, and learn from it what they cost: the time in which it did not
    /// wait for the other side.
    pub async fn run<T, E>(
        &'static self,
        handshake: impl Future<Output = Result<T, E>> + Send + 'static,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: Send + 'static,
    {
        self.apart(self.run_and_learn(handshake)).await
    }

    /// Run a part of a handshake on the threads that are for it. When they
    /// come to it late, the relay is behind too.
    pub async fn apart<T: Send + 'static>(
        &'static self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> T {
        let due = Instant::now();
        threads::apart(async move {
            if due.elapsed() >= LATE {
                self.change(Instant::now(), true);
            }
            work.await
        })
        .await
    }

    async fn run_and_learn<T, E>(
        &self,
        handshake: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let mut handshake = std::pin::pin!(handshake);
        let mut spent = Duration::ZERO;
        let done = std::future::poll_fn(|context| {
            let started = std::time::Instant::now();
            let done = handshake.as_mut().poll(context);
            spent += started.elapsed();
            done
        })
        .await;
        if done.is_ok() {
            self.learn(u64::try_from(spent.as_nanos()).unwrap_or(MOST));
        }
        done
    }

    /// The quickest counts, because on a busy computer the others are
    /// interrupted.  It is forgotten slowly, should the processor slow down.
    fn learn(&self, spent: u64) {
        let _ = self.costs.try_update(Relaxed, Relaxed, |costs| {
            Some(spent.min(costs + costs / 256).min(MOST))
        });
    }

    /// Times move apart faster than together: a relay that is behind has to
    /// finish what it has started first.
    fn change(&self, now: Instant, late: bool) {
        let now = self.time(now);
        let due = self.changed.try_update(Relaxed, Relaxed, |changed| {
            (now >= changed.saturating_add(CHANGE)).then_some(now)
        });
        if due.is_ok() {
            let between = self.between.load(Relaxed);
            let between = if late {
                between / 4 * 5
            } else {
                between / 10 * 9
            };
            self.between
                .store(between.clamp(SHORTEST, self.longest()), Relaxed);
        }
    }
}

/// The second connections that one listener's devices are about to make.
#[derive(Clone, Debug, Default)]
pub struct Expected(Arc<watch::Sender<Expectations>>);

#[derive(Debug, Default)]
struct Expectations {
    addresses: HashMap<IpAddr, Due>,
    expiry: ExpiryHint<Instant>,
}

/// How many are due from an address.
#[derive(Debug)]
struct Due {
    count: usize,
    until: Instant,
}

impl Expected {
    /// A device has finished the handshake of its first connection.  It loses
    /// the session it is given there unless its second one is quick, so the
    /// next connection from its address need not wait for a time.
    ///
    /// Whoever shares the address may be the one to use that.  No more can
    /// start early than devices have proved their keys.
    pub fn expect(&self, from: IpAddr) {
        let now = Instant::now();
        self.0.send_if_modified(|expected| {
            let Expectations { addresses, expiry } = expected;
            if addresses.len() >= MOST_ADDRESSES && expiry.due(now) {
                let mut live = ExpiryHint::default();
                addresses.retain(|_, one| live.retain_if(now, one.until, || true));
                *expiry = live;
            }
            let until = now + EXPECTED_FOR;
            // Times are sampled before entering the writer. A delayed caller
            // can register an earlier deadline than the previous arrival.
            expiry.observe(until);
            let one = addresses.entry(from).or_insert(Due { count: 0, until });
            if one.until <= now {
                one.count = 0;
            }
            one.count += 1;
            one.until = until;
            false
        });
    }

    /// Whether this connection was due.  True once for each [`Self::expect`].
    pub fn is_expected(&self, from: IpAddr) -> bool {
        let now = Instant::now();
        self.0.send_if_modified(|expected| {
            let Some(one) = expected.addresses.get_mut(&from) else {
                return false;
            };
            let due = one.until > now;
            one.count -= 1;
            if !due || one.count == 0 {
                expected.addresses.remove(&from);
            }
            due
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const PATIENCE: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_few_start_at_once() {
        let rush = Rush::new();
        let began = Instant::now();
        for _ in 0..=AT_ONCE {
            assert!(rush.may_start(Instant::now(), PATIENCE).await);
        }
        assert!(began.elapsed() <= Duration::from_millis(1));
        assert!(rush.may_start(Instant::now(), PATIENCE).await);
        assert!(began.elapsed() >= Duration::from_nanos(FIRST / 2));
    }

    /// More come than can start within their patience.  The rest are told at
    /// once, and the next are told sooner or later as the relay is quick.
    #[tokio::test(start_paused = true)]
    async fn who_would_wait_too_long_is_told_at_once() {
        let rush = Arc::new(Rush::new());
        let came = Instant::now();
        let mut all = tokio::task::JoinSet::new();
        for _ in 0..5_000 {
            let rush = Arc::clone(&rush);
            all.spawn(async move { (rush.may_start(came, PATIENCE).await, came.elapsed()) });
        }
        let mut started = 0;
        while let Some(result) = all.join_next().await {
            match result.unwrap() {
                (true, _) => started += 1,
                (false, waited) => assert!(waited.is_zero(), "{waited:?}"),
            }
        }
        assert!((1_000..1_100).contains(&started), "{started}");
        // All of them ran when they were due, so the next need not wait long.
        assert!(rush.between.load(Relaxed) < FIRST / 5);
    }

    #[tokio::test(start_paused = true)]
    async fn who_does_not_wait_takes_a_time_too() {
        let rush = Rush::new();
        for _ in 0..500 {
            rush.started();
        }
        let came = Instant::now();
        assert!(rush.may_start(came, PATIENCE).await);
        assert!(came.elapsed() > Duration::from_millis(400));
    }

    #[tokio::test]
    async fn the_pace_never_falls_far_below_what_the_processor_can_do() {
        let mut rush = Rush::new();
        rush.cores = 4;
        assert_eq!(rush.longest(), COSTS * NEVER_SLOWER / 4);
        // A computer that costs 200 us, and is interrupted now and then.
        for n in 0..1_000 {
            rush.learn(if n % 5 == 0 { 30_000_000 } else { 200_000 });
        }
        assert!((500_000..502_000).contains(&rush.longest()));
        // It has slowed down.
        for _ in 0..2_000 {
            rush.learn(800_000);
        }
        assert_eq!(rush.longest(), 2_000_000);
        // Whoever fails tells nothing.  The wait for the other side is none.
        let failed: Result<(), ()> = rush.run_and_learn(async { Err(()) }).await;
        assert!(failed.is_err() && rush.costs.load(Relaxed) == 800_000);
        let slow = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok::<_, ()>(())
        };
        rush.run_and_learn(slow).await.unwrap();
        assert!(rush.costs.load(Relaxed) < 800_000);
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_connection_is_expected_once() {
        let due = Expected::default();
        let [office, other] = ["203.0.113.3", "203.0.113.4"].map(|ip| ip.parse().unwrap());
        due.expect(office);
        due.expect(office);
        assert!(!due.is_expected(other));
        assert!(due.is_expected(office) && due.is_expected(office));
        assert!(!due.is_expected(office));
        due.expect(office);
        tokio::time::advance(EXPECTED_FOR).await;
        assert!(!due.is_expected(office));
        for n in 0..3 * MOST_ADDRESSES as u32 {
            due.expect(IpAddr::V4(n.into()));
            tokio::time::advance(EXPECTED_FOR / 1_000).await;
        }
        assert!(due.0.borrow().addresses.len() <= MOST_ADDRESSES);
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_keeps_live_counts_and_sweeps_at_the_first_expiry() {
        let due = Expected::default();
        let address = |n: usize| IpAddr::V4((n as u32).into());
        let start = Instant::now();
        for n in 0..=MOST_ADDRESSES {
            due.expect(address(n));
        }
        assert_eq!(due.0.borrow().addresses.len(), MOST_ADDRESSES + 1);
        tokio::time::advance(EXPECTED_FOR / 2).await;
        due.expect(address(0));
        assert!(due.is_expected(address(1)));
        assert_eq!(due.0.borrow().expiry.earliest(), Some(start + EXPECTED_FOR));
        tokio::time::advance(EXPECTED_FOR / 2).await;
        due.expect(address(1));
        assert_eq!(due.0.borrow().addresses.len(), 2);
        assert_eq!(
            due.0.borrow().expiry.earliest(),
            Some(start + EXPECTED_FOR + EXPECTED_FOR / 2)
        );
        assert!(due.is_expected(address(0)));
        assert!(due.is_expected(address(0)));
        assert!(!due.is_expected(address(0)));
        assert!(due.is_expected(address(1)));
        assert!(!due.is_expected(address(2)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_is_behind_starts_fewer() {
        let rush = Rush::new();
        for _ in 0..100 {
            tokio::time::advance(Duration::from_millis(200)).await;
            let came = Instant::now().checked_sub(LATE).unwrap();
            rush.reserve(Instant::now(), came + PATIENCE, true);
        }
        assert_eq!(rush.between.load(Relaxed), rush.longest());
        // One that came too long ago is not started for nobody.
        let came = Instant::now().checked_sub(PATIENCE * 2).unwrap();
        assert!(!rush.may_start(came, PATIENCE).await);
    }
}
