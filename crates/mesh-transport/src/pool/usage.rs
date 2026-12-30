//! How much a pooled link is used, who holds it, and when it is unused for
//! long enough to close.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Notify, Semaphore},
    time::Instant,
};

/// The value of a link's use counter once its idle eviction has claimed it.
/// No checkout or open is admitted after that.
const EVICTED: u64 = u64::MAX;

// Every checkout owns an Arc to Counters, so the high bit is free.
// The release and registration race on this one word. Only a checkout
// that kept an eviction task waiting needs to wake it on drop.
const EVICTION_WAITING: usize = 1 << (usize::BITS - 1);

#[derive(Debug, Default)]
struct Counters {
    /// Checkouts and opens; [`EVICTED`] once claimed.
    uses: AtomicU64,
    /// Number of outstanding checkouts, plus the idle waiter flag.
    handles: AtomicUsize,
    /// Wake an eviction task parked behind the last checkout.
    released: Notify,
    retired: AtomicBool,
    drained: AtomicBool,
    retirement: Notify,
}

/// The stream places and counters of one link.
///
/// Clones share them. The link itself, the pool and the link's idle eviction
/// each need one.
#[derive(Clone, Debug)]
pub struct LinkUsage {
    streams: Arc<Semaphore>,
    max_streams: usize,
    counters: Arc<Counters>,
}

impl LinkUsage {
    /// An unused link with room for `max_streams` requests at a time.
    #[must_use]
    pub fn new(max_streams: usize) -> Self {
        Self {
            streams: Arc::new(Semaphore::new(max_streams)),
            max_streams,
            counters: Arc::default(),
        }
    }

    /// The link's stream places. A request takes one for as long as it lasts.
    /// Drains wait for all of them, so nothing may close this semaphore.
    #[must_use]
    pub fn streams(&self) -> &Arc<Semaphore> {
        &self.streams
    }

    /// Stop admitting streams on this link. Existing stream permits remain
    /// valid, and waiters can observe the retirement without closing the
    /// semaphore that drains use to wait for those permits to return.
    pub fn retire(&self) {
        if !self.counters.retired.swap(true, Ordering::AcqRel) {
            self.counters.retirement.notify_waiters();
        }
    }

    /// Whether this link has stopped admitting streams.
    #[must_use]
    pub fn is_retired(&self) -> bool {
        self.counters.retired.load(Ordering::Acquire)
    }

    pub(super) fn mark_drained(&self) {
        self.counters.drained.store(true, Ordering::Release);
    }

    /// The pool reclaimed every stream permit and is closing this retired
    /// link. A timeout, revocation or shutdown does not prove a clean drain.
    /// Only an open that has not won admission may use this distinction.
    #[must_use]
    pub fn drained_by_pool(&self) -> bool {
        self.counters.drained.load(Ordering::Acquire)
    }

    /// Linearize admission after a stream permit has been acquired.
    ///
    /// The successful atomic operation orders this open before or after
    /// [`Self::retire`]. If it succeeds, the caller must keep its stream
    /// permit through dispatch and the stream's lifetime. If it fails, the
    /// request has not been dispatched and the permit should be returned.
    #[must_use]
    pub fn try_admit_open(&self) -> bool {
        self.counters
            .retired
            .compare_exchange(false, false, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Wait until this link stops admitting streams.
    pub async fn wait_retired(&self) {
        // Retirement is permanent. Subscribe before checking the flag
        // so a concurrent retirement either wakes us or is already visible.
        let retired = self.counters.retirement.notified();
        if !self.is_retired() {
            retired.await;
        }
    }

    /// The number of requests the link has places for.
    #[must_use]
    pub fn max_streams(&self) -> usize {
        self.max_streams
    }

    /// Handles to the link that callers currently hold.
    #[must_use]
    pub fn handles(&self) -> usize {
        self.counters.handles.load(Ordering::Acquire) & !EVICTION_WAITING
    }

    /// Count one request open. `false` when idle eviction has already claimed
    /// the link, which must then not be used.
    #[must_use]
    pub fn record_use(&self) -> bool {
        let next = |uses| (uses != EVICTED).then(|| u64::min(uses + 1, EVICTED - 1));
        self.counters
            .uses
            .try_update(Ordering::AcqRel, Ordering::Acquire, next)
            .is_ok()
    }

    /// The requests that the link carries or is about to. One counts twice
    /// between its checkout and its stream, so a link may seem full early and
    /// never late.
    pub(super) fn carried(&self) -> usize {
        // The last handle can pass its work to a stream between reads.
        // Count the handle first so that handoff can only overestimate.
        let held = self.handles();
        self.max_streams - self.streams.available_permits() + held
    }
}

/// One caller's hold on a pooled link, shared by every clone of its
/// [`Handle`](super::Handle). While any exists, idle eviction leaves the link
/// alone.
#[derive(Debug)]
pub struct LinkLease {
    counters: Arc<Counters>,
    // A checkout normally has just one owner. Allocate the shared
    // lifetime only when a caller makes a second handle.
    shared: OnceLock<Arc<()>>,
}

impl LinkLease {
    /// Take a lease on a pooled link that is about to be handed out. `None`
    /// when idle eviction has already claimed the link: it is unusable and
    /// must be replaced.
    ///
    /// Reserve the handle before publishing the use. A sampler that sees
    /// the new use must also see our hold or a later release. A claim
    /// against the old use can still win, in which case drop the hold.
    pub(super) fn checkout(usage: &LinkUsage) -> Option<Self> {
        let lease = Self::hold(usage);
        usage.record_use().then_some(lease)
    }

    /// Reserve the prospective caller's handle. For a new link the pool
    /// records the use at installation. Only hand it out after that succeeds.
    pub(super) fn hold(usage: &LinkUsage) -> Self {
        usage.counters.handles.fetch_add(1, Ordering::AcqRel);
        Self {
            counters: Arc::clone(&usage.counters),
            shared: OnceLock::new(),
        }
    }
}

impl Clone for LinkLease {
    fn clone(&self) -> Self {
        let group = self.shared.get_or_init(|| Arc::new(()));
        Self {
            counters: Arc::clone(&self.counters),
            shared: OnceLock::from(Arc::clone(group)),
        }
    }
}

impl Drop for LinkLease {
    fn drop(&mut self) {
        // Every shared owner consumes its token this way, so exactly
        // one releases the checkout even when the drops race.
        if self
            .shared
            .take()
            .is_some_and(|group| Arc::into_inner(group).is_none())
        {
            return;
        }
        if self.counters.handles.fetch_sub(1, Ordering::AcqRel) == (EVICTION_WAITING | 1) {
            // A new checkout that parks before the clear also receives
            // this broadcast. One parking later sets the flag afresh.
            self.counters
                .handles
                .fetch_and(!EVICTION_WAITING, Ordering::AcqRel);
            self.counters.released.notify_waiters();
        }
    }
}

/// Finds out when a link has gone unused for the idle timeout: no request on
/// it, no handle to it, and none of either in between.
///
/// A transport's keep-alive holds a healthy link open indefinitely, so its
/// own idle timeout never closes an unused one. The link's owner waits for
/// [`Self::claimed`] beside whatever else ends the link, and then closes it.
#[derive(Clone, Debug)]
pub struct IdleEviction {
    usage: LinkUsage,
    idle_timeout: Duration,
}

/// One observation of an unused link: its use counter and when it was first
/// seen with that value and no stream.
#[derive(Clone, Copy)]
struct IdleMark {
    uses: u64,
    since: Instant,
}

impl IdleEviction {
    /// Evict the link that `usage` belongs to after `idle_timeout` unused.
    #[must_use]
    pub fn new(usage: LinkUsage, idle_timeout: Duration) -> Self {
        Self {
            usage,
            idle_timeout,
        }
    }

    /// Resolve once the link is claimed. No checkout hands it out after that,
    /// so close it without waiting for anything else.
    ///
    /// A held checkout cannot be evicted. Wait for its last owner to
    /// leave, then sample normally while a stream may still be active.
    /// Keep one future for the life of the link. A new one starts a new idle
    /// period.
    pub async fn claimed(self) {
        let mut mark = None;
        loop {
            if self.usage.handles() != 0 {
                mark = None;
                let counters = &self.usage.counters;
                // Subscribe before publishing the flag. If the last
                // release has already won, sample the link again now.
                let released = counters.released.notified();
                if counters
                    .handles
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                        (count & !EVICTION_WAITING != 0).then_some(count | EVICTION_WAITING)
                    })
                    .is_ok()
                {
                    released.await;
                }
                continue;
            }
            let sample = self.idle_uses();
            // A task paused during the sample cannot know when the last
            // stream finished. Start the idle interval after observing it.
            let now = Instant::now();
            if self.claim_sample(&mut mark, sample, now) {
                return;
            }
            tokio::time::sleep_until(self.next_sample(mark, now)).await;
        }
    }

    /// Sample a link without a checkout every quarter timeout. A use is
    /// noticed within one interval, so eviction happens between one and
    /// one and a quarter idle timeouts after the last use, never earlier.
    fn sample_interval(&self) -> Duration {
        std::cmp::max(self.idle_timeout / 4, Duration::from_millis(1))
    }

    /// When to look at the link next: one sample interval on, or the instant
    /// an unused link's idle timeout ends if that is sooner.
    ///
    /// It keeps sampling while a link is marked unused. Sleeping straight
    /// through to the end of the idle timeout would notice a use made in
    /// between only then, and restart the idle period from that late sample:
    /// eviction up to two idle timeouts after the last use.
    fn next_sample(&self, mark: Option<IdleMark>, now: Instant) -> Instant {
        let periodic = now + self.sample_interval();
        match mark {
            Some(mark) => {
                std::cmp::max(std::cmp::min(mark.since + self.idle_timeout, periodic), now)
            }
            None => periodic,
        }
    }

    /// A new use publishes the handle. Its final release in turn
    /// publishes any stream permit it handed off. A use that starts
    /// later will invalidate the claim's counter.
    fn idle_uses(&self) -> Option<u64> {
        let uses = self.usage.counters.uses.load(Ordering::Acquire);
        (self.usage.handles() == 0
            && self.usage.streams.available_permits() == self.usage.max_streams)
            .then_some(uses)
    }

    #[cfg(test)]
    fn claim_if_idle(&self, mark: &mut Option<IdleMark>, now: Instant) -> bool {
        self.claim_sample(mark, self.idle_uses(), now)
    }

    /// Sample the link. Returns `true` once it has been claimed.
    ///
    /// The claim is one compare-and-swap on the use counter against the value
    /// first seen `idle_timeout` ago with no stream and no handle out. The
    /// pool counts a checkout on that counter before it hands the link out
    /// ([`LinkLease::checkout`]), so a checkout either lands first (the claim
    /// fails and the link stays) or finds the link claimed, and the pool
    /// dials a replacement. A handle that was handed out is counted until its
    /// last clone is dropped, so a link is never claimed under its holder.
    fn claim_sample(&self, mark: &mut Option<IdleMark>, sample: Option<u64>, now: Instant) -> bool {
        let Some(uses) = sample else {
            *mark = None;
            return false;
        };
        let counter = &self.usage.counters.uses;
        match *mark {
            Some(seen) if seen.uses == uses => {
                if now.saturating_duration_since(seen.since) < self.idle_timeout {
                    return false;
                }
                if counter
                    .compare_exchange(uses, EVICTED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return true;
                }
                *mark = None;
                false
            }
            _ => {
                *mark = Some(IdleMark { uses, since: now });
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The counters of one pooled link and its idle eviction, with no
    /// stream out, for the E1-23 claim/checkout races.
    fn fixture(idle_timeout: Duration) -> IdleEviction {
        IdleEviction::new(LinkUsage::new(4), idle_timeout)
    }

    /// A use made early in an idle period is noticed at the next sample,
    /// not at the end of the period: the connection is evicted between one
    /// and one and a quarter idle timeouts after its last use, wherever in
    /// the sampling schedule that use fell.
    #[tokio::test]
    async fn idle_eviction_follows_the_last_use_by_at_most_a_quarter_more() {
        let idle = Duration::from_secs(60);
        for tenths in 0..=30_u32 {
            let eviction = fixture(idle);
            let start = Instant::now();
            let last_use = start + idle * tenths / 10 + Duration::from_millis(1);
            let mut used = false;
            let mut mark = None;
            let mut now = start;
            let claimed_at = loop {
                if !used && now >= last_use {
                    assert!(eviction.usage.record_use());
                    used = true;
                }
                if eviction.claim_if_idle(&mut mark, now) {
                    break now;
                }
                let next = eviction.next_sample(mark, now);
                assert!(next > now, "the sampling schedule stalled");
                // A use between two samples happens before the later one.
                now = next;
                assert!(now < start + idle * 10, "never evicted");
            };
            if used {
                let after = claimed_at.duration_since(last_use);
                assert!(
                    after >= idle - Duration::from_millis(1) && after <= idle * 5 / 4,
                    "use at {tenths}/10 idle: evicted {after:?} after the last use"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn held_links_sleep_until_the_last_checkout_even_across_reacquisition() {
        let idle = Duration::from_secs(60);
        let eviction = fixture(idle);
        let usage = eviction.usage.clone();
        let lease = LinkLease::checkout(&usage).unwrap();
        let last = lease.clone();
        let other = LinkLease::checkout(&usage).unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let count = polls.clone();
        let task = tokio::spawn(async move {
            let mut claimed = std::pin::pin!(eviction.claimed());
            std::future::poll_fn(|cx| {
                count.fetch_add(1, Ordering::Relaxed);
                claimed.as_mut().poll(cx)
            })
            .await;
            Instant::now()
        });
        // On a paused runtime each sleep lets all ready tasks run first.
        tokio::time::sleep(idle * 3).await;
        assert_eq!(usage.handles(), 2);
        assert_eq!(polls.load(Ordering::Relaxed), 1);
        drop((lease, other));
        tokio::time::sleep(idle).await;
        assert_eq!(usage.handles(), 1);
        assert_eq!(polls.load(Ordering::Relaxed), 1);

        // The last drop wakes the owner. Reacquire before it can sample.
        drop(last);
        let successor = LinkLease::checkout(&usage).unwrap();
        tokio::time::sleep(idle * 3).await;
        assert_eq!(polls.load(Ordering::Relaxed), 2);
        assert_eq!(usage.handles(), 1);
        drop(successor);
        let released = Instant::now();
        let claimed = tokio::time::timeout(idle * 2, task).await.unwrap().unwrap();
        let after = claimed.duration_since(released);
        assert!((idle..=idle * 5 / 4).contains(&after), "{after:?}");
        assert!(LinkLease::checkout(&usage).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_outliving_the_last_lease_gets_a_full_idle_period() {
        let idle = Duration::from_secs(60);
        let eviction = fixture(idle);
        let usage = eviction.usage.clone();
        let lease = LinkLease::checkout(&usage).unwrap();
        let permit = usage.streams().acquire().await.unwrap();
        let mut claim = Box::pin(eviction.claimed());
        let mut ctx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(claim.as_mut().poll(&mut ctx).is_pending());
        drop(lease);
        assert!(
            tokio::time::timeout(idle * 2 + idle / 10, claim.as_mut())
                .await
                .is_err()
        );
        drop(permit);
        let released = Instant::now();
        tokio::time::timeout(idle * 2, claim).await.unwrap();
        assert!((idle..=idle * 5 / 4).contains(&released.elapsed()));
    }

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Wakes {
        fn poll_pending<F: Future>(self: &Arc<Self>, mut future: std::pin::Pin<&mut F>) {
            let waker = std::task::Waker::from(self.clone());
            let mut ctx = std::task::Context::from_waker(&waker);
            assert!(future.as_mut().poll(&mut ctx).is_pending());
        }

        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn last_release_wakes_a_replacement_after_a_parked_eviction_was_cancelled() {
        let eviction = fixture(Duration::from_secs(60));
        let lease = LinkLease::checkout(&eviction.usage).unwrap();
        let cancelled = Arc::<Wakes>::default();
        let mut old = Box::pin(eviction.clone().claimed());
        cancelled.poll_pending(old.as_mut());
        drop(old);
        let active = Arc::<Wakes>::default();
        let mut replacement = Box::pin(eviction.claimed());
        active.poll_pending(replacement.as_mut());
        drop(lease);
        assert_eq!(cancelled.count(), 0);
        assert_eq!(active.count(), 1);
        tokio::time::timeout(Duration::from_secs(90), replacement)
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn retirement_wakes_all_live_waiters_independently_of_last_release() {
        let usage = LinkUsage::new(4);
        let held = LinkLease::checkout(&usage).unwrap();
        let wakes = [(); 3].map(|()| Arc::<Wakes>::default());
        let [first, cancelled, last] = wakes.each_ref().map(|waker| {
            let mut waiting = Box::pin(usage.wait_retired());
            waker.poll_pending(waiting.as_mut());
            waiting
        });
        drop(cancelled);
        let mut eviction =
            Box::pin(IdleEviction::new(usage.clone(), Duration::from_secs(60)).claimed());
        Arc::<Wakes>::default().poll_pending(eviction.as_mut());
        drop(held);
        assert_eq!(wakes.each_ref().map(|w| w.count()), [0, 0, 0]);
        usage.retire();
        usage.retire();
        assert_eq!(wakes.each_ref().map(|w| w.count()), [1, 0, 1]);
        for mut waiting in [first, last, Box::pin(usage.wait_retired())] {
            let mut ctx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(waiting.as_mut().poll(&mut ctx).is_ready());
        }
        assert!(!usage.try_admit_open());
        assert!(!usage.drained_by_pool());
    }

    /// The future a link's owner waits on keeps that schedule.
    #[tokio::test(start_paused = true)]
    async fn claimed_resolves_one_idle_timeout_after_the_last_handle() {
        let idle = Duration::from_secs(60);
        let eviction = fixture(idle);
        let usage = eviction.usage.clone();
        let lease = LinkLease::checkout(&usage).unwrap();
        let mut claimed = std::pin::pin!(eviction.claimed());
        assert!(
            tokio::time::timeout(idle * 5, claimed.as_mut())
                .await
                .is_err(),
            "a held link was claimed"
        );
        drop(lease);
        let released = Instant::now();
        claimed.await;
        let after = released.elapsed();
        assert!(after >= idle && after <= idle * 5 / 4, "{after:?}");
        assert!(!usage.record_use());
        assert!(LinkLease::checkout(&usage).is_none());
    }

    /// A checkout served after idle eviction has claimed the connection --
    /// between the claim and the close that follows it -- is told the
    /// connection is unusable, so the pool dials a replacement instead of
    /// handing out a connection that is about to close.
    #[tokio::test]
    async fn checkout_after_an_idle_claim_finds_the_connection_unusable() {
        let idle = Duration::from_secs(60);
        let eviction = fixture(idle);
        let start = Instant::now();
        let mut mark = None;
        assert!(!eviction.claim_if_idle(&mut mark, start));
        assert!(!eviction.claim_if_idle(&mut mark, start + idle / 2));
        assert!(eviction.claim_if_idle(&mut mark, start + idle));
        assert!(
            LinkLease::checkout(&eviction.usage).is_none(),
            "a claimed connection was handed out"
        );
        assert_eq!(eviction.usage.handles(), 0);
    }

    #[test]
    fn a_sample_taken_before_checkout_cannot_claim_a_published_handle() {
        let idle = Duration::from_secs(60);
        let eviction = fixture(idle);
        let start = Instant::now();
        let mut mark = None;
        assert!(!eviction.claim_if_idle(&mut mark, start));
        let sample = eviction.idle_uses();
        assert!(sample.is_some());
        let lease = LinkLease::checkout(&eviction.usage).unwrap();
        assert!(!eviction.claim_sample(&mut mark, sample, start + idle));
        assert!(mark.is_none());
        assert!(eviction.idle_uses().is_none());
        drop(lease);
        assert!(!eviction.claim_if_idle(&mut mark, start + idle * 2));
        assert!(eviction.claim_if_idle(&mut mark, start + idle * 3));
    }

    #[test]
    fn a_claim_between_handle_reservation_and_publication_refuses_the_use() {
        let idle = Duration::from_secs(60);
        let eviction = fixture(idle);
        let start = Instant::now();
        let mut mark = None;
        assert!(!eviction.claim_if_idle(&mut mark, start));
        let sample = eviction.idle_uses();
        let pending = LinkLease::hold(&eviction.usage);
        assert!(eviction.idle_uses().is_none());
        assert!(eviction.claim_sample(&mut mark, sample, start + idle));
        assert!(!eviction.usage.record_use());
        drop(pending);
        assert_eq!(eviction.usage.handles(), 0);
        assert!(LinkLease::checkout(&eviction.usage).is_none());
        assert_eq!(eviction.usage.handles(), 0);
    }

    #[test]
    fn a_single_handle_only_shares_its_lease_on_clone() {
        let usage = LinkUsage::new(1);
        let first = LinkLease::hold(&usage);
        let second = LinkLease::hold(&usage);
        assert!(first.shared.get().is_none());
        assert_eq!(usage.handles(), 2);
        let alias = first.clone();
        let another = alias.clone();
        assert_eq!(usage.handles(), 2);
        drop((alias, first));
        assert_eq!(usage.handles(), 2);
        drop(second);
        assert_eq!(usage.handles(), 1);
        drop(another);
        assert_eq!(usage.handles(), 0);
    }

    #[test]
    fn simultaneous_first_clones_and_final_drops_release_one_checkout() {
        let usage = LinkUsage::new(1);
        let lease = LinkLease::hold(&usage);
        let together = std::sync::Barrier::new(4);
        let readers = &lease;
        let copies = std::thread::scope(|threads| {
            let mut clones = Vec::new();
            for _ in 0..4 {
                clones.push(threads.spawn(|| {
                    together.wait();
                    readers.clone()
                }));
            }
            clones
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        drop(lease);
        assert_eq!(usage.handles(), 1);
        std::thread::scope(|threads| {
            for copy in copies {
                let together = &together;
                threads.spawn(move || {
                    together.wait();
                    drop(copy);
                });
            }
        });
        assert_eq!(usage.handles(), 0);
    }

    /// A checkout served just before the idle period ends counts as a use:
    /// the pending claim loses, and the connection is not claimed again
    /// before a whole new idle period has passed since it was seen unused.
    #[tokio::test]
    async fn checkout_before_an_idle_claim_restarts_the_idle_period() {
        let idle = Duration::from_secs(60);
        let eviction = fixture(idle);
        let start = Instant::now();
        let mut mark = None;
        assert!(!eviction.claim_if_idle(&mut mark, start));
        let lease =
            LinkLease::checkout(&eviction.usage).expect("an unclaimed connection is handed out");
        // The handle is dropped at once, without an open: the checkout
        // alone must have restarted the idle period.
        drop(lease);
        assert!(
            !eviction.claim_if_idle(&mut mark, start + idle),
            "a connection checked out during the idle period was claimed"
        );
        assert!(!eviction.claim_if_idle(&mut mark, start + idle + idle / 2));
        assert!(eviction.claim_if_idle(&mut mark, start + idle * 2));
    }

    /// A handle held for many idle periods without an open keeps its
    /// connection: it is never claimed under its holder, and an open on it
    /// is still admitted.  Once the last clone is dropped the idle period
    /// starts over.
    #[tokio::test]
    async fn held_handle_is_never_claimed_however_long_it_is_held() {
        let idle = Duration::from_secs(60);
        let eviction = fixture(idle);
        let start = Instant::now();
        let mut mark = None;
        assert!(!eviction.claim_if_idle(&mut mark, start));
        let lease =
            LinkLease::checkout(&eviction.usage).expect("an unclaimed connection is handed out");
        let clone = lease.clone();
        for periods in 1..=5 {
            assert!(
                !eviction.claim_if_idle(&mut mark, start + idle * periods),
                "a held connection was claimed after {periods} idle periods"
            );
        }
        drop(lease);
        assert!(!eviction.claim_if_idle(&mut mark, start + idle * 6));
        assert!(eviction.usage.record_use(), "open on a held handle");
        drop(clone);
        assert_eq!(eviction.usage.handles(), 0);
        assert!(!eviction.claim_if_idle(&mut mark, start + idle * 7));
        assert!(!eviction.claim_if_idle(&mut mark, start + idle * 7 + idle / 2));
        assert!(eviction.claim_if_idle(&mut mark, start + idle * 8));
    }
}
