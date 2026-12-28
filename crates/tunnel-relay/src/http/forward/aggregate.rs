//! The per-peer aggregate bound on `http-forward/1` peer-hop bytes (review
//! finding D of implementation gate 3).
//!
//! Each hop stream has its own credited window of
//! [`PEER_HOP_WINDOW_BYTES`](super::PEER_HOP_WINDOW_BYTES).  docs/cluster.md
//! also bounds one peer connection to 8 MiB across all its streams and both
//! directions, so N saturated HTTP streams to one peer must not each receive
//! an independent window.  One [`HopAggregate`] per remote peer (keyed by
//! its node identity) therefore holds two counters shared by every HTTP hop
//! stream this relay runs with that peer:
//!
//! * **send**: encoded bytes this relay has sent and the peer has not yet
//!   reported consumed.  A writer waits (never fails) when its next chunk
//!   would take the aggregate above [`HOP_AGGREGATE_BYTES`];
//! * **receive**: encoded bytes received from that peer and still queued
//!   here.  A compliant peer can never exceed the bound, because its own
//!   send aggregate for this relay bounds it; a violation closes the stream.
//!
//! With half the connection ceiling per direction, both directions together
//! stay within 8 MiB.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use tokio::sync::{Notify, mpsc, oneshot};
#[cfg(test)]
use tokio_util::sync::CancellationToken;
use tokio_util::task::{TaskTracker, task_tracker::TaskTrackerToken};
use tunnel_cluster::peer_frame::CONNECTION_BYTE_BUDGET;

/// The aggregate bound per direction per peer, in encoded hop bytes.
pub const HOP_AGGREGATE_BYTES: usize = CONNECTION_BYTE_BUDGET / 2;

/// What every stream may send to a peer that has not admitted it yet (task
/// row MPATH-02).  The peer reads none of it until then.
pub(crate) const EARLY_HOP_BYTES: usize = 16 * 1024;
/// What such streams may send beyond [`EARLY_HOP_BYTES`], together (task row
/// WAIT-03).  The first to ask get it.  The others wait for their answer.
pub(crate) const EARLY_POOL_BYTES: usize = 1024 * 1024;
/// A full peer connection of streams without an answer leaves its admitted
/// streams a quarter of the bound: more than five full windows.
const _: () = assert!(
    EARLY_HOP_BYTES * tunnel_cluster::peer_frame::MAX_CONCURRENT_STREAMS + EARLY_POOL_BYTES
        <= HOP_AGGREGATE_BYTES / 4 * 3
);

/// The shared counters for one remote peer.
///
/// The two directions are independent of each other, and each direction's
/// level is one atomic whose every change is a single compare-and-swap, so
/// the bound decision and the charge it permits are one step.  Each
/// high-water mark is a monotonic maximum of the levels its direction's
/// charges produced.
#[derive(Debug)]
pub(crate) struct HopAggregate {
    sent_in_flight: AtomicU64,
    received_queued: AtomicU64,
    send_high_water: AtomicU64,
    receive_high_water: AtomicU64,
    changed: Notify,
    limit: u64,
    /// Bytes of [`EARLY_POOL_BYTES`] in use.
    early: AtomicU64,
    /// Stall this peer's DATA after the pump hands it to the real hop writer.
    #[cfg(test)]
    pub(crate) stall_data: OnceLock<(CancellationToken, CancellationToken)>,
}

/// One stream's part of [`EARLY_POOL_BYTES`], until its peer answers.
///
/// Its writer claims and its reader settles, at any moment, so either may be
/// first.  Both change `held` with one atomic step.  A writer that claims
/// after the reader has settled sees `answered` and settles again.  Every
/// claimed byte therefore goes back exactly once.
#[derive(Debug)]
pub(crate) struct EarlyRoom {
    aggregate: Arc<HopAggregate>,
    held: AtomicU64,
    answered: AtomicBool,
}

impl EarlyRoom {
    pub(crate) fn new(aggregate: Arc<HopAggregate>, answered: bool) -> Self {
        Self {
            aggregate,
            held: AtomicU64::new(0),
            answered: AtomicBool::new(answered),
        }
    }

    /// Whether the stream may have `in_flight` bytes on the way now, of a
    /// window of `window` once its peer has admitted it.
    pub(crate) fn allows(&self, in_flight: u64, window: u64) -> bool {
        if in_flight > window {
            return false;
        }
        if self.answered.load(Ordering::Acquire) {
            return true;
        }
        let missing =
            in_flight.saturating_sub(EARLY_HOP_BYTES as u64 + self.held.load(Ordering::Acquire));
        if missing == 0 {
            return true;
        }
        if !self.aggregate.claim_early(missing) {
            return false;
        }
        self.held.fetch_add(missing, Ordering::AcqRel);
        if self.answered.load(Ordering::Acquire) {
            self.settle();
        }
        true
    }

    /// The peer has admitted the stream: its whole window is open.
    pub(crate) fn admitted(&self) {
        self.answered.store(true, Ordering::Release);
        self.settle();
    }

    fn settle(&self) {
        let held = self.held.swap(0, Ordering::AcqRel);
        saturating_release(&self.aggregate.early, held);
    }
}

impl Drop for EarlyRoom {
    fn drop(&mut self) {
        self.settle();
    }
}

impl HopAggregate {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            sent_in_flight: AtomicU64::new(0),
            received_queued: AtomicU64::new(0),
            send_high_water: AtomicU64::new(0),
            receive_high_water: AtomicU64::new(0),
            changed: Notify::new(),
            limit: limit as u64,
            early: AtomicU64::new(0),
            #[cfg(test)]
            stall_data: OnceLock::new(),
        })
    }

    fn claim_early(&self, bytes: u64) -> bool {
        self.early
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes)
                    .filter(|next| *next <= EARLY_POOL_BYTES as u64)
            })
            .is_ok()
    }

    /// Wait until `cost` more in-flight bytes fit, then charge them.
    /// Resolves `false` if `stopped` resolves first; nothing is charged then.
    pub(crate) async fn acquire_send(
        &self,
        cost: u64,
        stopped: impl std::future::Future<Output = ()>,
    ) -> bool {
        tokio::pin!(stopped);
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // A single chunk larger than the whole bound still proceeds once
            // nothing else is in flight, so no stream can wedge.
            let charged =
                self.sent_in_flight
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |in_flight| {
                        (in_flight == 0 || in_flight.saturating_add(cost) <= self.limit)
                            .then(|| in_flight.saturating_add(cost))
                    });
            if let Ok(before) = charged {
                self.send_high_water
                    .fetch_max(before.saturating_add(cost), Ordering::AcqRel);
                return true;
            }
            tokio::select! {
                () = &mut stopped => return false,
                () = notified => {}
            }
        }
    }

    /// The peer consumed (or the stream released) `bytes` in-flight bytes.
    pub(crate) fn release_send(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        saturating_release(&self.sent_in_flight, bytes);
        self.changed.notify_waiters();
    }

    /// Charge received bytes.  Returns `false` (charging nothing) when the
    /// peer exceeded the aggregate it must respect.
    pub(crate) fn charge_receive(&self, bytes: u64) -> bool {
        let charged =
            self.received_queued
                .try_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                    queued.checked_add(bytes).filter(|next| *next <= self.limit)
                });
        match charged {
            Ok(before) => {
                self.receive_high_water
                    .fetch_max(before.saturating_add(bytes), Ordering::AcqRel);
                true
            }
            Err(_) => false,
        }
    }

    pub(crate) fn release_receive(&self, bytes: u64) {
        saturating_release(&self.received_queued, bytes);
    }

    /// `(send high water, receive high water)` in encoded bytes.
    pub(crate) fn high_water(&self) -> (usize, usize) {
        (
            usize::try_from(self.send_high_water.load(Ordering::Acquire)).unwrap_or(usize::MAX),
            usize::try_from(self.receive_high_water.load(Ordering::Acquire)).unwrap_or(usize::MAX),
        )
    }

    #[cfg(test)]
    pub(crate) fn current(&self) -> (u64, u64) {
        (
            self.sent_in_flight.load(Ordering::Acquire),
            self.received_queued.load(Ordering::Acquire),
        )
    }
}

fn saturating_release(level: &AtomicU64, bytes: u64) {
    // The closure always returns `Some`, so the update cannot fail.
    let _ = level.try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
        Some(held.saturating_sub(bytes))
    });
}

/// Lookups queued for the registry task.  A lookup never blocks the task, so
/// the queue only absorbs a burst of streams opening at once; a caller that
/// finds it full waits for a slot rather than being refused.
const HOP_AGGREGATE_LOOKUP_QUEUE: usize = 32;

struct HopAggregateLookup {
    peer_node: String,
    reply: oneshot::Sender<Arc<HopAggregate>>,
}

/// The aggregates of one relay, keyed by remote peer node identity.
///
/// The map is owned by one registry task, started by the first lookup on the
/// runtime that performs it; every clone of this handle reaches the same
/// task, which ends when the last clone is dropped.
#[derive(Clone, Debug, Default)]
pub(crate) struct HopAggregates {
    lookups: Arc<OnceLock<mpsc::Sender<HopAggregateLookup>>>,
    /// Set by the first lookup that found the registry task gone, so that
    /// is logged once per relay.
    registry_gone_logged: Arc<AtomicBool>,
    /// Bounded counters per opting-in relay. No response bytes retained.
    responses: Arc<OnceLock<Responses>>,
}

#[derive(Debug, Default)]
struct Responses {
    handlers: TaskTracker,
    failed: Arc<AtomicU64>,
}

/// The authenticated handler owns this before the future is even polled.
/// On cancellation count the failed response before dropping the tracker
/// token, so a waking drain sees that failure even for its last handler.
pub(in crate::http) struct PendingResponse {
    _token: TaskTrackerToken,
    on_cancel: Option<Arc<AtomicU64>>,
}

impl PendingResponse {
    /// Normal returns, including typed refusals, have already accounted
    /// for the local writer's own result.
    pub(in crate::http) fn returned(mut self) {
        self.on_cancel = None;
    }
}

impl Drop for PendingResponse {
    fn drop(&mut self) {
        if let Some(failed) = &self.on_cancel {
            failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl std::fmt::Debug for HopAggregateLookup {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("HopAggregateLookup").finish()
    }
}

impl HopAggregates {
    /// Enabled before serving the first request. A response can have
    /// reached FORGET before the relay receives its stop signal.
    pub(crate) fn track_responses(&self) {
        self.responses.get_or_init(Responses::default);
    }

    pub(crate) fn responses(&self) -> Option<&TaskTracker> {
        self.responses.get().map(|state| &state.handlers)
    }

    pub(in crate::http) fn begin_response(&self) -> Option<PendingResponse> {
        let state = self.responses.get()?;
        // Take the token before checking closure. A concurrent close
        // cannot observe an empty tracker after we accept the handler.
        let token = state.handlers.token();
        (!state.handlers.is_closed()).then(|| PendingResponse {
            _token: token,
            on_cancel: Some(Arc::clone(&state.failed)),
        })
    }

    pub(in crate::http) fn record_response_failure(&self) -> bool {
        let Some(state) = self.responses.get() else {
            return false;
        };
        state.failed.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub(crate) fn response_failures(&self) -> Option<u64> {
        self.responses
            .get()
            .map(|state| state.failed.load(Ordering::Relaxed))
    }

    /// The shared aggregate for `peer_node`.  Idle entries are evicted
    /// before the bounded map grows past the peer destination bound.
    ///
    /// `None` if the registry task is gone (its runtime is shutting down):
    /// the shared bound for the peer cannot be reached, and a stream given a
    /// counter of its own would escape it, so the caller must refuse the hop.
    pub(crate) async fn for_peer(&self, peer_node: &str) -> Option<Arc<HopAggregate>> {
        let lookups = self.lookups.get_or_init(|| {
            let (lookups, queued) = mpsc::channel(HOP_AGGREGATE_LOOKUP_QUEUE);
            tokio::spawn(run_registry(queued));
            lookups
        });
        let (reply, answer) = oneshot::channel();
        let lookup = HopAggregateLookup {
            peer_node: peer_node.to_owned(),
            reply,
        };
        if lookups.send(lookup).await.is_ok()
            && let Ok(aggregate) = answer.await
        {
            return Some(aggregate);
        }
        if !self.registry_gone_logged.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                phase = "http_forward_peer_hop_aggregate_registry_gone",
                "peer hop aggregate registry is not running; refusing peer hops"
            );
        }
        None
    }
}

async fn run_registry(mut lookups: mpsc::Receiver<HopAggregateLookup>) {
    let mut map: HashMap<String, Arc<HopAggregate>> = HashMap::new();
    while let Some(HopAggregateLookup { peer_node, reply }) = lookups.recv().await {
        let aggregate = match map.get(&peer_node) {
            Some(aggregate) => Arc::clone(aggregate),
            None => {
                if map.len() >= tunnel_transport::DEFAULT_PEER_DESTINATIONS {
                    map.retain(|_, aggregate| Arc::strong_count(aggregate) > 1);
                }
                let aggregate = HopAggregate::new(HOP_AGGREGATE_BYTES);
                map.insert(peer_node, Arc::clone(&aggregate));
                aggregate
            }
        };
        // A caller that stopped waiting simply drops its share.
        let _ = reply.send(aggregate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn leaving_peer_writers_account_for_a_handler_dropped_before_poll() {
        let peers = HopAggregates::default();
        assert!(peers.begin_response().is_none());
        peers.track_responses();
        let tracker = peers.responses().expect("enabled");
        let cancelled = peers.begin_response().expect("first");
        let unpolled = async move { cancelled.returned() };
        let sent = peers.begin_response().expect("second");
        let failed = peers.begin_response().expect("third");
        assert_eq!(tracker.len(), 3);
        tracker.close();
        assert!(peers.begin_response().is_none());
        sent.returned();
        assert!(peers.record_response_failure());
        failed.returned();
        assert_eq!(tracker.len(), 1);
        assert_eq!(peers.response_failures(), Some(1));
        drop(unpolled);
        assert!(tracker.is_empty());
        tracker.wait().await;
        assert_eq!(peers.response_failures(), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_sender_waits_for_the_shared_bound_and_resumes_on_release() {
        let aggregate = HopAggregate::new(100);
        assert!(aggregate.acquire_send(60, std::future::pending()).await);
        assert!(aggregate.acquire_send(40, std::future::pending()).await);
        let waiter = {
            let aggregate = Arc::clone(&aggregate);
            tokio::spawn(async move { aggregate.acquire_send(10, std::future::pending()).await })
        };
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert!(!waiter.is_finished(), "the bound is shared and full");
        aggregate.release_send(20);
        assert!(waiter.await.expect("join"));
        assert_eq!(aggregate.current().0, 90);
        // A stopped waiter charges nothing.
        assert!(!aggregate.acquire_send(50, async {}).await);
        assert_eq!(aggregate.current().0, 90);
        assert_eq!(aggregate.high_water().0, 100);
    }

    const WINDOW: u64 = super::super::PEER_HOP_WINDOW_BYTES as u64;

    #[test]
    fn wait03_streams_without_an_answer_share_one_early_pool() {
        let aggregate = HopAggregate::new(HOP_AGGREGATE_BYTES);
        let early = || aggregate.early.load(Ordering::Acquire);
        let room = || EarlyRoom::new(Arc::clone(&aggregate), false);
        let floor = EARLY_HOP_BYTES as u64;

        // A small call takes nothing from the pool.
        let small = room();
        assert!(small.allows(floor, WINDOW));
        assert_eq!(early(), 0);

        // An upload takes what it needs, up to its window and no more.
        let first = room();
        assert!(first.allows(floor + 100, WINDOW));
        assert_eq!(early(), 100);
        assert!(first.allows(WINDOW, WINDOW));
        assert_eq!(early(), WINDOW - floor);
        assert!(!first.allows(WINDOW + 1, WINDOW));
        assert_eq!(early(), WINDOW - floor);

        // Others get full windows while the pool lasts, and then the floor.
        let others: Vec<_> = (0..20).map(|_| room()).collect();
        let full = others
            .iter()
            .filter(|room| room.allows(WINDOW, WINDOW))
            .count();
        assert_eq!(full as u64 + 1, EARLY_POOL_BYTES as u64 / (WINDOW - floor));
        assert!(others.iter().all(|room| room.allows(floor, WINDOW)));
        assert!(early() <= EARLY_POOL_BYTES as u64);

        // An answer returns a stream's part once, and opens its window.
        let before = early();
        first.admitted();
        assert_eq!(early(), before - (WINDOW - floor));
        assert!(first.allows(WINDOW, WINDOW));
        first.admitted();
        drop(first);
        assert_eq!(early(), before - (WINDOW - floor));
        // So does the end of one that never got an answer.
        drop(others);
        assert_eq!(early(), 0);
    }

    /// The writer claims while the reader learns the answer.
    #[test]
    fn wait03_a_claim_that_races_the_answer_is_returned() {
        let aggregate = HopAggregate::new(HOP_AGGREGATE_BYTES);
        for _ in 0..2_000 {
            let room = EarlyRoom::new(Arc::clone(&aggregate), false);
            std::thread::scope(|scope| {
                scope.spawn(|| assert!(room.allows(WINDOW, WINDOW)));
                scope.spawn(|| room.admitted());
            });
            assert_eq!(aggregate.early.load(Ordering::Acquire), 0);
        }
    }

    #[test]
    fn a_receiver_refuses_bytes_beyond_the_bound_without_charging() {
        let aggregate = HopAggregate::new(100);
        assert!(aggregate.charge_receive(100));
        assert!(!aggregate.charge_receive(1));
        aggregate.release_receive(30);
        assert!(aggregate.charge_receive(30));
        assert_eq!(aggregate.current().1, 100);
    }

    #[tokio::test]
    async fn aggregates_are_per_peer_and_shared_by_its_streams() {
        let aggregates = HopAggregates::default();
        let first = aggregates.for_peer("relay-a").await.expect("registry");
        let second = aggregates.for_peer("relay-a").await.expect("registry");
        assert!(Arc::ptr_eq(&first, &second));
        let other = aggregates.for_peer("relay-b").await.expect("registry");
        assert!(!Arc::ptr_eq(&first, &other));
        // Every clone of the handle reaches the same registry.
        let clone = aggregates.clone();
        let cloned = clone.for_peer("relay-a").await.expect("registry");
        assert!(Arc::ptr_eq(&first, &cloned));
    }

    #[tokio::test]
    async fn idle_aggregates_are_evicted_at_the_peer_destination_bound() {
        let aggregates = HopAggregates::default();
        let held = aggregates.for_peer("held").await.expect("registry");
        for index in 0..tunnel_transport::DEFAULT_PEER_DESTINATIONS {
            let idle = aggregates.for_peer(&format!("idle-{index}")).await;
            drop(idle.expect("registry"));
        }
        // The held entry survived the eviction; an idle one was rebuilt.
        let again = aggregates.for_peer("held").await.expect("registry");
        assert!(Arc::ptr_eq(&held, &again));
    }

    /// Without its registry task a relay cannot find the peer's shared
    /// counters.  A lookup then refuses rather than hand the stream counters
    /// of its own, which would lift the per-peer aggregate bound.
    #[test]
    fn a_lookup_without_the_registry_task_is_refused() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime")
        };
        let aggregates = HopAggregates::default();
        let first = runtime();
        assert!(first.block_on(aggregates.for_peer("relay-a")).is_some());
        // Dropping the runtime drops the registry task it was started on.
        drop(first);
        let second = runtime();
        assert!(second.block_on(aggregates.for_peer("relay-a")).is_none());
        assert!(second.block_on(aggregates.for_peer("relay-b")).is_none());
        assert!(aggregates.registry_gone_logged.load(Ordering::Acquire));
    }
}
