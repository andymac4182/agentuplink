use super::*;

/// The actor's supervisor before its task first runs.  A task aborted
/// before its first poll drops this whole, and fields drop in declaration
/// order: the actor first (its drop bequeaths its cleanup state), then the
/// release that inherits that state, then the completion record.
pub(super) struct ActorSupervisor {
    pub(super) run: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
    pub(super) stranded_claims: StrandedClaimRelease,
    pub(super) completion: CompletionOnDrop,
}

/// A spawned relay task as every [`RelayHandle`] clone sees it: a way to
/// abort it and a signal that it has exited.
///
/// The signal is raised when the task's future has been dropped -- it
/// returned, panicked or was aborted -- which is after everything the task
/// owned has been dropped too.  Any number of handles can wait for it, so no
/// handle has to own the task's `JoinHandle`.
#[derive(Clone)]
pub(super) struct SupervisedTask {
    pub(super) abort: AbortHandle,
    pub(super) exited: CancellationToken,
}

/// Raises a [`SupervisedTask`]'s exit signal when dropped.
pub(super) struct ExitSignal(pub(super) CancellationToken);

impl Drop for ExitSignal {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// A task's future and its exit signal.  Fields drop in declaration order,
/// so the signal is raised only after the future is gone.
pub(super) struct SignalledOnExit {
    pub(super) future: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
    pub(super) _exit: ExitSignal,
}

impl Future for SignalledOnExit {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        self.future.as_mut().poll(cx)
    }
}

/// Aborts a task when a wait for its exit is abandoned before it exited.
pub(super) struct AbortUnlessExited<'a>(&'a SupervisedTask);

impl Drop for AbortUnlessExited<'_> {
    fn drop(&mut self) {
        if !self.0.exited.is_cancelled() {
            self.0.abort.abort();
        }
    }
}

impl SupervisedTask {
    pub(super) fn spawn(
        runtime: &tokio::runtime::Handle,
        future: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        let exited = CancellationToken::new();
        let task = runtime.spawn(SignalledOnExit {
            future: Box::pin(future),
            _exit: ExitSignal(exited.clone()),
        });
        Self {
            abort: task.abort_handle(),
            exited,
        }
    }

    /// Wait for the task to exit.  If the surrounding bounded shutdown
    /// future is cancelled before it has, abort the task rather than leave
    /// it running detached.
    pub(super) async fn join(&self) {
        let _abort_if_abandoned = AbortUnlessExited(self);
        self.exited.cancelled().await;
    }

    pub(super) async fn abort_and_join(&self) {
        self.abort.abort();
        self.join().await;
    }
}

/// Owns a join handle while it is being awaited.  If the surrounding
/// bounded shutdown future is cancelled before the join completes, abort the
/// task instead of dropping the handle and detaching its supervisor.
pub(super) struct AbortOnDropJoinHandle<T> {
    pub(super) handle: Option<JoinHandle<T>>,
}

impl<T> AbortOnDropJoinHandle<T> {
    pub(super) fn new(handle: JoinHandle<T>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    pub(super) async fn join(mut self) -> Result<T, tokio::task::JoinError> {
        let result = (&mut *self.handle.as_mut().expect("join handle present")).await;
        self.handle.take();
        result
    }
}

impl<T> Drop for AbortOnDropJoinHandle<T> {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

/// A bounded cleanup item.  A claim request is retained while the catalog
/// claim is in flight so cancellation can perform a fenced lookup before
/// releasing a claim that may have committed just as its task was aborted.
#[derive(Clone)]
pub(super) enum OwnerCleanupItem {
    Token(OwnerToken),
    Claim(OwnerClaimRequest),
}

/// Synchronous sender used by session closes and owner-claim guards.  An
/// item the bounded queue has no room for is kept in the [`OwnerBacklog`]
/// and offered back to the worker as room frees up (task row M6-C186).  Past
/// the backlog's bound the item is refused: the exact token, or the complete
/// claim identity, stays fenced until lease expiry rather than being
/// replaced by an unsafe guess.  A refusal is logged once and counted; it
/// never shuts the relay down (its `refused` flag is the owner worker's own,
/// never the terminal-cleanup overflow signal).
#[derive(Clone)]
pub(super) struct CleanupDispatcher {
    pub(super) tx: mpsc::Sender<OwnerCleanupItem>,
    pub(super) pending: Arc<AtomicUsize>,
    pub(super) refused: Arc<AtomicBool>,
    pub(super) refused_count: Arc<AtomicUsize>,
    pub(super) backlog: OwnerBacklog,
    /// Wakes the actor to offer the backlog to the worker again.
    pub(super) backlog_notify: Arc<Notify>,
    /// A test worker with no actor behind it keeps its own backlog open for
    /// as long as a dispatcher can still keep an item there.
    #[cfg(test)]
    pub(super) test_backlog_drain: Option<Arc<OwnerBacklogDrain>>,
}

impl CleanupDispatcher {
    pub(super) fn enqueue(&self, item: OwnerCleanupItem) {
        // Items already kept go first: a new one queues behind them.
        if !self.backlog.is_empty() {
            self.keep_or_refuse(item, "saturated");
            return;
        }
        // Reserve the in-flight count before handing the item to the worker;
        // otherwise a fast worker could decrement before the increment and
        // wrap the bounded counter.  try_send never waits, so failed sends
        // release this reservation immediately rather than counting work
        // that was never queued.
        self.pending.fetch_add(1, Ordering::AcqRel);
        match self.tx.try_send(item) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(item)) => {
                self.pending.fetch_sub(1, Ordering::AcqRel);
                self.keep_or_refuse(item, "saturated");
            }
            Err(mpsc::error::TrySendError::Closed(item)) => {
                // The worker has shut down: `close_all` or the supervisor
                // releases what is kept.
                self.pending.fetch_sub(1, Ordering::AcqRel);
                self.keep_or_refuse(item, "closed");
            }
        }
    }

    pub(super) fn keep_or_refuse(&self, item: OwnerCleanupItem, state: &'static str) {
        let fields = match &item {
            OwnerCleanupItem::Token(owner) => (owner.tenant_id, owner.device_id),
            OwnerCleanupItem::Claim(request) => (request.tenant_id, request.device_id),
        };
        match self.backlog.try_keep(item) {
            BacklogKeep::Kept => self.backlog_notify.notify_one(),
            BacklogKeep::Full => self.fail_closed(fields.0, fields.1, state),
            // The supervisor has drained the backlog for the last time
            // (task row M6-C189): nothing would release an item kept now.
            BacklogKeep::Sealed => self.fail_closed(fields.0, fields.1, "sealed"),
        }
    }

    /// Queue the item `take` yields only if the worker has room for it now;
    /// returns `false`, without calling `take`, when the queue is full or
    /// closed, so the caller can leave the item where it is (task row
    /// M6-C179).  `take` returning `None` also returns `false`.
    pub(super) fn enqueue_if_room(&self, take: impl FnOnce() -> Option<OwnerCleanupItem>) -> bool {
        let Ok(permit) = self.tx.try_reserve() else {
            return false;
        };
        let Some(item) = take() else {
            return false;
        };
        // Reserved before the send, as in `enqueue`.
        self.pending.fetch_add(1, Ordering::AcqRel);
        permit.send(item);
        true
    }

    #[cfg(test)]
    pub(super) fn for_test(
        tx: mpsc::Sender<OwnerCleanupItem>,
        pending: Arc<AtomicUsize>,
        refused: Arc<AtomicBool>,
        backlog: OwnerBacklog,
    ) -> Self {
        Self {
            tx,
            pending,
            refused,
            refused_count: Arc::new(AtomicUsize::new(0)),
            backlog,
            backlog_notify: Arc::new(Notify::new()),
            test_backlog_drain: None,
        }
    }

    /// Refuse one item: it stays fenced until its lease expires.  Logged
    /// once and counted; the relay keeps running (task row M6-C186).
    pub(super) fn fail_closed(&self, tenant_id: Uuid, device_id: Uuid, state: &'static str) {
        self.refused_count.fetch_add(1, Ordering::AcqRel);
        if !self.refused.swap(true, Ordering::AcqRel) {
            tracing::error!(
                %tenant_id,
                %device_id,
                state,
                capacity = CLEANUP_QUEUE_CAPACITY,
                backlog_cap = self.backlog.cap(),
                "owner cleanup refused past the cleanup queue and its backlog; lease expiry is the fencing fallback"
            );
        }
    }
}

/// RAII cleanup for a claim started by an asynchronous registration task.
/// The guard is armed with the full request before `claim_owner` begins and
/// upgraded to the exact returned token after it succeeds.  It is disarmed
/// only after the actor admits the session or explicitly queues that token.
pub(super) struct OwnerClaimCleanup {
    pub(super) dispatcher: CleanupDispatcher,
    pub(super) item: Option<OwnerCleanupItem>,
}

impl OwnerClaimCleanup {
    pub(super) fn new(dispatcher: CleanupDispatcher) -> Self {
        Self {
            dispatcher,
            item: None,
        }
    }

    pub(super) fn arm_request(&mut self, request: OwnerClaimRequest) {
        self.item = Some(OwnerCleanupItem::Claim(request));
    }

    pub(super) fn arm_token(&mut self, owner: OwnerToken) {
        self.item = Some(OwnerCleanupItem::Token(owner));
    }

    pub(super) fn disarm(&mut self) {
        self.item = None;
    }
}

impl Drop for OwnerClaimCleanup {
    fn drop(&mut self) {
        if let Some(item) = self.item.take() {
            self.dispatcher.enqueue(item);
        }
    }
}

/// Release one cleanup item against the catalog, fenced exactly as the
/// cleanup worker does: a token is released only while it is still the
/// current owner, and a claim request only after a lookup finds that exact
/// identity.  Never releases a claim another owner now holds.
pub(super) async fn release_cleanup_item(catalog: &SharedCatalog, item: &OwnerCleanupItem) -> bool {
    try_release_cleanup_item(catalog, item).await
}

/// [`release_cleanup_item`], reporting whether the catalog **settled** the
/// release: it answered, whether or not the record was still this owner's.
/// `false` is a catalog error or a missed deadline, the cases the cleanup
/// worker keeps for [`OwnerReleaseRetry`].
pub(super) async fn try_release_cleanup_item(
    catalog: &SharedCatalog,
    item: &OwnerCleanupItem,
) -> bool {
    match item {
        OwnerCleanupItem::Token(owner) => release_owner_bounded(catalog, owner).await,
        OwnerCleanupItem::Claim(request) => release_claim_bounded(catalog, request).await,
    }
}

/// Release these at once.  Returns those that the catalog did not settle.
pub(super) async fn release_together(
    catalog: &SharedCatalog,
    items: Vec<OwnerCleanupItem>,
) -> Vec<OwnerCleanupItem> {
    futures_util::future::join_all(items.into_iter().map(|item| async move {
        let settled = try_release_cleanup_item(catalog, &item).await;
        (!settled).then_some(item)
    }))
    .await
    .into_iter()
    .flatten()
    .collect()
}

/// How often the cleanup worker tries again to release what a failed
/// catalog left behind ([`OwnerReleaseRetry`]).
pub(super) const OWNER_RELEASE_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// How long a failed release is worth retrying: the longest an owner lease
/// can run from its last renewal.  After that the record has lapsed by
/// itself, or belongs to a successor the fenced release would not touch.
pub(super) const OWNER_RELEASE_RETRY_WINDOW: Duration = crate::config::MAX_OWNER_LEASE;

/// Releases the catalog did not settle, kept by the cleanup worker to try
/// again (task rows M6-C302 and M6-C40, option (d)).
///
/// When the Redis authority is away the relay ends its device sessions
/// (`AUTHORITY_UNAVAILABLE`) and the release of each owner record fails with
/// it.  Left there, the record outlives the outage and the same relay
/// refuses its own device `OWNER_BUSY` until the lease lapses (measured:
/// device traffic back 26 to 52 s after Redis).  The worker therefore keeps
/// each such item and offers it again every
/// [`OWNER_RELEASE_RETRY_INTERVAL`], until the catalog settles it or
/// [`OWNER_RELEASE_RETRY_WINDOW`] has passed since the first failure.
///
/// Why trying again is safe.  The item is the release of a token for a
/// session this relay has itself ended, so nothing here extends ownership.
/// The release is fenced on the exact token (and a claim on a lookup of its
/// exact identity first), so a retry can delete nothing a successor holds,
/// and repeating one whose first reply was lost is a no-op.  It is a new
/// attempt of the worker's own, made after the catalog answers again; the
/// catalog still never replays a failed command (docs/cluster.md).
///
/// Bounds.  At most `cap` items (the owner backlog's bound, at least the
/// queue's); one past that is attempted once and left to lease expiry, as
/// every failed release was before.  A pass stops at its first failure, so
/// an outage costs one attempt per interval however many items are kept.
/// Owned by the one worker task: no lock.
pub(super) struct OwnerReleaseRetry {
    /// First-failure deadline and item, oldest first.
    pub(super) items: VecDeque<(tokio::time::Instant, OwnerCleanupItem)>,
    pub(super) cap: usize,
    pub(super) next_attempt: tokio::time::Instant,
    /// A release that could not be retained for another attempt, or that
    /// reached its lease deadline without settling, leaves no clean-release
    /// evidence for relay shutdown.
    pub(super) failed: bool,
}

impl OwnerReleaseRetry {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            items: VecDeque::new(),
            cap: cap.max(CLEANUP_QUEUE_CAPACITY),
            next_attempt: tokio::time::Instant::now(),
            failed: false,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub(super) fn has_room(&self) -> bool {
        self.items.len() < self.cap
    }

    pub(super) fn failed(&self) -> bool {
        self.failed
    }

    /// Keep an item whose release was not settled at `now`.  `false` when
    /// there is no room: the caller leaves it to lease expiry.
    pub(super) fn keep(&mut self, item: OwnerCleanupItem, now: tokio::time::Instant) -> bool {
        if !self.has_room() {
            return false;
        }
        if self.items.is_empty() {
            self.next_attempt = now + OWNER_RELEASE_RETRY_INTERVAL;
        }
        self.items
            .push_back((now + OWNER_RELEASE_RETRY_WINDOW, item));
        true
    }

    /// Release these now, or keep them behind the ones already kept.
    pub(super) async fn release_or_keep(
        &mut self,
        catalog: &SharedCatalog,
        items: Vec<OwnerCleanupItem>,
    ) {
        let now = tokio::time::Instant::now();
        let mut left = Vec::with_capacity(items.len());
        for item in items {
            // While earlier items wait on the catalog, a new one waits behind
            // them instead of spending its own deadline on the same outage.
            if self.is_empty() || !self.keep(item.clone(), now) {
                left.push(item);
            }
        }
        for item in release_together(catalog, left).await {
            if !self.keep(item, tokio::time::Instant::now()) {
                self.failed = true;
                tracing::warn!(
                    kept = self.items.len(),
                    "owner cleanup retry list is full; lease expiry remains the fencing fallback"
                );
            }
        }
    }

    /// One pass, oldest first: drop what has outlived its window, release
    /// until the catalog fails again.
    pub(super) async fn attempt(&mut self, catalog: &SharedCatalog) {
        let mut released = 0_usize;
        let mut lapsed = 0_usize;
        // One to see whether the catalog answers again, then many.
        let mut together = 1;
        loop {
            let now = tokio::time::Instant::now();
            let mut deadlines = Vec::new();
            let mut items = Vec::new();
            while items.len() < together
                && let Some((deadline, item)) = self.items.pop_front()
            {
                if now >= deadline {
                    lapsed = lapsed.saturating_add(1);
                    self.failed = true;
                } else {
                    deadlines.push(deadline);
                    items.push(item);
                }
            }
            if items.is_empty() {
                break;
            }
            let sent = items.len();
            let left = release_together(catalog, items).await;
            released = released.saturating_add(sent - left.len());
            if !left.is_empty() {
                // The latest of these deadlines: never earlier than its own,
                // and they were kept within moments of each other.
                let deadline = deadlines.pop().expect("one for each item");
                for item in left.into_iter().rev() {
                    self.items.push_front((deadline, item));
                }
                break;
            }
            together = RELEASED_TOGETHER;
        }
        self.next_attempt = tokio::time::Instant::now() + OWNER_RELEASE_RETRY_INTERVAL;
        if released > 0 || lapsed > 0 {
            tracing::info!(
                released,
                lapsed,
                kept = self.items.len(),
                "owner cleanup retried after a failed release"
            );
        }
    }
}

/// One owner-claim guard parked for a registration in flight: the cleanup
/// dispatcher its item would be queued on, and the latest item the
/// registration task armed it with.  The task is the only writer of `armed`
/// (through its [`ClaimHandoff`]); whoever takes the guard samples it once.
pub(super) struct ParkedClaim {
    pub(super) dispatcher: CleanupDispatcher,
    pub(super) armed: watch::Receiver<Option<OwnerCleanupItem>>,
}

impl ParkedClaim {
    /// The item the registration task last armed, if any.
    pub(super) fn armed_item(&self) -> Option<OwnerCleanupItem> {
        self.armed.borrow().clone()
    }

    /// The guard as the actor handles it: armed with the task's latest item.
    pub(super) fn into_guard(self) -> OwnerClaimCleanup {
        let item = self.armed_item();
        OwnerClaimCleanup {
            dispatcher: self.dispatcher,
            item,
        }
    }
}

/// Owner-claim guards for registrations in flight (task rows M6-C170 and
/// M6-C178).
///
/// A registration task used to hold its `OwnerClaimCleanup` itself and then
/// move it into `Command::RegisterResolved`.  Both places lose the claim when
/// the actor panics or is aborted: the actor's `rx` drops before its cleanup
/// worker, so a queued command's guard was enqueued on a worker that was then
/// aborted (the item lost, `pending` left incremented); a command stored after
/// that drain was never dropped at all (the M6-C158/M6-C162 mechanism); and a
/// task aborted mid-claim with the actor's `JoinSet` dropped its guard into
/// the same dead worker.  In each case the committed claim stayed fenced until
/// its lease expired.
///
/// The guard is now parked here by the actor, unarmed, before the task is
/// spawned; the task arms it in place through its [`ClaimHandoff`], and the
/// command carries only the handoff.  A guard leaves the registry only by
/// being taken: by the actor when it handles the command, by `close_all`
/// (which hands parked guards to the still-live cleanup worker while its
/// bounded queue has room, then releases the rest itself against the catalog
/// within the same shutdown deadline, task row M6-C179),
/// or, once the actor has ended, by [`StrandedClaimRelease`], which releases
/// it directly against the catalog.  Dropping a handoff never drops its guard.
/// A registry dropped with guards still parked drops each as the guard it
/// stands for (see its `Drop`).
/// Bounded by the registrations the actor admitted (`max_devices`).
///
/// The registry has exactly one owner at a time: the actor while it runs,
/// then its supervisor, which inherits it when the actor is dropped (see
/// [`ActorCleanupBequest`]).  The only state a registration task shares with
/// it is its own guard's armed item, published over a per-guard `watch`
/// whose single writer is that task.
#[derive(Default)]
pub(super) struct ClaimHandoffs {
    pub(super) next: u64,
    pub(super) closed: bool,
    pub(super) guards: HashMap<u64, ParkedClaim>,
    /// How many guards are parked, for observers that do not own the
    /// registry.  Written only by the registry's owner.
    pub(super) parked: Arc<AtomicUsize>,
}

impl ClaimHandoffs {
    /// Park a guard.  Once the registry is closed (the actor is closing) the
    /// guard stays with the handoff instead, and dropping the handoff drops
    /// the guard, which queues its cleanup as before.
    pub(super) fn deposit(&mut self, guard: Option<OwnerClaimCleanup>) -> ClaimHandoff {
        let Some(mut guard) = guard else {
            return ClaimHandoff::empty();
        };
        if self.closed {
            return ClaimHandoff {
                parked: None,
                local: Some(guard),
            };
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        // The guard's item moves into the parked slot; the emptied guard
        // queues nothing when it is dropped here.
        let (armed_tx, armed) = watch::channel(guard.item.take());
        self.guards.insert(
            id,
            ParkedClaim {
                dispatcher: guard.dispatcher.clone(),
                armed,
            },
        );
        self.publish_parked();
        ClaimHandoff {
            parked: Some((id, armed_tx)),
            local: None,
        }
    }

    pub(super) fn publish_parked(&self) {
        self.parked.store(self.guards.len(), Ordering::Release);
    }

    /// The actor's side: take the guard `handoff` names if nobody else has.
    pub(super) fn take(&mut self, handoff: &mut ClaimHandoff) -> Option<OwnerClaimCleanup> {
        if let Some(local) = handoff.local.take() {
            return Some(local);
        }
        let (id, _armed) = handoff.parked.take()?;
        let parked = self.guards.remove(&id)?;
        self.publish_parked();
        Some(parked.into_guard())
    }

    /// Close the registry: a later deposit keeps its guard with its own
    /// handoff.  Guards already parked stay parked.
    pub(super) fn close(&mut self) {
        self.closed = true;
    }

    /// Close the registry and take the next armed guard's cleanup item; the
    /// guard itself is never rebuilt, so it queues nothing.  Unarmed guards
    /// are discarded on the way.
    pub(super) fn take_next_after_end(&mut self) -> Option<OwnerCleanupItem> {
        self.closed = true;
        loop {
            let id = self.guards.keys().next().copied()?;
            let parked = self.guards.remove(&id)?;
            self.publish_parked();
            if let Some(item) = parked.armed_item() {
                return Some(item);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn parked(&self) -> usize {
        self.guards.len()
    }
}

/// A registry dropped with guards still parked: nobody took them, and
/// nobody now can (task row M6-C278 item 12).  Each one is dropped as the
/// guard it stands for, so an armed item goes to its cleanup dispatcher: the
/// cleanup worker releases it, and tries again through its
/// [`OwnerReleaseRetry`] while the catalog is away; with the worker gone it
/// is kept in the owner backlog if anything still drains that, and otherwise
/// refused and counted.  Before this the armed item was dropped silently and
/// the claim stayed fenced until its lease expired.
///
/// The running relay does not reach this with anything parked: the actor
/// bequeaths its registry to its supervisor, and `close_all`, `release` and
/// the supervisor's own drop all take every guard out first.
impl Drop for ClaimHandoffs {
    fn drop(&mut self) {
        for (_, parked) in self.guards.drain() {
            drop(parked.into_guard());
        }
        self.publish_parked();
    }
}

/// A registration's claim on its parked guard.  See [`ClaimHandoffs`].
///
/// Dropping a handoff whose guard is parked leaves the guard parked:
/// `close_all` or the actor's supervisor takes it.  Dropping the guard there
/// would enqueue it on a cleanup worker that may be about to be aborted with
/// the actor, which is how a command drained from an ending actor's queue
/// lost its claim.  A guard the handoff carries itself (`local`) is dropped
/// with it and queues its cleanup.
pub(super) struct ClaimHandoff {
    /// The parked guard's id and the writing half of its armed item.
    pub(super) parked: Option<(u64, watch::Sender<Option<OwnerCleanupItem>>)>,
    pub(super) local: Option<OwnerClaimCleanup>,
}

impl ClaimHandoff {
    pub(super) fn empty() -> Self {
        Self {
            parked: None,
            local: None,
        }
    }

    /// Arm, re-arm or disarm the guard where it is parked.  A guard already
    /// taken by the actor's end is not re-created: its release has already
    /// been attempted, and lease expiry is the fallback for anything later.
    pub(super) fn set(&mut self, item: Option<OwnerCleanupItem>) {
        if let Some(local) = self.local.as_mut() {
            match item {
                Some(OwnerCleanupItem::Claim(request)) => local.arm_request(request),
                Some(OwnerCleanupItem::Token(owner)) => local.arm_token(owner),
                None => local.disarm(),
            }
        } else if let Some((_, armed)) = &self.parked {
            armed.send_replace(item);
        }
    }

    pub(super) fn arm_request(&mut self, request: OwnerClaimRequest) {
        self.set(Some(OwnerCleanupItem::Claim(request)));
    }

    pub(super) fn arm_token(&mut self, owner: OwnerToken) {
        self.set(Some(OwnerCleanupItem::Token(owner)));
    }

    pub(super) fn disarm(&mut self) {
        self.set(None);
    }
}

/// The outcome of one bounded owner-cleanup drain.  A release that receives a
/// catalog error or times out at its own operation deadline is `failed`, not a
/// clean release; an item that cannot start or finish before the shared drain
/// deadline is `abandoned`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct ReleaseCounts {
    pub(super) settled: usize,
    pub(super) failed: usize,
    pub(super) abandoned: usize,
}

impl ReleaseCounts {
    pub(super) fn unsettled(self) -> bool {
        self.failed > 0 || self.abandoned > 0
    }

    pub(super) fn unsettled_count(self) -> usize {
        self.failed.saturating_add(self.abandoned)
    }
}

/// Release every armed guard still parked, one at a time, against `release`,
/// within one overall `deadline`.  Whatever was in flight or still parked
/// when the deadline passed is abandoned to lease expiry, taken out of the
/// registry, and counted.
pub(super) async fn release_parked_until<F, Fut>(
    handoffs: &mut ClaimHandoffs,
    deadline: tokio::time::Instant,
    mut release: F,
) -> ReleaseCounts
where
    F: FnMut(OwnerCleanupItem) -> Fut,
    Fut: Future<Output = bool>,
{
    let mut counts = ReleaseCounts::default();
    let mut in_flight = false;
    let finished = tokio::time::timeout_at(deadline, async {
        while let Some(item) = handoffs.take_next_after_end() {
            in_flight = true;
            if release(item).await {
                counts.settled = counts.settled.saturating_add(1);
            } else {
                counts.failed = counts.failed.saturating_add(1);
            }
            in_flight = false;
        }
    })
    .await
    .is_ok();
    if finished {
        return counts;
    }
    counts.abandoned = usize::from(in_flight);
    while handoffs.take_next_after_end().is_some() {
        counts.abandoned = counts.abandoned.saturating_add(1);
    }
    counts
}

/// Owner cleanup items (session owner tokens and dropped claim guards) the
/// cleanup worker's bounded queue had no room for (task rows M6-C185 and
/// M6-C186).
///
/// The dispatcher keeps them here instead of refusing them, and the actor
/// offers them back to the worker with `CleanupDispatcher::enqueue_if_room`
/// when the worker signals progress, after every command and on every tick,
/// so a `tick` that closes more sessions than the queue holds no longer
/// refuses the rest.  At relay shutdown `close_all` releases whatever is
/// left, fenced, after the worker has shut down.  An actor that panics or is
/// aborted with items kept here does not drop them: its supervisor
/// ([`StrandedClaimRelease`]) inherits the draining half (task row M6-C187).
/// While the relay runs it is bounded by `max_devices`; past that an item is
/// refused, logged once, counted and left to lease expiry.  `close_all`
/// lifts the bound, since the live sessions (`max_devices`) bound it then.
/// The supervisor's drain seals it in the same step that finds it empty
/// (task row M6-C189): an item offered after that is refused and counted,
/// never kept where nothing will release it.
///
/// This is the keeping half, held by every dispatcher clone: guards are
/// dropped from arbitrary tasks, so keeping must be synchronous and must not
/// wait.  The items travel over a channel to the one [`OwnerBacklogDrain`].
/// The channel itself is unbounded because the bound changes at shutdown
/// (`lift_cap`) and is `0` or `usize::MAX` in tests; the bound is enforced
/// here instead, by reserving a place in `kept` before anything is sent, so
/// the queue never holds more than the bound allows.  A full backlog refuses
/// the item (`BacklogKeep::Full`); it never waits.
#[derive(Clone)]
pub(super) struct OwnerBacklog {
    pub(super) tx: mpsc::UnboundedSender<OwnerCleanupItem>,
    pub(super) bound: Arc<OwnerBacklogBound>,
    pub(super) counters: Arc<OwnerCleanupCounters>,
}

pub(super) struct OwnerBacklogBound {
    /// Items kept and not yet drained, including a place reserved for an
    /// item about to be sent.
    pub(super) kept: AtomicUsize,
    pub(super) cap: AtomicUsize,
    pub(super) uncapped: AtomicBool,
}

/// The draining half of the [`OwnerBacklog`].  It has exactly one owner at a
/// time: the actor while it runs, then its supervisor (see
/// [`ActorCleanupBequest`]).  Sealing closes the channel, after which every
/// `try_keep` is refused.
pub(super) struct OwnerBacklogDrain {
    pub(super) rx: mpsc::UnboundedReceiver<OwnerCleanupItem>,
    pub(super) bound: Arc<OwnerBacklogBound>,
}

/// What [`OwnerBacklog::try_keep`] did with an item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BacklogKeep {
    Kept,
    /// Past the running bound.
    Full,
    /// After the supervisor's final drain (task row M6-C189).
    Sealed,
}

/// Owner-cleanup outcome counters, the same numbers the owner-cleanup logs
/// report, so they can be observed without capturing log text (task row
/// M6-C189).  Refusals are counted on the dispatcher (`refused_count`).
#[derive(Default)]
pub(super) struct OwnerCleanupCounters {
    /// `close_all`: kept owners whose release ran to completion.
    pub(super) shutdown_attempted: AtomicUsize,
    /// `close_all`: kept owners whose release failed or was abandoned to
    /// lease expiry at the deadline.
    pub(super) shutdown_abandoned: AtomicUsize,
    /// The supervisor's release: kept owners and parked claims together.
    pub(super) stranded_released: AtomicUsize,
    pub(super) stranded_abandoned: AtomicUsize,
    /// An aborted supervisor: items found (owners and claims) and, of those,
    /// kept owners.
    pub(super) aborted_found: AtomicUsize,
    pub(super) aborted_owners: AtomicUsize,
}

impl OwnerBacklog {
    pub(super) fn new(cap: usize) -> (Self, OwnerBacklogDrain) {
        let (tx, rx) = mpsc::unbounded_channel();
        let bound = Arc::new(OwnerBacklogBound {
            kept: AtomicUsize::new(0),
            cap: AtomicUsize::new(cap),
            uncapped: AtomicBool::new(false),
        });
        (
            Self {
                tx,
                bound: bound.clone(),
                counters: Arc::default(),
            },
            OwnerBacklogDrain { rx, bound },
        )
    }

    /// Reserve one place under the bound.
    pub(super) fn reserve(&self) -> bool {
        if self.bound.uncapped.load(Ordering::Acquire) {
            self.bound.kept.fetch_add(1, Ordering::AcqRel);
            return true;
        }
        let cap = self.bound.cap.load(Ordering::Acquire);
        self.bound
            .kept
            .try_update(Ordering::AcqRel, Ordering::Acquire, |kept| {
                (kept < cap).then(|| kept + 1)
            })
            .is_ok()
    }

    /// Keep `item` if the backlog is not sealed and the bound allows.
    pub(super) fn try_keep(&self, item: OwnerCleanupItem) -> BacklogKeep {
        if self.tx.is_closed() {
            return BacklogKeep::Sealed;
        }
        if !self.reserve() {
            return BacklogKeep::Full;
        }
        if self.tx.send(item).is_err() {
            // Sealed between the check and the send: the item was not kept.
            self.bound.kept.fetch_sub(1, Ordering::AcqRel);
            return BacklogKeep::Sealed;
        }
        BacklogKeep::Kept
    }

    #[cfg(test)]
    pub(super) fn is_sealed(&self) -> bool {
        self.tx.is_closed()
    }

    pub(super) fn counters(&self) -> &OwnerCleanupCounters {
        &self.counters
    }

    /// Lift the running bound for `close_all`, where the live sessions bound
    /// the backlog instead.
    pub(super) fn lift_cap(&self) {
        self.bound.uncapped.store(true, Ordering::Release);
    }

    pub(super) fn cap(&self) -> usize {
        self.bound.cap.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn set_cap(&self, cap: usize) {
        self.bound.cap.store(cap, Ordering::Release);
    }

    /// Keep `item` regardless of the bound.
    #[cfg(test)]
    pub(super) fn push(&self, item: OwnerCleanupItem) {
        self.bound.kept.fetch_add(1, Ordering::AcqRel);
        if self.tx.send(item).is_err() {
            self.bound.kept.fetch_sub(1, Ordering::AcqRel);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.bound.kept.load(Ordering::Acquire)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bound.kept.load(Ordering::Acquire) == 0
    }
}

impl OwnerBacklogDrain {
    pub(super) fn taken(&self, item: OwnerCleanupItem) -> OwnerCleanupItem {
        self.bound.kept.fetch_sub(1, Ordering::AcqRel);
        item
    }

    pub(super) fn pop_front(&mut self) -> Option<OwnerCleanupItem> {
        let item = self.rx.try_recv().ok()?;
        Some(self.taken(item))
    }

    /// Take the oldest kept item; when there is none, seal the backlog, so
    /// nothing is kept after the drain found it empty (task row M6-C189).
    /// Closing the channel refuses every later `try_keep`; an item whose send
    /// began before the close is still delivered, and is taken here or by
    /// [`Self::next_after_seal`].  Only the supervisor's final drain uses
    /// this.
    pub(super) fn pop_front_or_seal(&mut self) -> Option<OwnerCleanupItem> {
        if let Some(item) = self.pop_front() {
            return Some(item);
        }
        self.rx.close();
        self.pop_front()
    }

    /// After a seal: the next item whose send was already under way when the
    /// channel closed, or `None` once no such send is outstanding.  The wait
    /// is only for a synchronous `try_keep` already past its closed check.
    pub(super) async fn next_after_seal(&mut self) -> Option<OwnerCleanupItem> {
        self.rx.close();
        let item = self.rx.recv().await?;
        Some(self.taken(item))
    }

    /// Without waiting: `true` when the backlog is sealed and no keep is
    /// outstanding, so nothing more can ever arrive.
    pub(super) fn sealed_and_drained(&self) -> bool {
        // `kept` counts a place from before a send begins until its item is
        // taken (or the send is refused), so zero means nothing is in flight.
        self.rx.is_closed() && self.bound.kept.load(Ordering::Acquire) == 0
    }
}

/// The owner-cleanup state only the running actor touches: the parked claim
/// guards and the draining half of the owner backlog.
///
/// Field order is drop order.  The backlog's draining half goes first, so a
/// claim still parked when this state is dropped with nobody to inherit it
/// (see `impl Drop for ClaimHandoffs`) is never kept in a backlog that is
/// dropped a moment later: with no cleanup worker either, it is refused and
/// counted (task row M6-C278 item 12).
pub(super) struct ActorCleanupState {
    pub(super) backlog: OwnerBacklogDrain,
    pub(super) claims: ClaimHandoffs,
}

/// Holds the actor's [`ActorCleanupState`] and, when the actor is dropped --
/// it returned, panicked or was aborted -- hands that state to the actor's
/// supervisor ([`StrandedClaimRelease`]) over a one-shot channel, so the
/// state always has exactly one owner and an actor that ends abnormally does
/// not drop the claims it was holding (task rows M6-C170, M6-C178, M6-C187).
pub(super) struct ActorCleanupBequest {
    pub(super) state: Option<ActorCleanupState>,
    pub(super) heir: Option<oneshot::Sender<ActorCleanupState>>,
}

impl ActorCleanupBequest {
    /// The state and the receiving half its supervisor holds.
    pub(super) fn new(state: ActorCleanupState) -> (Self, oneshot::Receiver<ActorCleanupState>) {
        let (heir, bequest) = oneshot::channel();
        (
            Self {
                state: Some(state),
                heir: Some(heir),
            },
            bequest,
        )
    }

    /// State with no supervisor to inherit it.
    #[cfg(test)]
    pub(super) fn unsupervised(state: ActorCleanupState) -> Self {
        Self {
            state: Some(state),
            heir: None,
        }
    }
}

impl std::ops::Deref for ActorCleanupBequest {
    type Target = ActorCleanupState;

    fn deref(&self) -> &ActorCleanupState {
        self.state
            .as_ref()
            .expect("cleanup state present until drop")
    }
}

impl std::ops::DerefMut for ActorCleanupBequest {
    fn deref_mut(&mut self) -> &mut ActorCleanupState {
        self.state
            .as_mut()
            .expect("cleanup state present until drop")
    }
}

impl Drop for ActorCleanupBequest {
    fn drop(&mut self) {
        if let (Some(heir), Some(state)) = (self.heir.take(), self.state.take()) {
            // A supervisor that is already gone drops the state here; its
            // own drop found nothing to release.
            let _ = heir.send(state);
        }
    }
}

/// Release the items kept in `backlog` against `catalog`, at most
/// `OWNER_RELEASE_CONCURRENCY` at a time, fenced exactly as the cleanup
/// worker releases them (a token only while it is still the current owner, a
/// claim only after a lookup finds that exact identity), within one overall
/// `deadline`.  A catalog error or per-operation timeout is counted as a
/// failed release; items in flight and any still kept when the deadline passed
/// are taken out of the backlog, left to lease expiry and counted as abandoned
/// (task rows M6-C185 and M6-C187).  A deadline already passed abandons the
/// whole backlog without starting one.
/// With `seal`, the drain that finds the backlog empty also seals it (the
/// supervisor's final drain, task row M6-C189).
pub(super) async fn release_backlog_until(
    catalog: &SharedCatalog,
    backlog: &mut OwnerBacklogDrain,
    deadline: tokio::time::Instant,
    seal: bool,
) -> ReleaseCounts {
    use futures_util::StreamExt as _;
    let mut pop = || {
        if seal {
            backlog.pop_front_or_seal()
        } else {
            backlog.pop_front()
        }
    };
    if tokio::time::Instant::now() >= deadline {
        let mut abandoned = 0_usize;
        while pop().is_some() {
            abandoned = abandoned.saturating_add(1);
        }
        if seal {
            abandoned = abandoned.saturating_add(abandon_after_seal(backlog).await);
        }
        return ReleaseCounts {
            abandoned,
            ..ReleaseCounts::default()
        };
    }
    let started = AtomicUsize::new(0);
    let mut counts = ReleaseCounts::default();
    let finished = tokio::time::timeout_at(deadline, async {
        let items = std::iter::from_fn(|| {
            let item = pop()?;
            started.fetch_add(1, Ordering::Relaxed);
            Some(item)
        });
        let mut releases = futures_util::stream::iter(items)
            .map(|item| async move { release_cleanup_item(catalog, &item).await })
            .buffer_unordered(OWNER_RELEASE_CONCURRENCY);
        while let Some(settled) = releases.next().await {
            if settled {
                counts.settled = counts.settled.saturating_add(1);
            } else {
                counts.failed = counts.failed.saturating_add(1);
            }
        }
    })
    .await
    .is_ok();
    counts.abandoned = started
        .load(Ordering::Relaxed)
        .saturating_sub(counts.settled.saturating_add(counts.failed));
    if !finished {
        while pop().is_some() {
            counts.abandoned = counts.abandoned.saturating_add(1);
        }
    }
    if seal {
        // The seal closed the channel; an item whose keep was already under
        // way then is delivered after it.  Take those too, so that nothing
        // kept is ever left behind the seal (task row M6-C189).
        while let Some(item) = backlog.next_after_seal().await {
            let outcome = if tokio::time::Instant::now() < deadline {
                tokio::time::timeout_at(deadline, release_cleanup_item(catalog, &item))
                    .await
                    .ok()
            } else {
                None
            };
            match outcome {
                Some(true) => counts.settled = counts.settled.saturating_add(1),
                Some(false) => counts.failed = counts.failed.saturating_add(1),
                None => counts.abandoned = counts.abandoned.saturating_add(1),
            }
        }
    }
    counts
}

/// Count, without releasing, the items delivered after a seal.
pub(super) async fn abandon_after_seal(backlog: &mut OwnerBacklogDrain) -> usize {
    let mut abandoned = 0_usize;
    while backlog.next_after_seal().await.is_some() {
        abandoned = abandoned.saturating_add(1);
    }
    abandoned
}

/// Held by the actor task's supervisor: once the actor has ended, release
/// every owner claim still parked in [`ClaimHandoffs`] directly against the
/// catalog (task rows M6-C170 and M6-C178).  The actor's cleanup worker ended
/// with it, so a guard dropped now would find no worker.  Bounded overall by
/// `CLEANUP_SHUTDOWN_TIMEOUT`; what does not fit is left to lease expiry and
/// counted in the log.
pub(super) struct StrandedClaimRelease {
    /// Receives the actor's parked claims and its owner backlog when the
    /// actor is dropped (see [`ActorCleanupBequest`]).
    pub(super) bequest: oneshot::Receiver<ActorCleanupState>,
    /// The inherited state.  The backlog holds session owner tokens the
    /// actor kept for its cleanup queue (task row M6-C187); `close_all`
    /// empties it, so only an actor that panicked or was aborted leaves
    /// anything there.
    pub(super) state: Option<ActorCleanupState>,
    pub(super) counters: Arc<OwnerCleanupCounters>,
    pub(super) catalog: SharedCatalog,
}

impl StrandedClaimRelease {
    pub(super) fn new(
        bequest: oneshot::Receiver<ActorCleanupState>,
        backlog: &OwnerBacklog,
        catalog: SharedCatalog,
    ) -> Self {
        Self {
            bequest,
            state: None,
            counters: backlog.counters.clone(),
            catalog,
        }
    }

    /// A supervisor that has already inherited `state`.
    #[cfg(test)]
    pub(super) fn holding(
        state: ActorCleanupState,
        backlog: &OwnerBacklog,
        catalog: SharedCatalog,
    ) -> Self {
        let (_heir, bequest) = oneshot::channel();
        Self {
            bequest,
            state: Some(state),
            counters: backlog.counters.clone(),
            catalog,
        }
    }

    /// Take what the ended actor left, if it has not been taken yet.
    pub(super) fn inherit(&mut self) {
        if self.state.is_none() {
            self.state = self.bequest.try_recv().ok();
        }
    }

    /// Returns `(released, abandoned)` over the kept session owners and the
    /// parked claims together.  The owners go first, within the same one
    /// deadline.  Call only once the actor has been dropped.
    pub(super) async fn release(&mut self) -> (usize, usize) {
        self.inherit();
        let catalog = &self.catalog;
        let Some(state) = self.state.as_mut() else {
            tracing::error!(
                "the ended relay actor left no owner cleanup state; lease expiry is the fencing fallback"
            );
            return (0, 0);
        };
        let deadline = tokio::time::Instant::now() + CLEANUP_SHUTDOWN_TIMEOUT;
        let owners = release_backlog_until(catalog, &mut state.backlog, deadline, true).await;
        log_stranded_owner_release(owners.settled, owners.unsettled_count());
        let claims = release_parked_until(&mut state.claims, deadline, |item| async move {
            release_cleanup_item(catalog, &item).await
        })
        .await;
        log_stranded_release(claims.settled, claims.unsettled_count());
        let released = claims.settled.saturating_add(owners.settled);
        let abandoned = claims
            .unsettled_count()
            .saturating_add(owners.unsettled_count());
        self.counters
            .stranded_released
            .fetch_add(released, Ordering::AcqRel);
        self.counters
            .stranded_abandoned
            .fetch_add(abandoned, Ordering::AcqRel);
        (released, abandoned)
    }
}

pub(super) fn log_stranded_owner_release(attempted: usize, abandoned: usize) {
    if abandoned > 0 {
        tracing::error!(
            attempted,
            abandoned,
            timeout_ms = CLEANUP_SHUTDOWN_TIMEOUT.as_millis(),
            "owner cleanup kept for the cleanup queue when the relay actor ended exceeded the release deadline; lease expiry is the fencing fallback"
        );
    } else if attempted > 0 {
        tracing::warn!(
            attempted,
            "owner cleanup kept for the cleanup queue when the relay actor ended was attempted"
        );
    }
}

pub(super) fn log_stranded_release(released: usize, abandoned: usize) {
    if abandoned > 0 {
        tracing::error!(
            released,
            abandoned,
            timeout_ms = CLEANUP_SHUTDOWN_TIMEOUT.as_millis(),
            "owner claims still parked when the relay actor ended exceeded the release deadline; lease expiry is the fencing fallback"
        );
    } else if released > 0 {
        tracing::warn!(
            released,
            "owner claims still parked when the relay actor ended were released"
        );
    }
}

impl Drop for StrandedClaimRelease {
    fn drop(&mut self) {
        // Reached with parked guards only when the supervisor was aborted
        // before `release` ran (or during it).
        self.inherit();
        let Some(mut state) = self.state.take() else {
            return;
        };
        let mut items = Vec::new();
        while let Some(item) = state.backlog.pop_front_or_seal() {
            items.push(item);
        }
        let owners = items.len();
        while let Some(item) = state.claims.take_next_after_end() {
            items.push(item);
        }
        // An item whose keep was under way when the backlog was sealed is
        // delivered after the seal; only a task can wait for it.
        let late = (!state.backlog.sealed_and_drained()).then_some(state.backlog);
        if items.is_empty() && late.is_none() {
            return;
        }
        if !items.is_empty() {
            self.counters
                .aborted_found
                .fetch_add(items.len(), Ordering::AcqRel);
            self.counters
                .aborted_owners
                .fetch_add(owners, Ordering::AcqRel);
            // Logged before spawning: `try_current` can succeed while the
            // runtime is shutting down, and a spawn then is silently dropped.
            tracing::error!(
                count = items.len(),
                owners,
                "owner claims stranded behind an aborted relay actor; releasing on the runtime, lease expiry is the fencing fallback"
            );
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let catalog = self.catalog.clone();
            let counters = self.counters.clone();
            runtime.spawn(async move {
                let deadline = tokio::time::Instant::now() + CLEANUP_SHUTDOWN_TIMEOUT;
                let mut released = 0_usize;
                let mut total = items.len();
                let _ = tokio::time::timeout_at(deadline, async {
                    for item in &items {
                        release_cleanup_item(&catalog, item).await;
                        released = released.saturating_add(1);
                    }
                    let Some(mut late) = late else {
                        return;
                    };
                    while let Some(item) = late.next_after_seal().await {
                        total = total.saturating_add(1);
                        counters.aborted_found.fetch_add(1, Ordering::AcqRel);
                        counters.aborted_owners.fetch_add(1, Ordering::AcqRel);
                        release_cleanup_item(&catalog, &item).await;
                        released = released.saturating_add(1);
                    }
                })
                .await;
                log_stranded_release(released, total.saturating_sub(released));
            });
        }
    }
}

/// Serializes owner-lease cleanup behind one bounded queue.
///
/// Closing a session must not retain one `JoinHandle` per close until relay
/// shutdown.  A single worker preserves asynchronous catalog cleanup while
/// bounding both the queue and the number of task handles retained by the
/// actor.  Queue saturation is a fail-closed lease-expiry fallback: the
/// exact owner token remains in Redis until its lease expires, and can never
/// delete a successor.  Shutdown drains accepted work only within a bounded
/// deadline, then aborts the worker and leaves any remaining owners fenced
/// until lease expiry.
pub(super) struct CleanupWorker {
    pub(super) dispatcher: Option<CleanupDispatcher>,
    pub(super) task: Option<AbortOnDropJoinHandle<bool>>,
}

impl CleanupWorker {
    #[cfg(test)]
    pub(super) fn spawn(catalog: SharedCatalog) -> Self {
        let (backlog, drain) = OwnerBacklog::new(CLEANUP_QUEUE_CAPACITY);
        let runtime = tokio::runtime::Handle::current();
        let mut worker =
            Self::spawn_with_backlog(&runtime, catalog, backlog, Arc::new(Notify::new()));
        if let Some(dispatcher) = worker.dispatcher.as_mut() {
            dispatcher.test_backlog_drain = Some(Arc::new(drain));
        }
        worker
    }

    /// `backlog_notify` is signalled after each release while anything is
    /// kept, so the actor refills the queue as soon as it has room rather
    /// than once per tick (task row M6-C186).
    pub(super) fn spawn_with_backlog(
        runtime: &tokio::runtime::Handle,
        catalog: SharedCatalog,
        backlog: OwnerBacklog,
        backlog_notify: Arc<Notify>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel(CLEANUP_QUEUE_CAPACITY);
        let pending = Arc::new(AtomicUsize::new(0));
        let worker_pending = pending.clone();
        let worker_catalog = catalog.clone();
        let worker_backlog = backlog.clone();
        let worker_notify = backlog_notify.clone();
        let retry_cap = backlog.bound.cap.load(Ordering::Acquire);
        let task = runtime.spawn(async move {
            let mut retry = OwnerReleaseRetry::new(retry_cap);
            loop {
                let item = if retry.is_empty() {
                    rx.recv().await
                } else if tokio::time::Instant::now() >= retry.next_attempt {
                    // Checked before the queue so a steady arrival of new
                    // items cannot starve the retry.
                    retry.attempt(&worker_catalog).await;
                    continue;
                } else {
                    tokio::select! {
                        biased;
                        item = rx.recv() => item,
                        () = tokio::time::sleep_until(retry.next_attempt) => continue,
                    }
                };
                let Some(item) = item else {
                    break;
                };
                let mut items = vec![item];
                while items.len() < RELEASED_TOGETHER
                    && let Ok(item) = rx.try_recv()
                {
                    items.push(item);
                }
                let taken = items.len();
                if !worker_backlog.is_empty() {
                    worker_notify.notify_one();
                }
                retry.release_or_keep(&worker_catalog, items).await;
                // They have left the queue either way: a kept one is the
                // retry list's, and must not hold relay shutdown open.
                worker_pending.fetch_sub(taken, Ordering::AcqRel);
                if !worker_backlog.is_empty() {
                    worker_notify.notify_one();
                }
            }
            // The queue is closed (relay shutdown).  One last pass, which
            // stops at its first failure; the rest is left to lease expiry.
            if !retry.is_empty() {
                retry.attempt(&worker_catalog).await;
            }
            if !retry.is_empty() || retry.failed() {
                tracing::warn!(
                    kept = retry.items.len(),
                    failed = retry.failed(),
                    "owner cleanup did not settle every release before relay shutdown; lease expiry remains the fencing fallback"
                );
                false
            } else {
                true
            }
        });
        Self {
            dispatcher: Some(CleanupDispatcher {
                tx,
                pending,
                refused: Arc::new(AtomicBool::new(false)),
                refused_count: Arc::new(AtomicUsize::new(0)),
                backlog,
                backlog_notify,
                #[cfg(test)]
                test_backlog_drain: None,
            }),
            task: Some(AbortOnDropJoinHandle::new(task)),
        }
    }

    #[cfg(test)]
    pub(super) fn dispatcher(&self) -> CleanupDispatcher {
        self.dispatcher
            .as_ref()
            .expect("cleanup dispatcher present")
            .clone()
    }

    pub(super) fn enqueue(&self, owner: OwnerToken) {
        if let Some(dispatcher) = &self.dispatcher {
            dispatcher.enqueue(OwnerCleanupItem::Token(owner));
        }
    }

    #[cfg(test)]
    pub(super) async fn shutdown(self) {
        self.shutdown_until(tokio::time::Instant::now() + CLEANUP_SHUTDOWN_TIMEOUT)
            .await;
    }

    pub(super) async fn shutdown_until(mut self, deadline: tokio::time::Instant) -> bool {
        let pending = self
            .dispatcher
            .as_ref()
            .map_or(0, |dispatcher| dispatcher.pending.load(Ordering::Acquire));
        // Closing the worker-owned sender lets the worker drain every item
        // already accepted by the bounded queue.  The actor drops its own
        // dispatcher clone before taking this worker in `close_all`.
        self.dispatcher.take();
        if let Some(task) = self.task.take() {
            match tokio::time::timeout_at(deadline, task.join()).await {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => {
                    tracing::warn!(
                        pending,
                        "owner cleanup worker left an owner release unsettled during relay shutdown; lease expiry remains the fencing fallback"
                    );
                    return false;
                }
                Ok(Err(error)) => {
                    tracing::warn!(
                        pending,
                        panic = error.is_panic(),
                        cancelled = error.is_cancelled(),
                        "owner cleanup worker failed during relay shutdown; remaining leases will expire"
                    );
                    return false;
                }
                Err(_) => {
                    tracing::warn!(
                        pending,
                        "owner cleanup worker exceeded relay shutdown deadline; remaining leases will expire"
                    );
                    return false;
                }
            }
        }
        true
    }
}

/// A terminal transport event that must reach the owning actor even when the
/// task carrying the peer stream is dropped by transport cancellation.  Each
/// variant carries the complete immutable identity required by the actor's
/// existing stale-generation checks.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum TerminalCleanup {
    Control(SessionKey),
    Data(CarrierKey),
    EchoStream {
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        /// First terminal cause resolved when the guard fired.  A forwarded
        /// stream whose handler was dropped at the membership cancellation
        /// edge still records its typed expiry cause on the stream latch.
        cause: Option<StreamTerminalCause>,
        /// Whether the forwarding peer's admission was cancelled when the
        /// guard fired (E1-27: such a stream is never offered a refresh).
        peer_admission: PeerAdmissionAtClose,
    },
}

/// One place in the actor's queue of ended sockets and streams.  It is taken
/// before the actor is asked to admit one, and used when that one ends.
#[derive(Debug)]
pub(crate) struct CleanupPlace(pub(super) mpsc::OwnedPermit<TerminalCleanup>);

/// Synchronous sender used by terminal cleanup guards.  The channel is
/// deliberately independent from normal actor commands: a saturated request
/// path cannot make a dropped transport task wait for actor capacity.
#[derive(Clone)]
pub(super) struct TerminalCleanupDispatcher {
    pub(super) tx: mpsc::Sender<TerminalCleanup>,
    pub(super) overflowed: Arc<AtomicBool>,
    pub(super) notify: Arc<Notify>,
}

impl TerminalCleanupDispatcher {
    pub(super) fn new(tx: mpsc::Sender<TerminalCleanup>) -> Self {
        Self {
            tx,
            overflowed: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }

    /// `None` when all are taken.
    pub(super) fn place(&self) -> Option<CleanupPlace> {
        self.tx.clone().try_reserve_owned().ok().map(CleanupPlace)
    }

    /// Guard an admitted socket or stream with the place it was admitted
    /// with.  A forwarded stream brings its membership admission edge, so a
    /// drop at the cancellation boundary can still attribute the first
    /// terminal cause.
    pub(super) fn guard(
        &self,
        cleanup: TerminalCleanup,
        place: Option<CleanupPlace>,
        admission: Option<PeerAdmissionCancellation>,
    ) -> TerminalCleanupGuard {
        TerminalCleanupGuard {
            dispatcher: self.clone(),
            // Every admission through `RelayHandle` brings one.
            place: place.or_else(|| self.place()),
            cleanup: Some(cleanup),
            admission,
        }
    }

    pub(super) fn enqueue(&self, cleanup: TerminalCleanup, place: Option<CleanupPlace>) {
        if let Some(CleanupPlace(permit)) = place {
            permit.send(cleanup);
        } else if !self.tx.is_closed() {
            // There is no safe identity-preserving fallback for one that was
            // admitted without a place. Ask the actor to close all current
            // sessions through its normal exact-key path instead of guessing
            // which owner a dropped event belonged to.
            if !self.overflowed.swap(true, Ordering::AcqRel) {
                tracing::error!("terminal cleanup without a place; failing closed");
            }
        }
        // Synchronous, and wakes an idle actor even when the ordinary command
        // lane is saturated.  Once the actor has left its joined close_all
        // path there is nobody to wake and no session left to clean up.
        self.notify.notify_one();
    }
}

/// RAII cleanup for a registered terminal stream.  Normal result paths
/// disarm this guard after their awaited command is accepted.  If transport
/// cancellation drops the handler future first, `Drop` performs one bounded,
/// nonblocking actor enqueue.
pub(crate) struct TerminalCleanupGuard {
    pub(super) dispatcher: TerminalCleanupDispatcher,
    /// Kept until the guard is disarmed or dropped, so that what is live or
    /// queued never exceeds the queue.  A handler that has still to finish its
    /// answer after that has no event to send and holds no place.
    pub(super) place: Option<CleanupPlace>,
    pub(super) cleanup: Option<TerminalCleanup>,
    /// Membership admission edge of a forwarded echo stream.  When the
    /// handler future is dropped immediately at that edge, the first cause is
    /// read from the edge itself at drop time: a typed trust-expiry
    /// invalidation or a passed monotonic trust deadline.  It is never
    /// inferred from a later missing stream or session.
    pub(super) admission: Option<PeerAdmissionCancellation>,
}

impl TerminalCleanupGuard {
    pub(crate) fn disarm(&mut self) {
        self.cleanup = None;
        self.place = None;
    }
}

impl Drop for TerminalCleanupGuard {
    fn drop(&mut self) {
        if let Some(mut cleanup) = self.cleanup.take() {
            if let TerminalCleanup::EchoStream {
                cause,
                peer_admission,
                ..
            } = &mut cleanup
            {
                // Read from the edge itself at drop time, like the cause.
                if self.admission.as_ref().is_some_and(peer_admission_lost) {
                    *peer_admission = PeerAdmissionAtClose::Cancelled;
                }
                if cause.is_none() {
                    *cause = peer_expiry_cause(self.admission.as_ref());
                }
            }
            self.dispatcher.enqueue(cleanup, self.place.take());
        }
    }
}

/// Whether a forwarded stream's peer admission is no longer live: its token
/// is cancelled, a reason is latched ahead of the cancel, or its signed
/// trust deadline has passed.  Positive evidence read from the edge.
pub(crate) use tunnel_cluster_runtime::peer_admission_lost;

pub(super) fn peer_expiry_cause(
    admission: Option<&PeerAdmissionCancellation>,
) -> Option<StreamTerminalCause> {
    admission
        .is_some_and(PeerAdmissionCancellation::trust_expired)
        .then_some(StreamTerminalCause::PeerMembershipExpired)
}

pub(crate) async fn release_owner_bounded(catalog: &SharedCatalog, owner: &OwnerToken) -> bool {
    match tokio::time::timeout(CLEANUP_OPERATION_TIMEOUT, catalog.release_owner(owner)).await {
        Ok(Ok(_)) => true,
        // M6-C40: the catalog answered, and the answer is final.  A fenced
        // boot releases nothing; the newer process of its node takes the
        // record over.  Settled, so it is never retried.
        Ok(Err(error)) if error.is_node_fenced() => {
            tracing::debug!(
                tenant_id = %owner.tenant_id,
                device_id = %owner.device_id,
                epoch = owner.epoch,
                phase = "node_fenced_release_refused",
                "owner release refused: a newer process of this node holds the node boot fence"
            );
            true
        }
        Ok(Err(error)) => {
            tracing::warn!(
                tenant_id = %owner.tenant_id,
                device_id = %owner.device_id,
                epoch = owner.epoch,
                error = %error,
                "owner cleanup failed; lease expiry remains the fencing fallback"
            );
            false
        }
        Err(_) => {
            tracing::warn!(
                tenant_id = %owner.tenant_id,
                device_id = %owner.device_id,
                epoch = owner.epoch,
                timeout_ms = CLEANUP_OPERATION_TIMEOUT.as_millis(),
                "owner cleanup timed out; lease expiry remains the fencing fallback"
            );
            false
        }
    }
}

pub(super) async fn release_claim_bounded(
    catalog: &SharedCatalog,
    request: &OwnerClaimRequest,
) -> bool {
    let current = match tokio::time::timeout(
        CLEANUP_OPERATION_TIMEOUT,
        catalog.current_owner(request.tenant_id, request.device_id, Utc::now()),
    )
    .await
    {
        Ok(Ok(current)) => current,
        Ok(Err(error)) => {
            tracing::warn!(
                tenant_id = %request.tenant_id,
                device_id = %request.device_id,
                error = %error,
                "owner claim cleanup lookup failed; lease expiry remains the fencing fallback"
            );
            return false;
        }
        Err(_) => {
            tracing::warn!(
                tenant_id = %request.tenant_id,
                device_id = %request.device_id,
                timeout_ms = CLEANUP_OPERATION_TIMEOUT.as_millis(),
                "owner claim cleanup lookup timed out; lease expiry remains the fencing fallback"
            );
            return false;
        }
    };
    let Some(owner) = current.map(|claim| claim.token) else {
        return true;
    };
    if owner.deployment_incarnation == request.deployment_incarnation
        && owner.tenant_id == request.tenant_id
        && owner.device_id == request.device_id
        && owner.node_id == request.node_id
        && owner.boot_id == request.boot_id
        && owner.session_id == request.session_id
    {
        return release_owner_bounded(catalog, &owner).await;
    }
    true
}

/// Deliver a result from an actor-owned background task without allowing a
/// full command queue to strand that task during shutdown.  Dropping the
/// command leaves its owner-claim guard parked in [`ClaimHandoffs`], where
/// `close_all` or, after the actor has ended, [`StrandedClaimRelease`] finds it
/// (task rows M6-C170 and M6-C178).
pub(super) async fn send_background_command(
    cancel: &CancellationToken,
    command_tx: &mpsc::Sender<Command>,
    command: Command,
) {
    tokio::select! {
        _ = cancel.cancelled() => {}
        result = command_tx.send(command) => {
            let _ = result;
        }
    }
}
