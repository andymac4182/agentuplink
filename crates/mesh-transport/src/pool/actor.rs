//! The task that owns a pool, and the dial turns it hands out.

use std::{
    collections::{HashMap, VecDeque},
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{
    AdapterKey, Admission, Checkout, Handle, LinkLease, PERMITS_TO_TRY, PoolAdapter, PoolError,
    PoolLimits, PoolLink,
};

/// A replaced link that still finishes its requests.
struct DrainingLink<A: PoolAdapter> {
    key: AdapterKey<A>,
    link: Weak<A::Link>,
    epoch: u64,
    /// Replaced because its peer was silent, and not because of its epoch.
    silent: bool,
}

/// A request to the task that owns a pool.
pub(super) enum Command<A: PoolAdapter> {
    /// Ask for the link `key`: the pooled one, or the turn to dial it. At
    /// most one turn for each link is out at a time; a checkout that arrives
    /// meanwhile is answered when that turn ends.
    Checkout {
        key: AdapterKey<A>,
        /// Take the first link to the peer with room, and one more when none
        /// has.
        any_link: bool,
        waiter: Waiter<A>,
    },
    /// The pooled link for `key`, left in the pool.
    Get {
        key: AdapterKey<A>,
        reply: oneshot::Sender<Option<Arc<A::Link>>>,
    },
    /// Every pooled link, left in the pool.
    List {
        reply: oneshot::Sender<Vec<Arc<A::Link>>>,
    },
    /// Remove and return the pooled link for `key`.
    Take {
        key: AdapterKey<A>,
        reply: oneshot::Sender<Option<Arc<A::Link>>>,
    },
    /// Remove and return every pooled link that `admission` refuses.
    TakeRefused {
        admission: A::Admission,
        reply: oneshot::Sender<Vec<Arc<A::Link>>>,
    },
    /// Remove and return every link under `policy`, draining first and then
    /// pooled, that is older than `epoch`.
    TakeEpochsBefore {
        policy: A::Policy,
        epoch: u64,
        reply: oneshot::Sender<Vec<Arc<A::Link>>>,
    },
    /// Begin the shutdown: cancel the pool's token, close every pooled link,
    /// and return them, still pooled, to be joined. Cancelling and closing
    /// are one step of the task, so no pooled link's driver is left cancelled
    /// but not yet closed while the caller waits to be scheduled (M7-C105).
    BeginShutdown {
        reply: oneshot::Sender<Vec<Arc<A::Link>>>,
    },
    /// Forget every pooled link.
    Clear { reply: oneshot::Sender<()> },
    /// Use `link` in place of a silent one. Answers whether the pool took it.
    Replace {
        key: AdapterKey<A>,
        link: Arc<A::Link>,
        reply: oneshot::Sender<bool>,
    },
    /// Use `link`, over a better carrier. Answers whether the pool took it.
    Prefer {
        key: AdapterKey<A>,
        link: Arc<A::Link>,
        reply: oneshot::Sender<bool>,
    },
}

/// The pool's answer to a checkout.
pub(super) enum Decision<A: PoolAdapter> {
    /// The pooled link is usable as it is.
    Reuse(Checkout<A::Link>),
    /// The caller holds the link's dial turn.
    Dial(DialTurn<A>, Granted<A>),
}

/// What the holder of a dial turn needs to know.
pub(super) struct Granted<A: PoolAdapter> {
    pub(super) key: AdapterKey<A>,
    /// An unusable pooled link the pool removed. The caller shuts it down
    /// before dialing.
    pub(super) previous: Option<Arc<A::Link>>,
    /// See [`super::Dial::epoch`].
    pub(super) epoch: u64,
    /// See [`super::Dial::begin_with`].
    pub(super) begin_with: usize,
    /// See [`super::Dial::peer_closes`].
    pub(super) peer_closes: bool,
}

/// The right to dial one link, held by exactly one caller at a time.
///
/// Handing the dialed link back pools it and ends the turn. Dropping the turn
/// -- a failed dial, an expired deadline, a cancelled caller -- ends it as
/// well: the pool's task observes either without the holder awaiting
/// anything, so a turn is released from synchronous code and from `Drop`.
pub(super) struct DialTurn<A: PoolAdapter> {
    outcome: oneshot::Sender<DialOutcome<A>>,
    admission: A::Admission,
}

impl<A: PoolAdapter> DialTurn<A> {
    /// Hand the dialed link and its admission policy to the pool. The
    /// receiver reports whether the pool kept it. On a refusal the pool
    /// closes the link and the caller joins it.
    pub(super) fn connected(self, link: Arc<A::Link>) -> oneshot::Receiver<bool> {
        let (pooled, answer) = oneshot::channel();
        let _ = self.outcome.send(DialOutcome {
            link,
            admission: self.admission,
            pooled,
        });
        answer
    }
}

/// What a successful dial turn hands back to the pool.
struct DialOutcome<A: PoolAdapter> {
    link: Arc<A::Link>,
    admission: A::Admission,
    /// Told whether the pool kept the link.
    pooled: oneshot::Sender<bool>,
}

/// A checkout waiting for its link's dial turn to end.
pub(super) struct Waiter<A: PoolAdapter> {
    pub(super) admission: A::Admission,
    pub(super) reply: oneshot::Sender<Result<Decision<A>, PoolError>>,
}

impl<A: PoolAdapter> Waiter<A> {
    // Register a single close notification synchronously. An exhausted
    // Tokio budget can otherwise return Pending before installing it.
    // This polls only the oneshot's closed state, never the caller.
    fn still_waiting(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        std::pin::pin!(tokio::task::unconstrained(self.reply.closed()))
            .poll(cx)
            .is_pending()
    }

    fn trim_closed_ends(waiters: &mut VecDeque<Self>) {
        while waiters.front().is_some_and(|w| w.reply.is_closed()) {
            waiters.pop_front();
        }
        while waiters.back().is_some_and(|w| w.reply.is_closed()) {
            waiters.pop_back();
        }
    }
}

/// Watch a dial only when it looks full. A closed caller then invalidates
/// that observation without another message or allocation per waiter.
// The actor counts new arrivals since the last full observation.
// Removals preserve FIFO, so at most this many tail entries lack a
// watcher. A cancellation may safely make this an overestimate.
#[derive(Default)]
struct DialChanged {
    dirty: AtomicBool,
    // Only the pool task updates this count. Other threads can wake it.
    unobserved: AtomicUsize,
}

impl DialChanged {
    fn appended(&self) {
        let next = self.unobserved.load(Ordering::Relaxed).saturating_add(1);
        self.unobserved.store(next, Ordering::Relaxed);
        self.dirty.fetch_or(true, Ordering::Release);
    }
}

impl std::task::Wake for DialChanged {
    fn wake(self: Arc<Self>) {
        self.dirty.fetch_or(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.dirty.fetch_or(true, Ordering::Release);
    }
}

/// The dial state of one link that the pool has a slot for.
///
/// `Idle <-> Dialing`. A slot exists from a link's first checkout and counts
/// against [`PoolLimits::max_destinations`]. It is kept, `Idle`, while its
/// latest checkout succeeded, and removed when a turn ends in failure with no
/// caller left waiting.
enum DialSlot<A: PoolAdapter> {
    /// No dial in flight: the next checkout is answered at once.
    Idle,
    /// One caller holds the turn. Its outcome is in the directory's active
    /// queue. Checkouts that arrive meanwhile wait in arrival order.
    Dialing {
        waiters: VecDeque<Waiter<A>>,
        changed: Option<Arc<DialChanged>>,
    },
}

impl<A: PoolAdapter> DialSlot<A> {
    fn waiting(&self) -> usize {
        match self {
            Self::Dialing { waiters, .. } => waiters.len() + 1,
            Self::Idle => 0,
        }
    }

    /// Drop callers that are gone from a dial that seems to have no room for
    /// one more beside `room`.
    fn refresh_full_dial(&mut self, room: usize) {
        let Self::Dialing { waiters, changed } = self else {
            return;
        };
        if waiters.is_empty() || waiters.len() + 1 < room {
            return;
        }
        if changed
            .as_ref()
            .is_some_and(|signal| !signal.dirty.load(Ordering::Acquire))
        {
            return;
        }
        // An expired oldest request or a cancelled retry often frees
        // the only position we need. Avoid scanning the rest of the line.
        Waiter::trim_closed_ends(waiters);
        if waiters.len() + 1 < room {
            return;
        }
        // Clear before checking closed senders. A concurrent close
        // appears in this scan or invalidates the next observation.
        if let Some(signal) = changed.as_ref() {
            signal.dirty.swap(false, Ordering::AcqRel);
        }
        // At the limit, a single vacated position is enough. Move the
        // shorter side in one block and preserve FIFO. A plain queue
        // past the limit can need multiple positions, so compact once.
        if waiters.len() + 1 == room {
            if let Some(index) = waiters.iter().position(|w| w.reply.is_closed()) {
                waiters.remove(index);
            }
        } else {
            waiters.retain(|w| !w.reply.is_closed());
        }
        if waiters.len() + 1 < room {
            // A short scan can leave other closed callers in the line.
            if let Some(signal) = changed.as_ref() {
                signal.dirty.fetch_or(true, Ordering::Release);
            }
            return;
        }
        let missing = changed.as_ref().map_or(waiters.len(), |signal| {
            signal.unobserved.swap(0, Ordering::Relaxed)
        });
        if missing == 0 {
            return;
        }
        let signal = changed.get_or_insert_with(|| Arc::new(DialChanged::default()));
        let waker = std::task::Waker::from(Arc::clone(signal));
        let mut cx = std::task::Context::from_waker(&waker);
        // Every new entry is appended at the back. A stable removal
        // cannot move an unobserved caller outside this suffix.
        let mut closed = false;
        for waiter in waiters.iter_mut().rev().take(missing) {
            closed |= !waiter.still_waiting(&mut cx);
        }
        if closed {
            waiters.retain(|w| !w.reply.is_closed());
        }
    }
}

/// How a queued or new checkout was answered.
enum Served<A: PoolAdapter> {
    /// The caller is no longer waiting; nothing was decided.
    Gone,
    /// The pooled link was usable.
    Reused,
    /// The caller was given the dial turn.
    TurnGranted(oneshot::Receiver<DialOutcome<A>>),
    /// The pool decided to dial but the caller had stopped waiting.
    TurnAbandoned,
}

type Slots<A> = HashMap<AdapterKey<A>, DialSlot<A>>;
type Turns<A> = VecDeque<(AdapterKey<A>, oneshot::Receiver<DialOutcome<A>>)>;

/// One owned slot for each link. Only secondary links can be retired by
/// another peer's checkout. Keep them separate so a busy peer does not force
/// every checkout to scan every primary.
struct DialDirectory<A: PoolAdapter> {
    primary: Slots<A>,
    secondary: Slots<A>,
    /// Exactly one receiver per Dialing slot, so a poll never walks idle
    /// slots. Only the pool task grants a turn or retires its receiver.
    primary_turns: Turns<A>,
    secondary_turns: Turns<A>,
    /// If both classes keep completing, alternate which is observed first.
    secondary_first: bool,
}

impl<A: PoolAdapter> DialDirectory<A> {
    fn new() -> Self {
        Self {
            primary: HashMap::new(),
            secondary: HashMap::new(),
            primary_turns: VecDeque::new(),
            secondary_turns: VecDeque::new(),
            secondary_first: false,
        }
    }

    fn table_mut(&mut self, link: usize) -> &mut Slots<A> {
        if link == 0 {
            &mut self.primary
        } else {
            &mut self.secondary
        }
    }

    fn get(&self, key: &AdapterKey<A>) -> Option<&DialSlot<A>> {
        if key.link == 0 {
            self.primary.get(key)
        } else {
            self.secondary.get(key)
        }
    }

    fn get_mut(&mut self, key: &AdapterKey<A>) -> Option<&mut DialSlot<A>> {
        self.table_mut(key.link).get_mut(key)
    }

    fn insert(&mut self, key: AdapterKey<A>, slot: DialSlot<A>) -> Option<DialSlot<A>> {
        self.table_mut(key.link).insert(key, slot)
    }

    fn remove(&mut self, key: &AdapterKey<A>) -> Option<DialSlot<A>> {
        self.table_mut(key.link).remove(key)
    }

    fn len(&self) -> usize {
        self.primary.len() + self.secondary.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.primary.is_empty() && self.secondary.is_empty()
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &DialSlot<A>> {
        self.primary.values().chain(self.secondary.values())
    }
}

/// Whether the link has ended or this side is ending it.
fn has_ended<L: PoolLink>(link: &L) -> bool {
    link.is_closed() || link.cancelled().is_cancelled()
}

/// Everything a pool's task owns.
pub(super) struct PoolTask<A: PoolAdapter> {
    limits: PoolLimits,
    /// The pool's token: cancels drains at shutdown.
    cancel: CancellationToken,
    /// One usable link for each key.
    links: HashMap<AdapterKey<A>, Arc<A::Link>>,
    /// One slot for each admitted key; see [`DialSlot`].
    dials: DialDirectory<A>,
    /// Replaced links that still carry streams. Bounded by
    /// [`PoolLimits::max_draining`]; each is closed when its streams finish,
    /// at the drain budget, or when its epoch is retired.
    draining: Vec<DrainingLink<A>>,
    /// Where `draining` is published for synchronous readers.
    draining_view: Arc<ArcSwap<Vec<Weak<A::Link>>>>,
    /// The permits of all links.
    permits: Arc<Semaphore>,
    /// The transport's own memory.
    adapter: A,
}

impl<A: PoolAdapter> PoolTask<A> {
    pub(super) fn new(
        limits: PoolLimits,
        cancel: CancellationToken,
        draining_view: Arc<ArcSwap<Vec<Weak<A::Link>>>>,
        permits: Arc<Semaphore>,
        adapter: A,
    ) -> Self {
        Self {
            limits,
            cancel,
            links: HashMap::new(),
            dials: DialDirectory::new(),
            draining: Vec::new(),
            draining_view,
            permits,
            adapter,
        }
    }

    fn publish_draining(&self) {
        self.draining_view.store(Arc::new(
            self.draining.iter().map(|it| it.link.clone()).collect(),
        ));
    }

    fn handle(&mut self, command: Command<A>) {
        match command {
            Command::Checkout {
                key,
                any_link,
                waiter,
            } => self.checkout(key, any_link, waiter),
            Command::Get { key, reply } => {
                let _ = reply.send(self.links.get(&key).cloned());
            }
            Command::List { reply } => {
                let _ = reply.send(self.links.values().cloned().collect());
            }
            Command::Take { key, reply } => {
                let _ = reply.send(self.links.remove(&key));
            }
            Command::TakeRefused { admission, reply } => {
                let _ = reply.send(self.take_links(|_, link| !admission.admits(link)));
            }
            Command::TakeEpochsBefore {
                policy,
                epoch,
                reply,
            } => {
                let _ = reply.send(self.take_epochs_before(&policy, epoch));
            }
            Command::BeginShutdown { reply } => {
                self.cancel.cancel();
                for link in self.links.values() {
                    link.close();
                }
                let _ = reply.send(self.links.values().cloned().collect());
            }
            Command::Clear { reply } => {
                self.links.clear();
                let _ = reply.send(());
            }
            Command::Replace { key, link, reply } => {
                let _ = reply.send(self.replace_silent(key, link));
            }
            Command::Prefer { key, link, reply } => {
                let _ = reply.send(self.prefer(key, link));
            }
        }
    }

    /// Remove and return the pooled links that `wanted` picks.
    fn take_links(
        &mut self,
        wanted: impl Fn(&AdapterKey<A>, &A::Link) -> bool,
    ) -> Vec<Arc<A::Link>> {
        self.links
            .extract_if(|key, link| wanted(key, link))
            .map(|(_, link)| link)
            .collect()
    }

    /// Admit one checkout: answer it now when its link has no dial in flight,
    /// queue it behind the turn that is, or refuse one beyond the pool's
    /// bounds.
    fn checkout(&mut self, mut key: AdapterKey<A>, any_link: bool, waiter: Waiter<A>) {
        if self.limits.spread {
            self.drain_superseded_links(&key.policy, waiter.admission.epoch());
        }
        if any_link {
            let Some(link) = self.choose_link(&mut key) else {
                let _ = waiter.reply.send(Err(PoolError::Capacity));
                return;
            };
            key.link = link;
        }
        let max_waiters = self.limits.max_waiters;
        let existing = match self.dials.get_mut(&key) {
            Some(slot @ DialSlot::Dialing { .. }) => {
                if waiter.reply.is_closed() {
                    return;
                }
                // The turn's holder counts as one more than the line.
                slot.refresh_full_dial(max_waiters.saturating_add(1));
                let DialSlot::Dialing { waiters, changed } = slot else {
                    return;
                };
                if waiters.len() >= max_waiters {
                    let _ = waiter.reply.send(Err(PoolError::Capacity));
                    return;
                }
                // Checkouts of one exact link can wait behind its dial even
                // when requests are not spread. Keep the line proportional
                // to peak live demand under repeated cancellation.
                Waiter::trim_closed_ends(waiters);
                if !waiters.is_empty() && waiters.len() == waiters.capacity() {
                    waiters.retain(|w| !w.reply.is_closed());
                    // Avoid rescanning the full line after every near-full
                    // insertion when only one or two callers dropped.
                    let capacity = waiters.capacity();
                    if waiters.len() > capacity - capacity / 4 {
                        waiters.reserve(capacity - waiters.len() + 1);
                    }
                }
                if let Some(changed) = changed {
                    changed.appended();
                }
                waiters.push_back(waiter);
                return;
            }
            Some(DialSlot::Idle) => true,
            None => {
                if self.dials.len() >= self.limits.max_destinations {
                    let _ = waiter.reply.send(Err(PoolError::Capacity));
                    return;
                }
                self.dials.insert(key.clone(), DialSlot::Idle);
                false
            }
        };
        // Keep the first checkout on the stack. Only a second caller
        // waiting on an actual dial needs queue storage. A cancelled
        // checkout leaves any pre-existing idle slot in place.
        self.settle(key, Some(waiter), VecDeque::new(), existing);
    }

    /// Begin to drain links older than `epoch`, as many as may drain at once.
    /// A full link is not asked for any more, so with several links to a peer
    /// the checkout that would drain it never comes. It would stay until its
    /// epoch is retired, and then all of them would close together. A caller
    /// that checks out regularly, as a health probe does, keeps this going
    /// without other requests.
    fn drain_superseded_links(&mut self, policy: &A::Policy, epoch: u64) {
        let mut superseded: Vec<_> = self
            .links
            .iter()
            .filter(|(key, link)| link.epoch() < epoch && key.policy == *policy)
            .map(|(key, link)| (key.clone(), Arc::clone(link)))
            .collect();
        // The first link to each peer, which the probe goes over, and then
        // those with room, because new requests would go to them.
        superseded.sort_by_key(|(key, _)| (key.link > 0, self.used(key)));
        for (key, link) in superseded {
            // Every link that is given up needs a permit for its successor.
            if self.permits_taken() >= self.limits.max_links {
                return;
            }
            if matches!(self.dials.get(&key), Some(DialSlot::Dialing { .. })) {
                continue;
            }
            if !self.begin_drain(&key, &link, false) {
                return;
            }
            self.links.remove(&key);
            self.dials.remove(&key);
        }
    }

    /// How many requests a link takes before another one is preferred. On
    /// every link some streams stay free: on the first for a probe, and on
    /// the others for what [`Self::used`] can't see yet.
    fn link_capacity(&self) -> usize {
        self.limits.max_streams_per_link - (self.limits.max_streams_per_link / 16).max(1)
    }

    fn choose_link(&mut self, key: &mut AdapterKey<A>) -> Option<usize> {
        if self.dials.secondary.is_empty() && key.link == 0 {
            // Without secondary links, nothing else can need retirement
            // or match this peer. A probe always uses link zero, even
            // when it is silent. A new primary still pays admission.
            let room = self.link_capacity();
            let Some(slot) = self.dials.get_mut(key) else {
                return Some(0);
            };
            slot.refresh_full_dial(room);
            let waiting = slot.waiting();
            if waiting + self.carried(key) < room {
                return Some(0);
            }
            return self.can_add_secondary().then_some(1);
        }
        // The incoming key is owned by checkout. Borrow its name for
        // the primary lookup, then restore the requested link before
        // checking silence. A previous secondary may be requested again.
        let requested = std::mem::take(&mut key.link);
        let waiting = self.prepare_links(key);
        key.link = requested;
        let allow_silent = self.link_is_silent(key);
        key.link = 0;
        let selected = self.select_prepared(key, waiting, allow_silent);
        key.link = requested;
        selected
    }

    /// Retire ended secondary links and verify any apparently full dials
    /// for this peer before charging another link to the pool.
    /// Return the primary's queued demand after refreshing it. Only this
    /// actor changes the queue. The stream and handle counts stay live.
    fn prepare_links(&mut self, requested: &AdapterKey<A>) -> Option<usize> {
        let room = self.link_capacity();
        debug_assert_eq!(requested.link, 0);
        let waiting = self.dials.primary.get_mut(requested).map(|slot| {
            slot.refresh_full_dial(room);
            slot.waiting()
        });
        let links = &mut self.links;
        self.dials.secondary.retain(|key, slot| {
            if matches!(slot, DialSlot::Dialing { .. }) && key.same_peer(requested) {
                slot.refresh_full_dial(room);
            }
            let ended = matches!(slot, DialSlot::Idle)
                && links.get(key).is_none_or(|link| link.is_closed());
            if ended {
                links.remove(key);
            }
            !ended
        });
        waiting
    }

    fn link_is_silent(&self, key: &AdapterKey<A>) -> bool {
        self.links.get(key).is_some_and(|link| link.is_silent())
    }

    #[cfg(test)]
    fn link_with_room(&self, key: &AdapterKey<A>) -> Option<usize> {
        let primary = self.dials.primary.get(key).map(DialSlot::waiting);
        self.select_prepared(key, primary, self.link_is_silent(key))
    }

    /// The first link to a peer that has room for one more request, or the
    /// number of a new one. `None` when there can be none.
    fn select_prepared(
        &self,
        key: &AdapterKey<A>,
        primary: Option<usize>,
        allow_silent: bool,
    ) -> Option<usize> {
        const INLINE_LINKS: usize = 2048;
        let room = self.link_capacity();
        // A usable primary always wins. Read live credits now, after
        // the requested link's silence check, without looking up its
        // dial slot again or scanning for a better secondary.
        if let Some(waiting) = primary
            && waiting + self.carried(key) < room
            && (allow_silent || !self.link_is_silent(key))
        {
            return Some(0);
        }
        let links = || {
            self.dials.secondary.iter().filter(|(other, _)| {
                #[cfg(test)]
                steps::count(1, 0);
                other.same_peer(key)
            })
        };
        // The first 2,048 links fit in 256 bytes. Only a full bitmap
        // can require another scan to find a free link.
        let mut occupied = [0_u64; INLINE_LINKS / 64];
        occupied[0] = 1;
        let mut count = 0;
        let mut first = None;
        for (other, slot) in links() {
            if first.is_some_and(|earlier| earlier < other.link) {
                continue;
            }
            #[cfg(test)]
            steps::count(0, 1);
            let waiting = slot.waiting();
            if waiting < room
                && waiting + self.carried(other) < room
                && (allow_silent || !self.link_is_silent(other))
            {
                if other.link == 1 {
                    return Some(1);
                }
                first = Some(other.link);
                continue;
            }
            count += 1;
            if let Some(word) = occupied.get_mut(other.link / 64) {
                *word |= 1_u64 << (other.link % 64);
            }
        }
        if first.is_some() {
            return first;
        }
        if primary.is_none() {
            return Some(0);
        }
        if !self.can_add_secondary() {
            return None;
        }
        for (index, word) in occupied.into_iter().enumerate() {
            if word != u64::MAX {
                return Some(index * 64 + word.trailing_ones() as usize);
            }
        }
        if count < INLINE_LINKS {
            return Some(INLINE_LINKS);
        }
        // The first gap cannot exceed the number of links. Sparse
        // high link numbers never determine the size of this table.
        let mut taken = vec![false; count + 2];
        taken[0] = true;
        for (other, _) in links() {
            if let Some(taken) = taken.get_mut(other.link) {
                *taken = true;
            }
        }
        taken.iter().position(|taken| !taken)
    }

    fn can_add_secondary(&self) -> bool {
        let most = self.limits.max_links - self.limits.reserved_links;
        self.dials.len() < most && self.permits_taken() < self.limits.max_links
    }

    /// The links there are, are being dialed, or are draining.
    fn permits_taken(&self) -> usize {
        let draining = self.draining.iter();
        self.dials.len() + draining.filter(|it| it.link.strong_count() > 0).count()
    }

    /// The requests that a link carries or is about to, and those that wait
    /// for its dial.
    fn used(&self, key: &AdapterKey<A>) -> usize {
        #[cfg(test)]
        steps::count(0, 1);
        let waiting = self.dials.get(key).map_or(0, DialSlot::waiting);
        waiting + self.carried(key)
    }

    fn carried(&self, key: &AdapterKey<A>) -> usize {
        self.links.get(key).map_or(0, |link| link.usage().carried())
    }

    /// A dial turn ended: pool what it dialed, then answer the waiters.
    ///
    /// Once the pool has begun shutting down nothing is pooled any more:
    /// shutdown has already taken the links it joins, so one pooled now would
    /// stay open, holding its permit, until the last clone of the pool is
    /// dropped. It is closed here instead and its dialer, told so, joins it.
    /// One that ended before it got here is not pooled either, nor remembered
    /// as a carrier that works.
    fn finish_turn(&mut self, key: AdapterKey<A>, outcome: Option<DialOutcome<A>>) {
        let waiters = match self.dials.remove(&key) {
            Some(DialSlot::Dialing { waiters, .. }) => waiters,
            Some(DialSlot::Idle) | None => VecDeque::new(),
        };
        let mut connected = false;
        if let Some(DialOutcome {
            link,
            admission,
            pooled,
        }) = outcome
        {
            if !self.admit_installation(&link) || !admission.admits(&link) {
                link.close();
            } else {
                self.adapter.connected(&key, &link);
                self.links.insert(key.clone(), link);
                connected = true;
            }
            let _ = pooled.send(connected);
        }
        self.settle(key, None, waiters, connected);
    }

    /// Answer `waiters` in arrival order until one of them takes the dial
    /// turn, then leave the link's slot in the state that follows.
    ///
    /// This is the only place a [`DialSlot`] changes. `retain` is whether the
    /// latest decided checkout for the link succeeded: with no turn out and
    /// nobody waiting, a slot is kept `Idle` after a success and removed
    /// after a failure.
    fn settle(
        &mut self,
        key: AdapterKey<A>,
        mut first: Option<Waiter<A>>,
        mut waiters: VecDeque<Waiter<A>>,
        mut retain: bool,
    ) {
        // A new checkout already has an Idle slot. Finishing a dial
        // removed it to take the pending queue.
        let indexed = first.is_some();
        while let Some(waiter) = first.take().or_else(|| waiters.pop_front()) {
            match self.serve(&key, waiter) {
                Served::Gone => {}
                Served::Reused => retain = true,
                Served::TurnAbandoned => retain = false,
                Served::TurnGranted(outcome) => {
                    self.start_turn(key, outcome, waiters);
                    return;
                }
            }
        }
        if !retain {
            self.dials.remove(&key);
        } else if !indexed {
            self.dials.insert(key, DialSlot::Idle);
        }
    }

    fn start_turn(
        &mut self,
        key: AdapterKey<A>,
        outcome: oneshot::Receiver<DialOutcome<A>>,
        waiters: VecDeque<Waiter<A>>,
    ) {
        let slot = DialSlot::Dialing {
            waiters,
            changed: None,
        };
        // The initial checkout already indexed its key. Only a regrant
        // needs to reinsert it after finish_turn took the queue.
        if let Some(current) = self.dials.get_mut(&key) {
            debug_assert!(matches!(current, DialSlot::Idle));
            *current = slot;
        } else {
            self.dials.insert(key.clone(), slot);
        }
        let turns = if key.link == 0 {
            &mut self.dials.primary_turns
        } else {
            &mut self.dials.secondary_turns
        };
        turns.push_back((key, outcome));
    }

    /// Decide one checkout against the pooled link for its key.
    fn serve(&mut self, key: &AdapterKey<A>, waiter: Waiter<A>) -> Served<A> {
        let Waiter { admission, reply } = waiter;
        if reply.is_closed() {
            return Served::Gone;
        }
        let epoch = admission.epoch();
        // The lease is taken here, in the pool's task, as part of deciding
        // the link is usable: a link idle eviction has claimed is unusable
        // and is replaced below, and one that is handed out is already
        // counted as held, so it cannot be claimed before its caller opens
        // on it.
        let usable = self
            .links
            .get(key)
            .filter(|link| !has_ended(&***link) && admission.admits(link))
            // Read once: a peer that begins to close after this refuses the
            // request itself, as one it did not process.
            .map(|link| (link, link.refuses_requests()))
            .and_then(|(link, peer_closes)| {
                LinkLease::checkout(link.usage())
                    .map(|lease| (Arc::clone(link), lease, peer_closes))
            });
        // The successor needs a permit of its own.
        let has_successor = !self.limits.spread || self.permits_taken() < self.limits.max_links;
        let previous = match usable {
            Some((link, lease, peer_closes)) => {
                // Same epoch: reuse. A superseded epoch, or a peer that takes
                // no more requests here: drain the predecessor and dial a new
                // one. When the bounded drain set is full, a superseded
                // predecessor, still admitted, keeps serving.
                let current = link.epoch() >= epoch && !peer_closes;
                let draining = !current && has_successor && self.begin_drain(key, &link, false);
                if peer_closes && !draining {
                    // It would refuse the request, and there is no room for
                    // another link beside it until one has drained.
                    let _ = reply.send(Err(PoolError::Capacity));
                    return Served::Reused;
                }
                if !draining {
                    let room = self.permits.available_permits() >= PERMITS_TO_TRY;
                    let try_better = self.adapter.try_better(key, &link, room);
                    let _ = reply.send(Ok(Decision::Reuse(Checkout {
                        handle: Handle { link, lease },
                        try_better,
                    })));
                    return Served::Reused;
                }
                self.links.remove(key);
                None
            }
            // An unusable pooled link is replaced: the turn holder shuts it
            // down before it dials.
            None => self.links.remove(key),
        };
        // This request may not be the first that looks for the successor of a
        // peer that is closing.
        let peer_closes = self
            .draining
            .iter()
            .filter(|it| it.key == *key)
            .filter_map(|it| it.link.upgrade())
            .any(|link| link.refuses_requests());
        let (outcome, turn_ended) = oneshot::channel();
        let granted = Granted {
            key: key.clone(),
            previous,
            epoch,
            begin_with: self.adapter.begin_with(key),
            peer_closes,
        };
        let turn = DialTurn { outcome, admission };
        match reply.send(Ok(Decision::Dial(turn, granted))) {
            Ok(()) => Served::TurnGranted(turn_ended),
            Err(_) => Served::TurnAbandoned,
        }
    }

    /// Take a link that was made beside the pooled one because the peer was
    /// silent on that. What the pooled one carries ends there.
    fn replace_silent(&mut self, key: AdapterKey<A>, link: Arc<A::Link>) -> bool {
        let idle = matches!(self.dials.get(&key), Some(DialSlot::Idle));
        if !idle || !self.admit_installation(&link) {
            return false;
        }
        match self.links.get(&key).cloned() {
            Some(pooled)
                if pooled.is_silent()
                    && pooled.epoch() <= link.epoch()
                    && self.begin_drain(&key, &pooled, true) => {}
            _ => return false,
        }
        self.adapter.connected(&key, &link);
        self.links.insert(key, link);
        true
    }

    /// Take a link that was made beside the pooled one, over a better
    /// carrier. The old link stops accepting new opens and drains its
    /// admitted streams within the configured budget.
    fn prefer(&mut self, key: AdapterKey<A>, link: Arc<A::Link>) -> bool {
        let idle = matches!(self.dials.get(&key), Some(DialSlot::Idle));
        let better = self
            .links
            .get(&key)
            .is_some_and(|pooled| pooled.rank() > link.rank() && pooled.epoch() <= link.epoch());
        if !idle || !better || !self.admit_installation(&link) {
            return false;
        }
        let Some(previous) = self.links.get(&key).cloned() else {
            return false;
        };
        if !self.begin_drain(&key, &previous, false) {
            return false;
        }
        self.adapter.connected(&key, &link);
        self.links.insert(key, link);
        true
    }

    /// The idle watcher can claim a link before its transport reports
    /// closure. Order every installation against that claim here, before
    /// retiring a predecessor or acknowledging the new caller's hold.
    fn admit_installation(&self, link: &A::Link) -> bool {
        !self.cancel.is_cancelled()
            && !has_ended(link)
            && link.permits_installation()
            && link.usage().record_use()
    }

    /// Move `link` into the bounded drain set, or refuse when the set is
    /// full. A drained link closes when its last stream is returned, at the
    /// drain budget, or when its epoch is retired. One that was only `silent`
    /// has no budget: should its peer answer again, nothing is wrong with it,
    /// and its requests may be long.
    fn begin_drain(&mut self, key: &AdapterKey<A>, link: &Arc<A::Link>, silent: bool) -> bool {
        // A handle can outlive its link.
        self.draining
            .retain(|entry| entry.link.upgrade().is_some_and(|link| !has_ended(&*link)));
        if self
            .draining
            .iter()
            .any(|entry| std::ptr::eq(entry.link.as_ptr(), Arc::as_ptr(link)))
        {
            self.publish_draining();
            return true;
        }
        let of_its_kind = self.draining.iter().filter(|entry| entry.silent == silent);
        if of_its_kind.count() >= self.limits.max_draining {
            self.publish_draining();
            return false;
        }
        link.usage().retire();
        self.draining.push(DrainingLink {
            key: key.clone(),
            link: Arc::downgrade(link),
            epoch: link.epoch(),
            silent,
        });
        self.publish_draining();
        let weak = Arc::downgrade(link);
        let streams = Arc::clone(link.usage().streams());
        let all_streams = u32::try_from(link.usage().max_streams()).unwrap_or(u32::MAX);
        let deadline = (!silent).then(|| Instant::now() + self.limits.drain_timeout);
        let cancel = self.cancel.clone();
        let ended = link.cancelled().clone();
        tokio::spawn(async move {
            let budget = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            let drained = tokio::select! {
                biased;
                () = cancel.cancelled() => false,
                () = ended.cancelled() => false,
                () = budget => false,
                permits = streams.acquire_many_owned(all_streams) => permits.is_ok(),
            };
            if let Some(link) = weak.upgrade() {
                // A checkout may be between its live check and stream
                // admission. Publish the reason before shutdown cancels it.
                if drained && !cancel.is_cancelled() && !has_ended(&*link) {
                    link.usage().mark_drained();
                }
                let _ = link.shutdown(Instant::now() + Duration::from_secs(1)).await;
            }
        });
        true
    }

    fn take_epochs_before(&mut self, policy: &A::Policy, epoch: u64) -> Vec<Arc<A::Link>> {
        let mut retired = Vec::new();
        self.draining.retain(|entry| {
            if entry.key.policy == *policy && entry.epoch < epoch {
                retired.extend(entry.link.upgrade());
                false
            } else {
                entry.link.strong_count() > 0
            }
        });
        self.publish_draining();
        retired.extend(self.take_links(|key, link| key.policy == *policy && link.epoch() < epoch));
        retired
    }

    /// Resolve when a dial turn ends, with its key and what it dialed (`None`
    /// when the turn was dropped). Pending while no turn is out.
    async fn turn_ended(&mut self) -> (AdapterKey<A>, Option<DialOutcome<A>>) {
        std::future::poll_fn(|context| {
            // The command arm can start a dial. The actor then creates a
            // fresh turn_ended future before polling the next command.
            let primaries = &mut self.dials.primary_turns;
            let secondaries = &mut self.dials.secondary_turns;
            if primaries.is_empty() && secondaries.is_empty() {
                return std::task::Poll::Pending;
            }
            let order = if self.dials.secondary_first {
                [secondaries, primaries]
            } else {
                [primaries, secondaries]
            };
            for turns in order {
                for (index, (_, outcome)) in turns.iter_mut().enumerate() {
                    #[cfg(test)]
                    steps::count(0, 1);
                    if let std::task::Poll::Ready(result) = Pin::new(outcome).poll(context) {
                        // Keep the others in grant order. A cancelled turn
                        // regranted by finish_turn goes to the back.
                        let (key, _) = turns.remove(index).expect("turn just polled");
                        self.dials.secondary_first = key.link == 0;
                        return std::task::Poll::Ready((key, result.ok()));
                    }
                }
            }
            std::task::Poll::Pending
        })
        .await
    }
}

/// Own one pool: its links, its dial turns and its drain set.
///
/// Everything is a step of this one task. Ended dial turns are handled before
/// commands, so a link handed back by a caller is pooled before any command
/// that caller, or anyone it wakes, sends afterwards. The task ends when the
/// last clone of its pool is dropped.
pub(super) async fn run<A: PoolAdapter>(
    mut commands: mpsc::Receiver<Command<A>>,
    mut pool: PoolTask<A>,
) {
    loop {
        tokio::select! {
            biased;
            (key, outcome) = pool.turn_ended() => pool.finish_turn(key, outcome),
            command = commands.recv() => match command {
                Some(command) => pool.handle(command),
                None => break,
            },
        }
    }
}

/// Link selection and dial polling work, counted because a time says
/// little on a busy machine.
#[cfg(test)]
mod steps {
    use std::cell::Cell;

    thread_local! {
        static TAKEN: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    /// Keys compared, and links examined or dial outcomes polled.
    pub(super) fn count(compared: usize, looked_at: usize) {
        let (a, b) = TAKEN.get();
        TAKEN.set((a + compared, b + looked_at));
    }

    pub(super) fn take() -> (usize, usize) {
        TAKEN.replace((0, 0))
    }
}

#[cfg(test)]
#[path = "actor_tests.rs"]
mod tests;
