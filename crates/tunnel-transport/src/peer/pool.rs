//! Single-task client connection pool actor and dial turn coordination.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Semaphore, mpsc, oneshot, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{
    ClientConnection, ConnectionHandleLease, PeerConnectionHandle, PeerDestination,
    PeerPinSnapshot, PeerTransportError, PeerTransportLimits, VerifyPinSnapshot, choice,
};

/// What every clone of one [`PeerClient`] shares: the way to its pool task
/// and the pool's published drain set.
pub(super) struct PeerPoolShared {
    /// Commands to the pool task ([`run_peer_pool`]).  Set once, by the
    /// first asynchronous use of the client, which is where the task is
    /// spawned: constructing a client needs no runtime.
    pub(super) commands: OnceLock<mpsc::Sender<PoolCommand>>,
    /// The connections draining under a superseded local identity, as last
    /// published by the pool task, its only writer.  Read synchronously by
    /// [`PeerClient::draining_connection_count`].
    pub(super) draining: watch::Sender<Vec<std::sync::Weak<ClientConnection>>>,
}

impl PeerPoolShared {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            commands: OnceLock::new(),
            draining: watch::Sender::new(Vec::new()),
        })
    }
}

pub(super) struct DrainingConnection {
    pub(super) connection: std::sync::Weak<ClientConnection>,
    pub(super) local_generation: u64,
    /// Replaced because its peer was silent, and not because of its key.
    pub(super) silent: bool,
}

/// A connection beside the one in use is only tried while this many
/// connection permits are free: its own, and one for whoever else dials.
pub(super) const PERMITS_TO_TRY: usize = 2;

/// The most connections a client keeps draining under a superseded local
/// peer identity at once.
///
/// Each drained predecessor has exactly one replacement dialed under the
/// current identity, so this bounds the **additional outbound** connections a
/// rotation adds to four.  `docs/cluster.md` budgets "at most four additional
/// key-rotation replacement connections per node across both directions";
/// this constant enforces the outbound half.  The inbound half -- connections
/// peers opened to this relay under its predecessor -- is not replaced by
/// this relay at all (task row M8-C47), so it adds none.  When the bound is
/// reached, a destination keeps using its predecessor connection -- whose key
/// is still approved during the overlap -- instead of tearing it down.
pub const MAX_ROTATION_DRAINING_CONNECTIONS: usize = 4;

/// Commands buffered for a client's pool task.
///
/// The pool task never waits on the network: every command is answered from
/// the state it owns, so the queue only fills for as long as the task is not
/// scheduled.  A caller whose command does not fit waits in `send`; a
/// checkout waits under its handshake deadline and the client's cancellation
/// and reports their expiry as it did when it waited for the pool.
pub(super) const POOL_COMMAND_QUEUE: usize = 64;

/// A request to the task that owns a client's connection pool.
pub(super) enum PoolCommand {
    /// Ask for a connection to `destination`: the pooled one, or the turn to
    /// dial it.  At most one turn per destination is out at a time; a
    /// checkout that arrives meanwhile is answered when that turn ends.
    Checkout {
        destination: PeerDestination,
        /// Take the first connection to the destination with room, and one
        /// more when none has.
        spread: bool,
        /// The caller's pin snapshot, taken when its checkout began.
        pins: PeerPinSnapshot,
        /// Read by the pool task when it answers, so a caller that waited
        /// for a turn decides with the identity current at that moment.
        local_identity: Option<Arc<crate::RotatingPeerIdentity>>,
        reply: oneshot::Sender<Result<Checkout, PeerTransportError>>,
    },
    /// The pooled connection for `destination`, left in the pool.
    Get {
        destination: PeerDestination,
        reply: oneshot::Sender<Option<Arc<ClientConnection>>>,
    },
    /// Every pooled connection, left in the pool.
    List {
        reply: oneshot::Sender<Vec<Arc<ClientConnection>>>,
    },
    /// Remove and return the pooled connection for `destination`.
    Take {
        destination: PeerDestination,
        reply: oneshot::Sender<Option<Arc<ClientConnection>>>,
    },
    /// Remove and return every pooled connection whose pin `pins` no longer
    /// approves.
    TakeUnpinned {
        pins: PeerPinSnapshot,
        reply: oneshot::Sender<Vec<Arc<ClientConnection>>>,
    },
    /// Remove and return every connection, draining first and then pooled,
    /// established under a local identity generation older than `generation`.
    TakeGenerationsBefore {
        generation: u64,
        reply: oneshot::Sender<Vec<Arc<ClientConnection>>>,
    },
    /// Begin the client's shutdown: cancel its token, close every pooled
    /// connection, and return them, still pooled, to be joined.  Cancelling
    /// and closing are one step of the pool task, so no pooled connection's
    /// driver is left cancelled but not yet closed while the caller waits to
    /// be scheduled (M7-C105).
    BeginShutdown {
        reply: oneshot::Sender<Vec<Arc<ClientConnection>>>,
    },
    /// Forget every pooled connection.
    Clear { reply: oneshot::Sender<()> },
    /// Use `connection` in place of a silent one, for new requests to its
    /// destination. Answers whether the pool took it.
    Replace {
        connection: Arc<ClientConnection>,
        reply: oneshot::Sender<bool>,
    },
    /// Use `connection`, over a carrier that comes earlier in the list, for
    /// new requests to its destination. Answers whether the pool took it.
    Prefer {
        connection: Arc<ClientConnection>,
        reply: oneshot::Sender<bool>,
    },
}

/// The pool's answer to a checkout.
pub(super) enum Checkout {
    /// The pooled connection is usable as it is.
    Reuse {
        handle: PeerConnectionHandle,
        /// It is time to see whether a carrier that comes earlier in the list
        /// works again. Told to one caller each time.
        try_earlier: bool,
    },
    /// The caller holds the destination's dial turn.
    Dial {
        destination: PeerDestination,
        /// An unusable pooled connection the pool removed for this
        /// destination.  The caller shuts it down before dialing.
        previous: Option<Arc<ClientConnection>>,
        /// The local identity generation the pool read when it granted the
        /// turn; the dialed connection records it.
        local_generation: u64,
        /// The carrier to begin with: what worked last.
        begin_with: usize,
        /// A connection to this peer is still finishing its requests, and the
        /// peer has said that it closes and takes no more.
        peer_closes: bool,
        turn: DialTurn,
    },
}

/// The right to dial one destination, held by exactly one caller at a time.
///
/// Handing the dialed connection back pools it and ends the turn.  Dropping
/// the turn -- a failed dial, an expired deadline, a cancelled caller -- ends
/// it as well: the pool task observes either without the holder awaiting
/// anything, so a turn is released from synchronous code and from `Drop`.
pub(super) struct DialTurn {
    pub(super) outcome: oneshot::Sender<DialOutcome>,
}

impl DialTurn {
    /// Hand the dialed connection to the pool.  The receiver resolves with
    /// whether the pool kept it: `false` once the client has begun shutting
    /// down or the connection has ended, in which case the pool closed it and
    /// the caller joins it.  It
    /// resolves with an error only when the pool task is gone.
    pub(super) fn connected(self, connection: Arc<ClientConnection>) -> oneshot::Receiver<bool> {
        let (pooled, answer) = oneshot::channel();
        let _ = self.outcome.send(DialOutcome { connection, pooled });
        answer
    }
}

/// What a successful dial turn hands back to the pool.
pub(super) struct DialOutcome {
    pub(super) connection: Arc<ClientConnection>,
    /// Told whether the pool kept the connection.
    pub(super) pooled: oneshot::Sender<bool>,
}

/// A checkout waiting for its destination's dial turn to end.
pub(super) struct CheckoutWaiter {
    pub(super) pins: PeerPinSnapshot,
    pub(super) local_identity: Option<Arc<crate::RotatingPeerIdentity>>,
    pub(super) reply: oneshot::Sender<Result<Checkout, PeerTransportError>>,
}

impl CheckoutWaiter {
    // Register a single close notification synchronously. An exhausted
    // Tokio budget can otherwise return Pending before installing it.
    // This polls only the oneshot's closed state, never the caller.
    fn still_waiting(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        std::pin::pin!(tokio::task::unconstrained(self.reply.closed()))
            .poll(cx)
            .is_pending()
    }

    fn trim_closed_ends(waiters: &mut std::collections::VecDeque<Self>) {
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
pub(super) struct DialChanged {
    pub(super) dirty: AtomicBool,
    // Only the pool task updates this count. Other threads can wake it.
    pub(super) unobserved: AtomicUsize,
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

impl DialSlot {
    fn waiting(&self) -> usize {
        match self {
            Self::Dialing { waiters, .. } => waiters.len() + 1,
            Self::Idle => 0,
        }
    }

    fn refresh_full_dial(&mut self, room: usize) {
        let Self::Dialing {
            waiters, changed, ..
        } = self
        else {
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
        CheckoutWaiter::trim_closed_ends(waiters);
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

/// The dial state of one destination a client has a slot for.
///
/// `Idle <-> Dialing`.  A slot exists from a destination's first checkout
/// and counts against `max_destinations`.  It is kept, `Idle`, while its
/// latest checkout succeeded, and removed when a turn ends in failure with
/// no caller left waiting.
pub(super) enum DialSlot {
    /// No dial in flight: the next checkout is answered at once.
    Idle,
    /// One caller holds the turn.  `outcome` resolves when the turn ends:
    /// with the dialed connection, or with an error when it was dropped.
    /// Checkouts that arrive meanwhile wait, in arrival order; there is one
    /// entry per suspended caller.
    Dialing {
        outcome: oneshot::Receiver<DialOutcome>,
        waiters: std::collections::VecDeque<CheckoutWaiter>,
        changed: Option<Arc<DialChanged>>,
    },
}

/// How a queued or new checkout was answered.
pub(super) enum Served {
    /// The caller is no longer waiting; nothing was decided.
    Gone,
    /// The pooled connection was usable.
    Reused,
    /// The caller was given the dial turn.
    TurnGranted(oneshot::Receiver<DialOutcome>),
    /// The pool decided to dial but the caller had stopped waiting.
    TurnAbandoned,
}

/// One owned slot per destination. Only secondary links can be retired
/// by another peer's checkout. Keep them separate so a busy peer does
/// not force every checkout to scan every primary.
#[derive(Default)]
pub(super) struct DialDirectory {
    pub(super) primary: HashMap<PeerDestination, DialSlot>,
    pub(super) secondary: HashMap<PeerDestination, DialSlot>,
    /// If both classes keep completing, alternate which is observed first.
    pub(super) secondary_first: bool,
}

impl DialDirectory {
    fn table_mut(&mut self, link: usize) -> &mut HashMap<PeerDestination, DialSlot> {
        if link == 0 {
            &mut self.primary
        } else {
            &mut self.secondary
        }
    }

    pub(super) fn get(&self, key: &PeerDestination) -> Option<&DialSlot> {
        if key.link == 0 {
            self.primary.get(key)
        } else {
            self.secondary.get(key)
        }
    }

    pub(super) fn get_mut(&mut self, key: &PeerDestination) -> Option<&mut DialSlot> {
        self.table_mut(key.link).get_mut(key)
    }

    pub(super) fn insert(&mut self, key: PeerDestination, slot: DialSlot) -> Option<DialSlot> {
        self.table_mut(key.link).insert(key, slot)
    }

    pub(super) fn remove(&mut self, key: &PeerDestination) -> Option<DialSlot> {
        self.table_mut(key.link).remove(key)
    }

    pub(super) fn len(&self) -> usize {
        self.primary.len() + self.secondary.len()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.primary.is_empty() && self.secondary.is_empty()
    }

    #[cfg(test)]
    pub(super) fn values(&self) -> impl Iterator<Item = &DialSlot> {
        self.primary.values().chain(self.secondary.values())
    }
}

/// Everything a client's pool task owns.
pub(super) struct PeerPool {
    pub(super) limits: PeerTransportLimits,
    /// The owning client's token: cancels rotation drains at shutdown.
    pub(super) cancel: CancellationToken,
    /// One usable connection per destination.
    pub(super) connections: HashMap<PeerDestination, Arc<ClientConnection>>,
    /// One slot per admitted destination; see [`DialSlot`].
    pub(super) dials: DialDirectory,
    /// Only Dialing slots have an outcome to poll. The actor owns every
    /// transition, including a cancelled turn immediately granted again.
    pub(super) active_dials: usize,
    /// Connections established under a superseded local peer identity that
    /// still carry in-flight streams.  Bounded by
    /// [`MAX_ROTATION_DRAINING_CONNECTIONS`]; each is closed when its streams
    /// finish, at the drain budget, or when its generation is retired.
    pub(super) draining: Vec<DrainingConnection>,
    /// Where `draining` is published for synchronous readers.
    pub(super) draining_view: watch::Sender<Vec<std::sync::Weak<ClientConnection>>>,
    /// Connections that new requests left for a better carrier.  Nothing is
    /// wrong with them, and their requests may be long, so nothing ends them:
    /// each closes when its last handle and stream let go of it.  They are
    /// known here only to be closed when their key is retired.
    pub(super) left: Vec<std::sync::Weak<ClientConnection>>,
    /// The client's connection permits.
    pub(super) permits: Arc<Semaphore>,
    /// Which carrier works for each destination. Empty for a client that has
    /// only one.
    pub(super) choices: choice::Choices,
}

impl PeerPool {
    pub(super) fn new(
        limits: PeerTransportLimits,
        cancel: CancellationToken,
        draining_view: watch::Sender<Vec<std::sync::Weak<ClientConnection>>>,
        permits: Arc<Semaphore>,
        choices: choice::Choices,
    ) -> Self {
        Self {
            left: Vec::new(),
            permits,
            choices,
            limits,
            cancel,
            connections: HashMap::new(),
            dials: DialDirectory::default(),
            active_dials: 0,
            draining: Vec::new(),
            draining_view,
        }
    }

    pub(super) fn publish_draining(&self) {
        self.draining_view.send_replace(
            self.draining
                .iter()
                .map(|entry| entry.connection.clone())
                .collect(),
        );
    }

    pub(super) fn handle(&mut self, command: PoolCommand) {
        match command {
            PoolCommand::Checkout {
                destination,
                spread,
                pins,
                local_identity,
                reply,
            } => self.checkout(
                destination,
                spread,
                CheckoutWaiter {
                    pins,
                    local_identity,
                    reply,
                },
            ),
            PoolCommand::Get { destination, reply } => {
                let _ = reply.send(self.connections.get(&destination).cloned());
            }
            PoolCommand::List { reply } => {
                let _ = reply.send(self.connections.values().cloned().collect());
            }
            PoolCommand::Take { destination, reply } => {
                let _ = reply.send(self.connections.remove(&destination));
            }
            PoolCommand::TakeUnpinned { pins, reply } => {
                let stale: Vec<PeerDestination> = self
                    .connections
                    .iter()
                    .filter(|(_, connection)| !pins.contains(connection.identity.spki_sha256()))
                    .map(|(destination, _)| destination.clone())
                    .collect();
                let _ = reply.send(
                    stale
                        .into_iter()
                        .filter_map(|destination| self.connections.remove(&destination))
                        .collect(),
                );
            }
            PoolCommand::TakeGenerationsBefore { generation, reply } => {
                let _ = reply.send(self.take_generations_before(generation));
            }
            PoolCommand::BeginShutdown { reply } => {
                self.cancel.cancel();
                for connection in self.connections.values() {
                    connection.close_for_shutdown();
                }
                let _ = reply.send(self.connections.values().cloned().collect());
            }
            PoolCommand::Prefer { connection, reply } => {
                let _ = reply.send(self.prefer(connection));
            }
            PoolCommand::Clear { reply } => {
                self.connections.clear();
                let _ = reply.send(());
            }
            PoolCommand::Replace { connection, reply } => {
                let _ = reply.send(self.replace_silent(connection));
            }
        }
    }

    /// Admit one checkout: answer it now when its destination has no dial in
    /// flight, queue it behind the turn that is, or refuse a destination
    /// beyond the pool bound.
    pub(super) fn checkout(
        &mut self,
        mut destination: PeerDestination,
        spread: bool,
        waiter: CheckoutWaiter,
    ) {
        if self.limits.spread
            && let Some(identity) = &waiter.local_identity
        {
            self.drain_superseded_links(identity.generation());
        }
        if spread {
            let Some(link) = self.choose_link(&mut destination) else {
                let _ = waiter.reply.send(Err(PeerTransportError::Capacity));
                return;
            };
            destination = destination.on_link(link);
        }
        let existing = match self.dials.get_mut(&destination) {
            Some(DialSlot::Dialing {
                waiters, changed, ..
            }) => {
                if waiter.reply.is_closed() {
                    return;
                }
                // Plain checkouts can wait behind one dial even when
                // spreading is disabled. Keep the line proportional to
                // peak live demand under repeated cancellation.
                CheckoutWaiter::trim_closed_ends(waiters);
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
                    let _ = waiter.reply.send(Err(PeerTransportError::Capacity));
                    return;
                }
                self.dials.insert(destination.clone(), DialSlot::Idle);
                false
            }
        };
        // Keep the first checkout on the stack. Only a second caller
        // waiting on an actual dial needs queue storage. A cancelled
        // checkout leaves any pre-existing idle slot in place.
        self.settle(
            destination,
            Some(waiter),
            std::collections::VecDeque::new(),
            existing,
        );
    }

    /// Begin to drain links that present a superseded local identity, as many
    /// as may drain at once.  A full link is not asked for any more, so with
    /// several links to a peer the checkout that would drain it never comes.
    /// It would keep the predecessor until that is retired, and then all of
    /// them would close together.  The readiness probe checks out every few
    /// seconds, so this goes on without other requests.
    pub(super) fn drain_superseded_links(&mut self, generation: u64) {
        let mut superseded: Vec<_> = self
            .connections
            .iter()
            .filter(|(_, connection)| connection.local_generation < generation)
            .map(|(link, connection)| (link.clone(), connection.clone()))
            .collect();
        // The first link to each peer, which the probe goes over, and then
        // those with room, because new requests would go to them.
        superseded.sort_by_key(|(link, _)| (link.link > 0, self.used(link)));
        for (link, connection) in superseded {
            // Every link that is given up needs a permit for its successor.
            if self.permits_taken() >= self.limits.max_connections {
                return;
            }
            if matches!(self.dials.get(&link), Some(DialSlot::Dialing { .. })) {
                continue;
            }
            if !self.begin_drain(&connection, false) {
                return;
            }
            self.connections.remove(&link);
            self.dials.remove(&link);
        }
    }

    pub(super) fn link_capacity(&self) -> usize {
        self.limits.max_streams_per_connection
            - (self.limits.max_streams_per_connection / 16).max(1)
    }

    pub(super) fn choose_link(&mut self, destination: &mut PeerDestination) -> Option<usize> {
        if self.dials.secondary.is_empty() && destination.link == 0 {
            // Without secondary links, nothing else can need retirement
            // or match this destination. The probe always uses link zero,
            // even when it is silent. A new primary still pays admission.
            let room = self.link_capacity();
            let Some(slot) = self.dials.get_mut(destination) else {
                return Some(0);
            };
            slot.refresh_full_dial(room);
            let waiting = slot.waiting();
            if waiting + self.carried(destination) < room {
                return Some(0);
            }
            return self.can_add_secondary().then_some(1);
        }
        // The incoming key is owned by checkout. Borrow its name for
        // the primary lookup, then restore the requested link before
        // checking silence. A previous secondary may be requested again.
        let requested = std::mem::take(&mut destination.link);
        let waiting = self.prepare_links(destination);
        destination.link = requested;
        let allow_silent = self.link_is_silent(destination);
        destination.link = 0;
        let selected = self.select_prepared(destination, waiting, allow_silent);
        destination.link = requested;
        selected
    }

    /// Retire ended secondary links and verify any apparently full dials
    /// for this peer before charging another link to the pool.
    /// Return the primary's queued demand after refreshing it. Only this
    /// actor changes the queue. The stream and handle counts stay live.
    pub(super) fn prepare_links(&mut self, requested: &PeerDestination) -> Option<usize> {
        let room = self.link_capacity();
        debug_assert_eq!(requested.link, 0);
        let waiting = self.dials.primary.get_mut(requested).map(|slot| {
            slot.refresh_full_dial(room);
            slot.waiting()
        });
        let connections = &mut self.connections;
        self.dials.secondary.retain(|destination, slot| {
            if matches!(slot, DialSlot::Dialing { .. })
                && destination.address == requested.address
                && destination.server_name == requested.server_name
            {
                slot.refresh_full_dial(room);
            }
            let ended = matches!(slot, DialSlot::Idle)
                && connections
                    .get(destination)
                    .is_none_or(|it| it.connection.is_closed());
            if ended {
                connections.remove(destination);
            }
            !ended
        });
        waiting
    }

    pub(super) fn link_is_silent(&self, destination: &PeerDestination) -> bool {
        self.connections
            .get(destination)
            .is_some_and(|it| it.is_silent())
    }

    #[cfg(test)]
    pub(super) fn link_with_room(&self, destination: &PeerDestination) -> Option<usize> {
        let primary = self.dials.primary.get(destination).map(DialSlot::waiting);
        self.select_prepared(destination, primary, self.link_is_silent(destination))
    }

    /// The first link to a destination that has room for one more request, or
    /// the number of a new one.  `None` when there can be none.
    pub(super) fn select_prepared(
        &self,
        destination: &PeerDestination,
        primary: Option<usize>,
        allow_silent: bool,
    ) -> Option<usize> {
        const INLINE_LINKS: usize = 2048;
        // On every link some streams stay free: on the first for the probe,
        // and on the others for what `Self::used` can't see yet.
        let room = self.link_capacity();
        // A usable primary always wins. Read live credits now, after
        // the requested link's silence check, without looking up its
        // dial slot again or scanning for a better secondary.
        if let Some(waiting) = primary
            && waiting + self.carried(destination) < room
            && (allow_silent || !self.link_is_silent(destination))
        {
            return Some(0);
        }
        let links = || {
            self.dials.secondary.iter().filter(|(other, _)| {
                #[cfg(test)]
                steps::count(1, 0);
                other.address == destination.address && other.server_name == destination.server_name
            })
        };
        // The first 2,048 links fit in 256 bytes. Only a full bitmap
        // can require another scan to find a free link.
        let mut occupied = [0_u64; INLINE_LINKS / 64];
        occupied[0] = 1;
        let mut count = 0;
        let mut first = None;
        for (link, slot) in links() {
            if first.is_some_and(|earlier| earlier < link.link) {
                continue;
            }
            #[cfg(test)]
            steps::count(0, 1);
            let waiting = slot.waiting();
            if waiting < room
                && waiting + self.carried(link) < room
                && (allow_silent || !self.link_is_silent(link))
            {
                if link.link == 1 {
                    return Some(1);
                }
                first = Some(link.link);
                continue;
            }
            count += 1;
            if let Some(word) = occupied.get_mut(link.link / 64) {
                *word |= 1_u64 << (link.link % 64);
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
        for (link, _) in links() {
            if let Some(taken) = taken.get_mut(link.link) {
                *taken = true;
            }
        }
        taken.iter().position(|taken| !taken)
    }

    pub(super) fn can_add_secondary(&self) -> bool {
        // The last eighth is for first links and for replaced ones.
        let most = self.limits.max_connections - self.limits.kept_back();
        self.dials.len() < most && self.permits_taken() < self.limits.max_connections
    }

    /// The connections there are, are being dialed, or are draining.
    pub(super) fn permits_taken(&self) -> usize {
        let draining = self.draining.iter();
        self.dials.len()
            + draining
                .filter(|it| it.connection.strong_count() > 0)
                .count()
    }

    /// The requests that a link carries or is about to.  One counts twice
    /// between its checkout and its stream, so a link may seem full early and
    /// never late.
    pub(super) fn used(&self, link: &PeerDestination) -> usize {
        #[cfg(test)]
        steps::count(0, 1);
        let waiting = self.dials.get(link).map_or(0, DialSlot::waiting);
        waiting + self.carried(link)
    }

    pub(super) fn carried(&self, link: &PeerDestination) -> usize {
        self.connections.get(link).map_or(0, |connection| {
            let free = connection.stream_permits.available_permits();
            let handed_out = connection.handles.load(Ordering::Acquire);
            self.limits.max_streams_per_connection - free + handed_out
        })
    }

    /// A dial turn ended: pool what it dialed, then answer the waiters.
    ///
    /// Once the client has begun shutting down nothing is pooled any more:
    /// shutdown has already taken the connections it joins, so one pooled
    /// now would stay open, holding its connection permit, until the last
    /// clone of the client is dropped.  It is closed here instead and its
    /// dialer, told so, joins it.  One that ended before it got here is not
    /// pooled either, nor remembered as a carrier that works.
    pub(super) fn finish_turn(
        &mut self,
        destination: PeerDestination,
        outcome: Option<DialOutcome>,
    ) {
        let waiters = match self.dials.remove(&destination) {
            Some(DialSlot::Dialing { waiters, .. }) => {
                self.active_dials -= 1;
                waiters
            }
            Some(DialSlot::Idle) | None => std::collections::VecDeque::new(),
        };
        let mut connected = false;
        if let Some(DialOutcome { connection, pooled }) = outcome {
            if self.cancel.is_cancelled() || connection.has_ended() {
                connection.close_for_shutdown();
            } else {
                self.choices.connected(&connection);
                self.connections.insert(destination.clone(), connection);
                connected = true;
            }
            let _ = pooled.send(connected);
        }
        self.settle(destination, None, waiters, connected);
    }

    /// Answer `waiters` in arrival order until one of them takes the dial
    /// turn, then leave the destination's slot in the state that follows.
    ///
    /// This is the only place a [`DialSlot`] changes.  `retain` is whether
    /// the latest decided checkout for the destination succeeded: with no
    /// turn out and nobody waiting, a slot is kept `Idle` after a success and
    /// removed after a failure.
    pub(super) fn settle(
        &mut self,
        destination: PeerDestination,
        mut first: Option<CheckoutWaiter>,
        mut waiters: std::collections::VecDeque<CheckoutWaiter>,
        mut retain: bool,
    ) {
        // A new checkout already has an Idle slot. Finishing a dial
        // removed it to take the pending queue.
        let indexed = first.is_some();
        while let Some(waiter) = first.take().or_else(|| waiters.pop_front()) {
            match self.serve(&destination, waiter) {
                Served::Gone => {}
                Served::Reused => retain = true,
                Served::TurnAbandoned => retain = false,
                Served::TurnGranted(outcome) => {
                    self.start_turn(destination, outcome, waiters);
                    return;
                }
            }
        }
        if !retain {
            self.dials.remove(&destination);
        } else if !indexed {
            self.dials.insert(destination, DialSlot::Idle);
        }
    }

    pub(super) fn start_turn(
        &mut self,
        destination: PeerDestination,
        outcome: oneshot::Receiver<DialOutcome>,
        waiters: std::collections::VecDeque<CheckoutWaiter>,
    ) {
        let previous = self.dials.insert(
            destination,
            DialSlot::Dialing {
                outcome,
                waiters,
                changed: None,
            },
        );
        debug_assert!(matches!(previous, None | Some(DialSlot::Idle)));
        self.active_dials += 1;
    }

    /// Decide one checkout against the pooled connection for its destination.
    pub(super) fn serve(
        &mut self,
        destination: &PeerDestination,
        waiter: CheckoutWaiter,
    ) -> Served {
        let CheckoutWaiter {
            pins,
            local_identity,
            reply,
        } = waiter;
        if reply.is_closed() {
            return Served::Gone;
        }
        let local_generation = local_identity
            .as_ref()
            .map_or(0, |identity| identity.generation());
        // The lease is taken here, in the pool task, as part of deciding the
        // connection is usable: a connection idle eviction has claimed is
        // unusable and is replaced below, and one that is handed out is
        // already counted as held, so it cannot be claimed before its
        // caller opens on it.
        let usable = self
            .connections
            .get(destination)
            .filter(|connection| {
                !connection.connection.is_closed()
                    && !connection.cancel.is_cancelled()
                    && pins.verify(&connection.identity).is_ok()
            })
            // Read once: a peer that begins to close after this refuses the
            // request itself, as one it did not process.
            .map(|connection| (connection, connection.peer_closes_over_tcp()))
            .and_then(|(connection, peer_closes)| {
                ConnectionHandleLease::checkout(&connection.uses, &connection.handles)
                    .map(|lease| (connection.clone(), lease, peer_closes))
            });
        // The successor needs a permit of its own.
        let has_successor =
            !self.limits.spread || self.permits_taken() < self.limits.max_connections;
        let previous = match usable {
            Some((connection, lease, peer_closes)) => {
                // Same local identity: reuse.  A superseded local identity, or
                // a peer that takes no more requests here: drain the
                // predecessor and dial a new one.  When the bounded drain set
                // is full, a superseded predecessor (still approved during the
                // overlap) keeps serving.
                let current = connection.local_generation >= local_generation && !peer_closes;
                let draining = !current && has_successor && self.begin_drain(&connection, false);
                if peer_closes && !draining {
                    // It would refuse the request, and there is no room for
                    // another connection beside it until one has drained.
                    let _ = reply.send(Err(PeerTransportError::Capacity));
                    return Served::Reused;
                }
                if !draining {
                    let room = self.permits.available_permits() >= PERMITS_TO_TRY;
                    let try_earlier = self.choices.try_earlier(&connection, room);
                    let handle = PeerConnectionHandle {
                        inner: connection,
                        _lease: lease,
                    };
                    let _ = reply.send(Ok(Checkout::Reuse {
                        handle,
                        try_earlier,
                    }));
                    return Served::Reused;
                }
                self.connections.remove(destination);
                None
            }
            // An unusable pooled connection is replaced: the turn holder
            // shuts it down before it dials.
            None => self.connections.remove(destination),
        };
        // This request may not be the first that looks for the successor of a
        // relay that is closing.
        let peer_closes = self
            .draining
            .iter()
            .filter_map(|draining| draining.connection.upgrade())
            .any(|draining| {
                draining.destination == *destination && draining.peer_closes_over_tcp()
            });
        let (outcome, turn_ended) = oneshot::channel();
        match reply.send(Ok(Checkout::Dial {
            destination: destination.clone(),
            previous,
            local_generation,
            begin_with: self.choices.begin_with(destination),
            peer_closes,
            turn: DialTurn { outcome },
        })) {
            Ok(()) => Served::TurnGranted(turn_ended),
            Err(_) => Served::TurnAbandoned,
        }
    }

    /// Take a connection that was made beside the pooled one because the peer
    /// was silent on that. What the pooled one carries ends there.
    pub(super) fn replace_silent(&mut self, connection: Arc<ClientConnection>) -> bool {
        let destination = connection.destination.clone();
        let idle = matches!(self.dials.get(&destination), Some(DialSlot::Idle));
        if self.cancel.is_cancelled() || !idle {
            return false;
        }
        match self.connections.get(&destination).cloned() {
            Some(pooled)
                if pooled.is_silent()
                    && pooled.local_generation <= connection.local_generation
                    && self.begin_drain(&pooled, true) => {}
            _ => return false,
        }
        self.choices.connected(&connection);
        self.connections.insert(destination, connection);
        true
    }

    /// Take a connection that was made beside the pooled one, over a carrier
    /// that comes earlier in the list. What the pooled one carries ends there,
    /// and so does what the handles given out for it still open.
    pub(super) fn prefer(&mut self, connection: Arc<ClientConnection>) -> bool {
        let destination = connection.destination.clone();
        let idle = matches!(self.dials.get(&destination), Some(DialSlot::Idle));
        let better = self.connections.get(&destination).is_some_and(|pooled| {
            pooled.carrier > connection.carrier
                && pooled.local_generation <= connection.local_generation
        });
        if self.cancel.is_cancelled() || connection.has_ended() || !idle || !better {
            return false;
        }
        self.choices.connected(&connection);
        if let Some(pooled) = self.connections.insert(destination, connection) {
            self.left.retain(|left| left.strong_count() > 0);
            self.left.push(Arc::downgrade(&pooled));
        }
        true
    }

    /// Move `connection` into the bounded drain set, or refuse when the set
    /// is full.  A drained connection closes when its last stream lease is
    /// returned, at the drain budget, or when its generation is retired.  One
    /// that was only `silent` has no budget: should its peer answer again,
    /// nothing is wrong with it, and its requests may be long.
    pub(super) fn begin_drain(&mut self, connection: &Arc<ClientConnection>, silent: bool) -> bool {
        // A handle can outlive its connection.
        self.draining.retain(|entry| {
            let connection = entry.connection.upgrade();
            connection.is_some_and(|connection| !connection.has_ended())
        });
        if self
            .draining
            .iter()
            .any(|entry| std::ptr::eq(entry.connection.as_ptr(), Arc::as_ptr(connection)))
        {
            self.publish_draining();
            return true;
        }
        let of_its_kind = self.draining.iter().filter(|entry| entry.silent == silent);
        // With several links, the eighth that is kept for replacements.
        let most = if self.limits.spread {
            self.limits.for_successors()
        } else {
            MAX_ROTATION_DRAINING_CONNECTIONS
        };
        if of_its_kind.count() >= most {
            self.publish_draining();
            return false;
        }
        self.draining.push(DrainingConnection {
            connection: Arc::downgrade(connection),
            local_generation: connection.local_generation,
            silent,
        });
        self.publish_draining();
        let weak = Arc::downgrade(connection);
        let permits = connection.stream_permits.clone();
        let permit_count =
            u32::try_from(self.limits.max_streams_per_connection).unwrap_or(u32::MAX);
        let budget = (!silent).then_some(self.limits.drain_timeout);
        let cancel = self.cancel.clone();
        let ended = connection.cancel.clone();
        tokio::spawn(async move {
            let budget = async {
                match budget {
                    Some(budget) => tokio::time::sleep(budget).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = ended.cancelled() => {}
                _ = budget => {}
                _ = permits.acquire_many_owned(permit_count) => {}
            }
            if let Some(connection) = weak.upgrade() {
                let _ = connection
                    .shutdown_until(Instant::now() + Duration::from_secs(1))
                    .await;
            }
        });
        true
    }

    pub(super) fn take_generations_before(
        &mut self,
        generation: u64,
    ) -> Vec<Arc<ClientConnection>> {
        let mut retired: Vec<Arc<ClientConnection>> = Vec::new();
        self.draining.retain(|entry| {
            if entry.local_generation < generation {
                if let Some(connection) = entry.connection.upgrade() {
                    retired.push(connection);
                }
                false
            } else {
                entry.connection.strong_count() > 0
            }
        });
        self.publish_draining();
        self.left.retain(|connection| match connection.upgrade() {
            Some(connection) if connection.local_generation < generation => {
                retired.push(connection);
                false
            }
            connection => connection.is_some(),
        });
        let stale: Vec<PeerDestination> = self
            .connections
            .iter()
            .filter(|(_, connection)| connection.local_generation < generation)
            .map(|(destination, _)| destination.clone())
            .collect();
        for destination in stale {
            if let Some(connection) = self.connections.remove(&destination) {
                retired.push(connection);
            }
        }
        retired
    }

    /// Resolve when a dial turn ends, with its destination and what it
    /// dialed (`None` when the turn was dropped).  Pending while no turn is
    /// out.
    pub(super) async fn turn_ended(&mut self) -> (PeerDestination, Option<DialOutcome>) {
        std::future::poll_fn(|context| {
            // The command arm can start a dial. The actor then creates a
            // fresh turn_ended future before polling the next command.
            if self.active_dials == 0 {
                return std::task::Poll::Pending;
            }
            let primaries = self.dials.primary.iter_mut();
            let secondaries = self.dials.secondary.iter_mut();
            let (first, second) = if self.dials.secondary_first {
                (secondaries, primaries)
            } else {
                (primaries, secondaries)
            };
            for (destination, slot) in first.chain(second) {
                if let DialSlot::Dialing { outcome, .. } = slot
                    && let std::task::Poll::Ready(result) = Pin::new(outcome).poll(context)
                {
                    self.dials.secondary_first = destination.link == 0;
                    return std::task::Poll::Ready((destination.clone(), result.ok()));
                }
            }
            std::task::Poll::Pending
        })
        .await
    }
}

/// Own one client's connection pool: its pooled connections, its
/// per-destination dial turns and its rotation drain set.
///
/// Everything that used to be serialised around those three maps is now a
/// step of this one task.  Ended dial turns are handled before commands, so
/// a connection handed back by a caller is pooled before any command that
/// caller, or anyone it wakes, sends afterwards.  The task ends when the
/// last clone of its client is dropped.
pub(super) async fn run_peer_pool(mut commands: mpsc::Receiver<PoolCommand>, mut pool: PeerPool) {
    loop {
        tokio::select! {
            biased;
            (destination, outcome) = pool.turn_ended() => {
                pool.finish_turn(destination, outcome);
            }
            command = commands.recv() => match command {
                Some(command) => pool.handle(command),
                None => break,
            },
        }
    }
}

/// What [`PeerPool::link_with_room`] does, counted, because a time says little
/// on a busy machine.
#[cfg(test)]
pub(super) mod steps {
    use std::cell::Cell;

    thread_local! {
        static TAKEN: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    /// Destinations compared, and links looked at closely.
    pub(in crate::peer) fn count(compared: usize, looked_at: usize) {
        let (a, b) = TAKEN.get();
        TAKEN.set((a + compared, b + looked_at));
    }

    pub(in crate::peer) fn take() -> (usize, usize) {
        TAKEN.replace((0, 0))
    }
}
