//! A pool of authenticated peer links, whatever protocol they speak.
//!
//! The pool owns checkout, reuse, the one dial at a time for each link, the
//! drain of links that are replaced, and idle eviction. It knows nothing of
//! sockets, certificates or requests. An adapter supplies those:
//!
//! * [`PoolAdapter::Destination`] and [`PoolAdapter::Policy`] name a peer.
//!   The policy says under which terms a link was made: the local TLS
//!   identity, the peer namespace and the carriers that were allowed. Links
//!   are never shared between two policies, even at one address.
//! * [`PoolLink`] is one established link. The adapter opens its streams.
//! * [`Admission`] is what one caller currently trusts. A pooled link that it
//!   no longer admits is replaced and never handed to that caller.
//! * The closure given to [`Pool::checkout`] dials.
//!
//! Who may talk to whom, which relay owns what and whether a request may run
//! stay with the caller.
//!
//! # Bounds
//!
//! [`PoolLimits`] bounds the links that have a slot, the links that are live
//! or being dialed (a dial holds the permit of the link it makes), the callers
//! that wait for each dial, and the replaced links that still drain.
//!
//! # Who does what
//!
//! One task owns the state and never waits for the network. A dial runs in
//! the task of the caller that was given the turn, so dropping that caller
//! drops the dial, and the next caller in line gets the turn. The task ends
//! with the last clone of its [`Pool`].

mod actor;
#[cfg(test)]
mod tests;
mod usage;

use std::{
    fmt,
    hash::Hash,
    sync::{Arc, Weak},
    time::Duration,
};

use arc_swap::ArcSwap;
use thiserror::Error;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{Instant, sleep_until, timeout_at},
};
use tokio_util::sync::CancellationToken;

use actor::{Command, Decision, DialTurn, PoolTask, Waiter};
pub use usage::{IdleEviction, LinkLease, LinkUsage};

/// Commands buffered for a pool's task.
///
/// The task never waits on the network: every command is answered from the
/// state it owns, so the queue only fills for as long as the task is not
/// scheduled. A caller whose command does not fit waits in `send`; a checkout
/// waits under its deadline and the pool's cancellation and reports their
/// expiry as it does when it waits for a dial.
const COMMAND_QUEUE: usize = 64;

/// A link beside the one in use is only tried while this many link permits
/// are free: its own, and one for whoever else dials.
const PERMITS_TO_TRY: usize = 2;

/// Names one link of the pool: the peer, the terms, and which of the links
/// between the two.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LinkKey<D, P> {
    /// Where the peer is and who it has to prove to be. An address alone does
    /// not name a peer.
    pub destination: D,
    /// The terms the link is made under; see [`PoolAdapter::Policy`].
    pub policy: P,
    /// Which of the links to the destination. The first is number 0.
    pub link: usize,
}

impl<D, P> LinkKey<D, P> {
    /// The first link to `destination` under `policy`.
    pub const fn first(destination: D, policy: P) -> Self {
        Self {
            destination,
            policy,
            link: 0,
        }
    }
}

impl<D: PartialEq, P: PartialEq> LinkKey<D, P> {
    /// Whether both are links to one peer under the same terms.
    fn same_peer(&self, other: &Self) -> bool {
        self.destination == other.destination && self.policy == other.policy
    }
}

/// The key of a pool with this adapter.
pub type AdapterKey<A> = LinkKey<<A as PoolAdapter>::Destination, <A as PoolAdapter>::Policy>;

/// What a transport tells the pool. The value itself is owned by the pool's
/// task, and may remember which carrier reaches each peer.
pub trait PoolAdapter: Send + Sized + 'static {
    /// Where a peer is and who it has to prove to be: for example its address
    /// and the name in its certificate.
    type Destination: Clone + Eq + Hash + Send + Sync + 'static;
    /// Everything else that two callers must agree on to share a link: the
    /// local TLS identity, the peer namespace, the permitted carriers.
    type Policy: Clone + Eq + Hash + Send + Sync + 'static;
    /// One established link.
    type Link: PoolLink;
    /// What one caller currently trusts.
    type Admission: Admission<Self::Link>;

    /// The carrier that a dial of `key` should begin with, by the adapter's
    /// own numbering.
    fn begin_with(&mut self, key: &AdapterKey<Self>) -> usize {
        let _ = key;
        0
    }

    /// `link` is the one to use for `key` from now on.
    fn connected(&mut self, key: &AdapterKey<Self>, link: &Self::Link) {
        let _ = (key, link);
    }

    /// Whether whoever asks should now see whether a better carrier than the
    /// one `link` uses works again. Without `room` for one more link it can't.
    fn try_better(&mut self, key: &AdapterKey<Self>, link: &Self::Link, room: bool) -> bool {
        let _ = (key, link, room);
        false
    }
}

/// One established, authenticated link.
///
/// Its implementation keeps the [`Dial::permit`] it was made with until it is
/// dropped. That is what bounds live links.
pub trait PoolLink: Send + Sync + 'static {
    /// Why closing a link and joining its tasks can fail.
    type Error: Send;

    /// The stream places and counters of this link.
    fn usage(&self) -> &LinkUsage;

    /// Cancelled as soon as this side closes the link, for whatever reason.
    fn cancelled(&self) -> &CancellationToken;

    /// Whether the transport under the link has ended.
    fn is_closed(&self) -> bool;

    /// Whether the link's authenticated identity still satisfies its live
    /// policy when the pool installs it, including background replacements.
    fn permits_installation(&self) -> bool {
        true
    }

    /// Close the link now, without waiting: cancel [`Self::cancelled`], then
    /// close the transport.
    fn close(&self);

    /// [`Self::close`], and join what runs the link before `deadline`.
    fn shutdown(&self, deadline: Instant) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// How new the local identity is that this link was made with. Links older
    /// than what [`Admission::epoch`] asks for are drained.
    fn epoch(&self) -> u64 {
        0
    }

    /// The place of the link's carrier in the adapter's list. The first is
    /// the best.
    fn rank(&self) -> usize {
        0
    }

    /// Whether the peer answers nothing at the moment, though the link has not
    /// been given up. Other links are preferred meanwhile.
    fn is_silent(&self) -> bool {
        false
    }

    /// Whether the peer has said that it takes no more requests here, though
    /// the link stays open for those under way.
    fn refuses_requests(&self) -> bool {
        false
    }
}

/// What one caller currently trusts.
pub trait Admission<L>: Send + 'static {
    /// Whether this caller may use `link`.
    fn admits(&self, link: &L) -> bool;

    /// The newest local identity. It is read when the pool answers, so a
    /// caller that waited for a dial decides with the identity current then.
    /// Epochs only compare within one [`PoolAdapter::Policy`].
    fn epoch(&self) -> u64 {
        0
    }
}

/// Bounds of one pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolLimits {
    /// Most links that have a slot, pooled or being dialed. Without
    /// [`Self::spread`] that is one for each destination and policy.
    pub max_destinations: usize,
    /// Most links that exist or are being dialed: the places in the semaphore
    /// that the pool is started with.
    pub max_links: usize,
    /// Of those, how many a further link to a destination that has one may
    /// not use. They are for first links and for successors of drained ones.
    pub reserved_links: usize,
    /// Request streams on one link.
    pub max_streams_per_link: usize,
    /// Most callers that wait for the dial of one link. Further ones are
    /// refused with [`PoolError::Capacity`].
    pub max_waiters: usize,
    /// Most replaced links that drain at a time. Those whose peer went silent
    /// are counted by themselves. When it is reached, a link that could still
    /// be used stays in use.
    pub max_draining: usize,
    /// Whether requests to one destination may go over several links.
    pub spread: bool,
    /// How long a dial waits for a permit that is about to be returned before
    /// it reports [`PoolError::Capacity`].
    pub permit_grace: Duration,
    /// How long a replaced or closed link may take to finish.
    pub drain_timeout: Duration,
}

impl PoolLimits {
    /// Check that a pool with these limits can hand out links.
    pub fn validate(&self) -> Result<(), PoolError> {
        // One stream of a link stays free when requests are spread.
        let streams = if self.spread { 2 } else { 1 };
        if self.max_destinations == 0
            || self.max_links == 0
            || self.reserved_links >= self.max_links
            || self.max_streams_per_link < streams
            || self.max_streams_per_link > Semaphore::MAX_PERMITS
            || self.drain_timeout.is_zero()
        {
            return Err(PoolError::InvalidLimits);
        }
        Ok(())
    }
}

/// Why the pool did not hand out a link.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PoolError {
    /// The limits leave no room for a link.
    #[error("link pool limits are invalid")]
    InvalidLimits,
    /// The destinations, links or waiters are at their bound.
    #[error("link pool capacity is exhausted")]
    Capacity,
    /// The caller's deadline passed.
    #[error("link checkout timed out")]
    Timeout,
    /// The pool is shutting down.
    #[error("link checkout cancelled")]
    Cancelled,
    /// The link that was just dialed ended before the pool took it.
    #[error("the dialed link is closed")]
    LinkClosed,
}

/// Await one step of a checkout or dial without extending the caller's
/// absolute deadline.
///
/// Waiting for a turn, for capacity and for a handshake all use the same
/// deadline, so a slow or cancelled dialer cannot strand later callers behind
/// a sequence of fresh timers.
pub async fn within_deadline<F: Future>(
    cancel: &CancellationToken,
    deadline: Instant,
    future: F,
) -> Result<F::Output, PoolError> {
    // A timer may become ready alongside the sender, or only on the
    // next timer tick. Check the absolute cutoff before every poll that
    // could dispatch a request. A completed send must keep its result.
    let mut future = std::pin::pin!(future);
    let guarded = std::future::poll_fn(|cx| {
        if Instant::now() >= deadline {
            std::task::Poll::Ready(Err(PoolError::Timeout))
        } else {
            future.as_mut().poll(cx).map(Ok)
        }
    });
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(PoolError::Cancelled),
        result = guarded => result,
        () = sleep_until(deadline) => Err(PoolError::Timeout),
    }
}

/// What a caller asks the pool for.
pub struct Request<A: PoolAdapter> {
    /// The link that is wanted.
    pub key: AdapterKey<A>,
    /// Take the first link to the same peer with room, and one more when none
    /// has, instead of exactly [`LinkKey::link`].
    pub any_link: bool,
    /// What the caller trusts.
    pub admission: A::Admission,
    /// When to give up, dial included.
    pub deadline: Instant,
}

/// The right to dial one link, held by one caller at a time.
///
/// The dial must end by `deadline`, and as soon as the pool's cancellation
/// token is cancelled. One that ends later all the same is closed, joined and
/// not pooled.
pub struct Dial<A: PoolAdapter> {
    /// The link to make.
    pub key: AdapterKey<A>,
    /// The [`Admission::epoch`] at the time the turn was given. It is read
    /// before the handshake, so a change that races it can only make a link
    /// look older than it is.
    pub epoch: u64,
    /// See [`PoolAdapter::begin_with`].
    pub begin_with: usize,
    /// A link to this peer is still finishing its requests, and the peer has
    /// said that it closes and takes no more.
    pub peer_closes: bool,
    /// The caller's deadline.
    pub deadline: Instant,
    /// The place of this link among all links. [`PoolLink`] keeps it.
    pub permit: OwnedSemaphorePermit,
}

/// One caller's use of a pooled link. The link is not closed as unused while
/// one exists.
pub struct Handle<L> {
    link: Arc<L>,
    lease: LinkLease,
}

impl<L> Handle<L> {
    /// The link itself.
    #[must_use]
    pub fn link(&self) -> &Arc<L> {
        &self.link
    }

    /// The link, and what keeps it from being closed as unused.
    #[must_use]
    pub fn into_parts(self) -> (Arc<L>, LinkLease) {
        (self.link, self.lease)
    }
}

impl<L> Clone for Handle<L> {
    fn clone(&self) -> Self {
        Self {
            link: Arc::clone(&self.link),
            lease: self.lease.clone(),
        }
    }
}

impl<L> fmt::Debug for Handle<L> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Handle").finish_non_exhaustive()
    }
}

/// The answer to a [`Request`].
pub struct Checkout<L> {
    /// The link to use.
    pub handle: Handle<L>,
    /// It is time to see whether a better carrier works again
    /// ([`PoolAdapter::try_better`]). Told to one caller each time.
    pub try_better: bool,
}

impl<L> fmt::Debug for Checkout<L> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Checkout")
            .field("handle", &self.handle)
            .field("try_better", &self.try_better)
            .finish()
    }
}

/// A shared pool of links. Clones use the same one.
pub struct Pool<A: PoolAdapter> {
    commands: mpsc::Sender<Command<A>>,
    /// The links that drain, as last published by the pool's task.
    draining: Arc<ArcSwap<Vec<Weak<A::Link>>>>,
    permits: Arc<Semaphore>,
    cancel: CancellationToken,
    permit_grace: Duration,
    drain_timeout: Duration,
}

impl<A: PoolAdapter> Clone for Pool<A> {
    fn clone(&self) -> Self {
        Self {
            commands: self.commands.clone(),
            draining: self.draining.clone(),
            permits: Arc::clone(&self.permits),
            cancel: self.cancel.clone(),
            permit_grace: self.permit_grace,
            drain_timeout: self.drain_timeout,
        }
    }
}

impl<A: PoolAdapter> fmt::Debug for Pool<A> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pool")
            .field("free_permits", &self.permits.available_permits())
            .field("shut_down", &self.cancel.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl<A: PoolAdapter> Pool<A> {
    /// Start a pool on the current Tokio runtime.
    ///
    /// `permits` has [`PoolLimits::max_links`] places. Pools that are given
    /// the same one share that bound. The pool cancels `cancel` when it is
    /// shut down, and is shut down when someone else cancels it. Tokens of
    /// the links are usually its children.
    ///
    /// # Errors
    /// The limits are not usable ([`PoolLimits::validate`]).
    ///
    /// # Panics
    /// Outside a Tokio runtime.
    pub fn start(
        limits: PoolLimits,
        permits: Arc<Semaphore>,
        cancel: CancellationToken,
        adapter: A,
    ) -> Result<Self, PoolError> {
        limits.validate()?;
        let (commands, receiver) = mpsc::channel(COMMAND_QUEUE);
        let draining = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let pool = Self {
            commands,
            draining: Arc::clone(&draining),
            permits: Arc::clone(&permits),
            cancel: cancel.clone(),
            permit_grace: limits.permit_grace,
            drain_timeout: limits.drain_timeout,
        };
        let task = PoolTask::new(limits, cancel, draining, permits, adapter);
        tokio::spawn(actor::run(receiver, task));
        Ok(pool)
    }

    /// Send one command to the pool's task and wait for its answer. `None`
    /// when the task is gone, which only a stopped runtime causes.
    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> Command<A>) -> Option<T> {
        let (reply, answer) = oneshot::channel();
        self.commands.send(command(reply)).await.ok()?;
        answer.await.ok()
    }

    /// A link for one caller: the pooled one, or what `dial` makes.
    ///
    /// Callers that want the same link while it is being dialed wait for that
    /// dial, in the order they came. When it fails, or its caller is dropped,
    /// the next one dials. `dial` runs in the caller's own task and is dropped
    /// with it.
    ///
    /// # Errors
    /// Whatever `dial` returns, or why the pool refused.
    pub async fn checkout<E, F, Fut>(
        &self,
        request: Request<A>,
        dial: F,
    ) -> Result<Checkout<A::Link>, E>
    where
        E: From<PoolError>,
        F: FnOnce(Dial<A>) -> Fut,
        Fut: Future<Output = Result<Arc<A::Link>, E>>,
    {
        self.checkout_prepared(
            request,
            |_| std::future::ready(Ok::<(), E>(())),
            move |request, ()| dial(request),
        )
        .await
    }

    /// Check out a pooled link, preparing an external resource before taking
    /// this pool's link permit when a new link is needed.
    ///
    /// `prepare` runs only after the pool grants this caller the dial turn,
    /// after the predecessor has shut down, and before `link_permit` waits on
    /// the pool's local connection ceiling. Its future uses the request's
    /// absolute deadline and pool cancellation token. The prepared value is
    /// passed to `dial`, and is dropped if pool capacity or dialing fails.
    /// This lets callers wait for a peer-wide budget without reserving a local
    /// pool slot while they wait. Reused links skip `prepare` entirely.
    /// If all local slots are taken, the pool's release grace period runs
    /// concurrently with preparation. Continued local exhaustion cancels
    /// preparation and returns [`PoolError::Capacity`].
    ///
    /// # Errors
    /// Whatever `prepare` or `dial` returns, or why the pool refused.
    pub async fn checkout_prepared<E, P, PFut, F, Fut, Prepared>(
        &self,
        request: Request<A>,
        prepare: P,
        dial: F,
    ) -> Result<Checkout<A::Link>, E>
    where
        E: From<PoolError>,
        P: FnOnce(Instant) -> PFut,
        PFut: Future<Output = Result<Prepared, E>>,
        F: FnOnce(Dial<A>, Prepared) -> Fut,
        Fut: Future<Output = Result<Arc<A::Link>, E>>,
    {
        let Request {
            key,
            any_link,
            admission,
            deadline,
        } = request;
        let (reply, decision) = oneshot::channel();
        let waiter = Waiter { admission, reply };
        let command = self.commands.send(Command::Checkout {
            key,
            any_link,
            waiter,
        });
        within_deadline(&self.cancel, deadline, command)
            .await?
            .map_err(|_| PoolError::Cancelled)?;
        // Waiting here is waiting for this link's dial turn: the pool answers
        // once no other caller is dialing it.
        let decision = within_deadline(&self.cancel, deadline, decision)
            .await?
            .map_err(|_| PoolError::Cancelled)??;
        // An error below drops `turn`, which ends it as a failed dial.
        let (turn, granted) = match decision {
            Decision::Reuse(checkout) => return Ok(checkout),
            Decision::Dial(turn, granted) => (turn, granted),
        };
        if let Some(previous) = granted.previous {
            // How the predecessor ended says nothing about this dial.
            let _ = previous.shutdown(deadline).await;
        }
        // The local pool and an external budget may both be full because
        // of the same live link. Start the local grace period now, without
        // holding a local slot while waiting for external admission.
        let preparing = within_deadline(&self.cancel, deadline, prepare(deadline));
        let (prepared, permit_deadline) = if self.permits.available_permits() == 0 {
            let grace = deadline.min(Instant::now() + self.permit_grace);
            tokio::pin!(preparing);
            match timeout_at(grace, &mut preparing).await {
                Ok(result) => (result??, grace),
                Err(_) if self.permits.available_permits() == 0 => {
                    return Err(PoolError::Capacity.into());
                }
                // A local slot returned. Keep the same external reservation
                // attempt and its original deadline; do not start it over.
                Err(_) => (preparing.await??, deadline),
            }
        } else {
            (preparing.await??, deadline)
        };
        let permit = self.link_permit(permit_deadline).await?;
        let link = dial(
            Dial {
                key: granted.key,
                epoch: granted.epoch,
                begin_with: granted.begin_with,
                peer_closes: granted.peer_closes,
                deadline,
                permit,
            },
            prepared,
        )
        .await?;
        let handle = self.finish(turn, link).await?;
        Ok(Checkout {
            handle,
            try_better: false,
        })
    }

    /// End a dial turn with the link it made.
    ///
    /// The pool checks admission again before installing the dialed link.
    /// It closes a refused link, and this caller joins its tasks.
    ///
    /// A dial that finishes after [`Self::shutdown`] began is not pooled: the
    /// pool closes it, this joins its tasks as shutdown joins the others, and
    /// the caller gets the same `Cancelled` a dial interrupted by shutdown
    /// gets. Its permit is released with it.
    async fn finish(
        &self,
        turn: DialTurn<A>,
        link: Arc<A::Link>,
    ) -> Result<Handle<A::Link>, PoolError> {
        // Held before the link is pooled, so it is never pooled without its
        // dialer's handle counted.
        let lease = LinkLease::hold(link.usage());
        let admitted = match turn.connected(Arc::clone(&link)).await {
            Ok(admitted) => admitted,
            // A stopped runtime can leave no task to perform the use
            // check. Even then, never hand out an already claimed link.
            Err(_) => link.usage().record_use(),
        };
        if admitted {
            return Ok(Handle { link, lease });
        }
        let _ = link.shutdown(Instant::now() + self.drain_timeout).await;
        Err(if self.cancel.is_cancelled() {
            PoolError::Cancelled
        } else {
            PoolError::LinkClosed
        })
    }

    /// The permit for one more link.
    ///
    /// Exhaustion is a condition of its own and is reported as one, promptly:
    /// waiting out the whole deadline would report a timeout instead. A permit
    /// can also be moments from release, because the predecessor of this very
    /// link was just shut down and returns its permit when the last handle to
    /// it drops. So take a free one immediately, otherwise wait for
    /// [`PoolLimits::permit_grace`] and no longer.
    ///
    /// # Errors
    /// [`PoolError::Capacity`] when there is none.
    pub async fn link_permit(&self, deadline: Instant) -> Result<OwnedSemaphorePermit, PoolError> {
        if let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() {
            return Ok(permit);
        }
        let grace = deadline.min(Instant::now() + self.permit_grace);
        match timeout_at(grace, Arc::clone(&self.permits).acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) | Err(_) => Err(PoolError::Capacity),
        }
    }

    /// A permit for a link that nobody waits for, if that leaves one for
    /// whoever dials next.
    #[must_use]
    pub fn spare_permit(&self) -> Option<OwnedSemaphorePermit> {
        let needed = u32::try_from(PERMITS_TO_TRY).unwrap_or(u32::MAX);
        let mut permits = Arc::clone(&self.permits)
            .try_acquire_many_owned(needed)
            .ok()?;
        permits.split(1)
    }

    /// Use `link` for new requests in place of the pooled one, whose peer is
    /// silent. What that one carries ends there. When the pool does not take
    /// it, because the pooled one answers again or was replaced, it is closed
    /// and joined.
    pub async fn replace_silent(
        &self,
        key: AdapterKey<A>,
        link: Arc<A::Link>,
    ) -> Option<Handle<A::Link>> {
        let lease = LinkLease::hold(link.usage());
        let offered = Arc::clone(&link);
        let command = |reply| Command::Replace {
            key,
            link: offered,
            reply,
        };
        self.offered(command, &link)
            .await
            .then_some(Handle { link, lease })
    }

    /// Use `link` for new requests in place of the pooled one, whose carrier
    /// is worse. What that one carries ends there. Answers whether the pool
    /// took it. One that it did not take is closed and joined.
    pub async fn prefer(&self, key: AdapterKey<A>, link: Arc<A::Link>) -> bool {
        let offered = Arc::clone(&link);
        let command = |reply| Command::Prefer {
            key,
            link: offered,
            reply,
        };
        self.offered(command, &link).await
    }

    async fn offered(
        &self,
        command: impl FnOnce(oneshot::Sender<bool>) -> Command<A>,
        link: &A::Link,
    ) -> bool {
        let taken = self.ask(command).await == Some(true);
        if !taken {
            let _ = link.shutdown(Instant::now() + self.drain_timeout).await;
        }
        taken
    }

    /// The pooled link for `key`, without a claim on it.
    pub async fn get(&self, key: AdapterKey<A>) -> Option<Arc<A::Link>> {
        self.ask(|reply| Command::Get { key, reply }).await?
    }

    /// Every pooled link, without a claim on them.
    pub async fn links(&self) -> Vec<Arc<A::Link>> {
        let links = self.ask(|reply| Command::List { reply }).await;
        links.unwrap_or_default()
    }

    /// How many replaced links still finish their requests.
    #[must_use]
    pub fn draining(&self) -> usize {
        let draining = self.draining.load();
        draining.iter().filter(|it| it.strong_count() > 0).count()
    }

    /// Take the pooled link for `key` out of the pool, close it and join it.
    ///
    /// # Errors
    /// What joining it failed with.
    pub async fn close(&self, key: AdapterKey<A>) -> Result<(), <A::Link as PoolLink>::Error> {
        let taken = self.ask(|reply| Command::Take { key, reply }).await;
        match taken.flatten() {
            Some(link) => link.shutdown(Instant::now() + self.drain_timeout).await,
            None => Ok(()),
        }
    }

    /// Take every pooled link that `admission` does not admit out of the pool,
    /// close them and join them. Answers how many there were.
    ///
    /// # Errors
    /// The first failure, once all have been joined.
    pub async fn close_refused(
        &self,
        admission: A::Admission,
    ) -> Result<usize, <A::Link as PoolLink>::Error> {
        let command = |reply| Command::TakeRefused { admission, reply };
        let refused = self.ask(command).await.unwrap_or_default();
        let count = refused.len();
        self.join(refused).await.map(|()| count)
    }

    /// Take every link made under `policy` with an epoch before `epoch` out of
    /// the pool, draining ones first. The caller closes them, because only it
    /// can tell the peer why.
    pub async fn take_epochs_before(&self, policy: A::Policy, epoch: u64) -> Vec<Arc<A::Link>> {
        let command = |reply| Command::TakeEpochsBefore {
            policy,
            epoch,
            reply,
        };
        self.ask(command).await.unwrap_or_default()
    }

    /// Close every pooled link and join it. No checkout succeeds after this
    /// begins. Draining links end by themselves.
    ///
    /// Cancelling the pool's token and closing the links are one step of its
    /// task, so no pooled link is left cancelled but not yet closed while the
    /// caller waits to be scheduled.
    ///
    /// # Errors
    /// The first failure, once all have been joined.
    pub async fn shutdown(&self) -> Result<(), <A::Link as PoolLink>::Error> {
        let links = self.ask(|reply| Command::BeginShutdown { reply }).await;
        // Already cancelled by the pool's task; this covers one that is gone.
        self.cancel.cancel();
        self.join(links.unwrap_or_default()).await?;
        let _ = self.ask(|reply| Command::Clear { reply }).await;
        Ok(())
    }

    async fn join(&self, links: Vec<Arc<A::Link>>) -> Result<(), <A::Link as PoolLink>::Error> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut first_error = Ok(());
        for link in links {
            let joined = link.shutdown(deadline).await;
            if first_error.is_ok() {
                first_error = joined;
            }
        }
        first_error
    }
}
