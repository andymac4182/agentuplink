//! A bounded in-process stand-in for one direction of a logical tunnel
//! stream.
//!
//! DATA is charged byte-for-byte against a credit semaphore that is released
//! only when the receiver takes the frame, so a sender cannot outrun its
//! receiver.  FIN and RESET are ordered behind earlier DATA but use two
//! reserved queue slots, so exhausted byte credit can never block them.  Any
//! RESET also raises an out-of-band [`ResetSignal`], standing in for scoped
//! control cancellation: a receiver stalled on its own downstream can stop
//! work before the queued RESET reaches it, even when the RESET is queued
//! behind an earlier FIN.

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

use crate::status::ResetDetail;

/// Budget for an immutable HTTP response window at OPEN. The owner
/// advertises the grant. The exit independently bounds its replay, even
/// with an older owner that gives every response full request credit.
///
/// Build a fresh budget from the active grants before each admission.
/// Ordinary sessions admit at most 64 streams; the explicit small-256 profile
/// uses a separate 256-slot budget. Physical byte checks still include other
/// services and terminal streams awaiting cleanup.
#[derive(Clone, Copy, Debug)]
pub struct ResponseBudget {
    pool: usize,
    slots: usize,
    floor: usize,
    remaining: usize,
    active: usize,
}

impl ResponseBudget {
    const DEFAULT_SLOTS: usize = 64;
    /// Slots used by the explicit `http-open-256-v1` profile. This is kept
    /// separate from the ordinary 64-stream profile so an older peer never
    /// inherits a larger admission table.
    pub const LARGE_PROFILE_SLOTS: usize = 256;

    /// Ceiling shared by split-window and whole-record HTTP exits.
    pub const MAX_POOL_BYTES: usize = 2_560 * 1024;
    /// Fixed pool for the existing explicitly matched extended-window profile.
    pub const EXTENDED_POOL_BYTES: usize = 20 * 1024 * 1024;
    /// Fixed pool for the separately negotiated delayed-link profile.
    ///
    /// This is deliberately below the matched relay queue ceiling. A relay
    /// must retain room in that shared queue for request bytes, replay copies,
    /// control traffic and terminal frames while all 64 HTTP slots are live.
    /// Keeping the value fixed also prevents a peer or stream count from
    /// turning negotiated credit into unbounded process memory.
    pub const EXTENDED_LARGE_POOL_BYTES: usize = 32 * 1024 * 1024;

    /// Leave a minimum grant available for every possible slot. Charge
    /// that minimum even for a smaller request, so replacing that stream
    /// later cannot spend room already promised to another one.
    #[must_use]
    pub fn new(pool: usize) -> Self {
        // The default exit may retain replay, an encoded copy and one
        // waiting write. Leave additional space for inbound requests.
        Self::from_pool(pool.min(Self::MAX_POOL_BYTES))
    }

    /// Build the matched extended profile without changing the ordinary pool
    /// ceiling used by legacy and split-v1 exchanges.
    #[must_use]
    pub fn extended() -> Self {
        Self::from_pool(Self::EXTENDED_POOL_BYTES)
    }

    /// Build the separately negotiated delayed-link profile. This must not be
    /// selected merely because a peer supports a larger per-stream ceiling.
    #[must_use]
    pub fn extended_large() -> Self {
        Self::from_pool(Self::EXTENDED_LARGE_POOL_BYTES)
    }

    /// Reserve 84 KiB for every slot. This fits a 64 KiB body, the maximum
    /// 16 KiB head, record headers and END. At exactly 64 KiB even a tiny
    /// head forced an extra credit round trip for both request and reply.
    /// The 21 MiB of floors leave 11 MiB for larger windows.
    #[must_use]
    pub fn extended_large_256() -> Self {
        let pool = Self::EXTENDED_LARGE_POOL_BYTES;
        let slots = Self::LARGE_PROFILE_SLOTS;
        let floor = tunnel_protocol::http_open::POST_EARLY_BYTES;
        Self {
            pool,
            slots,
            floor,
            remaining: Self::extra(pool, floor, slots),
            active: 0,
        }
    }

    fn from_pool(pool: usize) -> Self {
        Self::from_pool_with_slots(pool, Self::DEFAULT_SLOTS)
    }

    fn from_pool_with_slots(pool: usize, slots: usize) -> Self {
        let slots = slots.max(1);
        let floor = if pool == 0 {
            0
        } else {
            1_usize << (pool / (2 * slots)).max(1).ilog2()
        };
        Self {
            pool,
            slots,
            floor,
            remaining: Self::extra(pool, floor, slots),
            active: 0,
        }
    }

    /// The bytes that all grants together may promise.
    #[must_use]
    pub const fn pool(&self) -> usize {
        self.pool
    }

    /// The places that this budget has a floor for.
    #[must_use]
    pub const fn slots(&self) -> usize {
        self.slots
    }

    /// Account for a still-active limit, even when its buffer is empty.
    pub fn reserve(&mut self, window: usize) {
        self.active = self.active.saturating_add(1);
        self.remaining = self
            .remaining
            .saturating_sub(window.saturating_sub(self.floor));
    }

    /// Check an offered window against the remaining slots and bytes.
    /// The receiver enforces the pool independently of the owner's choice
    /// of fair share. Their views of closed streams can differ in flight.
    #[must_use]
    pub fn can_reserve(self, window: usize) -> bool {
        self.active < self.slots
            && window > 0
            && window <= self.pool.min(self.remaining + self.floor)
    }

    /// Cap new grants at a fair share as streams turn over. Round down to
    /// powers of two so a full record splits into equal-sized writes.
    #[must_use]
    pub fn grant(self, requested: usize) -> usize {
        let divisor = self.active.saturating_add(1);
        let fair = if self.slots == Self::LARGE_PROFILE_SLOTS {
            // Share the original surplus across active slots. Dividing
            // the remainder by that count would charge live slots twice.
            // Let one arrival use at most 1/8 of the remaining surplus,
            // so four light transfers can get 1 MiB each and a burst of
            // 48 still has room for at least 128 KiB per stream.
            let extra = Self::extra(self.pool, self.floor, self.slots);
            self.floor + (extra / divisor).min(self.remaining / 8)
        } else {
            self.pool / divisor
        };
        self.capped(requested, fair)
    }

    /// The exit can locally limit response replay below the credit in OPEN.
    /// Share only the bytes above the reserved floors. Counting the
    /// floors of idle slots again here lets a few renewing streams take
    /// almost all the spare room on a small exit. Existing limits never
    /// shrink, even when a sibling opens or the data socket rotates.
    #[must_use]
    pub fn local_replay_limit(self, negotiated: usize) -> usize {
        let extra = Self::extra(self.pool, self.floor, self.slots);
        let fair = self.floor + extra / self.active.saturating_add(1);
        self.capped(negotiated, fair)
    }

    /// Raise one already reserved window toward `target`. A new stream can
    /// use an eighth of the spare bytes, so keep enough for that eighth to
    /// be a whole first window. A large reply then never adds a round trip
    /// to the next request. Further requests opened while it runs can start
    /// with 512 KiB. Refuse an increase too small to save a round trip.
    #[must_use]
    pub fn grow(self, window: usize, target: usize) -> usize {
        const STEP: usize = 64 * 1024;
        let first = tunnel_protocol::HttpWindow::FRAMED_MIB1_BYTES;
        let kept = first.saturating_sub(self.floor).saturating_mul(8);
        let spare = self.remaining.saturating_sub(kept);
        let extra = target.saturating_sub(window).min(spare) / STEP * STEP;
        if extra < 4 * STEP {
            return window;
        }
        window + extra
    }

    fn extra(pool: usize, floor: usize, slots: usize) -> usize {
        pool.saturating_sub(slots.saturating_mul(floor))
    }

    fn capped(self, requested: usize, fair: usize) -> usize {
        if requested == 0 || self.pool == 0 {
            return 0;
        }
        let available = self.remaining + self.floor;
        let share = fair.min(available);
        if share == 0 {
            return 0;
        }
        // The one grant that is not a power of two. Only a session that
        // negotiated the framing capability can request it.
        let framed = tunnel_protocol::HttpWindow::FRAMED_MIB1_BYTES;
        if requested == framed && (framed..2 * 1024 * 1024).contains(&share) {
            return framed;
        }
        requested.min((1_usize << share.ilog2()).max(self.floor.min(share)))
    }
}

/// One ordered item of the stream.  `Debug` prints DATA lengths only.
#[derive(Clone, Eq, PartialEq)]
pub enum Frame {
    Data(Bytes),
    Fin,
    Reset(ResetDetail),
}

impl fmt::Debug for Frame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data(data) => formatter
                .debug_struct("Data")
                .field("payload_len", &data.len())
                .finish(),
            Self::Fin => formatter.write_str("Fin"),
            Self::Reset(detail) => formatter.debug_tuple("Reset").field(detail).finish(),
        }
    }
}

/// What the peer's RESET signal carries.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SignaledReset {
    pub detail: ResetDetail,
    /// The peer had already queued FIN for this direction, so every earlier
    /// DATA frame of the direction is complete.
    pub after_fin: bool,
}

/// Byte accounting for the queue, for tests and diagnostics.
#[derive(Debug, Default)]
pub struct QueueStats {
    queued: AtomicUsize,
    high_water: AtomicUsize,
}

impl QueueStats {
    /// DATA bytes currently queued.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    /// The largest number of DATA bytes ever queued at once.
    #[must_use]
    pub fn high_water(&self) -> usize {
        self.high_water.load(Ordering::Relaxed)
    }

    pub(crate) fn add(&self, len: usize) {
        let now = self.queued.fetch_add(len, Ordering::Relaxed) + len;
        self.high_water.fetch_max(now, Ordering::Relaxed);
    }

    pub(crate) fn sub(&self, len: usize) {
        self.queued.fetch_sub(len, Ordering::Relaxed);
    }
}

pub(crate) struct Envelope {
    frame: Option<Frame>,
    len: usize,
    stats: Arc<QueueStats>,
    credit: Option<OwnedSemaphorePermit>,
}

impl Drop for Envelope {
    fn drop(&mut self) {
        self.stats.sub(self.len);
    }
}

const OPEN: u8 = 0;
const FIN: u8 = 1;
const RESET: u8 = 2;

struct SenderState {
    state: AtomicU8,
    signal: watch::Sender<Option<SignaledReset>>,
}

/// Why a send did not happen.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SendError {
    /// The receiver is gone (carrier failure).
    Closed,
    /// This direction already sent FIN or RESET.
    Terminated,
}

/// The sending half.  Clones share one direction state, so FIN and RESET are
/// each emitted at most once however many tasks hold a clone.
#[derive(Clone)]
pub struct FrameSender {
    tx: mpsc::Sender<Envelope>,
    credit: Arc<Semaphore>,
    capacity: usize,
    state: Arc<SenderState>,
    stats: Arc<QueueStats>,
}

impl FrameSender {
    /// Queue DATA, waiting for byte credit.  Data larger than the credit
    /// capacity is split; splits carry no meaning to the record decoder.
    ///
    /// # Errors
    /// [`SendError::Terminated`] after FIN or RESET, or
    /// [`SendError::Closed`] when the receiver is gone.
    pub async fn send_data(&self, mut data: Bytes) -> Result<(), SendError> {
        while !data.is_empty() {
            if self.state.state.load(Ordering::SeqCst) != OPEN {
                return Err(SendError::Terminated);
            }
            let take = data.len().min(self.capacity);
            // Moving an already bounded chunk avoids the split bookkeeping
            // and an extra slice handle on the common path.  Larger DATA is
            // still split without copying.
            let chunk = if take == data.len() {
                std::mem::replace(&mut data, Bytes::new())
            } else {
                data.split_to(take)
            };
            // `capacity` is clamped to u32 at construction.
            let permits = u32::try_from(take).map_err(|_| SendError::Closed)?;
            let credit = Arc::clone(&self.credit)
                .acquire_many_owned(permits)
                .await
                .map_err(|_| SendError::Closed)?;
            if self.state.state.load(Ordering::SeqCst) != OPEN {
                return Err(SendError::Terminated);
            }
            self.stats.add(take);
            let envelope = Envelope {
                frame: Some(Frame::Data(chunk)),
                len: take,
                stats: Arc::clone(&self.stats),
                credit: Some(credit),
            };
            // Every queued DATA holds at least one byte permit, and the
            // channel has `capacity + 2` slots.  The fast path therefore
            // normally succeeds without polling an async send future.  A
            // cloned sender can still consume the last slot concurrently, so
            // retain the awaited fallback for that race.
            match self.tx.try_send(envelope) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    return Err(SendError::Closed);
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(envelope)) => {
                    self.tx
                        .send(envelope)
                        .await
                        .map_err(|_| SendError::Closed)?;
                }
            }
        }
        Ok(())
    }

    /// Try to queue one DATA item without entering an async wait.  `Ok(None)`
    /// means the item was queued.  `Ok(Some(data))` means that no credit or
    /// queue slot was available and the caller should use [`Self::send_data`]
    /// for the bounded wait.  A chunk larger than this direction's credit is
    /// also returned unchanged so the async path can split it.
    pub(crate) fn try_send_data(&self, data: Bytes) -> Result<Option<Bytes>, SendError> {
        if data.is_empty() {
            return Ok(None);
        }
        if data.len() > self.capacity {
            return Ok(Some(data));
        }
        if self.state.state.load(Ordering::SeqCst) != OPEN {
            return Err(SendError::Terminated);
        }
        let permits = u32::try_from(data.len()).map_err(|_| SendError::Closed)?;
        let credit = match Arc::clone(&self.credit).try_acquire_many_owned(permits) {
            Ok(credit) => credit,
            Err(tokio::sync::TryAcquireError::NoPermits) => return Ok(Some(data)),
            Err(tokio::sync::TryAcquireError::Closed) => return Err(SendError::Closed),
        };
        if self.state.state.load(Ordering::SeqCst) != OPEN {
            return Err(SendError::Terminated);
        }
        let len = data.len();
        self.stats.add(len);
        let envelope = Envelope {
            frame: Some(Frame::Data(data)),
            len,
            stats: Arc::clone(&self.stats),
            credit: Some(credit),
        };
        match self.tx.try_send(envelope) {
            Ok(()) => Ok(None),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(SendError::Closed),
            Err(tokio::sync::mpsc::error::TrySendError::Full(mut envelope)) => {
                let data = match envelope.frame.take() {
                    Some(Frame::Data(data)) => data,
                    _ => return Err(SendError::Closed),
                };
                drop(envelope);
                Ok(Some(data))
            }
        }
    }

    /// Queue the ordered FIN.
    ///
    /// # Errors
    /// [`SendError::Terminated`] if FIN or RESET was already sent, or
    /// [`SendError::Closed`] when the receiver is gone.
    pub fn finish(&self) -> Result<(), SendError> {
        if self
            .state
            .state
            .compare_exchange(OPEN, FIN, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(SendError::Terminated);
        }
        self.tx
            .try_send(self.envelope(Frame::Fin))
            .map_err(|_| SendError::Closed)
    }

    /// Queue RESET at most once, using reserved capacity.  Returns whether
    /// this call emitted it.
    pub fn reset(&self, detail: ResetDetail) -> bool {
        let previous = self.state.state.swap(RESET, Ordering::SeqCst);
        if previous == RESET {
            return false;
        }
        // Every emitted RESET is signalled.  A RESET queued behind FIN still
        // cancels a receiver that is stalled and cannot reach the queue.
        self.state.signal.send_replace(Some(SignaledReset {
            detail,
            after_fin: previous == FIN,
        }));
        // A closed receiver needs no RESET; a full queue is impossible
        // because two slots are reserved for FIN and RESET.
        let _ = self.tx.try_send(self.envelope(Frame::Reset(detail)));
        true
    }

    /// Raise the peer-RESET signal without queuing a frame or changing this
    /// direction's state.  A carrier adapter uses this when it learns of a
    /// peer RESET that follows the peer's FIN before it has delivered the
    /// preceding ordered DATA and FIN: a stalled receiver can stop promptly,
    /// while the ordered frames (and the RESET itself, queued later with
    /// [`Self::reset`]) still arrive in sequence.  Only the first signal is
    /// kept.
    pub fn signal_reset(&self, reset: SignaledReset) {
        self.state.signal.send_if_modified(|current| {
            if current.is_some() {
                return false;
            }
            *current = Some(reset);
            true
        });
    }

    /// Resolves once the receiver is gone.
    pub async fn closed(&self) {
        self.tx.closed().await;
    }

    /// True when the receiver is gone.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Whether this direction has queued FIN (and not since RESET).  For
    /// diagnostics and tests.
    #[must_use]
    pub fn fin_sent(&self) -> bool {
        self.state.state.load(Ordering::SeqCst) == FIN
    }

    /// DATA credit available right now: a send no larger than this does not
    /// wait. Lets a sender size a piece to whatever credit the peer has
    /// granted, so that any grant at all is progress (task row M4-21).
    #[must_use]
    pub fn available_credit(&self) -> usize {
        self.credit.available_permits()
    }

    /// DATA credit capacity: a send no larger than this is one queue item,
    /// so it is either wholly queued or not queued at all.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    fn envelope(&self, frame: Frame) -> Envelope {
        Envelope {
            frame: Some(frame),
            len: 0,
            stats: Arc::clone(&self.stats),
            credit: None,
        }
    }
}

/// Whether a receiver can still return frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Receiving {
    /// Frames are returned in order.  FIN does not end this: a RESET may
    /// still follow it.
    Open,
    /// The peer's RESET was returned; nothing follows it.
    Reset,
}

impl Receiving {
    /// The only place the receiving phase changes: the phase after `frame`
    /// is returned to the caller.
    const fn after(self, frame: &Frame) -> Self {
        match (self, frame) {
            (Self::Open, Frame::Data(_) | Frame::Fin) => Self::Open,
            (Self::Open | Self::Reset, Frame::Reset(_)) | (Self::Reset, _) => Self::Reset,
        }
    }
}

/// The receiving half.
pub struct FrameReceiver {
    rx: mpsc::Receiver<Envelope>,
    // A terminal or a chunk which would exceed a carrier's batch limit.
    // It still owns its queue charge and is always returned before rx.
    pending: Option<Envelope>,
    signal: watch::Receiver<Option<SignaledReset>>,
    phase: Receiving,
}

impl FrameReceiver {
    /// The next ordered frame.  `None` means the sender is gone without FIN
    /// or RESET (a carrier failure), or a RESET was already returned.
    pub async fn recv(&mut self) -> Option<Frame> {
        self.recv_credited().await.map(|(frame, _)| frame)
    }

    /// A pump that can wait before carrier admission keeps this envelope
    /// alive until admission or cancellation. Its permits and queue stats
    /// then include the chunk even while the pump owns the allocation.
    pub(crate) async fn recv_credited(&mut self) -> Option<(Frame, Envelope)> {
        match self.phase {
            Receiving::Reset => None,
            Receiving::Open => {
                let mut envelope = match self.pending.take() {
                    Some(pending) => pending,
                    None => self.rx.recv().await?,
                };
                let frame = envelope.frame.take()?;
                self.phase = self.phase.after(&frame);
                Some((frame, envelope))
            }
        }
    }

    /// Join at most four already queued chunks, without polling the source
    /// or waiting for more data. The first envelope keeps every byte charged
    /// while its writer waits, including on reset and cancellation.
    pub(crate) fn join_ready_data(
        &mut self,
        first: Bytes,
        head: &mut Envelope,
        limit: usize,
    ) -> Bytes {
        let Some(credit) = head.credit.as_mut() else {
            return first;
        };
        let mut tail = [Bytes::new(), Bytes::new(), Bytes::new()];
        for chunk in &mut tail {
            if head.len >= limit {
                break;
            }
            let Ok(mut next) = self.rx.try_recv() else {
                break;
            };
            if next.len == 0 || next.len > limit - head.len {
                self.pending = Some(next);
                break;
            }
            // Only DATA carries a nonzero byte charge and all envelopes
            // in this channel use the same semaphore and stats.
            let Some(Frame::Data(data)) = next.frame.take() else {
                unreachable!("only DATA has nonzero length")
            };
            credit.merge(next.credit.take().expect("charged DATA has a permit"));
            head.len += std::mem::take(&mut next.len);
            *chunk = data;
        }
        if first.len() == head.len {
            return first;
        }
        let mut joined = Vec::from(first);
        joined.reserve_exact(head.len - joined.len());
        for chunk in tail {
            joined.extend_from_slice(&chunk);
        }
        Bytes::from(joined)
    }

    /// Take the FIN if it is the next queued item, without waiting.
    pub(crate) fn take_ready_fin(&mut self) -> bool {
        if self.pending.is_none() {
            self.pending = self.rx.try_recv().ok();
        }
        if !matches!(
            self.pending,
            Some(Envelope {
                frame: Some(Frame::Fin),
                ..
            })
        ) {
            return false;
        }
        self.pending = None;
        true
    }

    /// Terminal discard after a local failure: consume in-flight peer frames
    /// without delivering them until the peer's own FIN, RESET or carrier
    /// loss, so the peer learns of the reset in order instead of seeing its
    /// receiver vanish.
    pub async fn discard_until_terminal(&mut self) {
        while let Some(frame) = self.recv().await {
            if !matches!(frame, Frame::Data(_)) {
                return;
            }
        }
    }

    /// A handle that resolves when the peer emits RESET.
    #[must_use]
    pub fn reset_signal(&self) -> ResetSignal {
        ResetSignal {
            rx: self.signal.clone(),
        }
    }
}

/// Resolves once the peer has queued a RESET.
#[derive(Clone)]
pub struct ResetSignal {
    rx: watch::Receiver<Option<SignaledReset>>,
}

impl ResetSignal {
    /// Wait for any peer RESET, including one queued after FIN.  Pends
    /// forever if none arrives.
    pub async fn wait(&mut self) -> SignaledReset {
        if let Ok(value) = self.rx.wait_for(Option::is_some).await
            && let Some(reset) = *value
        {
            return reset;
        }
        std::future::pending().await
    }

    /// Wait for a peer RESET queued before its FIN.  A receiver delivering a
    /// direction the peer already finished uses this, so a later RESET never
    /// truncates bytes the peer completed; it sees that RESET in order.
    pub async fn wait_before_fin(&mut self) -> ResetDetail {
        if let Ok(value) = self
            .rx
            .wait_for(|reset| reset.is_some_and(|reset| !reset.after_fin))
            .await
            && let Some(reset) = *value
        {
            return reset.detail;
        }
        std::future::pending().await
    }
}

/// The notifying half of a standalone [`ResetSignal`], for carrier adapters
/// that learn of a peer RESET out of band (ahead of ordered delivery).
#[derive(Clone)]
pub struct ResetNotifier {
    tx: Arc<watch::Sender<Option<SignaledReset>>>,
}

impl ResetNotifier {
    /// Record the peer RESET.  Only the first notification is kept.
    pub fn notify(&self, reset: SignaledReset) {
        self.tx.send_if_modified(|current| {
            if current.is_some() {
                return false;
            }
            *current = Some(reset);
            true
        });
    }
}

/// A standalone out-of-band RESET signal pair.
#[must_use]
pub fn reset_signal_pair() -> (ResetNotifier, ResetSignal) {
    let (tx, rx) = watch::channel(None);
    (ResetNotifier { tx: Arc::new(tx) }, ResetSignal { rx })
}

/// Build one bounded direction with `capacity_bytes` of DATA credit
/// (clamped to 1..=u32::MAX).
#[must_use]
pub fn channel(capacity_bytes: usize) -> (FrameSender, FrameReceiver, Arc<QueueStats>) {
    let capacity = capacity_bytes.clamp(1, u32::MAX as usize);
    let (tx, rx) = mpsc::channel(capacity + 2);
    let (signal_tx, signal_rx) = watch::channel(None);
    let stats = Arc::new(QueueStats::default());
    let sender = FrameSender {
        tx,
        credit: Arc::new(Semaphore::new(capacity)),
        capacity,
        state: Arc::new(SenderState {
            state: AtomicU8::new(OPEN),
            signal: signal_tx,
        }),
        stats: Arc::clone(&stats),
    };
    let receiver = FrameReceiver {
        rx,
        pending: None,
        signal: signal_rx,
        phase: Receiving::Open,
    };
    (sender, receiver, stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::Execution;
    use tunnel_http_forward::HttpErrorCode;

    #[test]
    fn response_windows_leave_room_for_all_slots_even_during_churn() {
        for calculate in [ResponseBudget::grant, ResponseBudget::local_replay_limit] {
            for pool in [32_768, 98_305, 512_000, 2_560 * 1024, 64 * 1024 * 1024] {
                let mut grants = Vec::new();
                for index in 0..1_024 {
                    if grants.len() == 64 || (!grants.is_empty() && index % 7 == 0) {
                        grants.swap_remove((index * 17) % grants.len());
                    }
                    let reserved: usize = grants.iter().sum();
                    let requested = [123, 8_192, 65_536, 131_072][index % 4];
                    let mut budget = ResponseBudget::new(pool);
                    for grant in &grants {
                        budget.reserve(*grant);
                    }
                    let window = calculate(budget, requested);
                    assert!(window <= budget.grant(requested));
                    assert!((1..=requested).contains(&window));
                    grants.push(window);
                    assert!(reserved + window <= pool.min(2_560 * 1024));
                }
            }
        }
        // An older exchange can already occupy more than today's share.
        let mut budget = ResponseBudget::new(32_768);
        budget.reserve(usize::MAX);
        assert_eq!(budget.grant(65_536), 256);
        assert_eq!(budget.local_replay_limit(65_536), 256);
        assert_eq!(ResponseBudget::new(0).grant(0), 0);
        assert_eq!(ResponseBudget::new(0).grant(65_536), 0);
        assert_eq!(ResponseBudget::new(0).local_replay_limit(0), 0);
        assert_eq!(ResponseBudget::new(0).local_replay_limit(65_536), 0);
    }

    #[test]
    fn small_pool_gives_renewing_streams_a_share_of_unreserved_bytes() {
        // A minimum-sized exit has a 32 KiB local response pool. Each of
        // 64 possible slots owns 256 B, so 16 KiB can be shared. The first
        // two grants remain the full negotiated 8 KiB.
        fn next(active: &[usize]) -> usize {
            let mut budget = ResponseBudget::new(32 * 1024);
            for &limit in active {
                budget.reserve(limit);
            }
            budget.local_replay_limit(8 * 1024)
        }
        assert_eq!(next(&[]), 8_192);
        assert_eq!(next(&[8_192]), 8_192);
        assert_eq!(next(&[8_192, 8_192]), 512);
        assert_eq!(next(&[8_192, 8_192, 512]), 512);

        // The oldest large grant has finished. Leave room for new
        // streams after the two smaller grants finish as well.
        assert_eq!(next(&[8_192, 512, 512]), 4_096);
        assert_eq!(next(&[4_096, 4_096, 512]), 4_096);
        assert_eq!(next(&[4_096; 3]), 4_096);
        assert_eq!(next(&[2_048; 7]), 2_048);
        assert_eq!(next(&[512; 63]), 512);
    }

    #[test]
    fn default_pool_preserves_the_initial_response_windows() {
        let mut budget = ResponseBudget::new(ResponseBudget::MAX_POOL_BYTES);
        for expected in
            [128 * 1024; 13]
                .into_iter()
                .chain([64 * 1024, 32 * 1024, 32 * 1024, 16 * 1024])
        {
            let window = budget.local_replay_limit(128 * 1024);
            assert_eq!(window, expected);
            budget.reserve(window);
        }
    }

    #[test]
    fn extended_offer_cannot_borrow_an_occupied_slot_or_a_siblings_floor() {
        let mut budget = ResponseBudget::extended();
        for _ in 0..32 {
            assert!(budget.can_reserve(512 * 1024));
            budget.reserve(512 * 1024);
        }
        assert!(!budget.can_reserve(128 * 1024 + 1));
        for _ in 0..32 {
            assert!(budget.can_reserve(128 * 1024));
            budget.reserve(128 * 1024);
        }
        assert!(!budget.can_reserve(1));
    }

    #[test]
    fn large_extended_pool_keeps_one_megabyte_grants_bounded_at_sixty_four_slots() {
        assert_eq!(ResponseBudget::EXTENDED_POOL_BYTES, 20 * 1024 * 1024);
        assert_eq!(ResponseBudget::EXTENDED_LARGE_POOL_BYTES, 32 * 1024 * 1024);
        // One reply can grow. The next stream still gets a whole window,
        // and a second reply cannot take the room kept for others.
        let first = tunnel_protocol::HttpWindow::FRAMED_MIB1_BYTES;
        let target = tunnel_protocol::HttpWindow::GROWN_BYTES;
        let mut budget = ResponseBudget::extended_large_256();
        budget.reserve(first);
        assert_eq!(budget.grant(first), first);
        let grown = budget.grow(first, target);
        assert!((3 * 1024 * 1024..=target).contains(&grown));
        assert_eq!(budget.grow(first, first + 1), first);
        let mut budget = ResponseBudget::extended_large_256();
        budget.reserve(grown);
        assert_eq!(budget.grant(first), first);
        budget.reserve(first);
        assert_eq!(budget.grow(first, target), first);
        let mut budget = ResponseBudget::extended_large();
        assert_eq!(budget.slots, 64);
        assert!(budget.pool < tunnel_protocol::HttpWindow::RELAY_QUEUE_BYTES);
        let mut reserved = 0;
        for _ in 0..21 {
            let grant = budget.grant(tunnel_protocol::HttpWindow::MiB1.bytes());
            assert_eq!(grant, tunnel_protocol::HttpWindow::MiB1.bytes());
            assert!(budget.can_reserve(grant));
            budget.reserve(grant);
            reserved += grant;
        }
        assert_eq!(reserved, 21 * 1024 * 1024);

        // The remaining slots receive only the bounded fair share, rather
        // than borrowing from the relay's request/control queue headroom.
        let grant = budget.grant(tunnel_protocol::HttpWindow::MiB1.bytes());
        assert_eq!(grant, 512 * 1024);
        assert!(budget.can_reserve(grant));
        budget.reserve(grant);
        reserved += grant;
        for _ in 0..42 {
            let grant = budget.grant(tunnel_protocol::HttpWindow::MiB1.bytes());
            assert_eq!(grant, 256 * 1024);
            assert!(budget.can_reserve(grant));
            budget.reserve(grant);
            reserved += grant;
        }
        assert_eq!(reserved, ResponseBudget::EXTENDED_LARGE_POOL_BYTES);
        assert!(!budget.can_reserve(1));
    }

    #[test]
    fn large_256_grants_survive_repeated_turnover_at_48_streams() {
        let mut windows = Vec::new();
        for turn in 0..1_024 {
            if windows.len() == 48 {
                windows.swap_remove((turn * 13) % 48);
            }
            let mut budget = ResponseBudget::extended_large_256();
            for &active in &windows {
                budget.reserve(active);
            }
            let grant = budget.grant(tunnel_protocol::HttpWindow::MiB1.bytes());
            assert!(grant >= 128 * 1024);
            // After 48 replacements in this order the grant recovers
            // without borrowing an idle slot's floor.
            if turn >= 2 * 48 {
                assert_eq!(grant, 256 * 1024);
            }
            assert!(budget.can_reserve(grant));
            assert_eq!(budget.local_replay_limit(grant), grant);
            windows.push(grant);
        }
    }

    #[test]
    fn large_extended_pool_keeps_turnover_replay_within_its_fixed_ceiling() {
        const REPLAY_CEILING: usize = 1024 * 1024;
        let mut active = Vec::new();
        for index in 0..1_024 {
            if active.len() == 64 || (!active.is_empty() && index % 7 == 0) {
                active.swap_remove((index * 17) % active.len());
            }
            let mut budget = ResponseBudget::extended_large();
            let reserved: usize = active.iter().sum();
            for grant in &active {
                budget.reserve(*grant);
            }
            let request = if index % 2 == 0 {
                tunnel_protocol::HttpWindow::MiB1.bytes()
            } else {
                tunnel_protocol::HttpWindow::KiB512.bytes()
            };
            let grant = budget.grant(request);
            let replay = budget.local_replay_limit(request);
            for candidate in [grant, replay] {
                assert!((1..=request).contains(&candidate));
                assert!(candidate <= REPLAY_CEILING);
                assert!(reserved + candidate <= ResponseBudget::EXTENDED_LARGE_POOL_BYTES);
            }
            assert!(replay <= grant);
            active.push(replay);
        }
        assert_eq!(active.len(), 64);
    }

    #[test]
    fn large_extended_256_pool_guarantees_a_framed_medium_body_and_bounds_slots() {
        let floor = 84 * 1024;
        let mut budget = ResponseBudget::extended_large_256();
        assert_eq!(ResponseBudget::LARGE_PROFILE_SLOTS, 256);
        assert!(budget.can_reserve(floor));
        assert!(budget.can_reserve(128 * 1024));

        for _ in 0..ResponseBudget::LARGE_PROFILE_SLOTS {
            assert!(budget.can_reserve(floor));
            budget.reserve(floor);
        }
        assert!(!budget.can_reserve(floor));
        assert!(!budget.can_reserve(1));
    }

    #[test]
    fn large_256_turnover_never_spends_an_idle_siblings_credit() {
        use tunnel_http_forward::{MAX_HEAD_PAYLOAD_LEN, MAX_RECORD_LEN, RECORD_HEADER_LEN};
        let framed_medium = MAX_HEAD_PAYLOAD_LEN + MAX_RECORD_LEN + 4 * RECORD_HEADER_LEN;
        let mut windows = Vec::new();
        let mut limits = Vec::new();
        for turn in 0..1024 {
            if windows.len() == 256 {
                let index = (turn * 13) % 256;
                windows.swap_remove(index);
                limits.swap_remove(index);
            }
            let mut owner = ResponseBudget::extended_large_256();
            let mut exit = owner;
            for (&window, &limit) in windows.iter().zip(&limits) {
                owner.reserve(window);
                exit.reserve(limit);
            }
            let grant = owner.grant(1024 * 1024);
            let replay = exit.local_replay_limit(grant);
            if turn < ResponseBudget::LARGE_PROFILE_SLOTS {
                let kib = match turn + 1 {
                    1..=4 => 1024,
                    5..=14 => 512,
                    15..=25 => 256,
                    26..=48 => 128,
                    _ => 84,
                };
                assert_eq!(grant, kib * 1024);
            }
            assert!(owner.can_reserve(grant));
            assert!(exit.can_reserve(replay));
            assert!(grant >= framed_medium && replay >= framed_medium && replay <= grant);
            assert!(tunnel_protocol::HttpWindow::MiB1.allows_open(grant as u64, grant as u64));
            windows.push(grant);
            limits.push(replay);
            let idle = ResponseBudget::LARGE_PROFILE_SLOTS - windows.len();
            let reserved = idle * tunnel_protocol::http_open::POST_EARLY_BYTES;
            assert!(
                windows.iter().sum::<usize>() + reserved
                    <= ResponseBudget::EXTENDED_LARGE_POOL_BYTES
            );
        }
    }

    #[test]
    fn framed_grants_keep_four_large_streams_and_every_idle_floor() {
        const FRAMED: usize = tunnel_protocol::HttpWindow::FRAMED_MIB1_BYTES;
        let mut windows = Vec::<usize>::new();
        for turn in 0..2_048 {
            if windows.len() == ResponseBudget::LARGE_PROFILE_SLOTS {
                windows.swap_remove((turn * 13) % ResponseBudget::LARGE_PROFILE_SLOTS);
            }
            let mut budget = ResponseBudget::extended_large_256();
            for &window in &windows {
                budget.reserve(window);
            }
            let grant = budget.grant(FRAMED);
            if turn < 4 {
                assert_eq!(grant, FRAMED);
                assert_eq!(budget.local_replay_limit(FRAMED), FRAMED);
            } else if turn < 48 {
                assert!((128 * 1024..FRAMED).contains(&grant));
            }
            assert!(budget.can_reserve(grant));
            assert!(tunnel_protocol::HttpWindow::MiB1.allows_open_with(
                true,
                grant as u64,
                grant as u64
            ));
            windows.push(grant);
            let idle = ResponseBudget::LARGE_PROFILE_SLOTS - windows.len();
            assert!(
                windows.iter().sum::<usize>() + idle * tunnel_protocol::http_open::POST_EARLY_BYTES
                    <= ResponseBudget::EXTENDED_LARGE_POOL_BYTES
            );
        }
    }

    #[test]
    fn extended_pool_keeps_both_window_modes_bounded_through_turnover() {
        const REPLAY_CEILING: usize = 1024 * 1024;
        for window in [
            tunnel_protocol::HttpWindow::KiB512,
            tunnel_protocol::HttpWindow::MiB1,
        ] {
            let requested = window.bytes();
            let alternate = if window == tunnel_protocol::HttpWindow::KiB512 {
                tunnel_protocol::HttpWindow::MiB1.bytes()
            } else {
                tunnel_protocol::HttpWindow::KiB512.bytes()
            };
            let mut active = Vec::new();
            for index in 0..1_024 {
                if active.len() == 64 || (!active.is_empty() && index % 7 == 0) {
                    active.swap_remove((index * 17) % active.len());
                }
                let mut budget = ResponseBudget::extended();
                let reserved: usize = active.iter().sum();
                for grant in &active {
                    budget.reserve(*grant);
                }
                let request = if index % 2 == 0 { requested } else { alternate };
                let grant = budget.grant(request);
                let replay = budget.local_replay_limit(request);
                for candidate in [grant, replay] {
                    assert!((1..=request).contains(&candidate));
                    assert!(candidate <= REPLAY_CEILING);
                    assert!(reserved + candidate <= ResponseBudget::EXTENDED_POOL_BYTES);
                }
                assert!(replay <= grant);
                active.push(replay);
            }
            assert_eq!(active.len(), 64);
            let mut full = ResponseBudget::extended();
            for grant in &active {
                full.reserve(*grant);
            }
            let grant = full.grant(requested);
            let replay = full.local_replay_limit(requested);
            assert!((128 * 1024..=requested).contains(&grant));
            assert!((128 * 1024..=REPLAY_CEILING).contains(&replay));
            assert!(replay <= grant);
        }
    }

    #[test]
    fn extended_pool_is_independent_of_the_ordinary_pool_ceiling() {
        let extended = ResponseBudget::extended();
        let ordinary = ResponseBudget::new(ResponseBudget::EXTENDED_POOL_BYTES);
        assert_eq!(extended.grant(4 * 1024 * 1024), 4 * 1024 * 1024);
        assert_eq!(ordinary.grant(4 * 1024 * 1024), 1024 * 1024);
        assert_eq!(extended.local_replay_limit(1024 * 1024), 1024 * 1024);
    }

    fn reset() -> Frame {
        Frame::Reset(ResetDetail {
            code: HttpErrorCode::Cancelled,
            execution: Execution::Unknown,
        })
    }

    #[test]
    fn only_a_reset_ends_receiving_and_nothing_reopens_it() {
        let data = Frame::Data(Bytes::from_static(b"x"));
        for frame in [&data, &Frame::Fin] {
            assert_eq!(Receiving::Open.after(frame), Receiving::Open);
            assert_eq!(Receiving::Reset.after(frame), Receiving::Reset);
        }
        assert_eq!(Receiving::Open.after(&reset()), Receiving::Reset);
        assert_eq!(Receiving::Reset.after(&reset()), Receiving::Reset);
    }

    #[tokio::test]
    async fn a_reset_after_fin_is_returned_and_then_nothing() {
        let (sender, mut receiver, _) = channel(8);
        sender.finish().expect("fin");
        assert!(sender.reset(ResetDetail {
            code: HttpErrorCode::Cancelled,
            execution: Execution::Unknown,
        }));
        assert_eq!(receiver.recv().await, Some(Frame::Fin));
        assert_eq!(receiver.recv().await, Some(reset()));
        assert_eq!(receiver.recv().await, None);
        assert_eq!(receiver.recv().await, None);
    }
}
