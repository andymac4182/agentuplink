//! A bounded in-process stand-in for one direction of a logical tunnel
//! stream.
//!
//! DATA is charged byte-for-byte against a credit budget that is released
//! only when the receiver takes the frame, so a sender cannot outrun its
//! receiver.  FIN and RESET are ordered behind earlier DATA but use two
//! reserved positions, so exhausted byte credit can never block them.  Any
//! RESET also raises an out-of-band [`ResetSignal`], standing in for scoped
//! control cancellation: a receiver stalled on its own downstream can stop
//! work before the queued RESET reaches it, even when the RESET is queued
//! behind an earlier FIN.

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use tokio::sync::{Notify, Semaphore, mpsc};
use tunnel_http_forward::HttpErrorCode;

use crate::status::{Execution, ResetDetail};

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
    /// The peer committed FIN before requesting this RESET. Earlier
    /// admitted DATA must drain in order, even if another sender is
    /// still publishing it when this signal arrives.
    pub after_fin: bool,
}

impl SignaledReset {
    // Local atomic snapshot only. The upper five bits are the one-based
    // error index (zero means no signal), then execution and after_fin.
    // The ordered RESET may replace an earlier out-of-band notification.
    fn pack(self) -> u8 {
        const _: () = assert!(HttpErrorCode::ALL.len() < 32);
        let index = HttpErrorCode::ALL
            .iter()
            .position(|code| *code == self.detail.code)
            .expect("every HTTP error has a code");
        ((index as u8 + 1) << 3) | (self.detail.execution.to_u8() << 1) | u8::from(self.after_fin)
    }

    fn unpack(word: u8) -> Option<Self> {
        let index = (word >> 3).checked_sub(1)?;
        Some(Self {
            detail: ResetDetail {
                code: HttpErrorCode::ALL[usize::from(index)],
                execution: Execution::from_u8((word >> 1) & 3),
            },
            after_fin: word & 1 != 0,
        })
    }

    fn before_fin(self) -> Option<ResetDetail> {
        (!self.after_fin).then_some(self.detail)
    }
}

/// Byte accounting for the queue, for tests and diagnostics.
#[derive(Debug, Default)]
pub struct QueueStats {
    queued: AtomicUsize,
    high_water: AtomicUsize,
}

impl QueueStats {
    /// DATA bytes charged to the queue, including pending publication
    /// and retained carrier handoffs.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    /// The largest number of DATA bytes charged at once.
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

// A direction starts with an atomic byte budget. On the first blocked
// send it switches permanently to Tokio's weighted FIFO. QUEUED freezes
// the atomic count so it can seed exactly the unspent bytes. A concurrent
// return either reduces that count before the switch or pays the FIFO.
const USED: u64 = u32::MAX as u64;
const QUEUED: u64 = USED + 1;
const CLOSED: u64 = QUEUED << 1;

struct Credits {
    state: AtomicU64,
    capacity: usize,
    stats: Arc<QueueStats>,
    queue: Semaphore,
}

// One Arc per queued DATA covers both credit and queue statistics.
struct Charge {
    owner: Arc<Credits>,
    len: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        self.owner.stats.sub(self.len);
        self.owner.release(self.len);
    }
}

impl Credits {
    fn available(&self) -> usize {
        let state = self.state.load(Ordering::Acquire);
        if state & QUEUED != 0 {
            return self.queue.available_permits();
        }
        self.capacity - (state & USED) as usize
    }

    fn charge(self: &Arc<Self>, len: usize) -> Charge {
        self.stats.add(len);
        Charge {
            owner: Arc::clone(self),
            len,
        }
    }

    fn try_charge(self: &Arc<Self>, len: usize) -> Result<Option<Charge>, SendError> {
        debug_assert!((1..=self.capacity).contains(&len));
        let mut seen = self.state.load(Ordering::Acquire);
        loop {
            if seen & CLOSED != 0 {
                return Err(SendError::Closed);
            }
            if seen & QUEUED != 0 {
                match self.queue.try_acquire_many(len as u32) {
                    Ok(permit) => {
                        permit.forget();
                        return Ok(Some(self.charge(len)));
                    }
                    Err(tokio::sync::TryAcquireError::NoPermits) => return Ok(None),
                    Err(tokio::sync::TryAcquireError::Closed) => return Err(SendError::Closed),
                }
            }
            if seen + len as u64 > self.capacity as u64 {
                return Ok(None);
            }
            match self.state.compare_exchange_weak(
                seen,
                seen + len as u64,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Some(self.charge(len))),
                Err(actual) => seen = actual,
            }
        }
    }

    #[cold]
    async fn wait(self: &Arc<Self>, len: usize) -> Result<Charge, SendError> {
        match self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |seen| {
                (seen & (QUEUED | CLOSED) == 0).then_some(seen | QUEUED)
            }) {
            Ok(used) => self.queue.add_permits(self.capacity - used as usize),
            Err(seen) if seen & CLOSED != 0 => return Err(SendError::Closed),
            Err(_) => {}
        }
        // Charge owns the return of these bytes. There is no await between
        // acquiring the permit and transferring its responsibility.
        let permit = self
            .queue
            .acquire_many(len as u32)
            .await
            .map_err(|_| SendError::Closed)?;
        permit.forget();
        Ok(self.charge(len))
    }

    fn release(&self, len: usize) {
        let mut seen = self.state.load(Ordering::Acquire);
        loop {
            if seen & QUEUED != 0 {
                self.queue.add_permits(len);
                return;
            }
            debug_assert!((seen & USED) >= len as u64);
            match self.state.compare_exchange_weak(
                seen,
                seen - len as u64,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => seen = actual,
            }
        }
    }

    fn close(&self) {
        let before = self.state.fetch_or(CLOSED, Ordering::AcqRel);
        if before & (CLOSED | QUEUED) == QUEUED {
            self.queue.close();
        }
    }
}

pub(crate) struct Envelope {
    frame: Option<Frame>,
    credit: Option<Charge>,
}

// One word orders all clones. A DATA publication starts only after
// obtaining its entire byte charge and ends immediately after the FIFO
// send. No publisher ever waits for another publisher or for byte credit.
// The last active publisher inherits any pending terminal frames.
const FIN: u64 = 1;
const FIN_PUBLISHED: u64 = 2;
const RESET: u64 = 4;
const TERMINAL: u64 = FIN | RESET;
const SIGNAL_SHIFT: u32 = 8;
const SIGNAL_MASK: u64 = 0xff << SIGNAL_SHIFT;
const PUBLISHER: u64 = 1 << 16;

struct SenderState {
    publication: AtomicU64,
    changed: Notify,
}

impl SenderState {
    fn new() -> Self {
        Self {
            publication: AtomicU64::new(0),
            changed: Notify::new(),
        }
    }

    fn terminated(&self) -> bool {
        self.publication.load(Ordering::Acquire) & TERMINAL != 0
    }

    fn notify_first(&self, reset: SignaledReset) {
        let signal = u64::from(reset.pack()) << SIGNAL_SHIFT;
        if self
            .publication
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state & SIGNAL_MASK == 0).then_some(state | signal)
            })
            .is_ok()
        {
            self.changed.notify_waiters();
        }
    }

    fn current(&self) -> Option<SignaledReset> {
        let state = self.publication.load(Ordering::Acquire);
        SignaledReset::unpack((state >> SIGNAL_SHIFT) as u8)
    }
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
    tx: mpsc::UnboundedSender<Envelope>,
    credit: Arc<Credits>,
    capacity: usize,
    state: Arc<SenderState>,
}

struct Publishing<'a>(&'a FrameSender);

impl Publishing<'_> {
    fn send(self, data: Bytes, credit: Charge) -> Result<(), SendError> {
        debug_assert_eq!(credit.len, data.len());
        self.0
            .tx
            .send(Envelope {
                frame: Some(Frame::Data(data)),
                credit: Some(credit),
            })
            .map_err(|_| SendError::Closed)
    }
}

impl Drop for Publishing<'_> {
    fn drop(&mut self) {
        let before = self
            .0
            .state
            .publication
            .fetch_sub(PUBLISHER, Ordering::AcqRel);
        debug_assert!(before >= PUBLISHER);
        if before & TERMINAL == 0 || before >= 2 * PUBLISHER {
            return;
        }
        // Exactly one transition takes the publisher count to zero after
        // admission closes. Its owner hands off FIN before any later RESET.
        if before & FIN != 0 {
            let _ = self.0.publish_fin();
        } else {
            self.0.publish_reset();
        }
    }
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
            if self.state.terminated() {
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
            // Keep the cooperative yield point of the original semaphore
            // for a long split send to a concurrently draining receiver.
            tokio::task::consume_budget().await;
            let credit = match self
                .credit
                .try_charge(take)
                .map_err(|_| self.admission_error())?
            {
                Some(charge) => charge,
                None => self
                    .credit
                    .wait(take)
                    .await
                    .map_err(|_| self.admission_error())?,
            };
            self.begin_data()?.send(chunk, credit)?;
        }
        Ok(())
    }

    /// Try to queue one DATA item without entering an async wait.  `Ok(None)`
    /// means the item was queued.  `Ok(Some(data))` means that insufficient
    /// credit was available and the caller should use [`Self::send_data`]
    /// for the bounded wait.  A chunk larger than this direction's credit is
    /// also returned unchanged so the async path can split it.
    pub(crate) fn try_send_data(&self, data: Bytes) -> Result<Option<Bytes>, SendError> {
        if data.is_empty() {
            return Ok(None);
        }
        if data.len() > self.capacity {
            return Ok(Some(data));
        }
        if self.state.terminated() {
            return Err(SendError::Terminated);
        }
        let Some(credit) = self
            .credit
            .try_charge(data.len())
            .map_err(|_| self.admission_error())?
        else {
            return Ok(Some(data));
        };
        self.begin_data()?.send(data, credit)?;
        Ok(None)
    }

    fn admission_error(&self) -> SendError {
        if self.state.terminated() {
            SendError::Terminated
        } else {
            SendError::Closed
        }
    }

    fn begin_data(&self) -> Result<Publishing<'_>, SendError> {
        self.state
            .publication
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                if state & TERMINAL == 0 {
                    state.checked_add(PUBLISHER)
                } else {
                    None
                }
            })
            .map_err(|_| SendError::Terminated)?;
        Ok(Publishing(self))
    }

    /// Close admission and schedule FIN behind previously admitted DATA.
    /// Success commits FIN. If another clone is publishing, its last send
    /// queues FIN and [`Self::fin_sent`] may still be false on return.
    ///
    /// # Errors
    /// [`SendError::Terminated`] if FIN or RESET was already requested, or
    /// [`SendError::Closed`] when the receiver is gone.
    pub fn finish(&self) -> Result<(), SendError> {
        if self.request_fin()? {
            self.publish_fin()
        } else if self.tx.is_closed() {
            Err(SendError::Closed)
        } else {
            Ok(())
        }
    }

    // True only if this caller owns publication. A blocked sender waiting
    // for credit has no publication claim and must wake on termination.
    fn request_fin(&self) -> Result<bool, SendError> {
        let before = self
            .state
            .publication
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state & TERMINAL == 0).then_some(state | FIN)
            })
            .map_err(|_| SendError::Terminated)?;
        self.credit.close();
        Ok(before < PUBLISHER)
    }

    fn publish_fin(&self) -> Result<(), SendError> {
        self.tx
            .send(Self::terminal(None))
            .map_err(|_| SendError::Closed)?;
        // A racing RESET either observes FIN_PUBLISHED and sends itself,
        // or this publication observes RESET and sends it. Never both.
        let before = self
            .state
            .publication
            .fetch_or(FIN_PUBLISHED, Ordering::AcqRel);
        if before & RESET != 0 {
            self.publish_reset();
        }
        Ok(())
    }

    /// Request RESET at most once. Signal cancellation immediately, even
    /// when DATA or FIN is still being published by a different clone.
    pub fn reset(&self, detail: ResetDetail) -> bool {
        let packed = u64::from(
            SignaledReset {
                detail,
                after_fin: false,
            }
            .pack(),
        );
        let Ok(before) =
            self.state
                .publication
                .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                    if state & RESET != 0 {
                        return None;
                    }
                    // The low bit of the packed signal records a prior FIN.
                    let signal = packed | u64::from(state & FIN != 0);
                    Some((state & !SIGNAL_MASK) | RESET | (signal << SIGNAL_SHIFT))
                })
        else {
            return false;
        };
        self.state.changed.notify_waiters();
        if before & FIN == 0 {
            self.credit.close();
            if before < PUBLISHER {
                self.publish_reset();
            }
        } else if before & FIN_PUBLISHED != 0 {
            self.publish_reset();
        }
        true
    }

    fn publish_reset(&self) {
        let reset = self.state.current().expect("RESET includes its signal");
        let _ = self.tx.send(Self::terminal(Some(reset.detail)));
    }

    /// Raise the peer-RESET signal without queuing a frame or changing this
    /// direction's state.  A carrier adapter uses this when it learns of a
    /// peer RESET that follows the peer's FIN before it has delivered the
    /// preceding ordered DATA and FIN: a stalled receiver can stop promptly,
    /// while the ordered frames (and the RESET itself, queued later with
    /// [`Self::reset`]) still arrive in sequence.  Only the first signal is
    /// kept.
    pub fn signal_reset(&self, reset: SignaledReset) {
        self.state.notify_first(reset);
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
        self.state.publication.load(Ordering::Acquire) & (FIN_PUBLISHED | RESET) == FIN_PUBLISHED
    }

    /// Unused DATA credit, including after closure. On an open direction
    /// a sender can size its next piece to the current grant (M4-21).
    /// Another sender can claim this credit before the next send.
    #[must_use]
    pub fn available_credit(&self) -> usize {
        self.credit.available()
    }

    /// DATA credit capacity: a send no larger than this is one queue item,
    /// so it is either wholly queued or not queued at all.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    fn terminal(reset: Option<ResetDetail>) -> Envelope {
        Envelope {
            frame: Some(reset.map_or(Frame::Fin, Frame::Reset)),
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
    rx: mpsc::UnboundedReceiver<Envelope>,
    credit: Arc<Credits>,
    // A terminal or a chunk which would exceed a carrier's batch limit.
    // It still owns its queue charge and is always returned before rx.
    pending: Option<Envelope>,
    signal: ResetSignal,
    phase: Receiving,
}

impl Drop for FrameReceiver {
    fn drop(&mut self) {
        // A carrier may still hold dequeued permits. Wake blocked senders
        // now, even if that handoff has not finished releasing its bytes.
        self.credit.close();
    }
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
            if credit.len >= limit {
                break;
            }
            let Ok(mut next) = self.rx.try_recv() else {
                break;
            };
            let Some(charge) = next.credit.as_mut() else {
                self.pending = Some(next);
                break;
            };
            if charge.len > limit - credit.len {
                self.pending = Some(next);
                break;
            }
            let Some(Frame::Data(data)) = next.frame.take() else {
                unreachable!("only DATA has credit")
            };
            debug_assert!(Arc::ptr_eq(&credit.owner, &charge.owner));
            credit.len += std::mem::take(&mut charge.len);
            *chunk = data;
        }
        if first.len() == credit.len {
            return first;
        }
        let mut joined = Vec::from(first);
        joined.reserve_exact(credit.len - joined.len());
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
        self.signal.clone()
    }
}

/// Resolves once the peer has requested a RESET.
#[derive(Clone)]
pub struct ResetSignal {
    state: Arc<SenderState>,
}

impl ResetSignal {
    /// Wait for any peer RESET, including one queued after FIN.  Pends
    /// forever if none arrives.
    pub async fn wait(&mut self) -> SignaledReset {
        self.wait_for(Some).await
    }

    /// Wait for a peer RESET queued before its FIN.  A receiver delivering a
    /// direction the peer already finished uses this, so a later RESET never
    /// truncates bytes the peer completed; it sees that RESET in order.
    pub async fn wait_before_fin(&mut self) -> ResetDetail {
        self.wait_for(SignaledReset::before_fin).await
    }

    async fn wait_for<T>(&self, ready: impl Fn(SignaledReset) -> Option<T>) -> T {
        loop {
            // notify_waiters covers a Notified from creation. A reset
            // between this load and the first poll cannot be missed.
            let changed = self.state.changed.notified();
            if let Some(value) = self.state.current().and_then(&ready) {
                return value;
            }
            changed.await;
        }
    }

    /// Give a pre-FIN reset priority over each poll, without registering
    /// a wakeup for every already-queued frame or immediately ready write.
    pub(crate) async fn until_reset<F: Future>(&self, work: F) -> Result<F::Output, ResetDetail> {
        use std::{future::poll_fn, pin::pin, task::Poll};

        let mut work = pin!(work);
        let mut reset = pin!(self.wait_for(SignaledReset::before_fin));
        poll_fn(|cx| {
            if let Some(detail) = self.state.current().and_then(SignaledReset::before_fin) {
                return Poll::Ready(Err(detail));
            }
            if let Poll::Ready(value) = work.as_mut().poll(cx) {
                return Poll::Ready(Ok(value));
            }
            // If the operation blocked, recheck the sticky signal and
            // register for changes, including a reset during that poll.
            reset.as_mut().poll(cx).map(Err)
        })
        .await
    }
}

/// The notifying half of a standalone [`ResetSignal`], for carrier adapters
/// that learn of a peer RESET out of band (ahead of ordered delivery).
#[derive(Clone)]
pub struct ResetNotifier {
    state: Arc<SenderState>,
}

impl ResetNotifier {
    /// Record the peer RESET.  Only the first notification is kept.
    pub fn notify(&self, reset: SignaledReset) {
        self.state.notify_first(reset);
    }
}

/// A standalone out-of-band RESET signal pair.
#[must_use]
pub fn reset_signal_pair() -> (ResetNotifier, ResetSignal) {
    let state = Arc::new(SenderState::new());
    (
        ResetNotifier {
            state: Arc::clone(&state),
        },
        ResetSignal { state },
    )
}

/// Build one bounded direction with `capacity_bytes` of DATA credit
/// (clamped to 1..=u32::MAX and the platform semaphore limit).
#[must_use]
pub fn channel(capacity_bytes: usize) -> (FrameSender, FrameReceiver, Arc<QueueStats>) {
    let capacity = capacity_bytes.clamp(1, (u32::MAX as usize).min(Semaphore::MAX_PERMITS));
    // This FIFO is bounded by construction. Each DATA (including an
    // in-progress send by a clone) owns at least one of `capacity` byte
    // permits. Only the single FIN and RESET transitions bypass credit.
    // A second semaphore for `capacity + 2` slots would take Tokio's
    // waiter lock on every dequeue without ever rejecting a frame.
    let (tx, rx) = mpsc::unbounded_channel();
    let stats = Arc::new(QueueStats::default());
    let sender = FrameSender {
        tx,
        credit: Arc::new(Credits {
            state: AtomicU64::new(0),
            capacity,
            stats: Arc::clone(&stats),
            queue: Semaphore::new(0),
        }),
        capacity,
        state: Arc::new(SenderState::new()),
    };
    let receiver = FrameReceiver {
        rx,
        credit: Arc::clone(&sender.credit),
        pending: None,
        signal: ResetSignal {
            state: Arc::clone(&sender.state),
        },
        phase: Receiving::Open,
    };
    (sender, receiver, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    const CANCELED: ResetDetail = ResetDetail {
        code: HttpErrorCode::Cancelled,
        execution: Execution::Unknown,
    };

    #[tokio::test]
    async fn last_of_two_publishers_places_fin_then_reset_after_all_data() {
        let (tx, mut rx, stats) = channel(4);
        let other = tx.clone();
        let first = tx.credit.try_charge(2).unwrap().unwrap();
        let a = tx.begin_data().unwrap();
        let second = other.credit.try_charge(2).unwrap().unwrap();
        let b = other.begin_data().unwrap();
        tx.finish().unwrap();
        assert!(!tx.fin_sent());
        assert!(other.reset(CANCELED));
        assert!(rx.reset_signal().wait().await.after_fin);
        assert_eq!(
            tx.try_send_data(Bytes::from_static(b"x")),
            Err(SendError::Terminated)
        );
        assert_eq!(other.finish(), Err(SendError::Terminated));
        assert!(!tx.reset(CANCELED));
        assert!(rx.rx.is_empty());
        b.send(Bytes::from_static(b"cd"), second).unwrap();
        assert_eq!(rx.rx.len(), 1);
        a.send(Bytes::from_static(b"ab"), first).unwrap();
        assert_eq!(rx.rx.len(), 4);
        assert_eq!(
            rx.recv().await,
            Some(Frame::Data(Bytes::from_static(b"cd")))
        );
        assert_eq!(
            rx.recv().await,
            Some(Frame::Data(Bytes::from_static(b"ab")))
        );
        assert_eq!(rx.recv().await, Some(Frame::Fin));
        assert_eq!(rx.recv().await, Some(Frame::Reset(CANCELED)));
        assert_eq!(rx.recv().await, None);
        assert_eq!((stats.queued(), tx.available_credit()), (0, 4));
    }

    #[tokio::test]
    async fn a_reset_in_the_fin_publication_gap_is_signaled_now_and_queued_second() {
        let (tx, mut rx, _) = channel(1);
        assert!(tx.request_fin().unwrap());
        assert!(tx.clone().reset(CANCELED));
        assert!(rx.rx.is_empty());
        assert_eq!(
            rx.reset_signal().wait().await,
            SignaledReset {
                detail: CANCELED,
                after_fin: true
            }
        );
        tx.publish_fin().unwrap();
        assert_eq!(rx.recv().await, Some(Frame::Fin));
        assert_eq!(rx.recv().await, Some(Frame::Reset(CANCELED)));
        assert!(rx.rx.is_empty());
    }

    #[tokio::test]
    async fn a_pre_fin_reset_interrupts_a_waiter_before_the_admitted_data_is_published() {
        let (tx, mut rx, stats) = channel(1);
        let credit = tx.credit.try_charge(1).unwrap().unwrap();
        let held = tx.begin_data().unwrap();
        let mut signal = rx.reset_signal();
        let mut stopped = std::pin::pin!(signal.wait_before_fin());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(stopped.as_mut().poll(&mut cx).is_pending());
        assert!(tx.clone().reset(CANCELED));
        assert_eq!(
            stopped.as_mut().poll(&mut cx),
            std::task::Poll::Ready(CANCELED)
        );
        assert_eq!(tx.finish(), Err(SendError::Terminated));
        assert!(rx.rx.is_empty());
        held.send(Bytes::from_static(b"x"), credit).unwrap();
        assert_eq!(rx.recv().await, Some(Frame::Data(Bytes::from_static(b"x"))));
        assert_eq!(rx.recv().await, Some(Frame::Reset(CANCELED)));
        assert_eq!((stats.queued(), tx.available_credit()), (0, 1));
    }

    #[tokio::test]
    async fn receiver_drop_or_abandoned_claim_cannot_strand_publication_or_credit() {
        for abort in [false, true] {
            let (tx, mut rx, stats) = channel(1);
            let credit = tx.credit.try_charge(1).unwrap().unwrap();
            let held = tx.begin_data().unwrap();
            tx.finish().unwrap();
            assert!(tx.reset(CANCELED));
            if abort {
                drop((held, credit));
                assert_eq!(rx.recv().await, Some(Frame::Fin));
                assert_eq!(rx.recv().await, Some(Frame::Reset(CANCELED)));
            } else {
                drop(rx);
                assert_eq!(
                    held.send(Bytes::from_static(b"x"), credit),
                    Err(SendError::Closed)
                );
                assert!(tx.is_closed());
            }
            assert_eq!(tx.state.publication.load(Ordering::Acquire) / PUBLISHER, 0);
            assert_eq!((stats.queued(), tx.available_credit()), (0, 1));
        }
        let (tx, rx, _) = channel(1);
        drop(rx);
        assert_eq!(tx.finish(), Err(SendError::Closed));
    }

    #[tokio::test]
    async fn pending_credit_waiters_end_on_fin_or_reset_without_a_dequeue() {
        for finish in [false, true] {
            let (tx, mut rx, stats) = channel(4);
            tx.send_data(Bytes::from_static(b"abc")).await.unwrap();
            let mut large = std::pin::pin!(tx.send_data(Bytes::from_static(b"wxyz")));
            let mut small = std::pin::pin!(tx.send_data(Bytes::from_static(b"!")));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(large.as_mut().poll(&mut cx).is_pending());
            assert!(small.as_mut().poll(&mut cx).is_pending());
            assert_eq!(tx.available_credit(), 0);
            let terminal = if finish {
                tx.finish().unwrap();
                Frame::Fin
            } else {
                assert!(tx.reset(CANCELED));
                Frame::Reset(CANCELED)
            };
            for pending in [large.as_mut(), small.as_mut()] {
                assert_eq!(
                    pending.poll(&mut cx),
                    std::task::Poll::Ready(Err(SendError::Terminated))
                );
            }
            assert_eq!((stats.queued(), tx.available_credit()), (3, 1));
            assert_eq!(
                rx.recv().await,
                Some(Frame::Data(Bytes::from_static(b"abc")))
            );
            assert_eq!(rx.recv().await, Some(terminal));
            assert_eq!((stats.queued(), tx.available_credit()), (0, 4));
        }
    }

    #[tokio::test]
    async fn racing_clones_never_publish_data_after_fin_or_reset_before_fin() {
        for _ in 0..32 {
            let (tx, mut rx, stats) = channel(1);
            let gate = std::sync::Barrier::new(3);
            let (data, fin, reset) = std::thread::scope(|scope| {
                let data = scope.spawn(|| {
                    let sender = tx.clone();
                    gate.wait();
                    sender.try_send_data(Bytes::from_static(b"x"))
                });
                let fin = scope.spawn(|| {
                    let sender = tx.clone();
                    gate.wait();
                    sender.finish()
                });
                let reset = scope.spawn(|| {
                    let sender = tx.clone();
                    gate.wait();
                    sender.reset(CANCELED)
                });
                (
                    data.join().unwrap(),
                    fin.join().unwrap(),
                    reset.join().unwrap(),
                )
            });
            assert!(reset);
            drop(tx);
            assert_eq!(rx.reset_signal().wait().await.after_fin, fin.is_ok());
            match data {
                Ok(None) => {
                    assert_eq!(rx.recv().await, Some(Frame::Data(Bytes::from_static(b"x"))))
                }
                Err(SendError::Terminated) => {}
                other => panic!("unexpected DATA result {other:?}"),
            }
            match fin {
                Ok(()) => assert_eq!(rx.recv().await, Some(Frame::Fin)),
                Err(SendError::Terminated) => {}
                other => panic!("unexpected FIN result {other:?}"),
            }
            assert_eq!(rx.recv().await, Some(Frame::Reset(CANCELED)));
            assert_eq!(rx.recv().await, None);
            assert!(rx.rx.is_empty());
            assert_eq!(stats.queued(), 0);
        }
    }

    #[test]
    fn atomic_reset_round_trips_every_detail_and_fin_position() {
        assert_eq!(SignaledReset::unpack(0), None);
        for code in HttpErrorCode::ALL {
            for execution in [
                Execution::NotDispatched,
                Execution::Dispatched,
                Execution::Unknown,
            ] {
                for after_fin in [false, true] {
                    let reset = SignaledReset {
                        detail: ResetDetail { code, execution },
                        after_fin,
                    };
                    assert_eq!(SignaledReset::unpack(reset.pack()), Some(reset));
                }
            }
        }
    }

    #[tokio::test]
    async fn only_the_ordered_reset_can_supersede_an_early_signal() {
        let (sender, receiver, _) = channel(1);
        let mut signal = receiver.reset_signal();
        let early = SignaledReset {
            detail: ResetDetail {
                code: HttpErrorCode::StreamInterrupted,
                execution: Execution::Unknown,
            },
            after_fin: true,
        };
        let ordered = SignaledReset {
            detail: ResetDetail {
                code: HttpErrorCode::Cancelled,
                execution: Execution::Dispatched,
            },
            after_fin: false,
        };
        sender.signal_reset(early);
        sender.signal_reset(ordered);
        assert_eq!(signal.wait().await, early);
        assert_eq!(signal.until_reset(std::future::ready(7)).await, Ok(7));
        let mut other = signal.clone();
        let mut blocked = std::pin::pin!(other.wait_before_fin());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(blocked.as_mut().poll(&mut cx).is_pending());
        assert!(sender.reset(ordered.detail));
        sender.signal_reset(early);
        assert_eq!(signal.wait().await, ordered);
        assert_eq!(
            blocked.as_mut().poll(&mut cx),
            std::task::Poll::Ready(ordered.detail)
        );
    }

    #[test]
    fn only_stalled_work_registers_a_reset_waiter() {
        use std::future::poll_fn;
        use std::pin::pin;
        use std::task::{Context, Poll, Wake, Waker};

        #[derive(Default)]
        struct Wakes(AtomicUsize);
        impl Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let (notifier, signal) = reset_signal_pair();
        let ready = poll_fn(|_| {
            assert_eq!(Arc::strong_count(&wakes), 2);
            Poll::Ready(5)
        });
        assert_eq!(
            pin!(signal.until_reset(ready)).as_mut().poll(&mut cx),
            Poll::Ready(Ok(5))
        );

        let reset = SignaledReset {
            detail: ResetDetail {
                code: HttpErrorCode::Cancelled,
                execution: Execution::Unknown,
            },
            after_fin: false,
        };
        let mut polled = false;
        let stalled = poll_fn(|_| {
            assert!(!polled, "priority reset must prevent another poll");
            polled = true;
            Poll::<()>::Pending
        });
        let mut work = pin!(signal.until_reset(stalled));
        assert!(work.as_mut().poll(&mut cx).is_pending());
        notifier.notify(reset);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(work.as_mut().poll(&mut cx), Poll::Ready(Err(reset.detail)));

        // The signal arrives during the first poll, before registration.
        let (notifier, signal) = reset_signal_pair();
        let racing = poll_fn(|_| {
            notifier.notify(reset);
            Poll::<()>::Pending
        });
        assert_eq!(
            pin!(signal.until_reset(racing)).as_mut().poll(&mut cx),
            Poll::Ready(Err(reset.detail))
        );
    }

    #[tokio::test]
    async fn ready_frames_and_terminal_delivery_never_enter_the_wait_queue() {
        let (sender, mut receiver, stats) = channel(4);
        for _ in 0..128 {
            sender.send_data(Bytes::from_static(b"abcd")).await.unwrap();
            assert_eq!(sender.available_credit(), 0);
            assert_eq!(stats.queued(), 4);
            assert!(matches!(receiver.recv().await, Some(Frame::Data(_))));
            assert_eq!(sender.available_credit(), 4);
        }
        sender.finish().unwrap();
        assert_eq!(receiver.recv().await, Some(Frame::Fin));
        drop(receiver);
        assert_eq!(sender.credit.state.load(Ordering::Relaxed) & QUEUED, 0);
        assert_eq!(stats.queued(), 0);
    }

    #[tokio::test]
    async fn cancelling_a_large_waiter_releases_the_next_turn_without_a_dequeue() {
        let (sender, mut receiver, stats) = channel(4);
        sender.send_data(Bytes::from_static(b"abc")).await.unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let byte = Bytes::from_static(b"x");
        let mut small = std::pin::pin!(sender.send_data(byte.clone()));
        {
            let mut large = std::pin::pin!(sender.send_data(Bytes::from_static(b"1234")));
            assert!(large.as_mut().poll(&mut cx).is_pending());
            assert_eq!(sender.available_credit(), 0);
            assert_eq!(sender.try_send_data(byte.clone()), Ok(Some(byte.clone())));
            assert!(small.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(small.as_mut().poll(&mut cx), std::task::Poll::Ready(Ok(())));
        assert_eq!(stats.queued(), 4);
        assert_eq!(
            receiver.recv().await,
            Some(Frame::Data(Bytes::from_static(b"abc")))
        );
        assert_eq!(receiver.recv().await, Some(Frame::Data(byte)));
        assert_eq!(stats.queued(), 0);
        assert_eq!(sender.available_credit(), 4);
    }

    #[tokio::test]
    async fn a_partial_return_never_lets_a_short_writer_cut_in_line() {
        let (sender, mut receiver, stats) = channel(4);
        for part in ["a", "bcd"] {
            sender
                .send_data(Bytes::from_static(part.as_bytes()))
                .await
                .unwrap();
        }
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut large = std::pin::pin!(sender.send_data(Bytes::from_static(b"1234")));
        let mut small = std::pin::pin!(sender.send_data(Bytes::from_static(b"y")));
        assert!(large.as_mut().poll(&mut cx).is_pending());
        assert!(small.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            receiver.recv().await,
            Some(Frame::Data(Bytes::from_static(b"a")))
        );
        assert!(small.as_mut().poll(&mut cx).is_pending());
        assert!(large.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            receiver.recv().await,
            Some(Frame::Data(Bytes::from_static(b"bcd")))
        );
        assert!(small.as_mut().poll(&mut cx).is_pending());
        assert_eq!(large.as_mut().poll(&mut cx), std::task::Poll::Ready(Ok(())));
        assert!(small.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            receiver.recv().await,
            Some(Frame::Data(Bytes::from_static(b"1234")))
        );
        assert_eq!(small.as_mut().poll(&mut cx), std::task::Poll::Ready(Ok(())));
        assert_eq!(
            receiver.recv().await,
            Some(Frame::Data(Bytes::from_static(b"y")))
        );
        assert_eq!(stats.high_water(), 4);
        assert_eq!(stats.queued(), 0);
    }

    #[tokio::test]
    async fn a_merged_handoff_can_span_the_switch_to_weighted_waits() {
        let (sender, mut receiver, stats) = channel(8);
        for part in ["abc", "def"] {
            sender
                .send_data(Bytes::from_static(part.as_bytes()))
                .await
                .unwrap();
        }
        {
            let mut waiting = std::pin::pin!(sender.send_data(Bytes::from_static(b"wxyz")));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
            assert_eq!(sender.available_credit(), 0);
        }
        assert_eq!(sender.available_credit(), 2);
        assert_eq!(sender.try_send_data(Bytes::from_static(b"gh")), Ok(None));
        let (Frame::Data(first), mut held) = receiver.recv_credited().await.unwrap() else {
            panic!("expected DATA");
        };
        let joined = receiver.join_ready_data(first, &mut held, 8);
        assert_eq!(joined, &b"abcdefgh"[..]);
        assert_eq!(sender.available_credit(), 0);
        assert_eq!(stats.queued(), 8);
        drop(held);
        assert_eq!(sender.available_credit(), 8);
        assert_eq!(stats.queued(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_returns_and_first_wait_conserve_capacity() {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for _ in 0..16 {
                let (sender, mut receiver, stats) = channel(11);
                let mut writers = tokio::task::JoinSet::new();
                for len in 1..=8 {
                    let sender = sender.clone();
                    writers.spawn(async move {
                        for _ in 0..16 {
                            sender
                                .send_data(Bytes::from_static(&b"abcdefgh"[..len]))
                                .await
                                .unwrap();
                        }
                    });
                }
                let mut counts = [0; 8];
                for _ in 0..8 * 16 {
                    let Some(Frame::Data(bytes)) = receiver.recv().await else {
                        panic!("expected DATA");
                    };
                    counts[bytes.len() - 1] += 1;
                }
                while let Some(result) = writers.join_next().await {
                    result.unwrap();
                }
                assert_eq!(counts, [16; 8]);
                assert!(stats.high_water() <= 11);
                assert_eq!(stats.queued(), 0);
                assert_eq!(sender.available_credit(), 11);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn one_byte_frames_from_clones_leave_room_for_both_terminals() {
        const CAPACITY: usize = 65;
        let (sender, mut receiver, stats) = channel(CAPACITY);
        let byte = Bytes::from_static(b"x");
        std::thread::scope(|workers| {
            for _ in 0..4 {
                let sender = sender.clone();
                let byte = byte.clone();
                workers.spawn(move || {
                    for _ in 0..CAPACITY {
                        if sender.try_send_data(byte.clone()).unwrap().is_some() {
                            break;
                        }
                    }
                });
            }
        });
        assert_eq!(sender.available_credit(), 0);
        assert_eq!(stats.queued(), CAPACITY);
        assert_eq!(stats.high_water(), CAPACITY);
        assert_eq!(receiver.rx.len(), CAPACITY);
        assert_eq!(sender.try_send_data(Bytes::new()), Ok(None));
        assert_eq!(sender.try_send_data(byte.clone()), Ok(Some(byte.clone())));
        let detail = ResetDetail {
            code: HttpErrorCode::Cancelled,
            execution: Execution::Unknown,
        };
        sender.clone().finish().unwrap();
        assert_eq!(sender.finish(), Err(SendError::Terminated));
        assert!(sender.reset(detail));
        assert!(!sender.clone().reset(detail));
        assert_eq!(receiver.rx.len(), CAPACITY + 2);
        for _ in 0..CAPACITY {
            assert_eq!(receiver.recv().await, Some(Frame::Data(byte.clone())));
        }
        assert_eq!(receiver.recv().await, Some(Frame::Fin));
        assert_eq!(receiver.recv().await, Some(Frame::Reset(detail)));
        assert_eq!(receiver.recv().await, None);
        assert_eq!(stats.queued(), 0);
        assert_eq!(sender.available_credit(), CAPACITY);
    }

    #[tokio::test]
    async fn receiver_drop_wakes_senders_while_the_carrier_still_holds_credit() {
        let (sender, mut receiver, stats) = channel(1);
        let byte = Bytes::from_static(b"x");
        sender.send_data(byte.clone()).await.unwrap();
        let (_, held) = receiver.recv_credited().await.unwrap();
        let mut blocked = std::pin::pin!(sender.send_data(byte.clone()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(blocked.as_mut().poll(&mut cx).is_pending());
        drop(receiver);
        assert!(sender.is_closed());
        assert_eq!(
            blocked.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Err(SendError::Closed))
        );
        assert_eq!(stats.queued(), 1);
        drop(held);
        assert_eq!(stats.queued(), 0);
        assert_eq!(sender.try_send_data(byte), Err(SendError::Closed));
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
