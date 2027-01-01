use super::*;
use crate::consumer_framing::ConsumerRecord;
use axum::extract::ws::Utf8Bytes;

/// Errors returned by the relay API.  HTTP handlers map these to bounded,
/// sanitized responses; certificate details, tokens, and backend payloads are
/// never included in this type's public message.
#[derive(Debug)]
pub enum RelayError {
    Config(String),
    Catalog(String),
    /// The relay could not take its node's boot fence and did not start.
    NodeFence(crate::node_fence::NodeFenceNotEstablished),
    Unauthorized,
    Forbidden,
    OwnerBusy,
    /// The selected owner is authenticated and committed, but its M2 data
    /// carrier or owner-fence acknowledgement has not completed yet.  This
    /// and bounded stream capacity are the only retryable echo-admission
    /// states; profile and scope errors remain ordinary
    /// authorization/conflict failures.
    OwnerNotReady,
    /// A new stream OPEN landed in a scheduled data-rotation freeze
    /// (QUIESCE to COMMITTED) and the freeze outlasted the owner's bounded
    /// hold, or the hold was full (task row M3-15).  Nothing was dispatched.
    /// Kept apart from [`RelayError::OwnerNotReady`] so a consumer can tell
    /// this scheduled, always-safe-to-retry case from the fault states that
    /// share that refusal.
    RotationFreeze,
    /// The owner has reached its bounded concurrent stream limit.
    StreamLimit,
    Conflict(&'static str),
    NotFound,
    /// A stream OPEN for an authorized consumer found no live session for
    /// the device at this relay (task row M6-C144).  Nothing was dispatched,
    /// and the answer is the echo route's `DEVICE_OFFLINE`, never the
    /// catalog's "no such service": the route has already proven the service
    /// exists and is granted before the actor is asked.
    DeviceOffline,
    Overloaded(&'static str),
    Protocol(String),
    /// A device HELLO named a protocol major this relay does not speak (task
    /// row M6-C38).  Kept apart from [`RelayError::Protocol`] because it is
    /// the one HELLO refusal a well-behaved device can meet, and it must
    /// reach the device as a typed, terminal close rather than a dropped
    /// socket its reconnect loop retries.
    UnsupportedProtocolMajor,
    Transport(String),
    Shutdown,
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(message)
            | Self::Catalog(message)
            | Self::Protocol(message)
            | Self::Transport(message) => formatter.write_str(message),
            Self::NodeFence(refused) => refused.fmt(formatter),
            Self::Unauthorized => formatter.write_str("authentication failed"),
            Self::Forbidden => formatter.write_str("operation is not authorized"),
            Self::OwnerBusy => formatter.write_str("device owner is still live"),
            Self::OwnerNotReady => formatter.write_str("peer owner is not ready"),
            Self::RotationFreeze => formatter.write_str("device data rotation freeze"),
            Self::StreamLimit => formatter.write_str("stream limit reached"),
            Self::Conflict(message) => formatter.write_str(message),
            Self::NotFound => formatter.write_str("device or service was not found"),
            Self::DeviceOffline => formatter.write_str("device is not connected"),
            Self::Overloaded(message) => formatter.write_str(message),
            Self::Shutdown => formatter.write_str("relay is shutting down"),
            Self::UnsupportedProtocolMajor => formatter.write_str("unsupported protocol major"),
        }
    }
}

impl std::error::Error for RelayError {}

impl From<WireError> for RelayError {
    fn from(error: WireError) -> Self {
        Self::Protocol(error.to_string())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct DeviceScope {
    pub(crate) tenant_id: Uuid,
    pub(crate) device_id: Uuid,
}

impl std::hash::Hash for DeviceScope {
    /// Whole numbers, where the derived one hashes two slices of bytes.
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u128(self.tenant_id.as_u128());
        state.write_u128(self.device_id.as_u128());
    }
}

/// A map by keys that the relay or its catalog issued: devices, sessions and
/// streams. Every frame looks up several, so they get a short hash with a
/// random seed. A map by anything that a caller or an exit chooses keeps the
/// standard hash, which holds against made-up keys that all collide.
pub(super) type IssuedMap<K, V> = HashMap<K, V, foldhash::fast::RandomState>;
pub(super) type IssuedSet<K> = HashSet<K, foldhash::fast::RandomState>;

impl DeviceScope {
    pub(super) fn new(tenant_id: Uuid, device_id: Uuid) -> Self {
        Self {
            tenant_id,
            device_id,
        }
    }
}

/// The bounded admission-accounting key for one tenant's owner user.
///
/// A user UUID is only unique inside a tenant.  Keep the tenant in the key so
/// one tenant cannot consume another tenant's per-user session allowance.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct UserSessionScope {
    pub(super) tenant_id: Uuid,
    pub(super) owner_user_id: Uuid,
}

impl UserSessionScope {
    pub(super) fn from_identity(identity: &DeviceIdentity) -> Self {
        Self {
            tenant_id: identity.tenant_id,
            owner_user_id: identity.owner_user_id,
        }
    }
}

/// In this order, so that a device is found without its key.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct PendingRegistrationKey {
    pub(super) device_id: Uuid,
    pub(super) spki: String,
}

/// Shared by the device, carrier tasks, queued work and stream registrations.
/// Equality, ordering and hashing still use the underlying identity.
pub(crate) type SessionKey = Arc<SessionIdentity>;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct SessionIdentity {
    pub(crate) tenant_id: Uuid,
    pub(crate) device_id: Uuid,
    pub(crate) session_id: String,
    pub(crate) epoch: u64,
}

impl std::hash::Hash for SessionIdentity {
    /// A device's epochs never repeat, so its session's text needs no hash.
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u128(self.tenant_id.as_u128());
        state.write_u128(self.device_id.as_u128());
        state.write_u64(self.epoch);
    }
}

impl SessionIdentity {
    pub(super) fn scope(&self) -> DeviceScope {
        DeviceScope::new(self.tenant_id, self.device_id)
    }
}

/// A data-socket event must identify the complete physical carrier.  The
/// generation and connection ID are intentionally part of the event rather
/// than inferred from the current session so delayed old-socket events cannot
/// mutate the replacement.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct CarrierKey {
    pub(crate) session: SessionKey,
    pub(crate) generation: u64,
    pub(crate) connection_id: String,
}

impl CarrierKey {
    /// Compare all physical identifiers without allocating copies for each
    /// frame. The session lookup also checks the tenant and exit identity.
    pub(super) fn matches_context(&self, context: &CarrierContext) -> bool {
        self.generation == context.generation
            && self.session.epoch == context.epoch
            && self.connection_id == context.connection_id
            && self.session.session_id == context.session_id
    }

    pub(super) fn context(&self) -> CarrierContext {
        CarrierContext::new(
            self.session.session_id.clone(),
            self.session.epoch,
            self.generation,
            self.connection_id.clone(),
        )
    }
}

#[derive(Debug)]
pub(crate) enum ControlOutbound {
    Text(QueuedText),
    Close,
}

#[derive(Debug)]
pub(crate) enum DataOutbound {
    Binary(QueuedBytes),
    Barrier(oneshot::Sender<()>),
    Close,
}

/// The one-shot proves that this specific barrier reached the writer.
/// Only signal the actor after publishing that proof. A full mailbox must
/// never stall the writer, so the maintenance tick also polls the receiver.
pub(super) fn signal_writer_barrier(
    tx: &mpsc::Sender<Command>,
    carrier: &CarrierKey,
    done: oneshot::Sender<()>,
) {
    if done.send(()).is_ok() {
        let _ = tx.try_send(Command::PollWriterBarrier(carrier.clone()));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ChargeKind {
    Control,
    Writer,
    BorrowedReplay,
}

/// A charge held by one outbound queue item.  The socket task normally calls
/// `release` after the write completes; `Drop` is the bounded cancellation
/// fallback when a handler disappears while the item is still queued or
/// being written.
#[derive(Debug)]
pub(crate) struct QueueCharge {
    pub(super) budget: QueueBudget,
    pub(super) bytes: usize,
    pub(super) kind: ChargeKind,
    pub(super) released: bool,
}

impl QueueCharge {
    pub(super) fn new(budget: QueueBudget, bytes: usize) -> Self {
        Self {
            budget,
            bytes,
            kind: ChargeKind::Control,
            released: false,
        }
    }

    pub(super) fn for_writer(budget: QueueBudget, bytes: usize) -> Self {
        budget.usage.writer_bytes.fetch_add(bytes, Ordering::AcqRel);
        let mut charge = Self::new(budget, bytes);
        charge.kind = ChargeKind::Writer;
        charge
    }

    /// Transfer an already reserved writer charge to this batch. Borrowed
    /// replay uses a separate counter and must be flushed on its own.
    pub(crate) fn take_for_batch(&mut self, next: QueuedBytes) -> Result<Vec<u8>, QueuedBytes> {
        let charge = &next.charge;
        if self.kind != ChargeKind::Writer
            || charge.kind != ChargeKind::Writer
            || self.released
            || charge.released
            || !Arc::ptr_eq(&self.budget.usage, &charge.budget.usage)
        {
            return Err(next);
        }
        let (bytes, mut charge) = next.into_parts();
        self.bytes += charge.bytes;
        charge.released = true;
        Ok(bytes)
    }

    pub(crate) fn release(&mut self) {
        if !self.released {
            self.released = true;
            if self.kind == ChargeKind::BorrowedReplay {
                let borrowed = self.budget.usage.borrowed_replay.swap(0, Ordering::AcqRel);
                debug_assert_eq!(borrowed, self.bytes);
                self.budget.written(self.bytes);
                self.budget.usage.room.notify_waiters();
            } else {
                if self.kind == ChargeKind::Writer {
                    self.budget.written(self.bytes);
                }
                self.budget.release(self.bytes);
            }
        }
    }
}

impl Drop for QueueCharge {
    fn drop(&mut self) {
        self.release();
    }
}

/// A queued control message is one pointer. tokio's queue keeps 32 places
/// from the start, and an exit's control queue is empty nearly all the time.
#[derive(Debug)]
pub(super) struct Charged<T> {
    pub(super) content: T,
    pub(super) charge: QueueCharge,
}

#[derive(Debug)]
pub(crate) struct QueuedText(pub(super) Box<Charged<Utf8Bytes>>);

impl QueuedText {
    pub(super) fn new(text: impl Into<Utf8Bytes>, budget: QueueBudget) -> Self {
        let text = text.into();
        let bytes = text.len();
        Self(Box::new(Charged {
            content: text,
            charge: QueueCharge::new(budget, bytes),
        }))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.content.as_bytes()
    }

    pub(crate) fn release(&mut self) {
        self.0.charge.release();
    }

    pub(crate) fn into_parts(self) -> (Utf8Bytes, QueueCharge) {
        let Charged { content, charge } = *self.0;
        (content, charge)
    }
}

/// Keep the data frame and its RAII charge inline in the channel item to avoid
/// a separate allocation for every encoded frame. This makes each Tokio data
/// queue slot larger, so the existing bounded queue and byte budgets remain
/// important.
#[derive(Debug)]
pub(crate) struct QueuedBytes {
    pub(super) content: Vec<u8>,
    pub(super) charge: QueueCharge,
}

impl QueuedBytes {
    /// A queued frame that is charged to `budget`, as `queue_data` does it.
    #[cfg(test)]
    pub(crate) fn for_test(bytes: Vec<u8>, budget: &QueueBudget) -> Self {
        assert!(budget.reserve_data(bytes.len()));
        Self::new(bytes, budget.clone())
    }

    pub(super) fn new(bytes: Vec<u8>, budget: QueueBudget) -> Self {
        let length = bytes.len();
        Self {
            content: bytes,
            charge: QueueCharge::for_writer(budget, length),
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.content
    }

    pub(crate) fn release(&mut self) {
        self.charge.release();
    }

    pub(crate) fn into_parts(self) -> (Vec<u8>, QueueCharge) {
        (self.content, self.charge)
    }
}

pub(crate) struct ControlRegistration {
    pub(crate) silence_check: SilenceCheck,
    pub(crate) key: SessionKey,
    pub(crate) welcome: String,
    pub(crate) rx: mpsc::Receiver<ControlOutbound>,
    /// The authenticated rotation roster bound selected for this control
    /// socket. HELLO starts at 128; only the two-sided small-256 profile uses
    /// 256 for subsequent control decode.
    pub(crate) max_roster_entries: usize,
    pub(crate) round_trip: Arc<crate::round_trip::RoundTrip>,
    /// For the guard of this socket.
    pub(crate) place: Option<CleanupPlace>,
}

/// An admission reply can carry a socket or a stream, or merely tell an
/// HTTP caller to wait. Only an actual registration needs a cleanup place.
pub(super) trait Admitted: Sized {
    fn set_place(&mut self, place: Option<CleanupPlace>);
    fn cleanup(self) -> Option<TerminalCleanup>;
}

impl Admitted for ControlRegistration {
    fn set_place(&mut self, place: Option<CleanupPlace>) {
        self.place = place;
    }

    fn cleanup(self) -> Option<TerminalCleanup> {
        Some(TerminalCleanup::Control(self.key))
    }
}

impl Admitted for DataRegistration {
    fn set_place(&mut self, place: Option<CleanupPlace>) {
        self.place = place;
    }

    fn cleanup(self) -> Option<TerminalCleanup> {
        Some(TerminalCleanup::Data(self.carrier))
    }
}

impl Admitted for ConsumerStreamRegistration {
    fn set_place(&mut self, place: Option<CleanupPlace>) {
        self.place = place;
    }

    fn cleanup(self) -> Option<TerminalCleanup> {
        Some(TerminalCleanup::EchoStream {
            key: self.key,
            stream_id: self.stream_id,
            operation_id: self.operation_id,
            cause: None,
            peer_admission: PeerAdmissionAtClose::LiveOrLocal,
        })
    }
}

impl Admitted for HttpStreamRegistration {
    fn set_place(&mut self, place: Option<CleanupPlace>) {
        self.base.set_place(place);
    }

    fn cleanup(self) -> Option<TerminalCleanup> {
        self.base.cleanup()
    }
}

impl Admitted for HttpAdmission {
    fn set_place(&mut self, place: Option<CleanupPlace>) {
        if let Self::Admitted(stream) = self {
            stream.set_place(place);
        }
    }

    fn cleanup(self) -> Option<TerminalCleanup> {
        match self {
            Self::Admitted(stream) => (*stream).cleanup(),
            Self::Wait(_) => None,
        }
    }
}

/// The actor ends an admission it cannot deliver. If the caller disappears
/// after a successful send but before taking the reply, use the place it
/// reserved before sending the command, even on a full command queue.
pub(super) struct Waiting<'a, R: Admitted> {
    pub(super) handle: &'a RelayHandle,
    pub(super) receiver: oneshot::Receiver<Result<R, RelayError>>,
    pub(super) place: Option<CleanupPlace>,
    pub(super) admission: Option<PeerAdmissionCancellation>,
}

impl<R: Admitted> Drop for Waiting<'_, R> {
    fn drop(&mut self) {
        self.receiver.close();
        if let Ok(Ok(admitted)) = self.receiver.try_recv()
            && let Some(cleanup) = admitted.cleanup()
        {
            // The peer can go away after the actor's reply but before the
            // HTTP handler installs its guard. Classify that same edge here.
            drop(self.handle.terminal_cleanup.guard(
                cleanup,
                self.place.take(),
                self.admission.take(),
            ));
        }
    }
}

pub(crate) struct DataRegistration {
    pub(crate) carrier: CarrierKey,
    pub(crate) rx: mpsc::Receiver<DataOutbound>,
    /// Set only on a rotation candidate that is warmed.
    pub(crate) warm: Option<WarmCandidate>,
    pub(super) disconnecting: Arc<AtomicBool>,
    /// Cancelled when the session ends. What is still queued then must not
    /// be written any more.
    pub(crate) ended: CancellationToken,
    /// Cancelled first when the relay stops as planned: queued output is still
    /// written, and peer input is not forwarded after the stop begins.
    pub(crate) draining: CancellationToken,
    /// For the guard of this socket.
    pub(crate) place: Option<CleanupPlace>,
}

impl DataRegistration {
    /// The task no longer has a transport. Publish the reason the writer
    /// is closing before closing admission. Dropping the queue releases its
    /// byte charges and never completes a writer barrier.
    pub(crate) fn close_for_disconnect(&mut self) {
        self.disconnecting.store(true, Ordering::Release);
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
    }
}

/// Bounded payload-free pressure counters for one device session's outbound
/// queues.
///
/// A logical admission count (`pending.len() + streams.len()`) cannot show
/// whether the bounded outbound *message* channels were physically occupied,
/// and a sampled depth can miss the peak between two observations.  These
/// saturating latches record the physical high-water marks and the typed
/// refusal counts so an acceptance gate can prove actual occupancy and actual
/// capacity refusal within a bounded number of observations.  Nothing here
/// retains a frame body, control text, credential, or transport error.
#[derive(Debug, Default)]
pub(crate) struct QueuePressure {
    pub(super) bytes_high_water: AtomicUsize,
    /// Highest total session charge at the instant a **data** reservation was
    /// admitted.  By construction this never exceeds `QueueBudget::data_limit`,
    /// so `limit - data_bytes_high_water` is the least control byte capacity
    /// that remained available at the data-byte peak.
    pub(super) data_bytes_high_water: AtomicUsize,
    pub(super) control_depth_high_water: AtomicUsize,
    pub(super) data_depth_high_water: AtomicUsize,
    pub(super) control_refusals: AtomicU64,
    pub(super) data_refusals: AtomicU64,
    pub(super) control_enqueued: AtomicU64,
    pub(super) data_enqueued: AtomicU64,
    /// Encoded data frame bytes, both ways. Filler is not counted.
    pub(super) data_enqueued_bytes: AtomicU64,
    pub(super) data_received_bytes: AtomicU64,
}

impl QueuePressure {
    pub(super) fn latch_bytes(&self, used: usize) {
        self.bytes_high_water.fetch_max(used, Ordering::AcqRel);
    }

    pub(super) fn latch_data_bytes(&self, used: usize) {
        self.data_bytes_high_water.fetch_max(used, Ordering::AcqRel);
    }

    pub(super) fn latch_control_depth(&self, depth: usize) {
        self.control_depth_high_water
            .fetch_max(depth, Ordering::AcqRel);
    }

    pub(super) fn latch_data_depth(&self, depth: usize) {
        self.data_depth_high_water
            .fetch_max(depth, Ordering::AcqRel);
    }

    pub(super) fn record_control_refusal(&self) {
        self.control_refusals.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn record_data_refusal(&self) {
        self.data_refusals.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn record_control_enqueue(&self) {
        self.control_enqueued.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn record_data_enqueue(&self, bytes: usize) {
        self.data_enqueued.fetch_add(1, Ordering::AcqRel);
        self.data_enqueued_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(super) fn record_data_received(&self, bytes: usize) {
        self.data_received_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(super) fn byte_totals(&self, at_ms: u64) -> warm::ByteTotals {
        warm::ByteTotals {
            at_ms,
            outbound: self.data_enqueued_bytes.load(Ordering::Relaxed),
            inbound: self.data_received_bytes.load(Ordering::Relaxed),
        }
    }
}

/// In-use slots of one bounded outbound channel.
///
/// `in_use` is the configured channel capacity minus the sender's currently
/// available capacity: queued items plus slots reserved by outstanding sender
/// permits. A value equal to the configured capacity is saturation; the
/// logical stream count cannot express that.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ChannelOccupancy {
    pub(crate) in_use: usize,
    pub(crate) capacity: usize,
}

pub(super) fn control_occupancy(sender: &mpsc::Sender<ControlOutbound>) -> ChannelOccupancy {
    let capacity = sender.max_capacity();
    ChannelOccupancy {
        in_use: capacity.saturating_sub(sender.capacity()),
        capacity,
    }
}

pub(super) fn data_occupancy(sender: &mpsc::Sender<DataOutbound>) -> ChannelOccupancy {
    let capacity = sender.max_capacity();
    ChannelOccupancy {
        in_use: capacity.saturating_sub(sender.capacity()),
        capacity,
    }
}

/// Control message slots whose bytes are carved out of the shared session
/// budget so that data admission can never consume them.
///
/// A rotation enqueues two control messages back to back (`RECOVERY_BEGIN`
/// plus `RECOVERY_CLOSED`); a cancellation and a revocation close each need
/// one.  Four slots of the 32 KiB control bound cover rotation,
/// cancellation and revocation simultaneously while data is saturated, with
/// the fourth left for a control reply.
///
/// **Not quite four whole slots any more (M4-37).** Relay flow-control frames
/// on the data carrier -- `ACK`, `WINDOW_UPDATE` and the answering `RESET` --
/// are charged against the full budget, as control is, so they may occupy
/// part of this reservation: at most one data channel's worth of header-only
/// frames (`max_queue_messages` slots of 64 bytes, 8 KiB at the default 128),
/// released as the socket task takes each one. The guarantee is therefore
/// the reservation less that bound, still more than three full control
/// messages. During recovery, one retained frame can temporarily share the
/// reserve when bulk bytes cannot drain before READY. See `queue_replay`.
pub(crate) const RESERVED_CONTROL_SLOTS: usize = 4;

/// Bytes of the shared session budget reserved for control messages:
/// `RESERVED_CONTROL_SLOTS * MAX_CONTROL_MESSAGE_BYTES = 131_072`.  The
/// configured minimum `max_queue_bytes` of 256 KiB is exactly twice this
/// reservation, so data always retains at least half of the smallest legal
/// budget.
pub(crate) const RESERVED_CONTROL_BYTES: usize =
    RESERVED_CONTROL_SLOTS * tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES;

/// Shared per-device byte accounting for pending request bodies and encoded
/// outbound control/data queue items.  Socket tasks release an item when they
/// take ownership of it from a bounded channel.
///
/// Ordinary charges share one counter. DATA stops at `data_limit`. A
/// recovery writer may borrow one frame entirely from the reserve. Keep
/// that copy separate so its arrival or release cannot take away the
/// ordinary receive space already available to a sibling. Both counters
/// count toward `limit`. Only the actor adds charges, writers only release.
#[derive(Clone, Debug)]
pub(crate) struct QueueBudget {
    // Every writer item holds a charge. Keep this handle to one shared
    // pointer, including the immutable limits and the pressure counters.
    pub(super) usage: Arc<QueueUsage>,
}

#[derive(Debug, Default)]
pub(super) struct QueueUsage {
    limit: usize,
    control_reserved: usize,
    pressure: QueuePressure,
    pub(super) echo_window: std::sync::OnceLock<Arc<echo::EchoWindow>>,
    pub(super) bytes: AtomicUsize,
    pub(super) borrowed_replay: AtomicUsize,
    pub(super) waiting_http_bytes: AtomicUsize,
    /// All frames waiting for the exit's data socket, including borrowed replay.
    pub(super) writer_bytes: AtomicUsize,
    pub(super) room: Notify,
}

impl QueueBudget {
    #[cfg(test)]
    pub(crate) fn current(&self) -> usize {
        self.used()
    }

    #[cfg(test)]
    pub(crate) fn for_test(limit: usize) -> Self {
        Self::new(limit)
    }

    pub(super) fn new(limit: usize) -> Self {
        Self::with_control_reserve(limit, RESERVED_CONTROL_BYTES.min(limit / 2))
    }

    pub(super) fn with_control_reserve(limit: usize, control_reserved: usize) -> Self {
        Self {
            usage: Arc::new(QueueUsage {
                limit,
                control_reserved: control_reserved.min(limit),
                ..Default::default()
            }),
        }
    }

    pub(super) fn reserve_up_to(&self, bytes: usize, ceiling: usize) -> Option<usize> {
        if bytes > ceiling {
            return None;
        }
        self.usage
            .bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|next| *next <= ceiling)
            })
            .ok()
            .map(|previous| previous.saturating_add(bytes))
    }

    /// Charge a data-lane item (pending request body, retained replay chunk,
    /// encoded data frame or reassembled response payload).  Refused once the
    /// ordinary charge would exceed `data_limit`, leaving the reserve alone.
    pub(super) fn reserve_data(&self, bytes: usize) -> bool {
        match self.reserve_up_to(bytes, self.data_limit()) {
            Some(used) => {
                self.usage
                    .pressure
                    .latch_bytes(used + self.borrowed_replay());
                self.usage.pressure.latch_data_bytes(used);
                true
            }
            None => false,
        }
    }

    /// Charge a control-lane item (rotation, cancellation, revocation and
    /// control replies).  Refused only once the total charge would exceed the
    /// full `limit`.
    pub(super) fn reserve_control(&self, bytes: usize) -> bool {
        let borrowed = self.borrowed_replay();
        match self.reserve_up_to(bytes, self.usage.limit - borrowed) {
            Some(used) => {
                self.usage.pressure.latch_bytes(used + borrowed);
                true
            }
            None => false,
        }
    }

    pub(crate) fn release(&self, bytes: usize) {
        let previous = self.usage.bytes.fetch_sub(bytes, Ordering::AcqRel);
        // A raw write needs at most one retained payload and one encoded
        // frame. Outside this range there cannot be a blocked HTTP writer.
        if bytes != 0
            && previous
                > self
                    .data_limit()
                    .saturating_sub(http_stream::MAX_WRITE_CHARGE)
        {
            self.usage.room.notify_waiters();
        }
    }

    /// Enough of a transfer waits for the data socket already.
    pub(super) fn writer_is_busy(&self) -> bool {
        self.usage.writer_bytes.load(Ordering::Acquire) >= http_stream::BULK_QUEUE_BYTES
    }

    pub(super) fn written(&self, bytes: usize) {
        let before = self.usage.writer_bytes.fetch_sub(bytes, Ordering::AcqRel);
        let limit = http_stream::BULK_QUEUE_BYTES;
        if before >= limit && before - bytes < limit {
            self.usage.room.notify_waiters();
        }
    }

    pub(super) fn borrowed_replay(&self) -> usize {
        self.usage.borrowed_replay.load(Ordering::Acquire)
    }

    pub(super) fn used(&self) -> usize {
        self.usage.bytes.load(Ordering::Acquire) + self.borrowed_replay()
    }

    pub(super) fn limit(&self) -> usize {
        self.usage.limit
    }

    /// Bytes of `limit` that only control-lane reservations may use.
    pub(super) fn control_reserved(&self) -> usize {
        self.usage.control_reserved
    }

    /// Greatest ordinary charge at which a data-lane reservation is admitted.
    pub(super) fn data_limit(&self) -> usize {
        self.usage.limit.saturating_sub(self.usage.control_reserved)
    }

    /// No data-lane headroom remains: any further data reservation, however
    /// small, is refused.  Read-only; it charges and releases nothing.
    pub(super) fn data_exhausted(&self) -> bool {
        self.usage.bytes.load(Ordering::Acquire) >= self.data_limit()
    }

    pub(super) fn pressure(&self) -> &QueuePressure {
        &self.usage.pressure
    }
}

pub(super) struct DispatchRequest {
    pub(super) consumer: AuthenticatedConsumer,
    pub(super) device_id: Uuid,
    pub(super) service_id: Uuid,
    pub(super) grant: GrantSnapshot,
    pub(super) body: Vec<u8>,
    pub(super) consumer_expires_at: chrono::DateTime<Utc>,
    pub(super) response: oneshot::Sender<EchoOutcome>,
}

#[derive(Debug)]
pub(crate) enum EchoOutcome {
    Success(Vec<u8>),
    Failure {
        code: &'static str,
        execution: &'static str,
    },
}

pub(super) struct PendingEcho {
    pub(super) operation_id: String,
    /// The connector-facing identity and owner sender evidence this unary
    /// operation needs for its own `STREAM_FORGET` (task row M7-C92).
    pub(super) forget: UnaryForgetIdentity,
    pub(super) send_sequence: u64,
    pub(super) response: oneshot::Sender<EchoOutcome>,
    pub(super) response_sequence: u64,
    pub(super) response_body: Vec<u8>,
    pub(super) challenge_id: Option<String>,
    pub(super) consumer: AuthenticatedConsumer,
    pub(super) service_id: Uuid,
    pub(super) permission: Arc<grant_digests::Permission>,
    pub(super) consumer_expires_at: chrono::DateTime<Utc>,
    pub(super) body: Vec<u8>,
    pub(super) created_at: Instant,
    /// The relay's side of the exchange (see [`UnaryExchange`]): whether a
    /// challenge's authorization is in flight, dispatch, and abandonment.
    ///
    /// An authorization result that arrives while the relay writer is frozen
    /// for a rotation is held in this state.  Dispatching then would emit
    /// DATA/FIN past the frozen fence; the result is re-applied, with every
    /// freshness check, once the writer resumes (task row M7-C93).  The state
    /// also records whether a held result has been read again since (task
    /// row M6-C207).
    ///
    /// An exchange whose consumer was already answered is abandoned, not
    /// removed: see [`UnaryExchange::Abandoned`] and the M7-C94 note below.
    pub(super) exchange: UnaryExchange<HeldAuthorization>,
    /// What the connector has proved about its side: that it admitted the
    /// OPEN, and that its own terminal was received (task row M7-C94).
    pub(super) connector: UnaryConnector,
}

/// An authorization result held across a rotation freeze, with the challenge
/// it answers.
pub(super) type HeldAuthorization = Box<(DeviceChallenge, ChallengeAuthorizationResult)>;

/// A unary echo's authorization result and a rotation freeze (task row
/// M6-C207).  A result held across a freeze is applied when the writer
/// resumes; if it went stale meanwhile -- its read's `valid_until` or the
/// challenge's window passed -- the relay reads the catalog again instead of
/// refusing an unrevoked request as `AUTHORIZATION_REVOKED`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum FreezeAuthorization {
    /// Never held by a freeze.
    #[default]
    NotHeld,
    /// Held by a freeze and not read again since.
    Held,
    /// Held, found stale when the writer resumed, and read again: this
    /// result is fresh, so it is applied as it stands.
    Reread,
}

/// The state of a unary echo whose consumer has been answered by an exit
/// other than completion -- a connector RESET, a CANCEL, an authorization
/// invalidation, a failed dispatch, a consumer that went away or the
/// operation timeout (task row M7-C94).
///
/// Before M7-C94 each of those exits removed the entry from `pending` while
/// the connector still held its OPEN journal entry and, once admitted, a
/// stream: nothing ever forgot either, so each exit permanently spent one of
/// the connector's 128 retention slots, a late connector frame for the
/// removed stream failed the whole session (`UNKNOWN_STREAM`,
/// `INVALID_RESET`), and an exit taken during a rotation freeze dropped a
/// roster member and lost the session ("rotation fence rosters differ").
/// Instead the entry stays in `pending` -- a roster member like any other --
/// and is driven to the same two proofs a completed exchange has: the
/// relay's own direction ended and acknowledged, the connector's ended and
/// acknowledged.  It then becomes a [`UnaryTombstone`] and is forgotten under
/// the M7-C92 rule.
///
/// That state is [`UnaryExchange`] (abandonment, and the relay RESET that
/// replaces an undispatched exchange's DATA and FIN) together with
/// [`UnaryConnector`] (the connector's admission and its own terminal).
impl PendingEcho {
    /// The caller checked the cumulative length and reserved this fragment.
    /// Most replies fit a single frame. If the canary crosses the boundary,
    /// avoid doubling an already large buffer for its short suffix.
    pub(super) fn append_response(&mut self, fragment: Vec<u8>, limit: usize) {
        let body = &mut self.response_body;
        debug_assert!(body.len().saturating_add(fragment.len()) <= limit);
        if body.is_empty() {
            *body = fragment;
        } else {
            if body.len() + fragment.len() > body.capacity()
                && body.capacity().saturating_mul(2) > limit
            {
                body.reserve_exact(limit - body.len());
            }
            body.extend_from_slice(&fragment);
        }
    }

    /// The execution outcome of an echo whose wait ended without an answer
    /// (the operation timeout or its session ending), task row M6-C205.
    /// The connector can run a unary echo only on the relay's DATA and FIN,
    /// and `dispatched` is set only once both are queued, so an echo that is
    /// not `dispatched` provably did not run: `not_dispatched`.  Once they
    /// are queued the device may have run it, whatever happened afterwards:
    /// `unknown`.
    pub(super) fn interrupted_execution(&self) -> &'static str {
        if self.exchange.dispatched() {
            "unknown"
        } else {
            "not_dispatched"
        }
    }

    /// The relay->connector sequence this exchange has emitted: its FIN once
    /// DATA and FIN are queued, its RESET when an abandoned exchange was
    /// ended before dispatch, nothing otherwise.
    pub(super) fn relay_last_emitted(&self) -> u64 {
        if self.exchange.dispatched() {
            UNARY_ECHO_FIN_SEQUENCE
        } else if self.exchange.relay_reset() {
            UNARY_ECHO_RESET_SEQUENCE
        } else {
            0
        }
    }
}

/// Owner-side identity of one unary echo OPEN, kept so the relay can issue
/// the owner `STREAM_FORGET` that releases the connector's OPEN journal entry
/// and retained stream (task row M7-C92).
///
/// A unary echo is a fixed two-frame relay->connector exchange: DATA at
/// [`UNARY_ECHO_DATA_SEQUENCE`] carrying the whole body, then FIN at
/// [`UNARY_ECHO_FIN_SEQUENCE`]; the relay sends nothing else in that
/// direction.  Its final sender cursor is therefore fully determined by the
/// body length, the OPEN's windows and the connector's cumulative ACK, which
/// is what this records.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct UnaryForgetIdentity {
    /// The OPEN's own message ID; a REJECTED is matched on it, never on the
    /// stream ID alone.
    pub(super) open_message_id: String,
    pub(super) body_len: u64,
    pub(super) initial_send_window: u64,
    pub(super) initial_receive_window: u64,
    /// Highest cumulative ACK of the relay->connector direction the
    /// connector has sent, from any DATA, FIN or ACK frame on this stream.
    pub(super) peer_acked: u64,
    /// The connector->relay sequence received through the connector's FIN,
    /// recorded at completion for a drain acknowledgement (M7-C93).
    pub(super) response_sequence: u64,
}

pub(super) const UNARY_ECHO_DATA_SEQUENCE: u64 = 1;
pub(super) const UNARY_ECHO_FIN_SEQUENCE: u64 = 2;
/// The relay's RESET for an abandoned unary echo that was never dispatched
/// (task row M7-C94): the first and only frame of its direction.
pub(super) const UNARY_ECHO_RESET_SEQUENCE: u64 = 1;
/// The margin above the derived bound an abandoned unary echo may wait for
/// its terminal proofs (task row M7-C94; see `unary_abandon_bound`).
pub(super) const UNARY_ABANDON_MARGIN: Duration = Duration::from_secs(10);
pub(super) const UNARY_ABANDON_TIMEOUT_REASON: &str = "UNARY_ABANDON_TIMEOUT";

/// A unary echo that has left `session.pending` but whose connector-side
/// OPEN journal entry (and, once admitted, its terminal stream) still awaits
/// the owner's `STREAM_FORGET`.
///
/// Before M7-C92 nothing retained this, so the relay never forgot a unary
/// echo and the connector's 128-entry OPEN retention filled after 128
/// requests.  An entry is created only on the two exits whose connector
/// state is fully proved: a completed exchange (the connector's FIN was
/// received contiguously, delivered to the consumer and acknowledged) and a
/// REJECTED OPEN.  It is forgotten under exactly the rules
/// `flush_owner_stream_forgets` applies to M2 streams.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct UnaryTombstone {
    pub(super) operation_id: String,
    pub(super) evidence: UnaryTombstoneEvidence,
    /// Set when the echo left `pending` while a rotation's writer was frozen:
    /// it was then a member of that attempt's immutable QUIESCE roster, so
    /// the fence snapshot and drain acknowledgements for that snapshot must
    /// still name it (task row M7-C93).  Admission is paused while frozen,
    /// so every pending entry of a frozen session is in its roster.
    pub(super) frozen_snapshot_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum UnaryTombstoneEvidence {
    /// The connector admitted the OPEN and the exchange completed.
    Completed(UnaryForgetIdentity),
    /// The connector answered the OPEN with REJECTED; it holds at most a
    /// journal entry and no stream, so the proof is the no-stream state.
    Rejected,
    /// An abandoned exchange the relay ended with RESET at sequence 1 before
    /// dispatch; the connector ended its own direction too (task row M7-C94).
    RelayReset(UnaryForgetIdentity),
}

impl UnaryTombstone {
    /// The last sequence this tombstone's echo reached in `direction`: the
    /// relay's FIN and the connector's FIN for a completed exchange, nothing
    /// for a rejected OPEN.
    pub(super) fn fence_sequence(&self, direction: Direction) -> u64 {
        match (&self.evidence, direction) {
            (UnaryTombstoneEvidence::Completed(_), Direction::RelayToConnector) => {
                UNARY_ECHO_FIN_SEQUENCE
            }
            (UnaryTombstoneEvidence::Completed(identity), Direction::ConnectorToRelay)
            | (UnaryTombstoneEvidence::RelayReset(identity), Direction::ConnectorToRelay) => {
                identity.response_sequence
            }
            (UnaryTombstoneEvidence::RelayReset(_), Direction::RelayToConnector) => {
                UNARY_ECHO_RESET_SEQUENCE
            }
            (UnaryTombstoneEvidence::Rejected, _) => 0,
        }
    }

    /// The owner sender identity awaiting the connector's cumulative ACK of
    /// the relay's terminal, if this tombstone has one.
    pub(super) fn identity_mut(&mut self) -> Option<&mut UnaryForgetIdentity> {
        match &mut self.evidence {
            UnaryTombstoneEvidence::Completed(identity)
            | UnaryTombstoneEvidence::RelayReset(identity) => Some(identity),
            UnaryTombstoneEvidence::Rejected => None,
        }
    }

    /// The owner sender evidence a `STREAM_FORGET` for this operation carries,
    /// or `None` while it may not yet be sent.  A completed exchange waits for
    /// the connector's cumulative ACK of the relay's FIN: the owner may not
    /// assert a terminal it has not seen acknowledged, and the connector
    /// validates exactly that (`peer_acked == last_emitted`, no replay floor).
    pub(super) fn final_state(&self, stream_id: u64) -> Option<ResumeDirectionState> {
        match &self.evidence {
            UnaryTombstoneEvidence::Rejected => Some(ResumeDirectionState {
                stream_id,
                ..ResumeDirectionState::default()
            }),
            UnaryTombstoneEvidence::Completed(identity) => {
                if identity.peer_acked < UNARY_ECHO_FIN_SEQUENCE {
                    return None;
                }
                let snapshot = tunnel_protocol::sequence::DirectionSnapshot {
                    last_emitted: UNARY_ECHO_FIN_SEQUENCE,
                    peer_acked: UNARY_ECHO_FIN_SEQUENCE,
                    recv_contiguous: 0,
                    delivered_contiguous: 0,
                    send_credit: identity.initial_send_window,
                    sent_bytes: identity.body_len,
                    receive_credit: identity.initial_receive_window,
                    received_bytes: 0,
                    send_terminal: Some(tunnel_protocol::sequence::Terminal::Fin),
                    send_terminal_sequence: Some(UNARY_ECHO_FIN_SEQUENCE),
                    receive_terminal: None,
                    receive_terminal_sequence: None,
                    replay_floor: None,
                    replay_bytes: 0,
                    reorder_frames: 0,
                    reorder_bytes: 0,
                };
                ResumeDirectionState::from_sequence_snapshot(stream_id, &snapshot).ok()
            }
            UnaryTombstoneEvidence::RelayReset(identity) => {
                if identity.peer_acked < UNARY_ECHO_RESET_SEQUENCE {
                    return None;
                }
                let snapshot = tunnel_protocol::sequence::DirectionSnapshot {
                    last_emitted: UNARY_ECHO_RESET_SEQUENCE,
                    peer_acked: UNARY_ECHO_RESET_SEQUENCE,
                    recv_contiguous: 0,
                    delivered_contiguous: 0,
                    send_credit: identity.initial_send_window,
                    sent_bytes: 0,
                    receive_credit: identity.initial_receive_window,
                    received_bytes: 0,
                    send_terminal: Some(tunnel_protocol::sequence::Terminal::Reset(
                        tunnel_protocol::reset_reason::CANCELLED,
                    )),
                    send_terminal_sequence: Some(UNARY_ECHO_RESET_SEQUENCE),
                    receive_terminal: None,
                    receive_terminal_sequence: None,
                    replay_floor: None,
                    replay_bytes: 0,
                    reorder_frames: 0,
                    reorder_bytes: 0,
                };
                ResumeDirectionState::from_sequence_snapshot(stream_id, &snapshot).ok()
            }
        }
    }
}

pub(super) struct DeviceChallenge {
    pub(super) message_id: String,
    pub(super) stream_id: u64,
    pub(super) service_id: String,
    pub(super) challenge_id: String,
    pub(super) nonce: String,
    pub(super) permission_digest: String,
    pub(super) grant_revision: u64,
    pub(super) received_at: Instant,
    pub(super) lifetime: Duration,
}

impl DeviceChallenge {
    /// Called once, after all authorization checks. Move the fields used
    /// only by the reply. A later expiry or queue refusal still needs the
    /// original stream, challenge ID and grant revision for invalidation.
    pub(super) fn take_confirmation(
        &mut self,
        key: &SessionKey,
        remaining_ms: u64,
    ) -> ControlMessage {
        wire::authorization_confirmed(wire::AuthorizationConfirmation {
            reply_to: std::mem::take(&mut self.message_id),
            session_id: &key.session_id,
            epoch: key.epoch,
            stream_id: self.stream_id,
            challenge_id: &self.challenge_id,
            nonce: std::mem::take(&mut self.nonce),
            permission_digest: std::mem::take(&mut self.permission_digest),
            grant_revision: self.grant_revision,
            remaining_ms,
        })
    }
}

/// The relay starts its admission timer after verification. The exit
/// starts its timer before it even queues the challenge. Only the time
/// spent inside the relay is known to have elapsed on both clocks.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ConfirmationBudget {
    pub(super) relay_ms: u64,
    pub(super) exit_ms: u64,
}

impl ConfirmationBudget {
    pub(super) fn new(lifetime: Duration, elapsed: Duration, authority_left: Duration) -> Self {
        let limit = lifetime.min(authority_left).min(AUTHORIZATION_LIFETIME);
        let relay_ms = lifetime.saturating_sub(elapsed).min(limit).as_millis() as u64;
        // Round down at the relay first. Even with zero transit time the
        // exit deadline cannot exceed the relay's. Never restore time to an
        // earlier grant, token, lease, or credential expiry.
        let exit_ms = if relay_ms == 0 {
            0
        } else {
            Duration::from_millis(relay_ms)
                .saturating_add(elapsed)
                .min(limit)
                .as_millis() as u64
        };
        Self { relay_ms, exit_ms }
    }
}

pub(super) enum ResponseFrameUpdate {
    Accepted,
    Complete {
        body: Vec<u8>,
        response: oneshot::Sender<EchoOutcome>,
        operation_id: String,
    },
    Invalid,
}

pub(super) type ChallengeAuthority = (
    Option<GrantSnapshot>,
    Option<tunnel_catalog::OwnerClaim>,
    Option<DeviceIdentity>,
    Option<Instant>,
);
pub(super) type ChallengeAuthorizationResult = Result<ChallengeAuthority, String>;

pub(super) type RegisterResolvedResult = Result<
    (
        DeviceIdentity,
        tunnel_catalog::OwnerClaim,
        Option<AttachmentTicket>,
    ),
    RegisterControlFailure,
>;

pub(super) enum RegisterControlFailure {
    /// The device's tenant, to find the session that stands.
    OwnerBusy(Uuid),
    Relay(RelayError),
    RelayAfterOwnerClaim(RelayError),
}

impl From<RelayError> for RegisterControlFailure {
    fn from(error: RelayError) -> Self {
        Self::Relay(error)
    }
}
pub(super) type AttachResolvedResult = Result<
    (
        Option<DeviceIdentity>,
        Option<tunnel_catalog::OwnerClaim>,
        Option<ConsumedAttachmentTicket>,
    ),
    String,
>;

#[derive(Clone)]
pub(super) struct Ticket {
    pub(super) value: String,
    pub(super) tenant_id: Uuid,
    pub(super) device_id: Uuid,
    pub(super) spki: String,
    pub(super) session_id: String,
    pub(super) epoch: u64,
    pub(super) generation: u64,
    pub(super) welcome_message_id: String,
    pub(super) connection_id: String,
    pub(super) issued_at_wall: chrono::DateTime<Utc>,
    pub(super) expires_at_wall: chrono::DateTime<Utc>,
    pub(super) expires_at: Instant,
    /// Changed only by [`Ticket::transition`].
    pub(super) phase: TicketPhase,
    pub(super) owner: OwnerToken,
    /// Which data socket the ticket admits and, for a candidate, the
    /// protocol purpose it was issued for.  Relay memory only: neither the
    /// catalog record nor any wire message is built from it.
    pub(super) kind: TicketKind,
    /// The catalog purpose is kept separately from the protocol enum because
    /// initial attachment is not a rotation purpose.  It is part of the
    /// authoritative consume binding and never appears in diagnostics.
    pub(super) catalog_purpose: String,
    pub(super) binding_digest: String,
    pub(super) locator_digest: String,
    pub(super) authority: TicketAuthority,
}

/// Where a data-attachment ticket is between being issued and leaving the
/// actor's table.  A ticket that was consumed, refused for good, expired or
/// fenced is removed from the table; it has no phase of its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TicketPhase {
    /// Issued to the device and not presented, or presented and rolled back.
    Issued,
    /// Presented; its identity, owner and catalog checks are in flight.  A
    /// second presentation is refused while this lasts.
    Consuming,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TicketEvent {
    /// The device presented the ticket on a data socket.
    BeginConsume,
    /// The checks passed but the attachment itself was refused: the ticket
    /// may be presented again.
    RollBack,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IllegalTicketTransition {
    pub(super) phase: TicketPhase,
    pub(super) event: TicketEvent,
}

impl TicketPhase {
    pub(super) fn on_event(self, event: TicketEvent) -> Result<Self, IllegalTicketTransition> {
        match (self, event) {
            (Self::Issued, TicketEvent::BeginConsume) => Ok(Self::Consuming),
            (Self::Consuming, TicketEvent::RollBack) => Ok(Self::Issued),
            (phase, event) => Err(IllegalTicketTransition { phase, event }),
        }
    }
}

/// Which data socket a ticket admits.
///
/// The protocol's [`DataAttachmentPurpose`] names only replacement sockets,
/// so it lives in the candidate variant: an initial ticket has no purpose to
/// carry, where it used to hold `RotationCandidate` as a placeholder that
/// every reader had to skip by checking the kind first (task row M6-C278
/// item 7).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum TicketKind {
    /// A session's first data socket.
    Initial,
    /// A data socket attached after an idle park. Same attachment path as
    /// [`Self::Initial`], but a refused ticket does not close the session.
    Wake,
    /// A replacement data socket for a rotation or recovery attempt, with
    /// the purpose sent in its `ROTATE_PREPARE` or `RECOVERY_BEGIN`.
    Candidate(DataAttachmentPurpose),
}

impl TicketKind {
    /// The purpose of a candidate ticket; an initial ticket has none.
    pub(super) fn candidate_purpose(&self) -> Option<&DataAttachmentPurpose> {
        match self {
            Self::Initial | Self::Wake => None,
            Self::Candidate(purpose) => Some(purpose),
        }
    }
}

/// Who holds the authoritative copy of a ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TicketAuthority {
    /// This relay alone: the ticket exists only in the actor's table.
    Relay,
    /// The catalog: the ticket is also consumed there, atomically, against
    /// its full binding.
    Catalog,
}

impl Ticket {
    /// The only place a ticket's phase changes.
    pub(super) fn transition(&mut self, event: TicketEvent) -> Result<(), IllegalTicketTransition> {
        self.phase = self.phase.on_event(event)?;
        Ok(())
    }

    pub(super) fn is_consuming(&self) -> bool {
        self.phase == TicketPhase::Consuming
    }

    pub(super) fn is_candidate(&self) -> bool {
        self.kind.candidate_purpose().is_some()
    }

    pub(super) fn is_catalog_backed(&self) -> bool {
        self.authority == TicketAuthority::Catalog
    }

    pub(super) fn scope(&self) -> DeviceScope {
        DeviceScope::new(self.tenant_id, self.device_id)
    }

    pub(super) fn catalog_binding(&self) -> AttachmentTicketBinding {
        AttachmentTicketBinding {
            tenant_id: self.tenant_id,
            device_id: self.device_id,
            spki_fingerprint: self.spki.clone(),
            owner: self.owner.clone(),
            generation: self.generation,
            connection_id: self.connection_id.clone(),
            purpose: self.catalog_purpose.clone(),
            binding_digest: self.binding_digest.clone(),
        }
    }
}

/// The owner-fence handshake of one device session.
///
/// M7 cluster profile is selected by the optional cluster configuration;
/// M1/M2 development sessions retain their existing local ticket path and
/// need no fence.  Owner fencing is a persistent session latch.  Its bounded
/// deadline exists only while waiting for the initial OWNER_FENCED
/// acknowledgement; ongoing dispatch freshness remains challenge-bound
/// authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum OwnerFencing {
    /// Not a cluster-profile session: there is no fence to acknowledge.
    NotRequired,
    /// OWNER_FENCE was queued to the connector; nothing is dispatched until
    /// its exact acknowledgement arrives, which must be before `deadline`.
    AwaitingAck {
        fence: OwnerFence,
        deadline: Instant,
    },
    /// The connector acknowledged `fence` with `ack`.
    Fenced { fence: OwnerFence, ack: OwnerFenced },
}

/// Why an OWNER_FENCED was refused.  Each closes the session with its code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OwnerFenceRefusal {
    /// The session has no fence to acknowledge.
    Unexpected,
    /// The acknowledgement does not echo the fence that was sent.
    Context,
    /// A second, different acknowledgement of an already acknowledged fence.
    Duplicate,
    /// The acknowledgement arrived at or after the handshake deadline.
    Deadline,
}

impl OwnerFenceRefusal {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Unexpected => "UNEXPECTED_OWNER_FENCED",
            Self::Context => "OWNER_FENCE_CONTEXT",
            Self::Duplicate => "OWNER_FENCE_DUPLICATE",
            Self::Deadline => "OWNER_FENCE_DEADLINE",
        }
    }
}

/// What an accepted OWNER_FENCED did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OwnerFenceAccepted {
    /// The session is now fenced.
    Committed,
    /// An exact repeat of the acknowledgement already committed.
    Repeated,
}

impl OwnerFencing {
    /// Whether this is a cluster-profile session.
    pub(super) fn is_cluster(&self) -> bool {
        !matches!(self, Self::NotRequired)
    }

    /// The fence is not outstanding: none is required, or it was
    /// acknowledged.
    pub(super) fn is_settled(&self) -> bool {
        !matches!(self, Self::AwaitingAck { .. })
    }

    /// A cluster-profile session whose fence the connector acknowledged.
    pub(super) fn is_acknowledged(&self) -> bool {
        matches!(self, Self::Fenced { .. })
    }

    /// A cluster-profile session still waiting for OWNER_FENCED: nothing may
    /// be dispatched to it.
    pub(super) fn is_awaiting_ack(&self) -> bool {
        matches!(self, Self::AwaitingAck { .. })
    }

    /// The handshake deadline passed with no acknowledgement.
    pub(super) fn handshake_expired(&self, now: Instant) -> bool {
        matches!(self, Self::AwaitingAck { deadline, .. } if now >= *deadline)
    }

    /// The only place the handshake changes state: commit the connector's
    /// exact OWNER_FENCED acknowledgement.  The handshake deadline is
    /// consumed only before this transition; `now` is read only when the
    /// deadline is what decides.
    pub(super) fn on_owner_fenced(
        &mut self,
        fenced: OwnerFenced,
        now: impl FnOnce() -> Instant,
    ) -> Result<OwnerFenceAccepted, OwnerFenceRefusal> {
        match self {
            Self::NotRequired => Err(OwnerFenceRefusal::Unexpected),
            Self::AwaitingAck { fence, .. } | Self::Fenced { fence, .. }
                if fenced.validate_context(fence).is_err() =>
            {
                Err(OwnerFenceRefusal::Context)
            }
            Self::Fenced { ack, .. } => {
                if *ack == fenced {
                    Ok(OwnerFenceAccepted::Repeated)
                } else {
                    Err(OwnerFenceRefusal::Duplicate)
                }
            }
            Self::AwaitingAck { fence, deadline } => {
                if now() >= *deadline {
                    return Err(OwnerFenceRefusal::Deadline);
                }
                *self = Self::Fenced {
                    fence: fence.clone(),
                    ack: fenced,
                };
                Ok(OwnerFenceAccepted::Committed)
            }
        }
    }

    /// A cluster-profile session whose fence for `key` and `owner` was
    /// acknowledged.
    #[cfg(test)]
    pub(super) fn fenced_for_test(key: &SessionKey, owner: &OwnerToken) -> Self {
        let fence = Self::fence_for_test(key, owner);
        let ack = OwnerFenced::from_fence(wire::random_token(), &fence);
        Self::Fenced { fence, ack }
    }

    /// A cluster-profile session whose fence for `key` and `owner` is still
    /// unacknowledged, with a deadline no test reaches.
    #[cfg(test)]
    pub(super) fn awaiting_ack_for_test(key: &SessionKey, owner: &OwnerToken) -> Self {
        Self::AwaitingAck {
            fence: Self::fence_for_test(key, owner),
            deadline: Instant::now() + Duration::from_secs(3_600),
        }
    }

    #[cfg(test)]
    pub(super) fn fence_for_test(key: &SessionKey, owner: &OwnerToken) -> OwnerFence {
        match wire::owner_fence(
            &key.session_id,
            key.epoch,
            &runtime::owner_id(owner),
            20_000,
        ) {
            ControlMessage::OwnerFence(fence) => fence,
            _ => unreachable!("owner_fence always returns OWNER_FENCE"),
        }
    }
}

pub(super) struct DataCarrier {
    pub(super) context: CarrierContext,
    pub(super) tx: mpsc::Sender<DataOutbound>,
    /// One marker per physical registration. Never reused by a successor.
    pub(super) disconnecting: Arc<AtomicBool>,
}

impl DataCarrier {
    /// Stop admitting work as soon as this socket announces its exit.
    /// Existing streams still use closing_for_disconnect to order a real
    /// writer refusal against the matching disconnect command.
    pub(super) fn accepts_open(&self) -> bool {
        !self.disconnecting.load(Ordering::Acquire) && !self.tx.is_closed()
    }

    pub(super) fn accepts_open_for(&self, session: &DeviceSession) -> bool {
        self.accepts_open()
            && self.context.session_id == session.key.session_id
            && self.context.epoch == session.key.epoch
            && self.context.generation == session.generation
            && self.context.connection_id == session.connection_id
    }

    pub(super) fn closing_for_disconnect(&self) -> bool {
        self.tx.is_closed() && self.disconnecting.load(Ordering::Acquire)
    }
}

impl DeviceSession {
    pub(super) fn owner_id(&self) -> &str {
        self.owner_id
            .get_or_init(|| runtime::owner_id(&self.owner).into_boxed_str())
    }

    pub(super) fn settling_opens(&self) -> bool {
        self.rotation
            .as_ref()
            .is_some_and(|rotation| rotation.pending_recovery.is_some())
    }

    /// For a settled, empty session only authority work can be due. A
    /// preparing rotation, unflushed frame, open handshake, armed deadline
    /// or uncertain owner always takes the full ordered path below.
    pub(super) fn only_authority_due(&self, now: Instant) -> bool {
        self.only_authority_or_rotation_due()
            && !self.rotation_is_due(now)
            && self.rotation_deferred_since.is_none()
            && self.rotation_unready_since.is_none()
            && self.freeze_timing.is_idle()
    }

    pub(super) fn rotation_is_due(&self, now: Instant) -> bool {
        self.rotation.as_ref().is_some_and(|rotation| {
            now.saturating_duration_since(self.last_rotation)
                >= Duration::from_millis(rotation.state.config().rotation_interval_ms)
        })
    }

    /// As [`Self::only_authority_due`], and a rotation that has not begun may
    /// be due too: it can wait.
    pub(super) fn only_authority_or_rotation_due(&self) -> bool {
        self.only_authority_streams_or_rotation_due()
            && self.streams.is_empty()
            && self.unary_tombstones.is_empty()
            && self.owed_acks.is_empty()
            && self.late_resets.is_empty()
            && self.http_credit_waiting.is_empty()
            && self.terminal_fin_failed_at.is_empty()
            && !self.owner_forget_deadline.is_armed()
            && !self.flow_control_owed_deadline.is_armed()
            && !self.terminal_fin_failure_deadline.is_armed()
    }

    /// As [`Self::only_authority_or_rotation_due`], but the session may have
    /// streams, and what is owed for them. A unary echo is none: it takes its
    /// answer without a permission.
    pub(super) fn only_authority_streams_or_rotation_due(&self) -> bool {
        !self.closed
            && !self.http_freeze_published
            && self.owner_fencing.is_settled()
            && !self.lease_maintenance.is_outcome_unknown()
            && self.pending.is_empty()
            && self.rotation.as_ref().is_none_or(|rotation| {
                rotation.state.phase() == RotationPhase::Active
                    && rotation.attempt.is_none()
                    && rotation.pending_ticket.is_none()
                    && rotation.barrier_rx.is_none()
                    && rotation.recovery.is_none()
                    && rotation.candidate.is_none()
            })
    }

    /// Whether a check of this session may be asked again if it got no answer
    /// and the session can't be held just then, mostly because its data
    /// connection is being replaced. Not with a unary echo, which takes its
    /// answer without a permission, nor in a recovery or an owner change.
    ///
    /// A new phase or fence has to be judged here before it compiles.
    pub(super) fn may_be_checked_again(&self) -> bool {
        let owned = match self.owner_fencing {
            OwnerFencing::NotRequired | OwnerFencing::Fenced { .. } => true,
            OwnerFencing::AwaitingAck { .. } => false,
        };
        let recovers = self.rotation.as_ref().is_some_and(|rotation| {
            rotation.recovery.is_some()
                || match rotation.state.phase() {
                    RotationPhase::Active
                    | RotationPhase::Preparing
                    | RotationPhase::Quiescing
                    | RotationPhase::Draining
                    | RotationPhase::Committing
                    | RotationPhase::Retiring
                    | RotationPhase::Aborting => false,
                    RotationPhase::Recovering | RotationPhase::Closed => true,
                }
        });
        !self.closed && owned && !recovers && self.pending.is_empty()
    }

    pub(super) fn mark_freeze(&mut self, step: FreezeStep) {
        if !self.freeze_timing.is_idle() {
            let now = self.byte_totals_now();
            // A step alone never ends a freeze, so there is no report.
            let _ = self.freeze_timing.on_event(FreezeEvent::Step(step, now));
        }
    }

    pub(super) fn byte_totals_now(&self) -> warm::ByteTotals {
        self.queue_budget.pressure().byte_totals(monotonic_millis())
    }

    /// Until when this session's attached candidate may still warm.
    pub(super) fn warm_deadline_ms(&self) -> Option<u64> {
        let candidate = self.rotation.as_ref()?.candidate.as_ref()?;
        self.warm.deadline_ms(&candidate.context.connection_id)
    }

    /// Whether this session counts towards
    /// [`MAX_SCHEDULED_ROTATIONS_PREPARING`]. Warming has its own permits.
    pub(super) fn holds_preparing_slot(&self) -> bool {
        self.rotation
            .as_ref()
            .is_some_and(|rotation| rotation.state.phase() == RotationPhase::Preparing)
            && self.warm_deadline_ms().is_none()
    }

    pub(super) fn supports_data_recovery(&self) -> bool {
        self.profile.supports_rotation() && self.rotation.is_some()
    }

    pub(super) fn active_disconnect_pending(&self) -> bool {
        self.supports_data_recovery()
            && self
                .active_carrier
                .as_ref()
                .is_some_and(DataCarrier::closing_for_disconnect)
    }

    /// The actor holds a control sender throughout a live session. A slot
    /// reserved by PREPARE has no writer yet, and the retired writer leaves
    /// the actor before the transport has necessarily finished closing.
    pub(super) fn attached_sockets(&self) -> u8 {
        1 + u8::from(self.active_carrier.is_some())
            + u8::from(
                self.rotation
                    .as_ref()
                    .is_some_and(|r| r.candidate.is_some()),
            )
    }

    /// The active data socket's writer, present exactly while the session
    /// has an active carrier.
    pub(super) fn data_tx(&self) -> Option<&mpsc::Sender<DataOutbound>> {
        self.active_carrier.as_ref().map(|carrier| &carrier.tx)
    }

    /// Make `tx` the active data socket's writer, on a carrier named by the
    /// session's own generation and connection id.
    #[cfg(test)]
    pub(super) fn attach_data_for_test(&mut self, tx: mpsc::Sender<DataOutbound>) {
        self.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: CarrierContext::new(
                self.key.session_id.clone(),
                self.key.epoch,
                self.generation,
                self.connection_id.clone(),
            ),
            tx,
        });
    }
}

/// Typed close reason when a session would owe more relay ACKs than
/// `RelayActor::owed_ack_limit` (review of #199).
pub(super) const FLOW_CONTROL_OWED_LIMIT: &str = "FLOW_CONTROL_OWED_LIMIT";

/// One relay ACK a live data carrier refused for backpressure (task row
/// M6-C160).  An ACK is cumulative and idempotent, so a later ACK for the
/// same stream on the same carrier supersedes it; it is retried on the carrier
/// the acknowledged frame arrived on, and dropped once that carrier's
/// receiver is gone, exactly as an ACK already queued on a dying carrier is.
#[derive(Clone, Debug)]
pub(super) struct OwedAck {
    pub(super) tx: mpsc::Sender<DataOutbound>,
    pub(super) generation: u64,
    pub(super) sequence: u64,
}

#[derive(Clone, Debug)]
pub(super) struct PendingOwnerForget {
    /// Stable across control-queue retries. A retry must not create a second
    /// authenticated identity for the same retained stream.
    pub(super) message_id: String,
    pub(super) operation_id: String,
    pub(super) direction: Direction,
    pub(super) final_state: ResumeDirectionState,
}

pub(super) struct M2Stream {
    /// The connector's OPEN message ID is retained so a REJECTED response
    /// can be correlated to the one still-pending admission.  Operation and
    /// stream IDs alone are insufficient once a terminal/tombstone is kept.
    pub(super) open_message_id: String,
    pub(super) operation_id: String,
    /// Request identity forwarded from a peer consumer.  It lets a typed
    /// membership-expiry diagnostic be correlated to this exact logical
    /// stream without retaining payloads.
    pub(super) request_id: Option<String>,
    pub(super) service_id: Uuid,
    pub(super) consumer: AuthenticatedConsumer,
    pub(super) grant: grant_digests::StreamGrant,
    pub(super) sequence: StreamState,
    pub(super) response_bytes: Vec<u8>,
    pub(super) response_records:
        tunnel_protocol::StreamQueue<oneshot::Sender<Result<Vec<u8>, EchoOutcome>>>,
    /// Records already dispatched to the connector whose owner-side waiters
    /// were failed by an owner-initiated close or authorization revocation.
    /// The connector may still answer each of them; exactly this many late
    /// response records are discarded on the retained tombstone instead of
    /// being treated as unsolicited (`INVALID_SEQUENCE`).  Any further record
    /// is still a protocol failure.
    pub(super) orphaned_response_records: usize,
    /// Consumed echo response bytes held for the next cumulative update.
    /// Separate from already advertised credit that a successor must reissue.
    pub(super) echo_credit_owed: u64,
    /// This stream's whole connector-to-relay receive credit must be
    /// advertised again on the active carrier. A scheduled rotation or
    /// retained recovery can lose an update queued on the previous socket.
    /// The actor tick retries until the successor accepts it.
    pub(super) credit_reissue_pending: bool,
    /// Late response records discarded through the orphan allowance.
    pub(super) late_response_records: u64,
    pub(super) send_bytes: usize,
    pub(super) receive_bytes: usize,
    pub(super) opened_at: Instant,
    pub(super) authorized_until: Option<Instant>,
    pub(super) consumer_expires_at: chrono::DateTime<Utc>,
    pub(super) challenge_id: Option<String>,
    pub(super) authorization_in_flight: bool,
    pub(super) authorization_started_at_ms: Option<u64>,
    pub(super) authorization_deadline_ms: Option<u64>,
    pub(super) authorization_admission_deadline_ms: Option<u64>,
    pub(super) pending_records: tunnel_protocol::StreamQueue<PendingConsumerRecord>,
    pub(super) pending_record_bytes: usize,
    /// Bytes charged to the session-wide retained/reorder/application budget.
    /// This covers deferred consumer records, response reassembly and the
    /// sequence replay/reorder state; socket queue charges are separate and
    /// released when a writer takes ownership.
    pub(super) budget_bytes: usize,
    pub(super) terminal: bool,
    /// A relay->connector terminal frame (relay FIN or the reply to a peer
    /// FIN/RESET) that arrived while the relay writer was frozen at its
    /// rotation fence.  It is held behind any deferred application records and
    /// emitted after COMMITTED on the activated carrier with the continuing
    /// sequence, or resumed on the old carrier after a coordinated ABORTED.
    /// docs/protocol.md "Freeze each writer": a frozen writer emits no
    /// sequenced frame, so the terminal waits rather than being dropped or
    /// emitted on the old carrier.
    pub(super) pending_terminal: Option<Terminal>,
    /// The relay attempted to close this stream but could not publish its
    /// terminal FIN. This debt is separate from owner FORGET queue debt so an
    /// unrelated successful FORGET cannot clear its fail-closed deadline.
    pub(super) terminal_fin_failure: bool,
    /// Whether an authorization refresh is still evaluated on its merits now
    /// that the relay has ended this stream (see [`CleanCloseRefresh`], task
    /// row E1-27).  It never decides the answer.
    pub(super) clean_close: CleanCloseRefresh,
    /// Admission of this exact OPEN (see [`StreamAdmission`]).
    ///
    /// The OPEN is pending only until the connector acknowledges it.  A later
    /// REJECTED with the same operation must not reclaim an admitted stream.
    ///
    /// The public registration can disappear before OPENED is observed.  The
    /// OPEN remains live until the owner proves either rejection or admission;
    /// after admission the relay emits a real local FIN/RESET before FORGET.
    ///
    /// A close that arrives while the OPEN is still pending may supply a
    /// typed cause.  It is applied to the deferred terminal transition once
    /// the connector admits the stream; a rejected OPEN never has a terminal.
    pub(super) admission: StreamAdmission,
    /// The head of the bounded relay-to-connector FIFO is parked because the
    /// connector has not advertised enough cumulative send credit for the
    /// complete record.  This is set only by the credit admission decision
    /// and cleared only when that record is finally admitted, so a close can
    /// attribute a delayed-credit terminal without inspecting queue depth.
    /// It is payload-free and never changes when a record is emitted.
    pub(super) credit_held: bool,
    pub(super) closed: CancellationToken,
    /// The public WebSocket upgrade must claim admission in the shared
    /// state by this deadline. Expire unclaimed slots even if Hyper never
    /// runs the upgrade callback.
    pub(super) admission_deadline: Instant,
    /// Closed payload-free authorization cause retained for the bounded
    /// diagnostic snapshot.  This is one failure marker, never a history.
    pub(super) authorization_failure_code: Option<&'static str>,
    /// Only HTTP and filesystem streams need the raw adapter's trackers,
    /// watchers and response queues. See `actor_http_stream`.
    pub(super) http: Option<Box<HttpStreamState>>,
    /// The consumer-facing code of the connector's exact refusal of this
    /// stream's OPEN, shared with the consumer registration and set once,
    /// before `closed` is cancelled (task row M6-C210).
    pub(super) open_refusal: StreamOpenRefusal,
}

impl M2Stream {
    /// The sequence has committed a writer slot. Neither a pending FIN
    /// nor the old refusal deadline may survive a published RESET.
    pub(super) fn terminal_published(&mut self, generation: u64) {
        let sent = self.sequence.direction(Direction::RelayToConnector);
        if let Some(http) = self.http.as_mut()
            && let Some(terminal) = sent.send_terminal()
        {
            http.note_terminal_sequenced(terminal, sent.last_emitted(), generation);
        }
        self.pending_terminal = None;
        self.terminal_fin_failure = false;
    }

    /// A parked HTTP chunk may belong to a partially transmitted request,
    /// even after every earlier byte was ACKed. Echo records stand alone.
    pub(super) fn parked_execution(&self) -> &'static str {
        if self.http.is_some()
            && self
                .sequence
                .direction(Direction::RelayToConnector)
                .sent_bytes()
                > 0
        {
            "unknown"
        } else {
            "not_dispatched"
        }
    }

    /// End the stream, and list it in its session's `ended`. Both change
    /// together here and nowhere else: a stream that is ended but not listed
    /// would keep its place on the exit for as long as the session lasts.
    pub(super) fn end(&mut self, ended: &mut BTreeSet<u64>) {
        self.terminal = true;
        ended.insert(self.sequence.stream_id());
    }
}

/// One shared allocation for the actor and its adapter. Claiming the
/// registration, refusing OPEN and reporting a terminal cause are three
/// independent events. None implies either of the others.
#[derive(Default)]
pub(crate) struct StreamOpenRefusalState {
    // Only polled by the actor. The stream's separate `closed` token
    // still wakes tasks on cancellation.
    claimed: AtomicBool,
    pub(super) open: std::sync::OnceLock<&'static str>,
    pub(super) terminal: std::sync::OnceLock<StreamTerminalCause>,
    /// Request bytes went ahead of an OPENED that has yet to come, so a
    /// refusal can still arrive after the reset of those bytes.  True while
    /// an [`UndecidedOpen`] lives.
    pub(super) undecided: AtomicBool,
    listening: AtomicBool,
    wait: std::sync::OnceLock<Box<OpenWait>>,
}

/// Only allocate a notification and a deadline when the adapter
/// actually waits for the control socket after a RESET.
#[derive(Default)]
struct OpenWait {
    grace: std::sync::OnceLock<tokio::time::Instant>,
    decided: tokio::sync::Notify,
}

/// Held by a stream whose request left ahead of its OPENED.  Dropped at the
/// OPENED, and with the stream.
pub(crate) struct UndecidedOpen(pub(super) StreamOpenRefusal);

impl UndecidedOpen {
    pub(crate) fn new(refusal: &StreamOpenRefusal) -> Self {
        refusal.undecided.store(true, Ordering::Release);
        Self(Arc::clone(refusal))
    }
}

impl Drop for UndecidedOpen {
    fn drop(&mut self) {
        self.0.decide();
    }
}

impl StreamOpenRefusalState {
    pub(super) fn claim_admission(&self) {
        self.claimed.store(true, Ordering::Release);
    }

    pub(super) fn admission_claimed(&self) -> bool {
        self.claimed.load(Ordering::Acquire)
    }

    /// The consumer-facing code of a connector refusal of this stream's OPEN
    /// (task row M6-C210).  This retains the `OnceLock::get` shape used by
    /// existing adapter code.
    pub(crate) fn get(&self) -> Option<&&'static str> {
        self.open.get()
    }

    pub(crate) fn set(&self, code: &'static str) -> Result<(), &'static str> {
        self.open.set(code)?;
        self.decide();
        Ok(())
    }

    fn open_wait(&self) -> &OpenWait {
        self.wait.get_or_init(Box::default)
    }

    pub(super) fn decide(&self) {
        self.undecided.store(false, Ordering::Release);
        // Pair with listen() after publishing the result. If we win,
        // the listener observes that result before sleeping. If it wins,
        // the notification is already enabled. Never allocate for an
        // uncontested OPENED, even when request bytes went ahead.
        if self.listening.swap(false, Ordering::AcqRel) {
            self.open_wait().decided.notify_waiters();
        }
    }

    // A plain store followed by a load could race a decision and miss
    // both the published result and its wake. Register after enable(),
    // then acquire any preceding decision before checking the result.
    fn listen(&self) {
        self.listening.swap(true, Ordering::AcqRel);
    }

    /// The one deadline of every wait for a word about this stream's RESET.
    /// The first to ask starts it.
    pub(crate) fn grace_ends(&self) -> tokio::time::Instant {
        *self
            .open_wait()
            .grace
            .get_or_init(|| tokio::time::Instant::now() + crate::http::forward::RESULT_STATUS_GRACE)
    }

    #[cfg(test)]
    pub(crate) fn is_undecided(&self) -> bool {
        self.undecided.load(Ordering::Acquire)
    }

    /// Resolves once this OPEN has been refused.
    pub(crate) async fn refused(&self) {
        while self.open.get().is_none() {
            let decided = self.open_wait().decided.notified();
            tokio::pin!(decided);
            decided.as_mut().enable();
            self.listen();
            if self.open.get().is_some() {
                return;
            }
            decided.await;
        }
    }

    /// Wait for a refusal still in flight on the control socket. The exit
    /// resets held early DATA on the other socket, and that reset can arrive
    /// first. There is nothing to wait for unless request bytes went ahead
    /// of an OPENED that has yet to come.
    pub(crate) async fn wait(&self) -> Option<&'static str> {
        if !self.undecided.load(Ordering::Acquire) {
            return self.open.get().copied();
        }
        let decided = self.open_wait().decided.notified();
        tokio::pin!(decided);
        // Register before the check, so a decision between them is not lost.
        decided.as_mut().enable();
        self.listen();
        if self.undecided.load(Ordering::Acquire) {
            let _ = tokio::time::timeout_at(self.grace_ends(), decided).await;
        }
        self.open.get().copied()
    }

    /// Publish an admitted stream's first typed terminal cause.  It is set
    /// before `closed` is cancelled, so an adapter woken by that token can
    /// map the actor's close without guessing from a reset or a peer EOF.
    pub(crate) fn set_terminal(
        &self,
        cause: StreamTerminalCause,
    ) -> Result<(), StreamTerminalCause> {
        self.terminal.set(cause)
    }

    pub(crate) fn terminal(&self) -> Option<StreamTerminalCause> {
        self.terminal.get().copied()
    }
}

/// The consumer-facing code of a connector refusal of a stream's OPEN and the
/// shared adapter terminal-cause latch (task rows M6-C210 and M4-47).
pub(crate) type StreamOpenRefusal = Arc<StreamOpenRefusalState>;

/// The consumer code for a unary challenge whose read found no owner claim:
/// this relay lost the device's ownership (task row M6-C214).  It is the
/// public vocabulary's answer for an owner that is not ready, which admission
/// gives the same condition: retryable, `not_dispatched`, never a
/// revocation.
pub(crate) const OWNER_UNAVAILABLE_CODE: &str = "PEER_UNAVAILABLE";

/// Which bounds of a challenge's authorization are still open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ChallengeBounds {
    /// The challenge's own window (and, at the send, the dispatch deadline
    /// derived from every bound).
    pub(super) window: bool,
    /// The grant snapshot the read returned.
    pub(super) snapshot: bool,
    /// The consumer's token.
    pub(super) token: bool,
    /// The owner lease, less its safety margin.
    pub(super) owner: bool,
    /// The device credential.
    pub(super) credential: bool,
}

impl ChallengeBounds {
    pub(super) const fn all_open(self) -> bool {
        self.window && self.snapshot && self.token && self.owner && self.credential
    }
}

/// The consumer answer for a unary challenge that can no longer be confirmed
/// although the read authorized it, from the bounds that lapsed (task rows
/// M6-C207, M6-C211 and M6-C214).  Nothing was dispatched, so every answer is
/// `not_dispatched`.
///
/// * A lapsed consumer token, grant snapshot or device credential stays
///   `AUTHORIZATION_REVOKED`: revocation is strict.
/// * Otherwise a lapsed owner lease (inside its safety margin) is an owner
///   that is not ready, not a revocation: the retryable `PEER_UNAVAILABLE`
///   (M6-C214).
/// * Otherwise only the challenge window lapsed: the freeze's retryable
///   `ROTATION_FREEZE` if a freeze held the result (M6-C207), else the
///   retryable `AUTHORIZATION_UNAVAILABLE` (M6-C211).
/// * With nothing lapsed there is no lapse to answer; the historical
///   `AUTHORIZATION_REVOKED` stands.
pub(super) fn lapsed_challenge_code(bounds: ChallengeBounds, held_by_freeze: bool) -> &'static str {
    if !bounds.token || !bounds.snapshot || !bounds.credential {
        "AUTHORIZATION_REVOKED"
    } else if !bounds.owner {
        OWNER_UNAVAILABLE_CODE
    } else if !bounds.window {
        if held_by_freeze {
            freeze_hold::ROTATION_FREEZE_ECHO_CODE
        } else {
            "AUTHORIZATION_UNAVAILABLE"
        }
    } else {
        "AUTHORIZATION_REVOKED"
    }
}

/// The consumer answer for a connector's refusal of an OPEN it never admitted
/// (a `REJECTED` answering that OPEN's own message ID), for a unary echo and
/// for a stream alike.  Nothing ran, so every answer is `not_dispatched`.
///
/// The connector's own capacity refusal is a per-request, retryable capacity
/// answer, not a device fault (task row M6-C120).  So is its `GOAWAY` while a
/// scheduled rotation attempt freezes admission (task rows M6-C204 and
/// M6-C210): the owner sent the OPEN before QUIESCE, the connector dequeued it
/// from its deferred-OPEN queue after QUIESCE stopped its admission, and
/// nothing ran.  It gets the answer a new request gets during the same
/// freeze, `ROTATION_FREEZE` with its retry hint.  A `GOAWAY` outside a
/// freeze (the connector shutting down) and every other refusal stay
/// `DEVICE_REJECTED`.
///
/// An OPEN that named an offer (`http_open_reservation`) can reach the exit
/// after that offer ended. Only that refusal, by its exact code and reason,
/// becomes [`OFFER_EXPIRED_CODE`] (`stream_open_refusal_code`).
pub(super) fn connector_open_refusal_code(code: &str, attempt_frozen: bool) -> &'static str {
    if code == "RESOURCE_EXHAUSTED" {
        "RESOURCE_EXHAUSTED"
    } else if code == tunnel_protocol::open_refusal::CONNECTOR_DRAINING.code() && attempt_frozen {
        freeze_hold::ROTATION_FREEZE_ECHO_CODE
    } else {
        "DEVICE_REJECTED"
    }
}

/// The exit refused this OPEN because the offer that it named had ended. It
/// admitted nothing, so a read can be opened once more without an offer
/// (task row WAIT-05). For everything else it is a `DEVICE_REJECTED`.
pub(crate) const OFFER_EXPIRED_CODE: &str = "OFFER_EXPIRED";

/// [`connector_open_refusal_code`] for one stream, which may have been opened
/// on an offer.
pub(super) fn stream_open_refusal_code(
    rejected: &tunnel_protocol::Rejected,
    on_offer: bool,
    attempt_frozen: bool,
) -> &'static str {
    let expired = tunnel_protocol::open_refusal::AUTHORIZATION_WINDOW_EXPIRED;
    if on_offer && rejected.code == expired.code() && rejected.reason == expired.reason() {
        return OFFER_EXPIRED_CODE;
    }
    connector_open_refusal_code(&rejected.code, attempt_frozen)
}

/// Keep the actor's copy of the peer edge with the already boxed grant.
/// A failed registration send never reaches the waiter's cleanup guard.
/// This context ends at delivery, including after a scheduled freeze.
pub(super) struct StreamOpenContext {
    pub(super) grant: GrantSnapshot,
    pub(super) admission: Option<PeerAdmissionCancellation>,
}

#[cfg(test)]
impl From<GrantSnapshot> for StreamOpenContext {
    fn from(grant: GrantSnapshot) -> Self {
        Self {
            grant,
            admission: None,
        }
    }
}

/// The reply channel of one consumer stream admission.
pub(super) enum StreamAdmissionReply {
    Echo(oneshot::Sender<Result<ConsumerStreamRegistration, RelayError>>),
    Http {
        response: oneshot::Sender<Result<HttpAdmission, RelayError>>,
        opening: HttpOpening,
        /// The service, and any forwarding relay, allow BODY_ZSTD records.
        allow_body_zstd: bool,
    },
    /// A filesystem 9P stream.
    ///
    /// It uses the same raw bidirectional machinery as `http-forward/1` — which
    /// is what `is_http` below names, and why it answers true for this variant
    /// too — and differs in exactly three things: the grant operation it
    /// requires, the operation it names in the OPEN, and the bounded capability
    /// list it hands the connector. That list is how the device learns which of
    /// read, write, list and delete the grant carries, because the device never
    /// reads the catalog and a permission digest cannot be reversed into a set.
    Fs {
        response: oneshot::Sender<Result<HttpStreamRegistration, RelayError>>,
        capabilities: String,
    },
}

impl StreamAdmissionReply {
    /// Whether this admission is a raw bidirectional stream rather than the
    /// record-framed echo one.
    pub(super) const fn is_http(&self) -> bool {
        !matches!(self, Self::Echo(_))
    }

    pub(super) const fn is_fs(&self) -> bool {
        matches!(self, Self::Fs { .. })
    }

    pub(super) const fn is_local_proxy(&self) -> bool {
        matches!(
            self,
            Self::Http {
                opening: HttpOpening::Proxy
                    | HttpOpening::WebSocket
                    | HttpOpening::BodylessRead
                    | HttpOpening::FixedPost(_)
                    | HttpOpening::Connect,
                ..
            }
        )
    }

    /// The operation that the grant has to name.
    pub(super) const fn operation(&self) -> &'static str {
        match self {
            Self::Fs { .. } => crate::FS_SESSION_OPERATION,
            Self::Http {
                opening: HttpOpening::Connect,
                ..
            } => crate::HTTP_CONNECT_OPERATION,
            Self::Http { .. } => crate::HTTP_FORWARD_OPERATION,
            Self::Echo(_) => crate::ECHO_OPERATION,
        }
    }

    pub(super) fn fs_capabilities(&self) -> Option<&str> {
        match self {
            Self::Fs { capabilities, .. } => Some(capabilities.as_str()),
            _ => None,
        }
    }

    /// Whether the consumer waiting on this admission has gone away.
    pub(super) fn is_closed(&self) -> bool {
        match self {
            Self::Echo(response) => response.is_closed(),
            Self::Http { response, .. } => response.is_closed(),
            Self::Fs { response, .. } => response.is_closed(),
        }
    }

    /// Report a refused admission.  Successful admissions are sent by the
    /// admission path itself with the variant-specific registration.
    pub(super) fn send(
        self,
        result: Result<ConsumerStreamRegistration, RelayError>,
    ) -> Result<(), ()> {
        let Err(error) = result else {
            unreachable!("successful admissions are replied to explicitly");
        };
        match self {
            Self::Echo(response) => response.send(Err(error)).map_err(drop),
            Self::Http { response, .. } => response.send(Err(error)).map_err(drop),
            Self::Fs { response, .. } => response.send(Err(error)).map_err(drop),
        }
    }

    pub(super) fn send_http(
        self,
        registration: HttpStreamRegistration,
    ) -> Option<HttpStreamRegistration> {
        match self {
            Self::Http { response, .. } => {
                match send_registration(
                    response,
                    Ok(HttpAdmission::Admitted(Box::new(registration))),
                ) {
                    Some(HttpAdmission::Admitted(returned)) => Some(*returned),
                    _ => None,
                }
            }
            Self::Fs { response, .. } => send_registration(response, Ok(registration)),
            Self::Echo(_) => unreachable!("echo cannot return a raw stream"),
        }
    }
}

/// Echo handlers keep the admission alive while records are in flight.
/// Borrow the same session and operation IDs for every record, including
/// across the bounded actor mailbox. HTTP retries still return owned IDs.
pub(super) enum StreamWriteTarget {
    Owned(SessionKey, u64, String),
    Echo(Arc<ConsumerStreamRegistration>),
}

impl StreamWriteTarget {
    pub(super) fn parts(&self) -> (&SessionKey, u64, &str) {
        match self {
            Self::Owned(key, id, operation) => (key, *id, operation),
            Self::Echo(stream) => (&stream.key, stream.stream_id, &stream.operation_id),
        }
    }

    pub(super) fn into_parts(self) -> (SessionKey, u64, String) {
        match self {
            Self::Owned(key, id, operation) => (key, id, operation),
            Self::Echo(stream) => stream.into_identity(),
        }
    }
}

/// Keep the original storage kind through actor admission. Raw HTTP callers
/// already own vectors; consumer WebSocket records arrive as shared bytes.
#[derive(Debug)]
pub(crate) enum StreamWriteBody {
    Vector(Vec<u8>),
    Echo(ConsumerRecord),
}

impl StreamWriteBody {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Vector(body) => body.len(),
            Self::Echo(record) => record.body().len(),
        }
    }

    /// Bytes kept in a parked record. A WebSocket record still owns
    /// its prefix. For a vector the actor adds it only at publication.
    pub(super) fn parked_bytes(&self) -> usize {
        match self {
            Self::Vector(body) => body.len(),
            Self::Echo(record) => record.framed_len(),
        }
    }

    #[cfg(test)]
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Vector(body) => body,
            Self::Echo(record) => record.body(),
        }
    }

    pub(super) fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Vector(body) => body,
            Self::Echo(record) => record.body().to_vec(),
        }
    }
}

impl From<Vec<u8>> for StreamWriteBody {
    fn from(body: Vec<u8>) -> Self {
        Self::Vector(body)
    }
}

pub(super) type PendingConsumerRecord = (StreamWriteBody, StreamWriteReply);

/// The actor's side of one session's data rotation and retained recovery.
///
/// `state` is the pure machine and owns the phase.  The rest is the
/// wire-level evidence and the carriers its transitions are driven by.
/// `abort`, `peer_pins` and `fences` are explicit (see
/// `actor_rotation_attempt_state.rs`) and `recovery` carries its own progress
/// machine.  The other attempt-scoped fields are still options the phase does
/// not own, because where each is valid is not a function of `RotationPhase`
/// alone:
///
/// * `attempt` lasts from PREPARE or RECOVERY_BEGIN until COMPLETE, the final
///   owner ABORTED, or recovery activation.
/// * `attempt_deadline_ms` follows the control journal, which a recovery
///   begin or retry replaces only when a journal for the episode deadline
///   can be built.
/// * `pending_ticket` is the catalog issue in flight.  While it names the
///   current `Preparing` attempt, that attempt is unpublished: its
///   `ROTATE_PREPARE` has not been queued and the connector has never heard
///   of it.  Its result, a recovery begin or the local retirement of the
///   unpublished attempt at its handshake deadline clears it
///   (`retire_unpublished_attempt`: no `ROTATE_ABORT`, no wait for
///   `ROTATE_ABORTED`).  A result that returns for an attempt that is no
///   longer waiting for a candidate is discarded by `finish_catalog_ticket`
///   (M6-C275).
/// * `candidate`, the bounded temporary third socket, attaches in
///   `Preparing` (rotation) or `Recovering` (recovery), is held through
///   `Quiescing`, `Draining`, `Committing` and `Aborting`, and leaves by
///   promotion (COMMITTED, recovery activation) or release (loss, abort
///   completion, recovery begin or retry).  There is never more than one.
/// * `barrier_rx` exists while QUIESCE's writer-flush barrier is outstanding.
pub(super) struct RotationRuntime {
    pub(super) state: RotationState,
    /// Session-scoped roster bound used for every rotation/recovery wire
    /// encode. It is 128 for legacy/incompatible peers and 256 only for the
    /// negotiated small-256 profile.
    pub(super) max_roster_entries: usize,
    pub(super) attempt: Option<RotationAttemptIdentity>,
    pub(super) attempt_deadline_ms: Option<u64>,
    pub(super) snapshot_id: String,
    /// A writer wake or the maintenance tick polls this one-shot. Keeping
    /// the receiver here avoids a detached task that could outlive the
    /// session or wait past the attempt deadline.
    pub(super) barrier_rx: Option<oneshot::Receiver<()>>,
    pub(super) candidate: Option<DataCarrier>,
    pub(super) old_connection_id: String,
    pub(super) prepare_message_id: String,
    pub(super) last_message_id: String,
    /// The coordinated abort of this attempt: the coordinator's unsolicited
    /// ABORT once queued, and the connector's ABORTED pinned and held pending
    /// against it until the owner-side closure proof is present.  Changed
    /// only by [`AbortExchange::on_event`].
    pub(super) abort: AbortExchange,
    /// Most recent authenticated peer phase message.  It stays separate from
    /// owner-generated replies so COMMIT/COMPLETE never reference an outbound
    /// ID that cannot be completed in the inbound journal.
    pub(super) peer_message_id: String,
    /// Outbound phase IDs are retained separately so a delayed peer message
    /// is correlated with the phase it acknowledges even after a later local
    /// response has been emitted on the other control ordering.
    pub(super) quiesce_message_id: String,
    pub(super) frozen_message_id: String,
    pub(super) commit_message_id: String,
    pub(super) retire_message_id: String,
    /// Pin the first authenticated peer message for each phase.  A fresh
    /// message ID with the same attempt and reply target is not an idempotent
    /// retry and must not overwrite the source used by the next transition.
    /// (The ABORTED pin lives in `abort`.)
    pub(super) peer_pins: PeerPhasePins,
    pub(super) tombstones: VecDeque<RotationTombstone>,
    /// This attempt's immutable sequence fences: the relay's own and the
    /// connector's.  Each is recorded once and dropped only with the attempt.
    pub(super) fences: RotationFences,
    pub(super) replayed_frames: u64,
    /// The size of the phase message that the control queue refused last, so
    /// that it is built again only when it fits. Every inbound frame asks.
    pub(super) refused_control_bytes: Option<usize>,
    /// Boxed, like `recovery`: every session has this struct, and nearly
    /// all of them have neither.
    pub(super) pending_ticket: Option<Box<PendingCatalogTicket>>,
    pub(super) journal: ControlJournal,
    /// The carrier has closed and writes are frozen. No recovery roster
    /// exists until all earlier OPENs have an outcome on the control FIFO.
    pub(super) pending_recovery: Option<Box<PendingRecovery>>,
    pub(super) recovery: Option<Box<RecoveryRuntime>>,
    /// Last attempt proof retained through COMPLETE for bounded diagnostics.
    /// It is captured with the exact drain set at COMMIT, then latched with
    /// both old-carrier closure bits before the pure state clears its attempt.
    pub(super) completed_rotation_diagnostics: Option<RelayRotationSnapshot>,
}

impl RotationRuntime {
    /// The attempt has ended, but its COMPLETE or the owner's ABORTED is not
    /// in the control queue yet. No other rotation may start before it is.
    pub(super) fn owes_end_message(&self) -> bool {
        self.state.phase() == RotationPhase::Active
            && self.attempt.is_some()
            && (self.abort.is_sent() || self.peer_pins.committed.get().is_some())
    }

    /// The abort is decided, but the connector keeps its writes and admission
    /// frozen until it reads the owner's ABORTED. So the owner stays frozen
    /// too. An owed COMPLETE is different: the freeze ended at COMMITTED.
    pub(super) fn owes_final_aborted(&self) -> bool {
        self.owes_end_message() && self.abort.is_sent()
    }
}

/// One loss episode. Waiting for in-flight OPENs spends the same deadline
/// as closure, attachment and replay, without reserving another carrier.
pub(super) struct PendingRecovery {
    pub(super) attempt: RotationAttemptIdentity,
    pub(super) episode_deadline_ms: u64,
    pub(super) canceled_candidate_connection_id: Option<String>,
    /// The COMPLETE or final ABORTED that the control queue refused before
    /// the loss. It goes out right before RECOVERY_BEGIN: until the connector
    /// has read it, the connector still counts the other connection of the
    /// ended attempt as open and would refuse the recovery.
    pub(super) owed_end: Option<Box<ControlMessage>>,
}

/// A catalog issue is asynchronous so the actor never waits on Redis while
/// holding rotation state.  The pure attempt is reserved first; this bounded
/// record retains the exact purpose/context until the catalog result returns.
#[derive(Clone)]
pub(super) struct PendingCatalogTicket {
    pub(super) attempt: RotationAttemptIdentity,
    pub(super) purpose: DataAttachmentPurpose,
    pub(super) catalog_purpose: String,
    pub(super) binding_digest: String,
    pub(super) reply_to: String,
    pub(super) request: Option<ControlMessage>,
}

pub(super) struct RotationTombstone {
    pub(super) attempt: RotationAttemptIdentity,
    pub(super) deadline_ms: u64,
    pub(super) journal: ControlJournal,
}

pub(super) const MAX_ROTATION_TOMBSTONES: usize = 8;

/// The result of observing one authenticated rotation-control message in the
/// bounded per-attempt journal.  A duplicate is deliberately distinct from a
/// new message: pending work must not be dispatched twice, while a completed
/// reply can be retransmitted byte-for-byte without running the pure state
/// transition again.
#[derive(Debug)]
pub(super) enum RotationJournalDecision {
    New,
    PendingDuplicate,
    CompletedDuplicate(Vec<bytes::Bytes>),
    Error(JournalError),
}

#[derive(Debug)]
pub(super) enum RotationStart {
    Started(Utf8Bytes),
    Pending,
    Rejected,
    /// The pure machine consumed an attempt that can never be published to
    /// the connector, or closed itself.  The caller must end the session with
    /// this typed reason; leaving the machine as is would strand an
    /// attempt-less `Preparing` state or a never-rotating `Active` carrier.
    Failed(&'static str),
}

/// Outcome of attempting to publish one relay->connector terminal frame.
#[derive(Debug)]
pub(super) enum TerminalDisposition {
    /// Queued on the session's active carrier.
    Emitted,
    /// Held because the relay writer is frozen at its rotation fence; the
    /// terminal is emitted after activation (or resumed after a coordinated
    /// abort).  This is bounded backpressure, never a publication failure.
    Deferred,
    /// A genuine publication failure on an unfrozen writer; the tombstone is
    /// retained and its fail-closed deadline armed.
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RecoveryReadyProgress {
    Pending,
    Sent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RecoveryRetryDispatch {
    Started,
    Rescheduled,
    NotPending,
    DeadlineExpired,
    Failed,
}

/// How the recovery candidate being replaced by the next attempt was lost.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CandidateLoss {
    /// The candidate attached to this owner and its carrier then closed: the
    /// pure state holds its reservation, which is released here.
    Attached,
    /// The candidate never reached this owner before its window ran out
    /// (E1-33): nothing was reserved, so there is nothing to release, and
    /// its unused ticket is withdrawn.
    NeverAttached,
}

pub(super) struct RecoveryRuntime {
    pub(super) episode_id: String,
    pub(super) attempt_no: u64,
    pub(super) episode_deadline_ms: u64,
    /// When this attempt's `ROTATE_PREPARE` was queued to the connector, on
    /// the coordinator's monotonic clock.  The unattached-candidate window is
    /// measured from here, not from the attempt's start: the closure round
    /// trip and the ticket issue come first and are not the candidate's time
    /// (E1-33).
    pub(super) prepare_sent_at_ms: Option<u64>,
    pub(super) roster: StreamRoster,
    /// IDs released since the preceding authenticated closure pair. Older
    /// IDs remain fenced by RotationState and are intentionally omitted from
    /// this bounded per-attempt wire proof.
    pub(super) local_closed: Option<RecoveryClosed>,
    /// The connector's valid closure record while the control queue has no
    /// place for the `ROTATE_PREPARE` that answers it.  The maintenance tick
    /// tries again (task row M6-C855).
    pub(super) unanswered_closure: Option<Box<RecoveryClosed>>,
    /// Where this attempt is in the closure, candidate, READY and retry
    /// handshake.  Changed only by [`RecoveryProgress::on_event`].
    pub(super) progress: RecoveryProgress,
    pub(super) resume_message_ids: [Option<String>; 2],
    pub(super) snapshot_reply_ids: [Option<String>; 2],
    pub(super) ready_message_ids: [Option<String>; 2],
    /// RESUMED entries arrive in immutable roster order. Keep the decoded
    /// vectors themselves. Local SNAPSHOT and READY entries only go on the
    /// wire, the live sequence and remote fences govern reconciliation.
    pub(super) remote_snapshots: [Vec<ResumeDirectionState>; 2],
    pub(super) ready_remote_snapshots: [Vec<ResumeDirectionState>; 2],
    /// One cursor per authenticated snapshot pair, discarded with this attempt.
    pub(super) replay: Option<ReplayCursor>,
    /// Post-snapshot traffic held until activation. Both queues share
    /// one frame limit. When the DATA budget is full only bounded identity
    /// and credit metadata survive to be classified against the fence.
    pub(super) deferred_frames: VecDeque<(CarrierKey, HeldFrame, usize)>,
    pub(super) deferred_bytes: usize,
    /// Candidate DATA/FIN/RESET that arrived before the connector's
    /// connector-to-relay `RESUMED` snapshot, and so could not yet be told
    /// apart as in-range replay or a premature new write (task row M4-48).
    /// Held, charged and bounded with `deferred_frames`, and classified the
    /// moment that snapshot arrives.
    pub(super) unclassified_frames: VecDeque<(CarrierKey, HeldFrame, usize)>,
}

/// The end of one device session, as its data sockets see it.
///
/// Closing a session removes it from the actor at once, but its data sockets
/// are other tasks, each with a queue of frames that were admitted before.
/// They check this before each write, so an exit that is revoked, or whose
/// owner lease is lost, gets no more than the frame already being written.
/// Dropping the session ends it too, whatever dropped it. A stop of the relay
/// that was asked for is the one end that lets the queue out, for the time
/// that the stop may take.
#[derive(Debug, Default)]
pub(super) struct SessionEnd {
    pub(super) ended: CancellationToken,
    /// The queue goes out, and nothing that the exit says counts any more.
    pub(super) draining: CancellationToken,
}

impl SessionEnd {
    pub(super) fn drain(&self) {
        self.draining.cancel();
    }

    pub(super) fn now(&self) {
        self.ended.cancel();
    }
}

impl Drop for SessionEnd {
    fn drop(&mut self) {
        self.now();
    }
}

pub(super) struct DeviceSession {
    pub(super) silence_check: SilenceCheck,
    pub(super) identity: DeviceIdentity,
    pub(super) owner: OwnerToken,
    /// [`runtime::owner_id`] of `owner`, which never changes, from the first
    /// call on; an idle session holds none.
    pub(super) owner_id: std::sync::OnceLock<Box<str>>,
    pub(super) key: SessionKey,
    pub(super) control_tx: mpsc::Sender<ControlOutbound>,
    /// The session's one active data socket: its identity and its writer,
    /// set and cleared as one value.  See [`DeviceSession::data_tx`].
    pub(super) active_carrier: Option<DataCarrier>,
    /// The exit was sent the `DATA_READY` of its first data socket. Until then
    /// it knows no other word, and [`RelayActor::close_session`] says none.
    pub(super) told_ready: bool,
    pub(super) generation: u64,
    pub(super) connection_id: String,
    pub(super) profile: RuntimeProfile,
    /// The owner-fence handshake, which also says whether this is an M7
    /// cluster-profile session (see [`OwnerFencing`]).  Changed only by
    /// [`OwnerFencing::on_owner_fenced`].
    pub(super) owner_fencing: OwnerFencing,
    pub(super) next_stream_id: u64,
    pub(super) pending: IssuedMap<u64, PendingEcho>,
    /// Finished unary echoes awaiting their owner `STREAM_FORGET`
    /// (M7-C92).  Bounded with `pending` by the retained-stream factor at
    /// admission; see [`UnaryTombstone`].
    pub(super) unary_tombstones: IssuedMap<u64, UnaryTombstone>,
    /// M7-C160: this session's own budget of `connector rejected` lines.
    pub(super) connector_rejected_log: connector_rejected::RejectedLogWindow,
    /// Boxed, because a session that has had one call keeps its table.
    pub(super) streams: IssuedMap<u64, Box<M2Stream>>,
    /// The streams in `streams` whose `terminal` is set: the only ones that
    /// can be ready for their FORGET, which every frame looks for.
    pub(super) ended: BTreeSet<u64>,
    /// Highest stream ID whose authenticated owner FORGET completed. Stream
    /// IDs never reuse, so late frames at or below this watermark are stale
    /// data and must be ignored rather than treated as a session-wide fault.
    pub(super) forgotten_stream_through: u64,
    /// Forgotten streams an older exit node may still RESET (T3C-42).
    pub(super) late_resets: late_resets::LateResets,
    /// Absolute fail-closed deadline for a critical owner FORGET that cannot
    /// enter the authenticated control queue. Retries never extend it.
    pub(super) owner_forget_deadline: FailClosedDeadline,
    /// Independent fail-closed deadline for a terminal FIN that could not be
    /// published. It is retained while the marked stream tombstone remains,
    /// regardless of unrelated owner FORGET progress.
    pub(super) terminal_fin_failure_deadline: FailClosedDeadline,
    /// Relay ACKs a live data carrier refused for backpressure (its bounded
    /// channel full, or the session budget spent), one cumulative ACK per
    /// stream, retried on every tick and before each later ACK (task row
    /// M6-C160).  Bounded by the session's streams and pending echoes.
    pub(super) owed_acks: BTreeMap<u64, OwedAck>,
    /// Fail-closed deadline for `owed_acks`: armed at the first deferral,
    /// moved forward only when a retry puts an owed ACK on the wire, and
    /// cleared when nothing is owed.  A carrier that takes no owed ACK for
    /// the whole window closes the session `FLOW_CONTROL_UNDELIVERABLE`.
    pub(super) flow_control_owed_deadline: FailClosedDeadline,
    /// Read credit waiting for sender space, once per retained stream in refusal order.
    pub(super) http_credit_waiting: VecDeque<u64>,
    /// When each stream now marked `terminal_fin_failure` was first refused
    /// (review of #199).  The session's `terminal_fin_failure_deadline` is
    /// the earliest of these plus the window, so one stream's progress never
    /// extends another stream's window.
    pub(super) terminal_fin_failed_at: BTreeMap<u64, Instant>,
    /// The writer-freeze state last published to this session's HTTP
    /// exchange tasks; streams are re-published only when it changes.
    pub(super) http_freeze_published: bool,
    /// Boxed, because [`RelayActor::with_rotation_mut`] takes it out and puts
    /// it back, and it is 1.7 KB.
    pub(super) rotation: Option<Box<RotationRuntime>>,
    pub(super) last_rotation: Instant,
    /// When the exit joined this relay.
    pub(super) joined: Instant,
    /// When the policy timer first held this session's due rotation back
    /// (task row E1-34), for either reason: the relay would have refused the
    /// candidate, or the cap on rotations still preparing was reached.
    /// Diagnostic only; cleared when a rotation starts or the session is no
    /// longer due.
    pub(super) rotation_deferred_since: Option<Instant>,
    /// Since when this session's due rotation has been held because this
    /// relay's own device data route read unready, without a ready reading
    /// in between (task row E1-34).  Only this time counts towards the
    /// readiness ceiling: time spent waiting for a slot under the cap does
    /// not.  Cleared by a ready reading, by a started rotation and when the
    /// session is no longer due.
    pub(super) rotation_unready_since: Option<Instant>,
    pub(super) rotations_completed: u64,
    pub(super) total_replayed_frames: u64,
    /// Why the most recent retained recovery of this session was entered,
    /// latched when that recovery **activated** its successor carrier.  The
    /// rotation machine's own reason is live state cleared with the episode,
    /// so an episode shorter than a diagnostic poll would otherwise leave no
    /// record of having happened at all (M4-29).
    pub(super) last_activated_recovery_reason: Option<&'static str>,
    pub(super) queued_bytes: usize,
    pub(super) queue_budget: QueueBudget,
    /// Whether this session's device needs to be read again (M6-C900).
    pub(super) settled: device_changes::Settled,
    pub(super) last_lease_renewal: Instant,
    /// Whether a maintenance round is in flight and whether the last lease
    /// renewal has an unknown outcome (see [`UnknownOwnerWrite`]).  Changed
    /// only by [`LeaseMaintenance::on_event`].
    pub(super) lease_maintenance: LeaseMaintenance,
    pub(super) closed: bool,
    /// Tells every data socket of this session to write nothing more.
    pub(super) end: SessionEnd,
    /// M3-16: the connector advertised `principal-sessions-end-v1` in HELLO.
    /// A connector that did not (the v0.1.0 tester release among them)
    /// refuses an unknown control kind by ending its whole session, so the
    /// owner never sends it `PRINCIPAL_SESSIONS_END`.
    pub(super) principal_sessions_end: bool,
    /// HTTP OPEN credit policy for this session's queue and exit capabilities.
    pub(super) http_windows: http_stream::HttpWindows,
    /// E1-41/E1-51: the connector advertised `rotate-candidate-failed-v1` in
    /// HELLO and this owner listed it back in WELCOME, so the connector may
    /// send `ROTATE_CANDIDATE_FAILED`.  One arriving on any other session is
    /// a protocol violation.
    pub(super) candidate_failure_reports: bool,
    /// Warming of this session's rotation candidates.
    pub(super) warm: warm::SessionWarm,
    /// When the steps of the current rotation freeze happened.
    pub(super) freeze_timing: FreezeTiming,
    pub(super) http_openings: Reservations,
    /// Both peers allow one large reply to use more of the shared pool.
    pub(super) http_response_growth: bool,
    /// Both peers selected BODY_ZSTD records. Each HTTP stream still needs
    /// its own OPEN marker.
    pub(super) http_body_zstd: bool,
    /// Shared with the control socket's task, which measures it.
    pub(super) round_trip: Arc<crate::round_trip::RoundTrip>,
    /// Survives data rotation, discarded with this exact control session.
    pub(super) http_reclaim: ReclaimWindow,
    /// Only allocated when a negotiated busy proxy reaches its slot cap.
    /// Completed responses can still own slots until both directions close.
    pub(super) http_retirement: Option<CancellationToken>,
    /// Session-scoped rotation roster bound. This stays at the historical
    /// 128 entries for legacy and incompatible peers even when the process is
    /// configured for the opt-in small-256 profile.
    pub(super) max_roster_entries: usize,
    /// Opt-in idle-parked data socket. Disabled unless both peers selected
    /// `idle-data-park-v1`.
    pub(super) idle_park: idle_park::SessionPark,
    /// Compact rotation state while parked. `rotation` stays `None` then.
    pub(super) parked_rotation: Option<idle_park::ParkedRotation>,
}

/// Whether this relay's device data route would admit a rotation candidate
/// right now (task row E1-34).
///
/// A cluster relay's device routes fail closed while its peer runtime is not
/// ready: the data upgrade is answered `503 CLUSTER_UNREADY` before any
/// ticket is read.  A scheduled rotation started in that state cannot
/// succeed if its candidate lands here: the dial is refused by this same
/// relay, and the owner, which never saw a candidate, decides only at the
/// candidate handshake deadline.  Before E1-34 the connector froze admission
/// and old writes at that first refusal, so until the owner's decision every
/// OPEN it forwarded was refused `GOAWAY` and answered `503
/// DEVICE_REJECTED`, also after the cluster was ready again (measured in
/// `verify-m8-acp-cluster`: 3 of 40 runs).  The connector now redials such
/// a refusal and keeps admitting, also once the redials give up; it freezes
/// only from the owner's ROTATE_ABORT to the final ROTATE_ABORTED, or at its
/// own handshake deadline if that ABORT has not arrived, which is why the
/// ABORT leaves at the deadline and not at the next maintenance tick
/// ([`deadline_wake`]; docs/protocol.md, "Scheduled handover").
///
/// The actor holds no peer runtime, so the listener that owns one installs
/// this reader once at startup.  It must be cheap and must not block: it is
/// called on the actor task at most once for each due session on each
/// maintenance tick.
/// A relay with no peer runtime installs nothing and is always ready.
pub(crate) type CandidateAttachReadiness = Arc<dyn Fn() -> bool + Send + Sync>;

/// Rotations in `Preparing` above which this relay starts no further
/// scheduled rotation (task row E1-34).  Every rotation in `Preparing` is a
/// candidate dial about to arrive: it takes a device socket permit and,
/// under the key-proof profile, one of the 32 pending proofs.  Sessions that
/// became due together -- all released by the same return of readiness, or
/// all attached by the same reconnect storm -- would otherwise dial
/// together, be refused `429 SOCKET_LIMIT`, and stay in step afterwards.
/// The rest stay due and start as these attach or abort.
///
/// The count is of every session in `Preparing`, however its rotation
/// began: a connector-requested rotation is a candidate dial like any other
/// and occupies a slot.  Only scheduled rotations are *held* by the cap; a
/// connector-requested rotation always starts.
///
/// It is a hard cap: nothing overrides it.  Sessions waiting for a slot are
/// released longest-due first (see [`RelayActor::start_scheduled_rotations`]),
/// so the wait is bounded per slot, not per session: a slot is held for at
/// most one candidate handshake window, and a session with `n` due sessions
/// ahead of it waits about `n / 8` such windows if every candidate fails.
pub(crate) const MAX_SCHEDULED_ROTATIONS_PREPARING: usize = 8;

/// The cap for a relay with room for `max_devices`: one slot for each 128 of
/// them, `MAX_SCHEDULED_ROTATIONS_PREPARING` at least and 256 at most.
///
/// Every session replaces its data carrier once in five minutes, so 20,000 of
/// them start 67 a second.  Eight slots leave each one 120 ms to dial and
/// prove its identity, less than one round trip to a distant device; one slot
/// for 128 leaves 2.3 s whatever the size of the fleet.  Sockets, pending
/// proofs and descriptors that the candidates need are sized by the same
/// number.
pub const fn scheduled_rotations_preparing(max_devices: usize) -> usize {
    let slots = max_devices.div_ceil(128);
    if slots < MAX_SCHEDULED_ROTATIONS_PREPARING {
        MAX_SCHEDULED_ROTATIONS_PREPARING
    } else if slots > 256 {
        256
    } else {
        slots
    }
}

/// Whether this relay has the session behind a claim of its own.
pub(crate) use tunnel_cluster_runtime::Custody;

/// Decode on the authenticated carrier's reader. Hashing a large DATA
/// payload here shares work across exits without queueing another task.
/// The frame and fingerprint travel together, even through recovery.
/// Failures take the same ordered route to the actor as valid frames.
pub(super) fn prepare_carrier_data(bytes: impl AsRef<[u8]>) -> Result<HeldFrame, &'static str> {
    let bytes = bytes.as_ref();
    if bytes.len() > tunnel_protocol::frame::MAX_FRAME_LEN {
        return Err("FRAME_LIMIT");
    }
    HeldFrame::decode(bytes).map_err(|_| "INVALID_FRAME")
}

/// Decode an owned WebSocket message while preserving the same preflight
/// frame limit and actor-visible error ordering as the borrowed path.
pub(super) fn prepare_carrier_data_owned(bytes: bytes::Bytes) -> Result<HeldFrame, &'static str> {
    if bytes.len() > tunnel_protocol::frame::MAX_FRAME_LEN {
        return Err("FRAME_LIMIT");
    }
    HeldFrame::decode_owned(bytes).map_err(|_| "INVALID_FRAME")
}

/// Frames from one carrier for one command. No more bytes than the largest
/// single frame may have, and few enough that the actor soon looks at its
/// other queues again.
pub(crate) struct InboundBatch {
    pub(super) frames: Vec<Result<HeldFrame, &'static str>>,
    pub(super) bytes: usize,
}

impl InboundBatch {
    pub(super) const FRAMES: usize = 16;

    #[cfg(test)]
    pub(crate) fn new(first: &[u8]) -> Self {
        Self::new_owned(bytes::Bytes::copy_from_slice(first))
    }

    pub(crate) fn new_owned(first: bytes::Bytes) -> Self {
        let bytes = first.len();
        let mut frames = Vec::with_capacity(4);
        frames.push(prepare_carrier_data_owned(first));
        Self { frames, bytes }
    }

    /// Whether `len` more bytes still fit.
    pub(crate) fn has_room(&self, len: usize) -> bool {
        self.frames.len() < Self::FRAMES
            && self.bytes.saturating_add(len) <= tunnel_protocol::frame::MAX_FRAME_LEN
    }

    #[cfg(test)]
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.push_owned(bytes::Bytes::copy_from_slice(bytes));
    }

    pub(crate) fn push_owned(&mut self, bytes: bytes::Bytes) {
        self.bytes = self.bytes.saturating_add(bytes.len());
        self.frames.push(prepare_carrier_data_owned(bytes));
    }
}

/// Every command is moved about nine times on its way through the queue, so
/// what is large and not part of every frame goes in a box. A test holds the
/// size.
pub(super) enum Command {
    RegisterControl {
        identity: Box<TlsIdentity>,
        hello: Box<ControlMessage>,
        response: oneshot::Sender<Result<ControlRegistration, RelayError>>,
    },
    AttachData {
        identity: Box<TlsIdentity>,
        ticket: String,
        path: DataPath,
        response: oneshot::Sender<Result<DataRegistration, RelayError>>,
    },
    InboundControl {
        key: SessionKey,
        message: Box<ControlMessage>,
    },
    /// Frames that one carrier's socket had ready at once, in their order.
    InboundFrames {
        carrier: Arc<CarrierKey>,
        frames: Vec<Result<HeldFrame, &'static str>>,
    },
    InboundData {
        /// One for each socket, shared by all its frames.
        carrier: Arc<CarrierKey>,
        prepared: Result<HeldFrame, &'static str>,
    },
    PollWriterBarrier(CarrierKey),
    /// Both ramps on this rotation candidate have finished.
    WarmReady(CarrierKey),
    DisconnectControl(SessionKey),
    DisconnectData(CarrierKey),
    DispatchEcho {
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        grant: Box<GrantSnapshot>,
        body: Vec<u8>,
        consumer_expires_at: chrono::DateTime<Utc>,
        response: oneshot::Sender<EchoOutcome>,
    },
    Tick,
    /// M3-16: watch one consumer's authorization for one service on this
    /// device session, so the device can be told to end that consumer's
    /// protocol sessions when it is revoked.
    WatchPrincipalSessions {
        key: SessionKey,
        consumer: AuthenticatedConsumer,
        service_id: Uuid,
        tenant_id: Uuid,
    },
    /// M3-16: the catalog answer for one watched consumer.  `Ok(false)`
    /// means the grant is gone, expired or no longer allows the operation.
    PrincipalWatchChecked {
        key: SessionKey,
        service_id: Uuid,
        principal_id: Uuid,
        authorized: Result<bool, ()>,
    },
    /// Wake one coordinator-owned recovery retry after its immutable policy
    /// delay. The actor rechecks the absolute episode deadline and session
    /// identity before allocating a fresh candidate.
    RetryRecovery {
        key: SessionKey,
    },
    Shutdown(oneshot::Sender<()>),
    RegisterResolved {
        device_id: Uuid,
        tenant_id: Option<Uuid>,
        spki: String,
        hello: Box<Hello>,
        data_connection_id: String,
        response: oneshot::Sender<Result<ControlRegistration, RelayError>>,
        /// The owner-claim guard, parked outside the channel (M6-C170).
        owner_cleanup: Box<ClaimHandoff>,
        result: Box<RegisterResolvedResult>,
    },
    RegisterForwardedControl {
        device: Box<DeviceIdentity>,
        spki: String,
        hello: Box<Hello>,
        response: oneshot::Sender<Result<ControlRegistration, RelayError>>,
    },
    AttachResolved {
        spki: String,
        ticket: Box<Ticket>,
        path: DataPath,
        response: oneshot::Sender<Result<DataRegistration, RelayError>>,
        result: Box<AttachResolvedResult>,
    },
    AttachForwardedData {
        device: Box<DeviceIdentity>,
        spki: String,
        ticket: String,
        response: oneshot::Sender<Result<DataRegistration, RelayError>>,
    },
    CatalogTicketResolved {
        key: SessionKey,
        attempt: Box<RotationAttemptIdentity>,
        result: Box<Result<AttachmentTicket, CatalogError>>,
    },
    ChallengeAuthorized {
        key: SessionKey,
        challenge: Box<DeviceChallenge>,
        // Boxed for the same reason `AttachResolved` boxes its result: this
        // is the largest variant, and carrying it inline makes every command
        // in the queue as big as the widest authorization outcome.
        result: Box<ChallengeAuthorizationResult>,
    },
    MaintenanceResult {
        key: SessionKey,
        /// What a renewal came to, and when it was asked for: that is when
        /// the lease that it left starts.
        renewed: Option<(Instant, Result<bool, MaintenanceAuthorityFailure>)>,
        /// `None` when the device needed no read (M6-C900).
        identity: Option<Box<Result<Option<DeviceIdentity>, MaintenanceAuthorityFailure>>>,
    },
    DeviceChanges {
        asked: Instant,
        answer: Box<device_changes::Answer>,
    },
    HeldDevicesRead {
        group: Vec<idle_identity::HeldDevice>,
        read: Box<idle_identity::GroupRead>,
    },
    /// The authoritative owner read issued for a session whose renewal has
    /// an unknown outcome.
    OwnerWriteReconciled {
        key: SessionKey,
        read: Box<Result<Option<OwnerClaim>, MaintenanceAuthorityFailure>>,
    },
    OpenEchoStream {
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        context: Box<StreamOpenContext>,
        consumer_expires_at: chrono::DateTime<Utc>,
        request_id: Option<String>,
        response: oneshot::Sender<Result<ConsumerStreamRegistration, RelayError>>,
    },
    WriteEchoStream {
        target: StreamWriteTarget,
        body: StreamWriteBody,
        response: StreamWriteReply,
    },
    CloseEchoStream {
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        cause: Option<StreamTerminalCause>,
        peer_admission: PeerAdmissionAtClose,
        response: oneshot::Sender<bool>,
    },
    OpenHttpStream {
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        context: Box<StreamOpenContext>,
        consumer_expires_at: chrono::DateTime<Utc>,
        request_id: Option<String>,
        expected: Option<Box<SessionKey>>,
        opening: HttpOpening,
        allow_body_zstd: bool,
        response: oneshot::Sender<Result<HttpAdmission, RelayError>>,
    },
    OpenFsStream {
        consumer: AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        context: Box<StreamOpenContext>,
        consumer_expires_at: chrono::DateTime<Utc>,
        request_id: Option<String>,
        capabilities: String,
        response: oneshot::Sender<Result<HttpStreamRegistration, RelayError>>,
    },
    ReadHttpStream {
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        response: oneshot::Sender<HttpRead>,
    },
    FinishHttpStream {
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        response: oneshot::Sender<bool>,
    },
    /// The reply head declared a body larger than its window.
    GrowHttpResponse {
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        declared: u64,
    },
    ResetHttpStream {
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        reason: u16,
        response: oneshot::Sender<bool>,
    },
    RecordConsumerResponseTimeout {
        scope: ConsumerWriteScope,
    },
    /// Read-only owner-session eligibility for an active-active HTTP group.
    /// The actor checks the exact token and live M2 carrier state without
    /// allocating any stream or queue capacity.
    HttpGroupMemberAvailability {
        owner: OwnerToken,
        response: oneshot::Sender<HttpGroupAvailability>,
    },
    /// Ask whether the session behind this claim is still open here.
    HoldsSession {
        owner: OwnerToken,
        response: oneshot::Sender<Custody>,
    },
    /// Ask for the signal that this device can take an OPEN again.
    HttpOpenReady {
        scope: DeviceScope,
        response: oneshot::Sender<CancellationToken>,
    },
    MetricsSnapshot {
        response: oneshot::Sender<crate::metrics::ActorMetrics>,
    },
    Snapshot {
        response: oneshot::Sender<RelaySnapshot>,
    },
    RelayStatusSnapshot {
        response: oneshot::Sender<RelayStatusSnapshot>,
    },
    /// Re-check the surrender condition and, if it still holds, close every
    /// device session this relay owns with the cause's typed reason and
    /// release each owner lease through the fenced cleanup path (M7-C181,
    /// M7-C182, M7-C184). Answers the cause and the number of sessions
    /// closed, or `None` when the re-check no longer requires a surrender.
    SurrenderOwnership {
        check: OwnershipSurrenderCheck,
        response:
            oneshot::Sender<Option<(crate::membership_runtime::OwnershipSurrenderCause, usize)>>,
    },
    /// Let every exit go within `window`, before a planned stop
    /// ([`leaving`]). Answers once the last one has gone.
    LetExitsGo {
        began: tokio::time::Instant,
        window: Duration,
        done: oneshot::Sender<ExitsLetGo>,
    },
    /// Let up to `most` quiet exits go to other relays, and say how many are
    /// left and how many went (M7-C269).
    LetSomeGo {
        // An early group handoff must never pick another session.
        only: Option<Box<OwnerToken>>,
        most: usize,
        keep: usize,
        check: crate::even_out::ReleaseCheck,
        response: oneshot::Sender<(usize, usize)>,
    },
    /// Test hook: run a closure against the live actor between commands.
    #[cfg(test)]
    TestMutate(Box<dyn FnOnce(&mut RelayActor) + Send>),
}

/// Which sessions' HTTP writer-freeze state one command can have changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum HttpMaintenanceScope {
    /// Only this device session (the command names it).
    Session(DeviceScope),
    /// Possibly any session (ticks or fleet-wide shutdown).
    All,
    /// No rotation state can change, including work handed to the authority.
    None,
}

impl Command {
    /// The sessions whose rotation phase this command can change.  Per-frame
    /// and per-exchange traffic names its session, so the post-command HTTP
    /// maintenance touches that one session rather than every device.
    pub(super) fn http_maintenance_scope(&self) -> HttpMaintenanceScope {
        match self {
            Self::InboundControl { key, .. }
            | Self::DisconnectControl(key)
            | Self::RetryRecovery { key }
            | Self::CatalogTicketResolved { key, .. }
            | Self::ChallengeAuthorized { key, .. }
            | Self::MaintenanceResult { key, .. }
            | Self::OwnerWriteReconciled { key, .. }
            | Self::CloseEchoStream { key, .. }
            | Self::ReadHttpStream { key, .. }
            | Self::FinishHttpStream { key, .. }
            | Self::GrowHttpResponse { key, .. }
            | Self::ResetHttpStream { key, .. } => HttpMaintenanceScope::Session(key.scope()),
            Self::WriteEchoStream { target, .. } => {
                HttpMaintenanceScope::Session(target.parts().0.scope())
            }
            Self::WatchPrincipalSessions { .. } | Self::PrincipalWatchChecked { .. } => {
                HttpMaintenanceScope::None
            }
            Self::InboundData { carrier, .. } | Self::InboundFrames { carrier, .. } => {
                HttpMaintenanceScope::Session(carrier.session.scope())
            }
            Self::PollWriterBarrier(carrier)
            | Self::WarmReady(carrier)
            | Self::DisconnectData(carrier) => {
                HttpMaintenanceScope::Session(carrier.session.scope())
            }
            // The read of held devices maintains each of them itself.
            Self::Snapshot { .. }
            | Self::RelayStatusSnapshot { .. }
            | Self::HeldDevicesRead { .. }
            | Self::DeviceChanges { .. }
            | Self::MetricsSnapshot { .. }
            | Self::RecordConsumerResponseTimeout { .. }
            | Self::HttpGroupMemberAvailability { .. }
            | Self::HoldsSession { .. }
            | Self::HttpOpenReady { .. } => HttpMaintenanceScope::None,
            #[cfg(test)]
            Self::TestMutate(_) => HttpMaintenanceScope::None,
            Self::DispatchEcho {
                consumer,
                device_id,
                ..
            }
            | Self::OpenEchoStream {
                consumer,
                device_id,
                ..
            }
            | Self::OpenHttpStream {
                consumer,
                device_id,
                ..
            }
            | Self::OpenFsStream {
                consumer,
                device_id,
                ..
            } => HttpMaintenanceScope::Session(DeviceScope::new(consumer.tenant_id, *device_id)),
            // Admission checks start async work. Only the resolved command
            // can install a session or advance its carrier state.
            Self::RegisterControl { .. }
            | Self::RegisterForwardedControl { .. }
            | Self::AttachData { .. }
            | Self::AttachForwardedData { .. } => HttpMaintenanceScope::None,
            Self::RegisterResolved {
                result, device_id, ..
            } => match result.as_ref() {
                Ok((device, _, _)) => {
                    HttpMaintenanceScope::Session(DeviceScope::new(device.tenant_id, *device_id))
                }
                Err(_) => HttpMaintenanceScope::None,
            },
            Self::AttachResolved { ticket, .. } => HttpMaintenanceScope::Session(ticket.scope()),
            // The tick itself refreshes every session whose freeze can
            // change. The common hook still drains refused cancellations.
            Self::Tick => HttpMaintenanceScope::None,
            Self::Shutdown(_) | Self::SurrenderOwnership { .. } => HttpMaintenanceScope::All,
            Self::LetExitsGo { .. } | Self::LetSomeGo { .. } => HttpMaintenanceScope::None,
        }
    }
}

/// Registration returned to an authenticated consumer WebSocket.  The
/// operation and stream identifiers remain stable for the lifetime of that
/// socket; application records are multiplexed within the one logical stream.
/// The admission lease is claimed only when Axum enters the upgrade callback;
/// an unclaimed registration is left for the actor tick to expire.  The
/// transport cleanup guard still closes it sooner when that guard is present.
pub(crate) struct ConsumerStreamRegistration {
    pub(super) echo_window: Option<Arc<echo::EchoWindow>>,
    pub(crate) key: SessionKey,
    pub(crate) stream_id: u64,
    pub(crate) operation_id: String,
    pub(crate) closed: CancellationToken,
    pub(super) open_refusal: StreamOpenRefusal,
    /// For the guard of this stream.
    pub(crate) place: Option<CleanupPlace>,
}

impl ConsumerStreamRegistration {
    /// Ordinarily the last command is gone by close. Expiry can race a
    /// queued command, in which case the close still needs the original IDs.
    pub(crate) fn into_identity(self: Arc<Self>) -> (SessionKey, u64, String) {
        match Arc::try_unwrap(self) {
            Ok(stream) => (stream.key, stream.stream_id, stream.operation_id),
            Err(stream) => (
                stream.key.clone(),
                stream.stream_id,
                stream.operation_id.clone(),
            ),
        }
    }

    pub(crate) fn claim_admission(&self) {
        self.open_refusal.claim_admission();
    }

    /// The consumer-facing code of the connector's refusal of this stream's
    /// OPEN, once the actor has recorded one (task row M6-C210).  It is set
    /// before `closed` is cancelled, so an adapter that saw `closed` fire
    /// reads it here.
    pub(crate) fn open_refusal(&self) -> Option<&'static str> {
        self.open_refusal.get().copied()
    }

    /// A shared handle on [`Self::open_refusal`] for an adapter that hands
    /// the registration itself to its carriers.
    pub(crate) fn open_refusal_handle(&self) -> StreamOpenRefusal {
        Arc::clone(&self.open_refusal)
    }

    /// The admitted stream's actor-side terminal cause, if one was proved.
    /// This is separate from [`Self::open_refusal`]: a queue exhaustion after
    /// valid DATA is not a pre-admission refusal and never becomes
    /// `not_dispatched`.
    pub(crate) fn terminal_reason(&self) -> Option<StreamTerminalCause> {
        self.open_refusal.terminal()
    }
}

/// How busy the single relay actor is (task rows M6-C182, M6-C183): the
/// commands it has handled and the wall time spent handling them, including
/// the post-command maintenance.  Payload-free counters only.  Every device
/// and every tenant shares this one actor.
///
/// **A lower bound on the actor's busy time.** Only the command branch of
/// the actor loop is timed; terminal-cleanup drains, held-OPEN deadline
/// service, owner-backlog offers and background-task joins run on the same
/// task and are not counted.
#[derive(Debug, Default)]
pub(crate) struct ActorLoad {
    pub(super) device_ingress_permits: Arc<crate::http::DeviceIngressCounts>,
    pub(super) commands: AtomicU64,
    pub(super) busy_nanos: AtomicU64,
    pub(super) policy_ticks: AtomicU64,
    pub(super) policy_tick_nanos: AtomicU64,
    pub(super) policy_tick_max_nanos: AtomicU64,
    pub(super) maintenance_due_dispatches: AtomicU64,
    pub(super) maintenance_identity_rechecks: AtomicU64,
    pub(super) maintenance_identity_lookup_errors: AtomicU64,
    pub(super) maintenance_identity_timeouts: AtomicU64,
    pub(super) maintenance_renew_errors: AtomicU64,
    pub(super) maintenance_unknown_owner_writes: AtomicU64,
    pub(super) maintenance_unknown_owner_readbacks: AtomicU64,
    pub(super) maintenance_authority_session_closures: AtomicU64,
    pub(super) maintenance_oldest_confirmed_lease_age_millis: AtomicU64,
    pub(super) maintenance_queued: AtomicU64,
    pub(super) maintenance_in_flight: AtomicU64,
    pub(super) pauses: AtomicU64,
    pub(super) longest_pause_millis: AtomicU64,
    /// Renewals of a stream's permission whose first read got no answer, and
    /// those of them that a later read answered (T3C-67).
    pub(super) renewals_unanswered: AtomicU64,
    pub(super) renewals_answered_late: AtomicU64,
}

impl ActorLoad {
    pub(super) fn record(&self, busy: Duration) {
        self.commands.fetch_add(1, Ordering::Relaxed);
        self.busy_nanos.fetch_add(
            u64::try_from(busy.as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    pub(super) fn record_policy_tick(&self, elapsed: Duration) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.policy_ticks.fetch_add(1, Ordering::Relaxed);
        self.policy_tick_nanos.fetch_add(nanos, Ordering::Relaxed);
        self.policy_tick_max_nanos
            .fetch_max(nanos, Ordering::Relaxed);
    }

    pub(super) fn record_maintenance_due_dispatch(&self) {
        self.maintenance_due_dispatches
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_maintenance_identity_recheck(&self) {
        self.maintenance_identity_rechecks
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_maintenance_identity_lookup_error(&self, timeout: bool) {
        self.maintenance_identity_lookup_errors
            .fetch_add(1, Ordering::Relaxed);
        if timeout {
            self.maintenance_identity_timeouts
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn record_maintenance_renew_error(&self) {
        self.maintenance_renew_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_maintenance_unknown_owner_write(&self) {
        self.maintenance_unknown_owner_writes
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_maintenance_unknown_owner_readback(&self) {
        self.maintenance_unknown_owner_readbacks
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_maintenance_authority_session_closure(&self) {
        self.maintenance_authority_session_closures
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_oldest_confirmed_lease_age(&self, age: Duration) {
        self.maintenance_oldest_confirmed_lease_age_millis.store(
            u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    pub(super) fn record_pause(&self, pause: Duration) {
        self.pauses.fetch_add(1, Ordering::Relaxed);
        self.longest_pause_millis.fetch_max(
            u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    pub(super) fn record_maintenance_state(&self, queued: usize, in_flight: usize) {
        self.maintenance_queued
            .store(u64::try_from(queued).unwrap_or(u64::MAX), Ordering::Relaxed);
        self.maintenance_in_flight.store(
            u64::try_from(in_flight).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

/// A point-in-time reading of [`ActorLoad`] and the command queue.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ActorLoadSnapshot {
    pub(crate) device_ingress_permits: u64,
    pub(crate) device_ingress_permits_high_water: u64,
    pub(crate) commands: u64,
    /// Timed command handling in nanoseconds (a lower bound; see
    /// [`ActorLoad`]).  The metric reports it in microseconds.
    pub(crate) busy_nanos: u64,
    pub(crate) queue_depth: u64,
    pub(crate) queue_capacity: u64,
    /// Completed 500 ms policy/maintenance ticks.
    pub(crate) policy_ticks: u64,
    /// Total policy-tick wall time in nanoseconds.
    pub(crate) policy_tick_nanos: u64,
    /// Maximum completed policy-tick wall time in nanoseconds.
    pub(crate) policy_tick_max_nanos: u64,
    /// Authority rounds classified by the operation dispatched: owner renewal
    /// or uncertain-owner readback versus an identity-only recheck.
    pub(crate) maintenance_due_dispatches: u64,
    pub(crate) maintenance_identity_rechecks: u64,
    pub(crate) maintenance_identity_lookup_errors: u64,
    pub(crate) maintenance_identity_timeouts: u64,
    pub(crate) maintenance_renew_errors: u64,
    pub(crate) maintenance_unknown_owner_writes: u64,
    pub(crate) maintenance_unknown_owner_readbacks: u64,
    pub(crate) maintenance_authority_session_closures: u64,
    /// Maximum confirmed lease age observed during the last policy tick.
    pub(crate) maintenance_oldest_confirmed_lease_age_millis: u64,
    /// Current actor-owned maintenance backlog and authority in-flight count.
    pub(crate) maintenance_queued: u64,
    pub(crate) maintenance_in_flight: u64,
    /// Times the relay stood still, and the longest of them.
    pub(crate) pauses: u64,
    pub(crate) longest_pause_millis: u64,
    /// Renewals of a stream's permission whose first read got no answer, and
    /// those of them that a later read answered.
    pub(crate) renewals_unanswered: u64,
    pub(crate) renewals_answered_late: u64,
}

/// A read-only hint. Only normal stream admission can reserve a slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HttpGroupAvailability {
    Offline,
    ScheduledFreeze,
    /// A scheduled freeze or a full exit journal can hold local proxy
    /// admissions when preferred siblings have no per-owner permits.
    ProxyHold,
    Ready,
}

#[cfg(test)]
mod admission_state_tests {
    use super::*;

    #[tokio::test]
    async fn a_claim_is_independent_of_terminal_and_open_results_and_needs_no_waiter() {
        let actor = StreamOpenRefusal::default();
        let adapter = Arc::clone(&actor);
        let sibling = StreamOpenRefusal::default();
        assert!(!actor.admission_claimed());
        adapter.claim_admission();
        assert!(actor.admission_claimed());
        assert!(!sibling.admission_claimed());
        assert_eq!(actor.terminal(), None);
        assert_eq!(actor.get(), None);
        drop(UndecidedOpen::new(&actor));
        assert_eq!(adapter.wait().await, None);
        actor
            .set_terminal(StreamTerminalCause::PlannedDrain)
            .unwrap();
        assert_eq!(adapter.terminal(), Some(StreamTerminalCause::PlannedDrain));
        assert_eq!(adapter.get(), None);
        sibling.set("refused").unwrap();
        sibling.refused().await;
        assert!(!sibling.admission_claimed());
        assert!(actor.wait.get().is_none());
        assert!(sibling.wait.get().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_decision_wakes_every_reset_waiter_and_refusal_can_still_follow() {
        let state = StreamOpenRefusal::default();
        let early = UndecidedOpen::new(&state);
        let now = tokio::time::Instant::now();
        let (first, second, (), ()) = tokio::join!(
            biased;
            state.wait(),
            state.wait(),
            state.refused(),
            async {
                // All three listeners have registered. Dropping the early
                // request ends the reset waits without manufacturing a refusal.
                drop(early);
                tokio::task::yield_now().await;
                state.set("refused").unwrap();
            },
        );
        assert_eq!((first, second), (None, None));
        assert_eq!(state.wait().await, Some("refused"));
        assert_eq!(tokio::time::Instant::now(), now);
    }
}
