use super::*;

/// The largest read that joins several received payloads.
pub(super) const JOINED_READ_BYTES: usize = 16 * 1024;

/// How far past the bridge's own terminal bound the actor's operation
/// deadline for an admitted HTTP exchange lies.  The bridge ends the
/// exchange itself, with the right code; the actor's deadline is only the
/// backstop behind it.
pub(in crate::m2_runtime) const HTTP_OPERATION_BACKSTOP_MARGIN: Duration = Duration::from_secs(5);

/// Settle an admitted `http-forward/1` exchange's bounds (task row M4-71).
///
/// Before M4-71 every HTTP exchange took `limits.operation_timeout_ms` (30 s
/// by default) as both the actor's operation deadline and a clamp on the
/// bridge's absolute deadline, so a streaming response -- an SSE GET, and so
/// every MCP standalone GET and ACP connection-scoped stream -- was cut 30 s
/// after its OPEN however live it was.
///
/// The rule now:
///
/// * **Until a response head exists** the single-request timeout still
///   applies: the bridge's response-head bound is what remains of
///   `head_deadline`, the OPEN's `operation_timeout_ms` measured from its
///   receipt.  A handler that never answers, or answers too late, fails
///   `HTTP_DEADLINE_EXCEEDED` exactly when it did before.  An export whose
///   own configuration bounds its answers, as `timeout_seconds` of an HTTP
///   proxy does, keeps that bound instead.
/// * **Once the head exists** only the export's absolute application
///   deadline (`BridgeConfig::deadline()`, default 300 s, at most 24 h) and
///   the transport progress budgets bound the exchange.  There is no idle
///   bound: docs/http-forwarding.md says an SSE connection is not killed
///   merely because it has no current event.
/// * The actor's own operation deadline becomes a backstop behind the
///   bridge's terminal bound (its deadline plus discard grace), so it never
///   races the bridge's own, correctly coded, deadline failure.
///
/// Authorization refresh, revocation and epoch change are untouched: the
/// refresh tick still re-confirms the stream every grant window and still
/// expires it the moment a confirmation lapses.
///
/// `None` only when the head deadline has already passed or the backstop
/// overflows; the caller refuses the OPEN then.
pub(in crate::m2_runtime) fn http_exchange_bounds(
    config: tunnel_http_bridge::BridgeConfig,
    head_deadline: DualDeadline,
    now: Instant,
    wall_now: SystemTime,
) -> Option<(tunnel_http_bridge::BridgeConfig, DualDeadline)> {
    if head_deadline.expired_at(now, wall_now) {
        return None;
    }
    let config = match config.response_head_deadline() {
        Some(_) => config,
        None => config
            .with_response_head_deadline(head_deadline.remaining(now))
            .ok()?,
    };
    let backstop = DualDeadline::new(
        now,
        wall_now,
        config
            .discard_bound()
            .checked_add(HTTP_OPERATION_BACKSTOP_MARGIN)?,
    )?;
    Some((config, backstop))
}

/// Per-stream HTTP state held by the connector actor.
pub(in crate::m2_runtime) struct DeviceHttpState {
    pub(super) chunks: tunnel_protocol::StreamQueue<Vec<u8>>,
    pub(super) buffered: usize,
    pub(super) buffered_high_water: usize,
    /// Shared only until the first reserved dispatch. Never carries a grant
    /// across streams, sessions or operations.
    pub(super) dispatch_grant: Option<tokio::sync::watch::Sender<Option<DualDeadline>>>,
    /// Request side: FIN progress and the RESET that ended the stream.
    pub(super) request: RequestState,
    pub(super) reader: Option<oneshot::Sender<DeviceRead>>,
    pub(super) notifier: ResetNotifier,
    /// Response writer: the parked write and the FIN queued behind it.
    pub(super) writer: WriterState,
    /// The reason of this exchange's own RESET while the full output queues
    /// refuse it: at most one per stream, no payload, retried on the actor
    /// tick until it is sequenced or another RESET ends the stream (task
    /// row M6-C277).
    pub(super) held_reset: Option<u16>,
    /// The encoded `RESULT_STATUS` of a held RESET that the critical-control
    /// spill had no room for: at most one per stream, sent before the RESET
    /// is retried (task row M6-C303).
    pub(super) held_status: Option<Message>,
    /// A `RESULT_STATUS` was sent or held for this stream: never a second.
    pub(super) status_reported: bool,
    pub(super) parked_high_water: usize,
    /// A local replay ceiling for HTTP replies. Filesystem streams use
    /// the sequence limits directly.
    pub(super) response_limit: Option<usize>,
    pub(super) receive_window: u64,
    /// This connector's writer freeze, observed by the bridge's clocks.
    pub(super) freeze: PauseController,
    /// Framing of the owner→device bytes received in order.
    pub(super) request_tracker: RecordTracker,
    pub(in crate::m2_runtime) cancel_received: bool,
    pub(super) task: Option<JoinHandle<()>>,
    /// Completed provider accounting is owned by the stream, independently of
    /// the bounded actor request queue and the remaining carrier pumps.
    pub(super) fs_report: Option<oneshot::Receiver<CompletedFsReport>>,
    /// M6-C190: when the exchange started, and when (after how many
    /// milliseconds) its first authorization confirmation arrived.
    pub(super) created_at: std::time::Instant,
    pub(in crate::m2_runtime) confirmations: u32,
    pub(in crate::m2_runtime) first_confirmation_ms: Option<u64>,
}

/// Both delivery paths own this bounded claim, including a Done queued on
/// another worker after retirement checked an empty slot but before task abort.
pub(super) struct CompletedFsReport {
    pub(super) report: StreamExchangeReport,
    pub(super) accounted: Arc<std::sync::atomic::AtomicBool>,
}

pub(super) fn claim_completed_fs_report(accounted: &std::sync::atomic::AtomicBool) -> bool {
    !accounted.swap(true, std::sync::atomic::Ordering::Relaxed)
}

impl std::fmt::Debug for DeviceHttpState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceHttpState")
            .field("buffered", &self.buffered)
            .field("fin_ready", &self.request.fin_received())
            .field("peer_reset", &self.request.reset_reason())
            .field("parked", &self.writer.parked_len())
            .finish_non_exhaustive()
    }
}

impl DeviceHttpState {
    /// End the exchange, and with it a handler that has not answered yet.
    pub(in crate::m2_runtime) fn abort_task(&self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Drop for DeviceHttpState {
    fn drop(&mut self) {
        self.abort_task();
    }
}

/// The capacity facts one parked-write decision depends on.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::m2_runtime) struct WriteRoom {
    pub(in crate::m2_runtime) writes_frozen: bool,
    pub(in crate::m2_runtime) pending_output: bool,
    pub(in crate::m2_runtime) sent_bytes: u64,
    pub(in crate::m2_runtime) send_credit: u64,
    pub(in crate::m2_runtime) replay_bytes: usize,
    pub(in crate::m2_runtime) max_replay_bytes: usize,
    pub(in crate::m2_runtime) replay_frames: usize,
    pub(in crate::m2_runtime) max_replay_frames: usize,
    pub(in crate::m2_runtime) retained_capacity: bool,
}

impl WriteRoom {
    /// Whether one chunk of `len` bytes can be sequenced now: writes are not
    /// frozen for rotation, nothing for this stream waits ahead of it, and it
    /// fits the send credit, the replay bytes and frames, and the retained
    /// budget.
    pub(in crate::m2_runtime) fn fits(&self, len: usize) -> bool {
        let frames = len.div_ceil(MAX_PAYLOAD_LEN).max(1);
        !self.writes_frozen
            && !self.pending_output
            && self
                .sent_bytes
                .checked_add(len as u64)
                .is_some_and(|sent| sent <= self.send_credit)
            && self
                .replay_bytes
                .checked_add(len)
                .is_some_and(|bytes| bytes <= self.max_replay_bytes)
            && self
                .replay_frames
                .checked_add(frames)
                .is_some_and(|count| count <= self.max_replay_frames)
            && self.retained_capacity
    }
}

impl DeviceHttpState {
    pub(in crate::m2_runtime) fn new(
        notifier: ResetNotifier,
        receive_window: u64,
        freeze: PauseController,
        task: Option<JoinHandle<()>>,
    ) -> Box<Self> {
        Box::new(Self {
            chunks: Default::default(),
            buffered: 0,
            buffered_high_water: 0,
            dispatch_grant: None,
            request: RequestState::Receiving,
            reader: None,
            notifier,
            writer: WriterState::Idle,
            held_reset: None,
            held_status: None,
            status_reported: false,
            parked_high_water: 0,
            response_limit: None,
            receive_window,
            freeze,
            request_tracker: RecordTracker::new(),
            cancel_received: false,
            task,
            fs_report: None,
            created_at: std::time::Instant::now(),
            confirmations: 0,
            first_confirmation_ms: None,
        })
    }

    pub(in crate::m2_runtime) fn age_ms(&self) -> u64 {
        u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(super) fn take_completed_fs_report(&mut self) -> Option<CompletedFsReport> {
        match self.fs_report.as_mut()?.try_recv() {
            Ok(report) => {
                self.fs_report = None;
                Some(report)
            }
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => {
                self.fs_report = None;
                None
            }
        }
    }

    /// M6-C190: an authorization confirmation for this stream was accepted.
    pub(in crate::m2_runtime) fn note_confirmation(&mut self, deadline: DualDeadline) {
        if let Some(grant) = &self.dispatch_grant {
            grant.send_replace(Some(deadline));
        }
        self.confirmations = self.confirmations.saturating_add(1);
        if self.first_confirmation_ms.is_none() {
            self.first_confirmation_ms = Some(self.age_ms());
        }
    }

    pub(in crate::m2_runtime) fn pause_dispatch_for_refresh(&mut self) {
        if let Some(grant) = &self.dispatch_grant {
            grant.send_replace(None);
        }
    }

    pub(in crate::m2_runtime) fn retained_bytes(&self) -> usize {
        self.buffered
            .saturating_add(self.writer.parked_len().unwrap_or(0))
    }

    /// The waiting reader, if there is something to read. It can wait for
    /// DATA, for the FIN or, with either held, for an authorization.
    pub(super) fn take_due_reader(&mut self) -> Option<oneshot::Sender<DeviceRead>> {
        let readable =
            !self.chunks.is_empty() || self.request.fin_received() && !self.request.fin_delivered();
        if readable { self.reader.take() } else { None }
    }

    /// Accept a peer or local RESET: unread bytes are dropped, the reader
    /// learns of it, and a stalled handler is signalled out of band.
    pub(super) fn abort(&mut self, reason: u16, after_fin: bool) {
        self.dispatch_grant = None;
        // A second RESET is refused: the first reason and signal stay.
        if self.request.transition(RequestEvent::Reset(reason)).is_ok() {
            self.notifier.notify(SignaledReset {
                detail: detail_from_reason(reason),
                after_fin,
            });
        }
        self.chunks.clear();
        self.buffered = 0;
        if let Some(reader) = self.reader.take() {
            let _ = reader.send(DeviceRead::Reset(reason));
        }
        if let Ok(WriterEffect::Aborted { write, finish }) =
            self.writer.transition(WriterEvent::Abort)
        {
            if let Some(reply) = write {
                let _ = reply.send(false);
            }
            if let Some(reply) = finish {
                let _ = reply.send(false);
            }
        }
    }

    /// Accept one ordered request payload for the reader.
    pub(super) fn accept_payload(&mut self, payload: Vec<u8>) {
        if payload.is_empty() || self.request.reset_reason().is_some() {
            return;
        }
        self.request_tracker.observe(&payload);
        self.buffered = self.buffered.saturating_add(payload.len());
        self.buffered_high_water = self.buffered_high_water.max(self.buffered);
        self.chunks.push_back(payload);
    }

    /// The request FIN: delivered after every buffered chunk.
    pub(super) fn accept_fin(&mut self) {
        // A repeated FIN, or one after its delivery, changes nothing; after a
        // RESET it is only recorded as received.
        let _ = self.request.transition(RequestEvent::Fin);
    }

    pub(super) fn park_reader(&mut self, reply: oneshot::Sender<DeviceRead>) {
        // A cancelled request can race the actor's initial `is_closed` check.
        // Do not evict a live reader merely because this late one-shot was
        // already refused by its consumer.
        if reply.is_closed() {
            return;
        }
        if let Some(previous) = self.reader.replace(reply) {
            let _ = previous.send(DeviceRead::Closed);
        }
    }

    /// Only a successful handoff releases credit. A cancelled reader can
    /// refuse a chunk even after is_closed returned false. Restore that
    /// allocation at the head or leave the undelivered FIN in place.
    pub(super) fn serve_read(&mut self, reply: oneshot::Sender<DeviceRead>) -> usize {
        if let Some(reason) = self.request.reset_reason() {
            let _ = reply.send(DeviceRead::Reset(reason));
        } else if let Some(mut chunk) = self.chunks.pop_front() {
            // A small request comes as its head, its body and its END. What
            // is here already is one read.
            while let Some(next) = self
                .chunks
                .pop_front_if(|next| chunk.len() + next.len() <= JOINED_READ_BYTES)
            {
                chunk.extend_from_slice(&next);
            }
            let len = chunk.len();
            let mut next = self.request;
            let last = self.chunks.is_empty() && next.transition(RequestEvent::DeliverFin).is_ok();
            let read = if last {
                DeviceRead::Last(chunk)
            } else {
                DeviceRead::Data(chunk)
            };
            if let Err(DeviceRead::Data(chunk) | DeviceRead::Last(chunk)) = reply.send(read) {
                self.chunks.push_front(chunk);
                return 0;
            }
            if last {
                self.request = next;
            }
            self.buffered = self.buffered.saturating_sub(len);
            return len;
        } else {
            let mut next = self.request;
            if next.transition(RequestEvent::DeliverFin).is_ok() {
                if reply.send(DeviceRead::Fin).is_ok() {
                    self.request = next;
                }
            } else {
                self.park_reader(reply);
            }
        }
        0
    }

    /// Whether a new write may be accepted at all: nothing is parked ahead
    /// of it and the stream was not reset.
    pub(super) const fn accepts_write(&self) -> bool {
        self.writer.is_idle() && self.request.reset_reason().is_none()
    }

    pub(super) fn park_write(&mut self, data: Vec<u8>, reply: oneshot::Sender<bool>) {
        self.parked_high_water = self.parked_high_water.max(data.len());
        // The caller checked `accepts_write`; a write behind another parked
        // write is refused like any unwritable one.
        if let Err(WriterEvent::Park((_, reply))) =
            self.writer.transition(WriterEvent::Park((data, reply)))
        {
            let _ = reply.send(false);
        }
    }

    pub(super) fn parked_len(&self) -> Option<usize> {
        self.writer.parked_len()
    }

    pub(super) fn take_parked(&mut self) -> Option<(Vec<u8>, oneshot::Sender<bool>)> {
        match self.writer.transition(WriterEvent::TakeParked) {
            Ok(WriterEffect::Write(write)) => Some(write),
            Ok(_) | Err(_) => None,
        }
    }

    /// Defer a FIN behind the parked write.  Returns the reply back when no
    /// write is parked, so the caller emits the FIN now.
    pub(super) fn defer_finish(
        &mut self,
        reply: oneshot::Sender<bool>,
    ) -> Option<oneshot::Sender<bool>> {
        match self.writer.transition(WriterEvent::QueueFinish(reply)) {
            Ok(_) => None,
            Err(WriterEvent::QueueFinish(reply)) => Some(reply),
            Err(_) => None,
        }
    }

    pub(super) fn take_deferred_finish(&mut self) -> Option<oneshot::Sender<bool>> {
        match self.writer.transition(WriterEvent::TakeFinish) {
            Ok(WriterEffect::Finish(reply)) => Some(reply),
            Ok(_) | Err(_) => None,
        }
    }

    /// Put back a taken write the output queues refused, ahead of the FIN
    /// still queued behind it.  Only legal right after `take_parked`.
    pub(super) fn repark_write(&mut self, data: Vec<u8>, reply: oneshot::Sender<bool>) {
        if let Err(WriterEvent::Repark((_, reply))) =
            self.writer.transition(WriterEvent::Repark((data, reply)))
        {
            let _ = reply.send(false);
        }
    }

    /// Hold again a taken FIN the output queues refused.  Only legal right
    /// after `take_deferred_finish`.
    pub(super) fn hold_finish(&mut self, reply: oneshot::Sender<bool>) {
        if let Err(WriterEvent::HoldFinish(reply)) =
            self.writer.transition(WriterEvent::HoldFinish(reply))
        {
            let _ = reply.send(false);
        }
    }

    /// A parked write, a held FIN or a held RESET waits for a retry.
    pub(super) fn awaits_retry(&self) -> bool {
        !self.writer.is_idle() || self.held_reset.is_some()
    }

    /// A single HTTP or 9P handoff can release one DATA and a trailing
    /// terminal. Leave larger multi-frame retries to ACKs and maintenance.
    pub(in crate::m2_runtime) fn ready_for_writer_retry(&self) -> bool {
        self.awaits_retry() && self.parked_len().is_none_or(|len| len <= MAX_PAYLOAD_LEN)
    }

    /// Publish this connector's writer-freeze state to the exchange task.
    pub(in crate::m2_runtime) fn publish_freeze(&self, frozen: bool) {
        self.freeze.set(frozen);
    }
}
