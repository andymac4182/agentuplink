use super::*;

// ---------------------------------------------------------------------------
// Peer HTTP/3 hop.

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum HopRecord {
    Data(Bytes),
    Fin,
    Reset(ResetDetail),
    Credit {
        bytes: u64,
        records: u64,
    },
    /// The sending relay's recorded rotation freeze started (`true`) or
    /// ended.  It carries no credit and consumes no window.
    Pause(bool),
    /// The owner's connector refused this stream's OPEN, with the
    /// consumer-facing code the owner's actor published (task row M6-C213).
    /// Sent by the owner before the RESET that ends its direction, and only
    /// before any DATA: nothing ran.  It carries no credit and consumes no
    /// window.  A relay built before M6-C213 does not decode it and treats
    /// the hop as lost, the answer it gave a refused stream anyway.
    Refused(&'static str),
}

pub(super) const EXECUTIONS: [Execution; 3] = [
    Execution::NotDispatched,
    Execution::Dispatched,
    Execution::Unknown,
];

/// The tag a DATA payload is sent behind, and none for a record that is
/// already encoded.
pub(super) const DATA_TAG: &[u8] = &[TAG_DATA];
pub(super) const NO_TAG: &[u8] = &[];

pub(super) fn encode_hop(record: &HopRecord) -> Vec<u8> {
    match record {
        HopRecord::Data(data) => {
            let mut body = Vec::with_capacity(1 + data.len());
            body.push(TAG_DATA);
            body.extend_from_slice(data);
            body
        }
        HopRecord::Fin => vec![TAG_FIN],
        HopRecord::Reset(detail) => {
            let code = HttpErrorCode::ALL
                .iter()
                .position(|code| *code == detail.code)
                .unwrap_or(0);
            let execution = EXECUTIONS
                .iter()
                .position(|execution| *execution == detail.execution)
                .unwrap_or(2);
            let mut body = vec![TAG_RESET];
            body.extend_from_slice(&reset_reason_for(*detail).to_be_bytes());
            body.push(u8::try_from(code).unwrap_or(0));
            body.push(u8::try_from(execution).unwrap_or(2));
            body
        }
        HopRecord::Credit { bytes, records } => {
            let mut body = vec![TAG_CREDIT];
            body.extend_from_slice(&bytes.to_be_bytes());
            body.extend_from_slice(&records.to_be_bytes());
            body
        }
        HopRecord::Pause(paused) => vec![TAG_PAUSE, u8::from(*paused)],
        HopRecord::Refused(code) => {
            let index = HOP_REFUSAL_CODES
                .iter()
                .position(|known| known == code)
                .unwrap_or(HOP_REFUSAL_CODES.len());
            vec![TAG_REFUSED, u8::try_from(index).unwrap_or(u8::MAX)]
        }
    }
}

/// Decode one hop record; a DATA payload shares the record's allocation.
pub(super) fn decode_hop(body: impl Into<Bytes>) -> Option<HopRecord> {
    let body: Bytes = body.into();
    let (&tag, rest) = body.split_first()?;
    match tag {
        TAG_DATA if !rest.is_empty() && rest.len() <= MAX_HOP_DATA => {
            Some(HopRecord::Data(body.slice(1..)))
        }
        TAG_FIN if rest.is_empty() => Some(HopRecord::Fin),
        TAG_RESET if rest.len() == 4 => {
            let reason = u16::from_be_bytes([rest[0], rest[1]]);
            let code = *HttpErrorCode::ALL.get(usize::from(rest[2]))?;
            let execution = *EXECUTIONS.get(usize::from(rest[3]))?;
            let detail = ResetDetail { code, execution };
            // The reason must be registered and agree with the detail, so the
            // numeric code stays the protocol's shared registry value.
            (reset_reason::is_registered(reason) && reason == reset_reason_for(detail))
                .then_some(HopRecord::Reset(detail))
        }
        TAG_CREDIT if rest.len() == 16 => {
            let bytes = u64::from_be_bytes(rest[..8].try_into().ok()?);
            let records = u64::from_be_bytes(rest[8..].try_into().ok()?);
            Some(HopRecord::Credit { bytes, records })
        }
        TAG_PAUSE if rest.len() == 1 && rest[0] <= 1 => Some(HopRecord::Pause(rest[0] == 1)),
        TAG_REFUSED if rest.len() == 1 => HOP_REFUSAL_CODES
            .get(usize::from(rest[0]))
            .map(|code| HopRecord::Refused(code)),
        _ => None,
    }
}

pub(super) fn hop_cost(payload: usize) -> u64 {
    (PEER_PREFIX_LEN + 1 + payload) as u64
}

/// One direction of a peer hop's send half, abstracting the ingress
/// (`PeerExchangeSend`) and owner (`InboundPeerSend`) request streams.
pub(crate) trait PeerSendHalf: Send + 'static {
    fn send_record<'a>(
        &'a mut self,
        parts: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a;
    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_;
    fn cancel(&mut self);
}

/// One direction of a peer hop's receive half.
pub(crate) trait PeerRecvHalf: Send + 'static {
    fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_;
    fn cancel(&mut self);

    /// Whether the peer has admitted this stream.
    fn is_admitted(&self) -> bool {
        true
    }

    /// Resolves once the peer has answered, or has failed to.  No record can
    /// be read before that.
    fn answered(
        &mut self,
        _deadline: tokio::time::Instant,
    ) -> impl Future<Output = ()> + Send + '_ {
        std::future::ready(())
    }
}

impl PeerSendHalf for PeerExchangeSend {
    fn send_record<'a>(
        &'a mut self,
        parts: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
        self.send_parts(PeerRecordKind::ConsumerChunk, parts)
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
        PeerExchangeSend::finish(self)
    }

    fn cancel(&mut self) {
        PeerExchangeSend::cancel(self);
    }
}

impl PeerRecvHalf for PeerExchangeRecv {
    fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_ {
        self.recv_message_until(deadline)
    }

    fn cancel(&mut self) {
        PeerExchangeRecv::cancel(self);
    }
}

impl PeerSendHalf for crate::peer_runtime::InboundPeerSend {
    fn send_record<'a>(
        &'a mut self,
        parts: &'a [&'a [u8]],
    ) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + 'a {
        self.send_parts(PeerRecordKind::ConsumerChunk, parts)
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), PeerRuntimeError>> + Send + '_ {
        crate::peer_runtime::InboundPeerSend::finish(self)
    }

    fn cancel(&mut self) {
        crate::peer_runtime::InboundPeerSend::cancel(self);
    }
}

impl PeerRecvHalf for crate::peer_runtime::InboundPeerRecv {
    fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>> + Send + '_ {
        self.recv_message_until(deadline)
    }

    fn cancel(&mut self) {
        crate::peer_runtime::InboundPeerRecv::cancel(self);
    }
}

/// The hop's send credit.
///
/// `sent_*` are written only by the hop's writer (one write at a time) and
/// `peer_consumed_*` only by the reader task, so each side reads its own
/// figures exactly and the other side's as of the instant it loads them.
/// The peer's consumption only grows, so a writer that reads it late sees a
/// fuller window than there is and waits; it can never over-admit.
#[derive(Debug, Default)]
pub(super) struct CreditState {
    sent_bytes: AtomicU64,
    sent_records: AtomicU64,
    peer_consumed_bytes: AtomicU64,
    peer_consumed_records: AtomicU64,
    in_flight_high_water: AtomicUsize,
    closed: AtomicBool,
}

impl CreditState {
    /// Encoded bytes sent and not yet reported consumed.
    fn in_flight_bytes(&self) -> u64 {
        self.sent_bytes
            .load(Ordering::Acquire)
            .saturating_sub(self.peer_consumed_bytes.load(Ordering::Acquire))
    }

    fn in_flight_records(&self) -> u64 {
        self.sent_records
            .load(Ordering::Acquire)
            .saturating_sub(self.peer_consumed_records.load(Ordering::Acquire))
    }
}

/// The receive queue's levels.  The reader task is the only producer and the
/// hop's [`PeerHopReader`] the only consumer; the events themselves travel in
/// a bounded channel between the two.
///
/// Only the producer raises a level and only the consumer lowers it, so the
/// producer's bound check can only ever read a level that is too high, never
/// one that is too low: the byte and record bounds hold exactly.
#[derive(Debug, Default)]
pub(super) struct QueueState {
    pub(super) queued_bytes: AtomicUsize,
    pub(super) queued_records: AtomicUsize,
    /// Encoded cost of the queued DATA, as charged to the peer aggregate.
    pub(super) queued_cost: AtomicU64,
    high_water: AtomicUsize,
}

/// Events the receive queue can hold at once: a full record window of DATA,
/// one FIN and one terminal event (RESET or the closed marker).
pub(super) const HOP_QUEUE_EVENTS: usize = PEER_HOP_WINDOW_RECORDS + 2;

/// State shared by one peer hop's writer, reader and tasks.
pub(super) struct HopShared {
    credit: CreditState,
    /// What may go before the peer admits the stream.
    early: EarlyRoom,
    credit_changed: Notify,
    pub(super) queue: QueueState,
    pub(super) consumed_tx: watch::Sender<(u64, u64)>,
    peer_terminal: CancellationToken,
    stop: CancellationToken,
    /// The bounds this stream shares with every HTTP hop to the same peer.
    pub(super) aggregate: Arc<HopAggregate>,
    /// The peer relay's recorded rotation freeze, as it reported it.
    peer_pause: PauseController,
    /// The hop's live send/receive pair and its coincident latch.  Updated
    /// from the credit charge and the receive push -- the two points that
    /// already hold one of the two figures -- so the pair is a reading of one
    /// instant rather than two independent maxima (task row M8-C22).
    live: Arc<HopLivePair>,
    /// The owner's refusal of the stream's OPEN, as its `Refused` record
    /// reported it (task row M6-C213).  Set once, before the RESET that
    /// follows it is pushed.
    open_refusal: crate::actor::StreamOpenRefusal,
}

impl Drop for HopShared {
    /// Return whatever this stream still holds of the peer aggregate: bytes
    /// sent but never reported consumed, and bytes received but never read.
    fn drop(&mut self) {
        self.aggregate.release_send(self.credit.in_flight_bytes());
        self.aggregate
            .release_receive(self.queue.queued_cost.load(Ordering::Acquire));
    }
}

impl HopShared {
    fn close_credit(&self) {
        self.credit.closed.store(true, Ordering::Release);
        self.credit_changed.notify_waiters();
    }

    /// Resolves once the hop can no longer carry writes.
    async fn closed_or_stopped(&self) {
        loop {
            let notified = self.credit_changed.notified();
            let mut notified = pin!(notified);
            notified.as_mut().enable();
            if self.credit.closed.load(Ordering::Acquire) || self.stop.is_cancelled() {
                return;
            }
            tokio::select! {
                () = self.stop.cancelled() => return,
                () = notified => {}
            }
        }
    }
}

/// The producing end of a hop's receive queue, owned by the reader task.
pub(super) struct HopQueueProducer {
    pub(super) shared: Arc<HopShared>,
    events: mpsc::Sender<CarrierEvent>,
}

impl HopQueueProducer {
    /// Whether one more DATA record of `len` payload bytes would exceed the
    /// window this side granted.
    fn over_window(&self, len: usize) -> bool {
        let queue = &self.shared.queue;
        queue
            .queued_bytes
            .load(Ordering::Acquire)
            .saturating_add(len)
            > PEER_HOP_WINDOW_BYTES
            || queue.queued_records.load(Ordering::Acquire) >= PEER_HOP_WINDOW_RECORDS
    }

    /// Queue `event` for the hop's reader.
    ///
    /// The levels are raised before the event is offered, so the consumer
    /// never lowers a level it has not seen raised.  The channel holds a full
    /// window plus the two non-DATA events the reader task can produce, so an
    /// offer only fails once the consumer is gone.  A DATA record refused
    /// that way stays accounted, exactly as one nobody will ever read: the
    /// window then closes on the peer, and [`HopShared`]'s drop returns the
    /// aggregate charge.
    fn push(&self, event: CarrierEvent) {
        if let CarrierEvent::Data(data) = &event {
            let queue = &self.shared.queue;
            let len = data.len();
            queue.queued_records.fetch_add(1, Ordering::AcqRel);
            queue.queued_cost.fetch_add(hop_cost(len), Ordering::AcqRel);
            let level = queue
                .queued_bytes
                .fetch_add(len, Ordering::AcqRel)
                .saturating_add(len);
            queue.high_water.fetch_max(level, Ordering::AcqRel);
            // The receive half of the coincident pair.  See
            // `PeerHopWriter::data` for the other half.
            self.shared.live.add_receive(len);
        }
        let _ = self.events.try_send(event);
    }
}

pub(super) enum HopCommand {
    Data(Bytes),
    Record(Vec<u8>),
    Fin,
    Reset(ResetDetail),
    Pause(bool),
}

/// The credited send side of a peer hop.
pub(crate) struct PeerHopWriter {
    pub(super) shared: Arc<HopShared>,
    pub(super) commands: mpsc::Sender<HopCommand>,
    /// On the owner, the stream's published OPEN refusal: a RESET of a
    /// refused stream is preceded by a `Refused` record (task row M6-C213).
    open_refusal: Option<crate::actor::StreamOpenRefusal>,
    /// The ingress opens a call once more when the exit's offer had ended.
    peer_reopens: bool,
}

/// Relays this relay's freeze state to the peer over one hop.
pub(crate) struct HopPauser {
    pub(super) commands: mpsc::Sender<HopCommand>,
}

impl HopPauser {
    /// Forward every change of `freeze` until the hop's writer is gone.
    pub(crate) async fn relay(self, mut freeze: PauseSignal) {
        let mut reported = false;
        loop {
            let paused = freeze.is_paused();
            if paused != reported {
                if self.commands.send(HopCommand::Pause(paused)).await.is_err() {
                    return;
                }
                reported = paused;
            }
            tokio::select! {
                () = freeze.changed() => {}
                () = self.commands.closed() => return,
            }
        }
    }
}

impl PeerHopWriter {
    /// Tell the peer the connector's refusal of this stream's OPEN, if the
    /// owner's actor published one, before this direction's RESET (task row
    /// M6-C213).
    pub(crate) fn with_open_refusal(
        mut self,
        open_refusal: crate::actor::StreamOpenRefusal,
    ) -> Self {
        self.open_refusal = Some(open_refusal);
        self
    }

    pub(super) fn with_peer_reopens(mut self, reopens: bool) -> Self {
        self.peer_reopens = reopens;
        self
    }

    pub(crate) fn pauser(&self) -> HopPauser {
        HopPauser {
            commands: self.commands.clone(),
        }
    }
}

impl CarrierWriter for PeerHopWriter {
    fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let shared = Arc::clone(&self.shared);
        let commands = self.commands.clone();
        async move {
            let mut pieces = Vec::new();
            let mut rest = data;
            while !rest.is_empty() {
                pieces.push(rest.split_to(rest.len().min(MAX_HOP_DATA)));
            }
            let cost: u64 = pieces.iter().map(|piece| hop_cost(piece.len())).sum();
            let records = pieces.len() as u64;
            loop {
                let notified = shared.credit_changed.notified();
                let mut notified = pin!(notified);
                notified.as_mut().enable();
                if shared.credit.closed.load(Ordering::Acquire) {
                    return Err(CarrierClosed);
                }
                if shared.credit.in_flight_records().saturating_add(records)
                    <= PEER_HOP_WINDOW_RECORDS as u64
                    && shared.early.allows(
                        shared.credit.in_flight_bytes().saturating_add(cost),
                        PEER_HOP_WINDOW_BYTES as u64,
                    )
                {
                    break;
                }
                tokio::select! {
                    () = shared.stop.cancelled() => return Err(CarrierClosed),
                    () = notified => {}
                }
            }
            // Reserve every slot before charging or sending, so a dropped
            // write sends nothing and a chunk is never split.
            let permits = commands
                .reserve_many(pieces.len())
                .await
                .map_err(|_| CarrierClosed)?;
            // The per-peer aggregate is shared by every HTTP hop to this
            // peer.  Only this writer adds to this stream's in-flight bytes,
            // so the per-stream window cannot close again while it waits.
            // The aggregate charge and the credit charge below happen with no
            // await between them, so a dropped write leaks neither.
            if !shared
                .aggregate
                .acquire_send(cost, shared.closed_or_stopped())
                .await
            {
                return Err(CarrierClosed);
            }
            // Only this writer moves `sent_*`, so a load followed by a store
            // is the whole update.  The level read back is the true in-flight
            // level at that instant: the peer's consumption may already have
            // advanced, never retreated.
            //
            // The send half of the coincident pair rises first (see
            // `HopQueueProducer::push` for the other half), so the reader
            // task, which lowers it by what a credit releases out of
            // `sent_bytes`, never lowers it by a charge it has not seen
            // raised.
            shared
                .live
                .add_send(usize::try_from(cost).unwrap_or(usize::MAX));
            let credit = &shared.credit;
            credit.sent_bytes.store(
                credit
                    .sent_bytes
                    .load(Ordering::Acquire)
                    .saturating_add(cost),
                Ordering::Release,
            );
            credit.sent_records.store(
                credit
                    .sent_records
                    .load(Ordering::Acquire)
                    .saturating_add(records),
                Ordering::Release,
            );
            let in_flight = usize::try_from(credit.in_flight_bytes()).unwrap_or(usize::MAX);
            credit
                .in_flight_high_water
                .fetch_max(in_flight, Ordering::AcqRel);
            for (permit, piece) in permits.zip(pieces) {
                permit.send(HopCommand::Data(piece));
            }
            Ok(())
        }
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let commands = self.commands.clone();
        async move {
            commands
                .send(HopCommand::Fin)
                .await
                .map_err(|_| CarrierClosed)
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        let commands = self.commands.clone();
        let refusal = self.open_refusal.clone();
        let peer_reopens = self.peer_reopens;
        let uncertain = detail.code == HttpErrorCode::StreamInterrupted
            && detail.execution == Execution::Unknown;
        async move {
            let refused = match refusal {
                Some(refusal) if uncertain => refusal.wait().await,
                Some(refusal) => refusal.get().copied(),
                None => None,
            };
            if let Some(code) = refused {
                let code = match code {
                    crate::actor::OFFER_EXPIRED_CODE if !peer_reopens => "DEVICE_REJECTED",
                    code => code,
                };
                let _ = commands
                    .send(HopCommand::Record(encode_hop(&HopRecord::Refused(code))))
                    .await;
            }
            let _ = commands.send(HopCommand::Reset(detail)).await;
        }
    }
}

/// The credited receive side of a peer hop.
pub(crate) struct PeerHopReader {
    pub(super) shared: Arc<HopShared>,
    /// The consuming end of the receive queue.
    events: mpsc::Receiver<CarrierEvent>,
    /// Encoded bytes and records this reader has consumed.  Only this reader
    /// counts them; the hop's writer task learns them from `consumed_tx`.
    consumed_bytes: u64,
    consumed_records: u64,
    signal: ResetSignal,
}

impl CarrierReader for PeerHopReader {
    async fn next(&mut self) -> CarrierEvent {
        // Taking an event is cancellation-safe, and nothing awaits between
        // taking a DATA record and accounting for it.
        let Some(event) = self.events.recv().await else {
            // The reader task ended without a terminal event (the hop was
            // stopped, or the stream ended after the peer's own
            // terminal).  There is nothing more to deliver, ever.
            return std::future::pending().await;
        };
        if let CarrierEvent::Data(data) = &event {
            let shared = &self.shared;
            let cost = hop_cost(data.len());
            shared.aggregate.release_receive(cost);
            shared
                .queue
                .queued_bytes
                .fetch_sub(data.len(), Ordering::AcqRel);
            shared.queue.queued_records.fetch_sub(1, Ordering::AcqRel);
            shared.queue.queued_cost.fetch_sub(cost, Ordering::AcqRel);
            self.consumed_bytes = self.consumed_bytes.saturating_add(cost);
            self.consumed_records = self.consumed_records.saturating_add(1);
            // Keep the live receive level truthful as the queue drains.
            // A fall never latches, because the latch only moves when the
            // smaller half grows.
            shared.live.sub_receive(data.len());
            // The levels fall before the consumption is reported, so the
            // peer cannot use credit the bound check has not yet seen.
            shared
                .consumed_tx
                .send_replace((self.consumed_bytes, self.consumed_records));
        }
        event
    }

    fn reset_signal(&self) -> ResetSignal {
        self.signal.clone()
    }
}

/// Bounded hop statistics and task control.
pub(crate) struct PeerHop {
    pub(super) shared: Arc<HopShared>,
    writer_task: JoinHandle<Option<PeerFaultCause>>,
    reader_task: JoinHandle<()>,
}

impl Drop for PeerHop {
    fn drop(&mut self) {
        // Dropping the join handles detaches both tasks. Even cancellation
        // during the first flush wait must wake them so a silent peer cannot
        // hold the shared byte budget until the exchange deadline.
        self.shared.stop.cancel();
    }
}

impl PeerHop {
    pub(super) fn send_in_flight_high_water(&self) -> usize {
        self.shared
            .credit
            .in_flight_high_water
            .load(Ordering::Acquire)
    }

    /// The owner's refusal of the stream's OPEN, as its peer reported it on
    /// this hop (task row M6-C213).
    pub(crate) fn open_refusal_handle(&self) -> crate::actor::StreamOpenRefusal {
        Arc::clone(&self.shared.open_refusal)
    }

    /// The peer relay's recorded freeze as it reported it on this hop.
    pub(crate) fn peer_pause_signal(&self) -> PauseSignal {
        self.shared.peer_pause.signal()
    }

    pub(super) fn aggregate_high_water(&self) -> (usize, usize) {
        self.shared.aggregate.high_water()
    }

    pub(super) fn receive_queue_high_water(&self) -> usize {
        self.shared.queue.high_water.load(Ordering::Acquire)
    }

    /// The send/receive pair at the instant the smaller of the two was
    /// largest (task row M8-C22).
    pub(super) fn coincident(&self) -> HopBytePair {
        self.shared.live.coincident()
    }

    /// The hop's live pair, for publication on the forwarding snapshot while
    /// the exchange is still running.
    pub(crate) fn live_pair(&self) -> &Arc<HopLivePair> {
        &self.shared.live
    }

    /// Let the writer flush its terminal record, then stop both tasks.
    pub(crate) async fn finish(self, grace: Duration) {
        let _ = self.finish_writer(grace).await;
    }

    /// Only the opting-in owner changes its accounting. A successful
    /// local finish is not evidence of peer receipt.
    pub(super) async fn finish_owner(self, peers: &HopAggregates) -> Option<PeerFaultCause> {
        let cause = self.finish_writer(RELAY_TERMINAL_GRACE).await?;
        peers.record_response_failure().then_some(cause)
    }

    async fn finish_writer(mut self, grace: Duration) -> Option<PeerFaultCause> {
        let mut ended = tokio::time::timeout(grace, &mut self.writer_task).await;
        self.shared.stop.cancel();
        // Told to stop, a writer that has sent its FIN still finishes its
        // stream.  An abort resets it, and with it goes what the peer has not
        // read yet.
        if ended.is_err() {
            ended = tokio::time::timeout(grace, &mut self.writer_task).await;
        }
        let failure = match ended {
            Ok(Ok(failure)) => failure,
            Ok(Err(_)) => Some(PeerFaultCause::TransportOther),
            Err(_) => {
                self.writer_task.abort();
                Some(PeerFaultCause::TransportTimeout)
            }
        };
        let _ = (&mut self.reader_task).await;
        failure
    }
}

/// How the hop's writer task leaves its send half.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HopWriterEnd {
    /// This direction reached its own terminal (FIN or RESET): end it cleanly.
    Finish,
    /// It did not, or the transport failed: cancel it.
    Cancel,
}

/// The send direction of one peer hop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HopWriterState {
    /// No terminal sent; the local endpoint still holds the writer.
    Open,
    /// FIN sent.  The local endpoint still holds the writer, so a RESET may
    /// follow, and the peer still needs CREDIT.
    FinSent,
    /// FIN sent and the local endpoint released the writer.  Only CREDIT is
    /// still owed, until the peer's own terminal.
    FinDrained,
    /// FIN sent, the writer released and the peer's terminal seen.
    Completed,
    /// RESET sent (or being sent): both directions are over.
    ResetSent,
    /// The hop was stopped; `after_fin` records whether FIN had been sent.
    Stopped { after_fin: bool },
    /// A record could not be sent.
    Failed,
}

/// What the writer task's select may offer in a state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HopWriterPhase {
    Live { commands_open: bool },
    Ended(HopWriterEnd),
}

pub(super) enum HopWriterEvent {
    Command(HopCommand),
    /// Every sender of the command channel is gone.
    CommandsClosed,
    /// The local reader consumed up to these totals.
    Consumed {
        bytes: u64,
        records: u64,
    },
    /// The peer's own terminal arrived.
    PeerTerminal,
    Stop,
    SendFailed,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum HopWriterEffect {
    /// Send this encoded hop record.
    Send(Vec<u8>),
    /// Send this payload as one DATA record.
    SendData(Bytes),
    Nothing,
}

/// An event its state does not accept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HopWriterRefused(pub(super) HopWriterState);

impl HopWriterState {
    pub(super) fn phase(self) -> HopWriterPhase {
        match self {
            Self::Open | Self::FinSent => HopWriterPhase::Live {
                commands_open: true,
            },
            Self::FinDrained => HopWriterPhase::Live {
                commands_open: false,
            },
            Self::Completed | Self::ResetSent | Self::Stopped { after_fin: true } => {
                HopWriterPhase::Ended(HopWriterEnd::Finish)
            }
            Self::Stopped { after_fin: false } | Self::Failed => {
                HopWriterPhase::Ended(HopWriterEnd::Cancel)
            }
        }
    }

    /// The only place the writer's state changes.
    pub(super) fn on_event(
        self,
        event: HopWriterEvent,
    ) -> Result<(Self, HopWriterEffect), HopWriterRefused> {
        use HopWriterEffect::{Nothing, Send, SendData};
        let send = |record: &HopRecord| Send(encode_hop(record));
        Ok(match (self, event) {
            // A stop or a failed send while the terminal RESET is in flight
            // is the only thing a RESET state still accepts: the stop leaves
            // the direction terminated, the failure does not.
            (Self::ResetSent, HopWriterEvent::Stop) => (Self::ResetSent, Nothing),
            (
                Self::Open | Self::FinSent | Self::FinDrained | Self::ResetSent,
                HopWriterEvent::SendFailed,
            ) => (Self::Failed, Nothing),
            (Self::Open, HopWriterEvent::Stop) => (Self::Stopped { after_fin: false }, Nothing),
            (Self::FinSent | Self::FinDrained, HopWriterEvent::Stop) => {
                (Self::Stopped { after_fin: true }, Nothing)
            }
            (
                state @ (Self::Open | Self::FinSent | Self::FinDrained),
                HopWriterEvent::Consumed { bytes, records },
            ) => (state, send(&HopRecord::Credit { bytes, records })),

            (Self::Open, HopWriterEvent::Command(HopCommand::Record(body))) => {
                (Self::Open, Send(body))
            }
            (Self::Open, HopWriterEvent::Command(HopCommand::Data(data))) => {
                (Self::Open, SendData(data))
            }
            (Self::Open, HopWriterEvent::Command(HopCommand::Fin)) => {
                (Self::FinSent, send(&HopRecord::Fin))
            }
            // The local endpoint dropped the writer before FIN or RESET: the
            // direction is abandoned, never completed.
            (Self::Open, HopWriterEvent::CommandsClosed) => (
                Self::ResetSent,
                send(&HopRecord::Reset(ResetDetail {
                    code: HttpErrorCode::StreamInterrupted,
                    execution: Execution::Unknown,
                })),
            ),
            // DATA after FIN is impossible from the bridge; drop it rather
            // than violate the peer's directional grammar.  A second FIN is
            // dropped likewise.
            (
                Self::FinSent,
                HopWriterEvent::Command(
                    HopCommand::Data(_) | HopCommand::Record(_) | HopCommand::Fin,
                ),
            ) => (Self::FinSent, Nothing),
            (Self::FinSent, HopWriterEvent::CommandsClosed) => (Self::FinDrained, Nothing),
            (Self::Open | Self::FinSent, HopWriterEvent::Command(HopCommand::Reset(detail))) => {
                (Self::ResetSent, send(&HopRecord::Reset(detail)))
            }
            (
                state @ (Self::Open | Self::FinSent),
                HopWriterEvent::Command(HopCommand::Pause(paused)),
            ) => (state, send(&HopRecord::Pause(paused))),

            (Self::FinDrained, HopWriterEvent::PeerTerminal) => (Self::Completed, Nothing),

            // The command channel is closed in `FinDrained`, the peer's
            // terminal is only awaited there, and an ended writer accepts
            // nothing further.
            (state, _) => return Err(HopWriterRefused(state)),
        })
    }
}

/// The receive direction of one peer hop, as the peer's records define it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HopReaderState {
    /// Nothing but CREDIT or PAUSE seen yet.
    Open,
    /// The peer reported the owner's refusal of the OPEN: nothing ran, so
    /// only a RESET may follow.
    Refused,
    /// DATA seen.
    Streaming,
    /// FIN seen; only a RESET (or CREDIT and PAUSE) may follow.
    FinSeen,
    /// RESET seen, the stream ended, or the peer violated the grammar.
    Ended,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HopReaderEvent {
    Data,
    Refused,
    Fin,
    Reset,
    /// CREDIT or PAUSE: valid in every live state and changes none.
    Control,
    /// The stream ended, failed, or carried a record of another kind.
    ReceiveEnded,
    /// A malformed record, or DATA beyond the window or the aggregate.
    Violation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HopReaderVerdict {
    /// Handle the record.
    Accept,
    /// A RESET before the peer's FIN.
    Reset,
    /// A RESET after the peer's FIN.
    ResetAfterFin,
    /// Drop the record: it repeats what the state already holds.
    Ignore,
    /// The direction ended with nothing more to report.
    Quiet,
    /// The peer broke the grammar, or the stream ended underneath an
    /// unfinished direction: report the direction closed.
    Closed,
}

/// An event after the direction ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HopReaderRefused(pub(super) HopReaderEvent);

impl HopReaderState {
    /// The only place the reader's state changes.
    pub(super) fn on_event(
        self,
        event: HopReaderEvent,
    ) -> Result<(Self, HopReaderVerdict), HopReaderRefused> {
        use HopReaderVerdict::{Accept, Closed, Ignore, Quiet, Reset, ResetAfterFin};
        Ok(match (self, event) {
            (Self::Ended, event) => return Err(HopReaderRefused(event)),
            (state, HopReaderEvent::Control) => (state, Accept),
            (_, HopReaderEvent::Violation) => (Self::Ended, Closed),

            (Self::Open | Self::Streaming, HopReaderEvent::Data) => (Self::Streaming, Accept),
            (Self::Refused | Self::FinSeen, HopReaderEvent::Data) => (Self::Ended, Closed),

            (Self::Open, HopReaderEvent::Refused) => (Self::Refused, Accept),
            // The refusal is set once; a repeat changes nothing.
            (Self::Refused, HopReaderEvent::Refused) => (Self::Refused, Ignore),
            (Self::Streaming | Self::FinSeen, HopReaderEvent::Refused) => (Self::Ended, Closed),

            (Self::Open | Self::Streaming, HopReaderEvent::Fin) => (Self::FinSeen, Accept),
            // The direction is already finished and its FIN already queued:
            // a repeat adds nothing, and queueing each one would let a peer
            // grow the receive queue without bound.
            (Self::FinSeen, HopReaderEvent::Fin) => (Self::FinSeen, Ignore),
            (Self::Refused, HopReaderEvent::Fin) => (Self::Ended, Closed),

            (Self::FinSeen, HopReaderEvent::Reset) => (Self::Ended, ResetAfterFin),
            (Self::Open | Self::Refused | Self::Streaming, HopReaderEvent::Reset) => {
                (Self::Ended, Reset)
            }

            // After the peer's own terminal a stream end is expected;
            // anywhere else the direction closed underneath it.
            (Self::FinSeen, HopReaderEvent::ReceiveEnded) => (Self::Ended, Quiet),
            (Self::Open | Self::Refused | Self::Streaming, HopReaderEvent::ReceiveEnded) => {
                (Self::Ended, Closed)
            }
        })
    }

    /// Apply one event in place; `None` if the direction had already ended.
    pub(super) fn step(&mut self, event: HopReaderEvent) -> Option<HopReaderVerdict> {
        match self.on_event(event) {
            Ok((next, verdict)) => {
                *self = next;
                Some(verdict)
            }
            Err(refused) => {
                tracing::debug!(
                    refused = ?refused,
                    phase = "http_forward_peer_hop_reader_state"
                );
                None
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn unshared_aggregate() -> Arc<HopAggregate> {
    HopAggregate::new(HOP_AGGREGATE_BYTES)
}

/// Start one credited peer hop over an established request stream.
pub(crate) fn spawn_peer_hop<S: PeerSendHalf, R: PeerRecvHalf>(
    mut send: S,
    mut recv: R,
    deadline: tokio::time::Instant,
    aggregate: Arc<HopAggregate>,
) -> (PeerHopWriter, PeerHopReader, PeerHop) {
    let (consumed_tx, mut consumed_rx) = watch::channel((0u64, 0u64));
    let shared = Arc::new(HopShared {
        credit: CreditState::default(),
        early: EarlyRoom::new(Arc::clone(&aggregate), recv.is_admitted()),
        credit_changed: Notify::new(),
        queue: QueueState::default(),
        consumed_tx,
        peer_terminal: CancellationToken::new(),
        stop: CancellationToken::new(),
        aggregate,
        peer_pause: PauseController::new(false),
        live: Arc::new(HopLivePair::default()),
        open_refusal: crate::actor::StreamOpenRefusal::default(),
    });
    let (notifier, signal): (ResetNotifier, ResetSignal) = reset_signal_pair();
    let (commands, mut command_rx) = mpsc::channel::<HopCommand>(4);

    let (events, queued_events) = mpsc::channel::<CarrierEvent>(HOP_QUEUE_EVENTS);

    let writer_shared = Arc::clone(&shared);
    let writer_task = tokio::spawn(async move {
        let shared = writer_shared;
        let mut state = HopWriterState::Open;
        let mut failed_write = None;
        // A RESET ends both directions.  After FIN the writer stays open for
        // a later RESET until the local endpoint releases it, and until the
        // peer's own terminal ends the need for CREDIT.
        let end = loop {
            let commands_open = match state.phase() {
                HopWriterPhase::Ended(end) => break end,
                HopWriterPhase::Live { commands_open } => commands_open,
            };
            let event = tokio::select! {
                biased;
                () = shared.stop.cancelled() => HopWriterEvent::Stop,
                command = command_rx.recv(), if commands_open => match command {
                    Some(command) => HopWriterEvent::Command(command),
                    None => HopWriterEvent::CommandsClosed,
                },
                changed = consumed_rx.changed(), if !shared.peer_terminal.is_cancelled() => {
                    if changed.is_err() {
                        HopWriterEvent::Stop
                    } else {
                        let (bytes, records) = *consumed_rx.borrow_and_update();
                        HopWriterEvent::Consumed { bytes, records }
                    }
                }
                () = shared.peer_terminal.cancelled(), if !commands_open => {
                    HopWriterEvent::PeerTerminal
                }
            };
            let (tag, body) = match state.on_event(event) {
                Ok((next, effect)) => {
                    state = next;
                    match effect {
                        HopWriterEffect::Send(body) => (NO_TAG, Bytes::from(body)),
                        HopWriterEffect::SendData(data) => (DATA_TAG, data),
                        HopWriterEffect::Nothing => continue,
                    }
                }
                Err(refused) => {
                    // The select above only offers the events its state
                    // accepts, so this is a defect, not a peer's doing.
                    tracing::debug!(
                        refused = ?refused,
                        phase = "http_forward_peer_hop_writer_state"
                    );
                    break HopWriterEnd::Cancel;
                }
            };
            let parts: [&[u8]; 2] = [tag, &body];
            #[cfg(test)]
            if tag == DATA_TAG
                && let Some((stalled, resume)) = shared.aggregate.stall_data.get()
            {
                stalled.cancel();
                tokio::select! {
                    () = resume.cancelled() => {}
                    () = shared.stop.cancelled() => {}
                }
            }
            let sent = tokio::select! {
                biased;
                () = shared.stop.cancelled() => Err(None),
                sent = send.send_record(&parts) => sent.map_err(Some),
            };
            let after_send = match sent {
                Ok(()) => continue,
                Err(None) => {
                    failed_write = Some(PeerFaultCause::TransportCancelled);
                    HopWriterEvent::Stop
                }
                Err(Some(error)) => {
                    failed_write = Some(PeerFaultCause::from_error(&error));
                    tracing::debug!(error = %error, phase = "http_forward_peer_hop_send");
                    HopWriterEvent::SendFailed
                }
            };
            match state.on_event(after_send) {
                Ok((next, _)) => state = next,
                Err(_) => break HopWriterEnd::Cancel,
            }
        };
        shared.close_credit();
        let terminal = match end {
            HopWriterEnd::Cancel => {
                send.cancel();
                Some(PeerFaultCause::TransportCancelled)
            }
            HopWriterEnd::Finish => {
                match tokio::time::timeout(Duration::from_secs(5), send.finish()).await {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(PeerFaultCause::from_error(&error)),
                    Err(_) => Some(PeerFaultCause::TransportTimeout),
                }
            }
        };
        failed_write.or(terminal)
    });

    let reader_shared = Arc::clone(&shared);
    let reader_task = tokio::spawn(async move {
        let shared = reader_shared;
        let queue = HopQueueProducer {
            shared: Arc::clone(&shared),
            events,
        };
        let mut state = HopReaderState::Open;
        if !recv.is_admitted() {
            tokio::select! {
                biased;
                () = shared.stop.cancelled() => {}
                () = recv.answered(deadline) => {}
            }
            if recv.is_admitted() {
                shared.early.admitted();
                shared.credit_changed.notify_waiters();
            }
        }
        loop {
            let received = tokio::select! {
                biased;
                () = shared.stop.cancelled() => break,
                received = recv.recv_record(deadline) => received,
            };
            let record = match received {
                Ok(Some(record)) if record.kind() == PeerRecordKind::ConsumerChunk => record,
                other => {
                    tracing::debug!(
                        kind = ?other.as_ref().ok().map(|record| record.as_ref().map(PeerRecord::kind)),
                        failed = other.is_err(),
                        phase = "http_forward_peer_hop_receive_end"
                    );
                    if state.step(HopReaderEvent::ReceiveEnded) == Some(HopReaderVerdict::Closed) {
                        queue.push(CarrierEvent::Closed);
                    }
                    break;
                }
            };
            // The queue below charges what it keeps to the hop's window and to
            // the peer's aggregate; the record's own charge ends here.
            let Some(decoded) = decode_hop(record.into_released_body()) else {
                state.step(HopReaderEvent::Violation);
                queue.push(CarrierEvent::Closed);
                break;
            };
            let event = match &decoded {
                HopRecord::Data(_) => HopReaderEvent::Data,
                HopRecord::Refused(_) => HopReaderEvent::Refused,
                HopRecord::Fin => HopReaderEvent::Fin,
                HopRecord::Reset(_) => HopReaderEvent::Reset,
                HopRecord::Credit { .. } | HopRecord::Pause(_) => HopReaderEvent::Control,
            };
            let verdict = match state.step(event) {
                // After a recorded refusal nothing ran, so DATA is a protocol
                // violation, and a refused stream ends with RESET, never FIN
                // (task row M6-C213).  A refusal is only valid before any
                // DATA or terminal: a refused OPEN ran nothing.
                Some(HopReaderVerdict::Closed) | None => {
                    queue.push(CarrierEvent::Closed);
                    break;
                }
                Some(HopReaderVerdict::Ignore) => continue,
                Some(verdict) => verdict,
            };
            match decoded {
                HopRecord::Data(data) => {
                    // The sender may not exceed the window this side has
                    // granted; a violation is a protocol failure, not a
                    // reason to queue more.
                    if queue.over_window(data.len()) {
                        tracing::debug!(phase = "http_forward_peer_hop_window_violation");
                        state.step(HopReaderEvent::Violation);
                        queue.push(CarrierEvent::Closed);
                        break;
                    }
                    // The same peer's HTTP hops together may not exceed the
                    // aggregate its own sender bound respects.
                    if !shared.aggregate.charge_receive(hop_cost(data.len())) {
                        tracing::debug!(phase = "http_forward_peer_hop_aggregate_violation");
                        state.step(HopReaderEvent::Violation);
                        queue.push(CarrierEvent::Closed);
                        break;
                    }
                    queue.push(CarrierEvent::Data(data));
                }
                HopRecord::Refused(code) => {
                    let _ = shared.open_refusal.set(code);
                }
                HopRecord::Fin => {
                    shared.peer_terminal.cancel();
                    queue.push(CarrierEvent::Fin);
                }
                HopRecord::Reset(detail) => {
                    notifier.notify(SignaledReset {
                        detail,
                        after_fin: verdict == HopReaderVerdict::ResetAfterFin,
                    });
                    shared.peer_terminal.cancel();
                    queue.push(CarrierEvent::Reset(detail));
                    break;
                }
                HopRecord::Credit { bytes, records } => {
                    // Only this task moves `peer_consumed_*`, so a load
                    // followed by a store is the whole update.  The writer
                    // charges `sent_bytes` before it sends what a credit can
                    // name, so the clamp reads a figure that already covers
                    // it.  Consumption can never exceed what was sent.
                    let credit = &shared.credit;
                    let bytes = bytes.min(credit.sent_bytes.load(Ordering::Acquire));
                    let consumed = credit.peer_consumed_bytes.load(Ordering::Acquire);
                    let released = bytes.saturating_sub(consumed);
                    credit
                        .peer_consumed_bytes
                        .store(consumed.max(bytes), Ordering::Release);
                    credit.peer_consumed_records.store(
                        credit
                            .peer_consumed_records
                            .load(Ordering::Acquire)
                            .max(records),
                        Ordering::Release,
                    );
                    // Keep the live send level truthful as the peer reports
                    // consumption.  A fall never latches.
                    shared
                        .live
                        .sub_send(usize::try_from(released).unwrap_or(usize::MAX));
                    shared.aggregate.release_send(released);
                    shared.credit_changed.notify_waiters();
                }
                HopRecord::Pause(paused) => shared.peer_pause.set(paused),
            }
        }
        shared.peer_terminal.cancel();
        shared.close_credit();
        recv.cancel();
    });

    (
        PeerHopWriter {
            shared: Arc::clone(&shared),
            commands,
            open_refusal: None,
            peer_reopens: false,
        },
        PeerHopReader {
            shared: Arc::clone(&shared),
            events: queued_events,
            consumed_bytes: 0,
            consumed_records: 0,
            signal,
        },
        PeerHop {
            shared,
            writer_task,
            reader_task,
        },
    )
}
