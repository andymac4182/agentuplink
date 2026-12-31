//! Connector-actor support for `http-forward/1` streams.
//!
//! The actor stays the only owner of each stream's sequence, credit and
//! authorization state; the exchange task (see [`crate::http_forward`]) only
//! asks it to read, write, finish or reset.
//!
//! * Received DATA is buffered per stream (charged to the retained budget)
//!   and released to the reader one chunk at a time.  Its WINDOW_UPDATE is
//!   issued only then, so unread bytes never exceed the advertised window.
//! * The request FIN half-closes only the request direction: the connector
//!   answers with its own FIN only when the handler's response completes.
//! * A write that does not fit the stream's send credit or replay capacity
//!   (or arrives while writes are frozen for rotation) parks in the actor and
//!   is retried when an ACK or WINDOW_UPDATE arrives, instead of failing the
//!   session.
//! * A local RESET first sends bounded `RESULT_STATUS` detail on the control
//!   socket, then queues the RESET (which may follow the connector's FIN).
//! * Gate 4: the actor publishes its writer freeze to the exchange task so
//!   the bridge's progress budgets pause for it, follows the record framing
//!   of the received request (headers only) for the device record log, and
//!   turns an owner's control `CANCEL` into a prompt out-of-band cancellation
//!   whose ordered RESET and `RESULT_STATUS` the bridge then emits.

use tunnel_http_bridge::{
    HANDOFF_CAPACITY, PauseController, QueueStats, RecordTracker, ResetNotifier, SignaledReset,
    channel, detail_from_reason, pump_inbound, pump_outbound, reset_signal_pair, serve_prepared,
};
use tunnel_protocol::{ResultDetail, ResultStatus};

use super::*;
#[path = "m2_http/device_state.rs"]
mod device_state;
#[path = "m2_http/io.rs"]
mod io;
#[path = "m2_http_state.rs"]
mod state;
#[path = "m2_http/verification.rs"]
mod verification;

use crate::http_forward::{
    DeviceHttpExchangeRecord, DeviceRead, DeviceReader, DeviceWriter, HttpActorRequest, HttpExport,
    StreamExchangeReport, StreamExchangeRunner,
};
#[allow(unused_imports)]
use device_state::*;
pub(super) use device_state::{DeviceHttpState, WriteRoom, http_exchange_bounds};
use state::{RequestEvent, RequestState, WriterEffect, WriterEvent, WriterState};
pub use verification::HttpPoolScope;
#[allow(unused_imports)]
use verification::*;

/// The OPEN operation name for an HTTP forwarding stream.
pub(super) const HTTP_FORWARD_OPERATION: &str = "http_forward";

/// The OPEN operation name for a filesystem 9P stream (M4 gate 4).
///
/// It must match the relay's `FS_STREAM_OPERATION` exactly: the connector's
/// own allowlist check is what makes an OPEN naming an adapter this device
/// does not serve a refusal rather than a surprise.
pub(super) const FS_STREAM_OPERATION: &str = "fs_9p";

impl M2Stream {
    /// A response FIN alone can precede the last upload bytes. Keep the
    /// request grant charged until the ordered input also ends or the
    /// exchange is reset. FS shares this state but uses separate credit.
    pub(super) fn active_http_receive_window(&self) -> Option<usize> {
        if self.operation != HTTP_FORWARD_OPERATION || self.output.reset() {
            return None;
        }
        if self.output.fin() {
            let incoming = self.sequence.direction(Direction::RelayToConnector);
            if incoming.receive_terminal_sequence() == Some(incoming.recv_contiguous()) {
                return None;
            }
        }
        Some(usize::try_from(self.http.as_ref()?.receive_window).unwrap_or(usize::MAX))
    }

    /// The answer is out, and only the end of the request is missing. The
    /// relay may have let go of this call already.
    pub(super) fn is_ending_http(&self) -> bool {
        self.operation == HTTP_FORWARD_OPERATION && !self.output.reset() && self.output.fin()
    }

    pub(super) fn is_http(&self) -> bool {
        self.http.is_some()
    }

    fn http_reset_pending(&self) -> bool {
        self.output.reset()
            || self.output.reset_queued()
            || self
                .http
                .as_ref()
                .is_some_and(|http| http.held_reset.is_some())
    }

    /// First challenge only. Refreshing also lacks a current grant, but
    /// the handler may already have run. A 9P stream shares these buffers.
    pub(super) fn awaiting_initial_http_grant(&self) -> bool {
        self.operation == HTTP_FORWARD_OPERATION
            && self.auth.awaiting_first_grant()
            && !self.http_reset_pending()
            && self
                .http
                .as_ref()
                .is_some_and(|http| !http.cancel_received && http.request.reset_reason().is_none())
    }

    /// An HTTP exchange whose response FIN is sequenced and whose request
    /// FIN or RESET was received in order has nothing left to authorize: no
    /// request byte can follow, and the handler's response is complete.  Expiring
    /// its authorization would only emit a RESET after the FIN while the
    /// owner, having seen both terminals, is already reclaiming the stream —
    /// a RESET the owner never acknowledges, so the connector could never
    /// prove the owner's STREAM_FORGET.  `response_fin_deferred` reports a
    /// response FIN already retained for the carrier behind a writer freeze
    /// or a full queue: it follows every response byte in order, so the
    /// exchange is settled just the same.
    pub(super) fn http_exchange_settled(&self, response_fin_deferred: bool) -> bool {
        if !self.is_http() || !(self.output.fin() || response_fin_deferred) || self.output.reset() {
            return false;
        }
        let received = self.sequence.direction(Direction::RelayToConnector);
        received.receive_terminal().is_some()
            && received.receive_terminal_sequence() == Some(received.recv_contiguous())
    }
}

impl M2Actor {
    /// Whether this HTTP exchange is settled (see
    /// [`M2Stream::http_exchange_settled`]), counting a response FIN that is
    /// retained for the carrier but not yet sequenced.
    pub(super) fn http_stream_settled(&self, stream_id: u64) -> bool {
        let fin_deferred = self
            .pending_outputs
            .iter()
            .any(|output| output.stream_id == stream_id && output.kind == FrameKind::Fin);
        self.streams
            .get(&stream_id)
            .is_some_and(|stream| stream.http_exchange_settled(fin_deferred))
    }

    /// Keep a local bound even when an older relay advertises large,
    /// symmetric windows. This only limits the writer. The sequence layer
    /// retains the exact OPEN credits through rotation and recovery.
    fn response_limit(&self, send_window: u64) -> usize {
        let max = self.config.limits.max_queue_bytes;
        let bulk = max.saturating_sub(critical_reserved_bytes(max));
        let headroom = (bulk / 2).min(M2_CARRIER_RESERVED_BYTES);
        let mut budget = if self.http_window.is_standard() {
            tunnel_http_bridge::stream::ResponseBudget::new((bulk - headroom) / 3)
        } else if self.http_window_large_pool {
            if self.http_open_256_enabled {
                tunnel_http_bridge::stream::ResponseBudget::extended_large_256()
            } else {
                tunnel_http_bridge::stream::ResponseBudget::extended_large()
            }
        } else {
            // The negotiated high-window profile has an independent bounded
            // replay pool. SequenceLimits and the session queue still apply
            // below this local bridge budget. The 32 MiB variant is selected
            // only by the separate pool capability.
            tunnel_http_bridge::stream::ResponseBudget::extended()
        };
        for stream in self.streams.values().filter(|stream| !stream.terminal()) {
            if let Some(limit) = stream.http.as_ref().and_then(|http| http.response_limit) {
                budget.reserve(limit);
            }
        }
        // Do not let a legacy or malicious owner enlarge the local replay
        // charge beyond the immutable profile selected for this session.
        let negotiated = usize::try_from(send_window)
            .unwrap_or(usize::MAX)
            .min(self.http_window.ceiling(self.http_window_framing));
        budget.local_replay_limit(negotiated)
    }

    /// Follow the owner's larger credit for one reply, within this exit's
    /// own replay pool.
    ///
    /// Growth usually arrives while the whole first window is in flight, so
    /// bytes already sent must not count against it. The owner consumes no
    /// byte before acknowledging it, so credit beyond acknowledged bytes
    /// never exceeds the owner's window. It reaches that window as the
    /// owner's acknowledgements and returned credit meet.
    pub(super) fn grow_response_limit(&mut self, stream_id: u64) {
        if !self.http_response_growth {
            return;
        }
        let Some((current, window)) = self.streams.get(&stream_id).and_then(|stream| {
            let sent = stream.sequence.direction(Direction::ConnectorToRelay);
            let acknowledged = sent.sent_bytes().saturating_sub(sent.replay_bytes() as u64);
            let window = sent.send_credit().saturating_sub(acknowledged);
            let limit = stream.http.as_ref()?.response_limit?;
            (!stream.terminal()).then_some((limit, usize::try_from(window).unwrap_or(usize::MAX)))
        }) else {
            return;
        };
        if window <= current {
            return;
        }
        let mut budget = tunnel_http_bridge::stream::ResponseBudget::extended_large_256();
        for stream in self.streams.values().filter(|stream| !stream.terminal()) {
            if let Some(limit) = stream.http.as_ref().and_then(|http| http.response_limit) {
                budget.reserve(limit);
            }
        }
        let target = window.min(tunnel_protocol::HttpWindow::GROWN_BYTES);
        let grown = budget.grow(current, target);
        if let Some(http) = self
            .streams
            .get_mut(&stream_id)
            .and_then(|stream| stream.http.as_mut())
        {
            http.response_limit = Some(grown);
        }
    }

    /// Build the HTTP state for an admitted stream and start its exchange
    /// task.  The handler is only invoked after a validated request head,
    /// which can only arrive after the stream's authorization is confirmed.
    pub(super) fn start_http_exchange(
        &mut self,
        open: &tunnel_protocol::Open,
        export: HttpExport,
        send_window: u64,
        receive_window: u64,
    ) -> Box<DeviceHttpState> {
        let stream_id = open.stream_id;
        use tunnel_protocol::http_open::{InitialRequest, RESERVATION};
        let (dispatch_grant, reserved) = if open.metadata.contains_key(RESERVATION) {
            let (publisher, grant) = tokio::sync::watch::channel(None);
            let shape = InitialRequest::from_open(open, self.http_open_profile());
            (Some(publisher), Some((shape, grant)))
        } else {
            (None, None)
        };
        let (notifier, signal) = reset_signal_pair();
        let (request_tx, request_rx, request_handoff) = channel(HANDOFF_CAPACITY);
        // The actor sequences a whole handoff at a time. A larger handoff
        // would wait for credit that only consuming this very write can
        // release. The channel splits records without changing their bytes.
        let response_limit = self.response_limit(send_window);
        let response_capacity = response_limit.min(HANDOFF_CAPACITY);
        let (response_tx, response_rx, response_handoff) = channel(response_capacity);
        let sink = self.http_requests.clone();
        // The inbound pump always starts with one read. Park it now so
        // the first DATA or FIN can wake it in the same actor turn.
        // serve_due_readers still checks the grant and accounts for credit.
        let (first_read, pending) = oneshot::channel();
        let completion = self
            .service_registry
            .http_observer()
            .map(|observer| observer.start(&open.operation_id));
        let observation = completion.as_ref().map(|guard| guard.exchange.clone());
        let reader = DeviceReader {
            observation: observation.clone(),
            sink: sink.clone(),
            stream_id,
            signal,
            pending: Some(pending),
            fin: false,
        };
        let writer = DeviceWriter {
            observation: observation.clone(),
            sink: sink.clone(),
            stream_id,
        };
        let record_exchange = self.service_registry.may_record_http_exchanges();
        let handler = export.handler;
        let service_id = open.service_id.clone();
        let pool_scope = open
            .metadata
            .get("http_pool_scope")
            .and_then(|scope| HttpPoolScope::parse(scope));
        // The caller settled this exchange's bounds at admission
        // (`http_exchange_bounds`, M4-71): the head bound, then the export's
        // absolute deadline.
        // A refused marker is counted and ignored: the stream then runs
        // without compression, and a compressed record on it fails closed.
        let body_zstd = self.http_body_zstd.open(open);
        let config = export
            .config
            .with_body_zstd(body_zstd == crate::http_forward::StreamBodyZstd::On);
        let profile = export.profile;
        let freeze = self.exchange_freeze();
        let pause = freeze.signal();
        let live_grant = reserved.as_ref().map(|(_, grant)| grant.clone());
        // Boxed first: starting a task moves its future several times, and
        // this one is about 10 KB.
        let task = tokio::spawn(Box::pin(async move {
            // Only the preparation callback sets this slot. It runs in
            // this task and has finished by the time the join returns.
            let mut body_stats: Option<Arc<QueueStats>> = None;
            let slot = &mut body_stats;
            let serving = serve_prepared(
                profile,
                config,
                request_rx,
                response_tx,
                pause,
                move |mut request: http::Request<tunnel_http_bridge::ChannelBody>| {
                    if let Some(scope) = pool_scope {
                        request.extensions_mut().insert(scope);
                    }
                    if record_exchange {
                        *slot = Some(request.body().stats());
                    }
                    async move {
                        // Until these pass, nothing has run and the relay
                        // can be told so (task row M6-C821).
                        if let Some((shape, grant)) = reserved {
                            prepare_reserved(shape?, grant, &mut request).await.ok()?;
                        }
                        Some(request)
                    }
                },
                move |request| async move {
                    let call = async move {
                        // Check *inside* the host's instrumentation. Even a
                        // delayed first poll must revalidate before dispatch.
                        if let Some(grant) = live_grant {
                            check_reserved_dispatch(grant, &request).await?;
                        }
                        handler.call(request).await
                    };
                    match observation {
                        Some(exchange) => exchange.instrument(Box::pin(call)).await,
                        None => call.await,
                    }
                },
            );
            let (report, _, _) = tokio::join!(
                serving,
                pump_outbound(response_rx, writer),
                pump_inbound(reader, request_tx),
            );
            if let Some(completion) = completion {
                completion.finish(report);
            }
            // HTTP retirement follows the ordered terminals. The actor
            // needs a clean completion only for an exchange observer.
            if !record_exchange && report.error.is_none() && report.body_zstd.is_none() {
                return;
            }
            let request_body_high_water = body_stats.map_or(0, |stats| stats.high_water());
            let record = DeviceHttpExchangeRecord {
                stream_id,
                service_id,
                request_handoff_high_water: request_handoff.high_water(),
                response_handoff_high_water: response_handoff.high_water(),
                request_body_high_water,
                report: Some(report),
                body_zstd,
                ..DeviceHttpExchangeRecord::default()
            };
            let _ = sink
                .send(HttpActorRequest::Done {
                    record,
                    fs_accounted: None,
                })
                .await;
        }));
        let mut state = DeviceHttpState::new(notifier, receive_window, freeze, Some(task));
        state.park_reader(first_read);
        state.response_limit = Some(response_limit);
        state.dispatch_grant = dispatch_grant;
        state
    }

    /// Build the state for an admitted raw bidirectional stream (such as a
    /// filesystem 9P session) and start its exchange task.
    ///
    /// Deliberately the **same** carrier state as an HTTP exchange: the
    /// connector's buffering, credit release, parked writes, independent
    /// half-closes and terminal handling are properties of a raw bidirectional
    /// logical stream, not of HTTP.
    pub(super) fn start_stream_exchange(
        &self,
        stream_id: u64,
        run: StreamExchangeRunner,
        receive_window: u64,
    ) -> Box<DeviceHttpState> {
        let (notifier, signal) = reset_signal_pair();
        let (request_tx, request_rx, _request_handoff) = channel(HANDOFF_CAPACITY);
        let (response_tx, response_rx, _response_handoff) = channel(HANDOFF_CAPACITY);
        let sink = self.http_requests.clone();
        let reader = DeviceReader {
            observation: None,
            sink: sink.clone(),
            stream_id,
            signal,
            pending: None,
            fin: false,
        };
        let writer = DeviceWriter {
            observation: None,
            sink: sink.clone(),
            stream_id,
        };
        let freeze = self.exchange_freeze();
        let (report_tx, report_rx) = oneshot::channel();
        let accounted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let report_accounted = Arc::clone(&accounted);
        let task = tokio::spawn(async move {
            let (report, _, _) = tokio::join!(
                async move {
                    let report = run(request_rx, response_tx).await;
                    // Publication is synchronous: the same task cannot poll
                    // its outbound pump's provider FIN/RESET before this slot
                    // owns the completed report. A peer RESET can still retire
                    // an incomplete provider; no report is invented for it.
                    let _ = report_tx.send(CompletedFsReport {
                        report,
                        accounted: report_accounted,
                    });
                    report
                },
                pump_outbound(response_rx, writer),
                pump_inbound(reader, request_tx),
            );
            // The exchange record is shaped for HTTP heads and has nothing to
            // hold for a raw stream except its diagnostic report. Accounting is
            // claimed exactly once through the slot or this Done, including
            // when valid STREAM_FORGET races with report publication.
            let record = DeviceHttpExchangeRecord {
                stream_id,
                fs: Some(Box::new(report)),
                ..DeviceHttpExchangeRecord::default()
            };
            let _ = sink
                .send(HttpActorRequest::Done {
                    record,
                    fs_accounted: Some(accounted),
                })
                .await;
        });
        let mut state = DeviceHttpState::new(notifier, receive_window, freeze, Some(task));
        state.fs_report = Some(report_rx);
        state
    }

    /// Retain actual completed stream accounting before Done or normal stream
    /// retirement consumes its owner. This never waits on the exchange task or
    /// changes any transport/authorization/STREAM_FORGET predicate.
    pub(super) fn collect_completed_fs_report(&mut self, stream_id: u64) -> bool {
        let report = self
            .streams
            .get_mut(&stream_id)
            .and_then(|stream| stream.http.as_deref_mut())
            .and_then(DeviceHttpState::take_completed_fs_report);
        if let Some(report) = report
            && claim_completed_fs_report(&report.accounted)
        {
            self.status_projection.record_exchange(&report.report);
            true
        } else {
            false
        }
    }

    /// An exchange created between freeze edges starts with the current
    /// state, even when the next admission event leaves it unchanged.
    fn exchange_freeze(&self) -> PauseController {
        PauseController::new(self.admission.writes_frozen())
    }

    pub(super) async fn handle_http_request(
        &mut self,
        request: HttpActorRequest,
    ) -> Result<(), ClientError> {
        match request {
            HttpActorRequest::Read { stream_id, reply } => self.http_read(stream_id, reply).await,
            HttpActorRequest::Write {
                stream_id,
                data,
                fin,
                reply,
            } => self.http_write(stream_id, data, fin, reply).await,
            HttpActorRequest::Finish { stream_id, reply } => {
                self.http_finish(stream_id, reply).await
            }
            HttpActorRequest::Reset {
                stream_id,
                reason,
                outcome,
                code,
                execution,
                reply,
            } => {
                self.http_reset(stream_id, reason, outcome, code, execution)
                    .await?;
                let _ = reply.send(true);
                Ok(())
            }
            HttpActorRequest::Done {
                mut record,
                fs_accounted,
            } => {
                if http_exchange_log_enabled()
                    && record
                        .report
                        .as_ref()
                        .is_some_and(|report| report.error.is_some())
                {
                    self.log_failed_http_exchange(&record);
                }
                if let Some(refusal) = record.report.and_then(|report| report.body_zstd) {
                    // The exchange log asks for every failed call.
                    self.http_body_zstd.log_refused(
                        http_exchange_log_enabled(),
                        (
                            &self.session.session_id,
                            self.session.epoch,
                            record.stream_id,
                        ),
                        &record.service_id,
                        refusal,
                    );
                }
                if let Some(http) = self
                    .streams
                    .get(&record.stream_id)
                    .and_then(|stream| stream.http.as_ref())
                {
                    record.receive_buffer_high_water = http.buffered_high_water;
                    record.parked_bytes_high_water = http.parked_high_water;
                    record.receive_window = http.receive_window;
                    let request = http.request_tracker.snapshot();
                    record.request_heads = request.heads;
                    record.request_bodies = request.bodies;
                    record.request_ends = request.ends;
                    record.request_body_bytes = request.body_bytes;
                    record.request_fin_received = http.request.fin_received();
                    record.request_framing_invalid = request.invalid;
                    record.cancel_received = http.cancel_received;
                }
                if let Some(fs) = record.fs.as_ref()
                    && fs_accounted.is_none_or(|accounted| claim_completed_fs_report(&accounted))
                {
                    // A late Done after retirement retains diagnostics but
                    // cannot count an already collected report twice. If the
                    // provider completed after retirement's empty-slot read,
                    // the actual late Done still retains its original ledger.
                    self.status_projection.record_exchange(fs);
                    self.publish_status();
                }
                if let Some(ring) = self.service_registry.exchange_diagnostics() {
                    ring.record(record);
                }
                Ok(())
            }
        }
    }

    /// M6-C190: one stderr line for a failed HTTP exchange, when
    /// [`HTTP_EXCHANGE_LOG_ENV`] is `1`.  Identifiers, counters, flags and
    /// elapsed milliseconds only — never a header, path, body or credential.
    fn log_failed_http_exchange(&self, record: &DeviceHttpExchangeRecord) {
        let Some(report) = record.report.as_ref() else {
            return;
        };
        let stream_id = record.stream_id;
        let mut line = serde_json::json!({
            "stream_id": stream_id,
            "request": format!("{:?}", report.request),
            "response": format!("{:?}", report.response),
            "execution": report.execution.as_str(),
            "error": report.error.map(tunnel_http_bridge::HttpErrorCode::as_str),
            "progress_expired": report.progress_expired.map(tunnel_http_bridge::ProgressKind::as_str),
            "body_zstd": record.body_zstd.as_str(),
            "writes_frozen": self.admission.writes_frozen(),
            "pending_outputs": self.pending_outputs.len(),
            "pending_output_for_stream":
                has_pending_output_for_stream(&self.pending_outputs, stream_id),
            "refresh_queued": self.pending_authorization_refresh.as_ref().is_some_and(|pending| {
                pending.stream_id == stream_id
            }),
        });
        if let Some(stream) = self.streams.get(&stream_id) {
            let direction = stream.sequence.direction(Direction::ConnectorToRelay);
            let received = stream.sequence.direction(Direction::RelayToConnector);
            let extra = serde_json::json!({
                "auth_confirmed": stream.auth.confirmed(),
                "auth_refresh_in_flight": stream.auth.refresh_in_flight(),
                "auth_invalidated": stream.auth.invalidated(),
                "buffered_inputs": stream.pending.len(),
                "buffered_input_bytes": stream.pending_bytes,
                "input_fin": stream.input.fin(),
                "input_reset": stream.input.reset(),
                "output_fin": stream.output.fin(),
                "output_reset": stream.output.reset(),
                "reset_queued": stream.output.reset_queued(),
                "sent_bytes": direction.sent_bytes(),
                "send_credit": direction.send_credit(),
                "replay_bytes": direction.replay_bytes(),
                "replay_frames": direction.replay_len(),
                "max_replay_frames": direction.limits().max_replay_frames,
                "received_contiguous": received.recv_contiguous(),
            });
            merge_json(&mut line, extra);
            if let Some(http) = stream.http.as_ref() {
                let request = http.request_tracker.snapshot();
                merge_json(
                    &mut line,
                    serde_json::json!({
                        "age_ms": http.age_ms(),
                        "confirmations": http.confirmations,
                        "first_confirmation_ms": http.first_confirmation_ms,
                        "request_heads": request.heads,
                        "request_bodies": request.bodies,
                        "request_ends": request.ends,
                        "request_fin_ready": http.request.fin_received(),
                        "request_fin_delivered": http.request.fin_delivered(),
                        "receive_buffered": http.buffered,
                        "parked_bytes": http.writer.parked_len().unwrap_or(0),
                        "parked_high_water": http.parked_high_water,
                        "finish_after_parked": http.writer.finish_queued(),
                        "reset_held": http.held_reset.is_some(),
                        "status_held": http.held_status.is_some(),
                        "cancel_received": http.cancel_received,
                    }),
                );
            }
        } else {
            merge_json(&mut line, serde_json::json!({ "stream_known": false }));
        }
        eprintln!("tunnel-exit-node: http-exchange-failed {line}");
    }
}

/// M6-C190: set to `1` to log each failed HTTP exchange's payload-free
/// state to stderr (used by the load experiment in `scripts/m6-soak.py`).
pub const HTTP_EXCHANGE_LOG_ENV: &str = "AGENT_TUNNEL_HTTP_EXCHANGE_LOG";

fn http_exchange_log_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var(HTTP_EXCHANGE_LOG_ENV).is_ok_and(|value| value == "1"))
}

fn merge_json(target: &mut serde_json::Value, extra: serde_json::Value) {
    if let (Some(target), serde_json::Value::Object(extra)) = (target.as_object_mut(), extra) {
        target.extend(extra);
    }
}

#[cfg(test)]
#[path = "m2_http/tests.rs"]
mod tests;
