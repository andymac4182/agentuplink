use super::*;

/// A call that its remote owner refused before anything of it ran, with all
/// that another try needs.
pub(super) struct RefusedUnread {
    pub(super) refusal: OpenRefusal,
    pub(super) body: axum::body::Body,
    pub(super) relay: OwnedSemaphorePermit,
    pub(super) slot: ScopedAdmissionPermit,
}

/// What the handler of a forwarded call tells the task that ends and records
/// it.
pub(super) enum Told {
    /// The head went to the consumer, with these counts of its body.
    Head(std::sync::Arc<QueueStats>),
    /// The owner refused the call before it ran. Its permits may be wanted
    /// for another try.
    RefusedUnread(
        tokio::sync::oneshot::Sender<(Option<OwnedSemaphorePermit>, ScopedAdmissionPermit)>,
    ),
}

/// Run a call that is open at a remote owner, or may be refused by it yet.
pub(super) async fn forward_remote(
    state: &HttpState,
    opened: OpenedRemote,
    prepared: PreparedForward,
    body: axum::body::Body,
    (relay, mut slot): (OwnedSemaphorePermit, ScopedAdmissionPermit),
) -> Result<Response, Box<RefusedUnread>> {
    let OpenedRemote {
        hop,
        request_id,
        aggregate,
        body_zstd,
    } = opened;
    let (from_device_tx, from_device_rx, response_handoff) = channel(HANDOFF_CAPACITY);

    let PreparedForward {
        parts,
        scope:
            OwnerScope {
                tenant_id,
                // The exit that took the call. A group call may have moved to it.
                device_id,
            },
        service_id: _,
        ask: _,
        export,
        config,
        ingress,
        websocket: _,
        exchange_deadline,
    } = prepared;
    // Whatever goes to an owner before its answer can be taken back until then.
    let (body, rewind) = match &hop {
        RemoteHop::Admitted(_) => (body, None),
        RemoteHop::Unanswered(_) => {
            let (body, rewind) = rewind::lend(body);
            (body, Some(rewind))
        }
    };
    let mut request = http::Request::from_parts(parts, body);
    // The exit's slot stays taken until the exchange is over there.
    let share = slot.take_share();
    let abandoned = state.scoped_admission.abandoned();
    let diagnostics = state.handle.http_forward_diagnostics().clone();

    let (to_device_tx, to_device_rx, request_handoff) = channel(HANDOFF_CAPACITY);
    let (send, recv, answer) = match hop {
        RemoteHop::Admitted(admission) => {
            let (_, send, recv) = admission.into_parts();
            let answer = OwnerAnswer::Admitted;
            (send, OwnerRecv { recv, answer }, None)
        }
        // The request follows the envelope at once instead of waiting
        // a round trip for the owner's answer: the hop's receive half
        // reads that answer first and reports it here.  The owner
        // reads nothing before it admits, so little goes before that.
        RemoteHop::Unanswered(unanswered) => {
            let UnansweredHop {
                exchange,
                answer_by,
                fault,
                asked_body_zstd,
            } = *unanswered;
            let (send, recv) = exchange.split();
            let (tell, answer) = tokio::sync::oneshot::channel();
            let pending = OwnerAnswer::Unanswered(Box::new(PendingAnswer {
                answer_by,
                given_up: to_device_rx.reset_signal(),
                handle: RelayHandle::clone(&state.handle),
                fault,
                asked_body_zstd,
                request_id: request_id.clone(),
                body_zstd: body_zstd.clone(),
                tell,
                watch: slot.watch.clone(),
            }));
            let recv = OwnerRecv {
                recv,
                answer: pending,
            };
            (send, recv, Some(answer))
        }
    };
    let (hop_writer, hop_reader, hop) = spawn_peer_hop(send, recv, exchange_deadline, aggregate);
    // Publish this hop's live pair while the exchange runs.  The
    // terminated-exchange record below cannot be seen by an
    // observation window shorter than the exchange (task row M8-C22).
    diagnostics.register_live_hop(
        "ingress_remote",
        Some(request_id.clone()),
        None,
        PEER_HOP_WINDOW_BYTES,
        hop.live_pair(),
    );
    let owner_freeze = hop.peer_pause_signal();
    let owner_refusal = hop.open_refusal_handle();
    let outbound = tokio::spawn(pump_outbound(to_device_rx, hop_writer));
    let inbound = tokio::spawn(pump_inbound(hop_reader, from_device_tx));
    request.extensions_mut().insert(body_zstd.clone());
    let (exchange, mut head) = begin_normalized(
        ingress,
        request,
        export.profile,
        config.with_body_zstd(body_zstd.get() != Some(false)),
        to_device_tx,
        from_device_rx,
        owner_freeze,
    );
    // The record is written by a task that exists before the head
    // is awaited, so a consumer that leaves while the request is
    // dispatched and unanswered is still recorded (M3-14): dropping
    // this handler drops only `head`, which cancels the exchange.
    let (told_tx, told_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ended { report, _place, .. } =
            until_over(exchange, (outbound, inbound), abandoned, (relay, share)).await;
        let body_stats: std::sync::Arc<QueueStats> = match told_rx.await {
            Ok(Told::Head(stats)) => stats,
            // The owner refused this request before it ran, so there
            // was no exchange; the refusal is recorded as a fault.
            Ok(Told::RefusedUnread(give_back)) => {
                // Nobody waited for the call at the end, so its relay-wide
                // permit can be back already.
                let relay = _place.err().map(|(relay, _)| relay);
                let _ = give_back.send((relay, slot));
                hop.finish(RELAY_TERMINAL_GRACE).await;
                return;
            }
            // No head reached the consumer.
            Err(_) => std::sync::Arc::default(),
        };
        if let Some(refusal) = report.body_zstd {
            let call = RefusedCall {
                role: "ingress_remote",
                direction: "response",
                tenant_id,
                device_id,
                session: None,
                request_id: Some(&request_id),
            };
            log_refused_call(&call, refusal);
        }
        hop_finish_and_record(
            hop,
            diagnostics,
            "ingress_remote",
            Some(request_id),
            None,
            &request_handoff,
            &response_handoff,
            &body_stats,
            report,
            body_zstd.agreed(),
        )
        .await;
    });
    let (refusal, response) = match answer {
        Some(answer) => first_answer(answer, &mut head).await,
        None => (None, None),
    };
    if let Some(refusal) = refusal {
        let (give_back, permits) = tokio::sync::oneshot::channel();
        if refusal.not_dispatched {
            let _ = told_tx.send(Told::RefusedUnread(give_back));
        }
        let not_dispatched = refusal.not_dispatched;
        let refusal = refusal.answer;
        let Some(rewind) = rewind.filter(|_| not_dispatched && refusal.while_moving()) else {
            return Ok(refusal.into_response());
        };
        let (body, permits) = tokio::join!(
            rewind.take_back(),
            tokio::time::timeout(RELAY_TERMINAL_GRACE, permits)
        );
        let (Some(body), Ok(Ok((relay, slot)))) = (body, permits) else {
            return Ok(refusal.into_response());
        };
        let relay = relay.or_else(|| Arc::clone(&state.admission).try_acquire_owned().ok());
        return match relay {
            Some(relay) => Err(Box::new(RefusedUnread {
                refusal,
                body,
                relay,
                slot,
            })),
            None => Ok(refusal.into_response()),
        };
    }
    // The owner took the call, or the call has ended without it.
    drop(rewind);
    let response = match response {
        Some(response) => response,
        None => head.await,
    };
    let _ = told_tx.send(Told::Head(response.body().stats()));
    // The owner's connector refused the OPEN and the owner said so
    // before its RESET (task row M6-C213): the consumer gets the
    // answer the owner's local consumer gets, not the bridge's
    // `unknown`.  A freeze refusal is not counted here: through a
    // peer hop it is the owner's refusal, not this relay's.
    if let Some(refused) = forwarded_refusal_response(&response, owner_refusal.get().copied()) {
        return Ok(refused);
    }
    Ok(response.map(axum::body::Body::new))
}

/// The local `http-forward/1` answer for a stream whose OPEN the connector
/// refused (task rows M6-C210 and M6-C215), replacing the bridge's own
/// failure: [`open_refusal_response`], with a freeze refusal counted under
/// route `http-forward`.
pub(super) fn refused_open_response(open_refusal: Option<&'static str>) -> Option<Response> {
    let response = open_refusal_response(open_refusal)?;
    if open_refusal == Some(crate::actor::ROTATION_FREEZE_ECHO_CODE) {
        crate::metrics::count_local_rotation_freeze("http-forward");
    }
    Some(response)
}

/// The declared body length, when it is larger than any first window.
pub(super) fn large_reply_length<B>(response: &axum::http::Response<B>) -> Option<u64> {
    response
        .headers()
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
        .filter(|&len| len > tunnel_protocol::HttpWindow::MiB1.bytes() as u64)
}

/// Replace the bridge's own failure with a more exact answer for the same
/// stream: the connector's refusal of its OPEN, or proof that nothing ran.
///
/// The writer or a bare RESET can end the exchange before that explanation
/// arrives. Only an uncertain write is worth a short wait for it. A refusal
/// is the better answer because it can carry a retry hint, so proof that
/// nothing ran does not end that wait. Without either the answer stays
/// `unknown`, and nothing here retries a call.
pub(super) async fn explain_interruption<B>(
    response: &axum::http::Response<B>,
    fixed_post: bool,
    open_refusal: &crate::actor::StreamOpenRefusal,
    result_status: &watch::Receiver<Option<ResultDetail>>,
) -> Option<Response> {
    let uncertain = interrupted_with_unknown_outcome(response);
    // Besides a refusal, this gives the proof that nothing ran time to come.
    let refusal = if uncertain && fixed_post {
        let told = open_refusal.refused();
        let _ = tokio::time::timeout_at(open_refusal.grace_ends(), told).await;
        open_refusal.get().copied()
    } else {
        open_refusal.get().copied()
    };
    if let Some(refused) = refused_open_response(refusal) {
        return Some(refused);
    }
    let detail = not_dispatched(result_status).filter(|_| uncertain)?;
    Some(gateway_error(
        gateway_status(Origin::Upstream, detail.code, detail.execution),
        detail.code.as_str(),
        detail.execution.as_str(),
    ))
}

pub(super) fn interrupted_with_unknown_outcome<B>(response: &axum::http::Response<B>) -> bool {
    response
        .extensions()
        .get::<GatewayError>()
        .is_some_and(|error| {
            error.code == HttpErrorCode::StreamInterrupted && error.execution == Execution::Unknown
        })
}

/// The `http-forward/1` answer for a stream whose OPEN the connector refused,
/// from the consumer-facing code the owner's actor published
/// (`connector_open_refusal_code`).  No device byte can precede OPENED, so a
/// refused stream's head is always the bridge's failure, and it would say
/// `HTTP_STREAM_INTERRUPTED`/`unknown` because the request head had already
/// entered the bridge.  Nothing ran, so every answer is `not_dispatched`, and
/// each is the unary echo's answer for the same refusal:
///
/// * `ROTATION_FREEZE` (`GOAWAY` inside a scheduled rotation freeze): the
///   retryable `503 ROTATION_FREEZE` with its retry hint (M6-C210);
/// * `RESOURCE_EXHAUSTED` (the connector's capacity): the retryable
///   `503 RESOURCE_EXHAUSTED` with its retry hint (M6-C215);
/// * `DEVICE_REJECTED` (every other refusal): `503 DEVICE_REJECTED`, with no
///   retry hint (M6-C215).
///
/// An unknown code, or none, keeps the bridge's answer.  Used by the owner's
/// local route and, for a refusal carried across a peer hop (M6-C213), by the
/// ingress.
/// The ingress's answer for a forwarded `http-forward/1` stream whose OPEN
/// the owner reported refused (task row M6-C213): [`open_refusal_response`],
/// but only in place of the bridge's own failure head (it carries
/// `GatewayError`).  A device head means the request reached the device, so
/// it is never replaced with a `not_dispatched` refusal (Opus review of
/// #237).
pub(super) fn forwarded_refusal_response<B>(
    head: &axum::http::Response<B>,
    open_refusal: Option<&str>,
) -> Option<Response> {
    head.extensions().get::<GatewayError>()?;
    open_refusal_response(open_refusal)
}

pub(crate) fn open_refusal_response(open_refusal: Option<&str>) -> Option<Response> {
    match open_refusal? {
        crate::actor::ROTATION_FREEZE_ECHO_CODE => Some(rotation_freeze_response(
            crate::actor::ROTATION_FREEZE_RETRY_AFTER_MS,
        )),
        "RESOURCE_EXHAUSTED" => Some(echo_capacity_response()),
        "DEVICE_REJECTED" => Some(failure_outcome("DEVICE_REJECTED", "not_dispatched")),
        crate::actor::OFFER_EXPIRED_CODE => {
            let mut response = failure_outcome("DEVICE_REJECTED", "not_dispatched");
            response.extensions_mut().insert(OfferExpired::default());
            Some(response)
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn hop_finish_and_record(
    hop: PeerHop,
    diagnostics: HttpForwardDiagnostics,
    role: &'static str,
    request_id: Option<String>,
    stream_id: Option<u64>,
    request_handoff: &QueueStats,
    response_handoff: &QueueStats,
    body: &QueueStats,
    report: ExchangeReport,
    body_zstd: bool,
) {
    let send_high_water = hop.send_in_flight_high_water();
    let receive_high_water = hop.receive_queue_high_water();
    let coincident = hop.coincident();
    let (aggregate_send, aggregate_receive) = hop.aggregate_high_water();
    diagnostics.note_hop_aggregate(aggregate_send, aggregate_receive);
    hop.finish(RELAY_TERMINAL_GRACE).await;
    record_exchange(
        &diagnostics,
        role,
        request_id,
        stream_id,
        request_handoff,
        response_handoff,
        body,
        Some((send_high_water, receive_high_water, coincident)),
        report,
        body_zstd,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_exchange(
    diagnostics: &HttpForwardDiagnostics,
    role: &'static str,
    request_id: Option<String>,
    stream_id: Option<u64>,
    request_handoff: &QueueStats,
    response_handoff: &QueueStats,
    body: &QueueStats,
    peer: Option<(usize, usize, HopBytePair)>,
    report: ExchangeReport,
    body_zstd: bool,
) {
    let record = HttpExchangeRecord {
        role,
        request_id,
        stream_id,
        request_handoff_high_water: request_handoff.high_water(),
        response_handoff_high_water: response_handoff.high_water(),
        response_body_high_water: body.high_water(),
        peer_send_in_flight_high_water: peer.map_or(0, |(send, _, _)| send),
        peer_receive_queue_high_water: peer.map_or(0, |(_, receive, _)| receive),
        peer_coincident: peer.map_or_else(HopBytePair::default, |(_, _, pair)| pair),
        peer_window: if peer.is_some() {
            PEER_HOP_WINDOW_BYTES
        } else {
            0
        },
        request_outcome: outcome_label(report.request),
        response_outcome: outcome_label(report.response),
        error_code: report.error.map(HttpErrorCode::as_str),
        execution: report.execution.as_str(),
        progress_expired: report
            .progress_expired
            .map(tunnel_http_bridge::ProgressKind::as_str),
        body_zstd: exchange_label(body_zstd, report.body_zstd),
    };
    // M6-C190: a failed exchange is logged once, payload-free, so a stalled
    // phase can be attributed from the relay log.
    if record.error_code.is_some() && crate::http_forward_diagnostics::exchange_log_enabled() {
        tracing::warn!(
            target: "tunnel_relay::http_forward_exchange",
            phase = "http_forward_exchange_failed",
            record = %serde_json::to_string(&record).unwrap_or_default(),
        );
    }
    diagnostics.record_exchange(record);
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn open_remote_http_exchange(
    peer: &PeerRuntime,
    route: &OwnerRoute,
    service_id: Uuid,
    verified_caller: &VerifiedCaller,
    public_route: CallerRoute,
    is_upgrade: bool,
    request_id: String,
    diagnostic: &PeerOpenDiagnostic,
    hints: ForwardHints,
    operation: &str,
    dispatch: Option<&mut HttpDispatch>,
) -> Result<PeerExchange, PeerRuntimeError> {
    let destination = Destination::new(route.owner_token().clone(), service_id);
    let caller = forwarded_caller_context(verified_caller.clone(), route.owner_token().clone())
        .map_err(|_| PeerRuntimeError::PeerIdentityMismatch)?;
    let envelope = RequestEnvelope::new(
        InternalRoute::ConsumerStreams,
        request_id.clone(),
        peer.source().clone(),
        destination,
        20_000,
        None,
        InternalRequest::ConsumerStreams(tunnel_cluster::envelope::ConsumerStreamsRequest {
            stream_id: request_id,
            required_scope: operation.to_owned(),
            public_route,
            is_upgrade,
            caller,
            bytes: Vec::new(),
        }),
    );
    let exchange = peer
        .open_forwarded_http(route, envelope, diagnostic, hints, dispatch)
        .await?;
    diagnostic.mark(PeerOpenDiagnosticStage::Head);
    Ok(exchange)
}

/// Why an owner's admission answer is not an admission.
pub(super) enum Unanswered {
    /// The owner refused the request, or the stream failed before it answered.
    Refused(PeerRuntimeError),
    /// No answer came by the deadline.
    Late,
}

impl Unanswered {
    /// Whether the owner's own answer says that nothing ran.  It decides
    /// whether the exchange is recorded, so it must agree with the outcome
    /// that `peer_failure_response` gives the caller.
    fn not_dispatched(&self) -> bool {
        match self {
            Self::Refused(PeerRuntimeError::RemoteStatus(status)) => {
                matches!(*status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            }
            Self::Refused(error) => matches!(
                error,
                PeerRuntimeError::OwnerNotReady { .. }
                    | PeerRuntimeError::RotationFreeze { .. }
                    | PeerRuntimeError::Capacity { .. }
                    | PeerRuntimeError::OwnerChanged { .. }
                    // Once a request is open, only `H3_REQUEST_REJECTED`, and
                    // over HTTP/2 the relays' two refusals, give these: a
                    // relay that stops, or has no room for the stream, resets
                    // it so before any handler sees it.
                    | PeerRuntimeError::Transport(
                        PeerTransportError::GoAway | PeerTransportError::Capacity
                    )
            ),
            Self::Late => false,
        }
    }

    /// Record the fault, and what the call is told.
    pub(super) fn refusal(self, handle: &RelayHandle, fault: &PeerFaultObserver) -> OpenRefusal {
        match self {
            Self::Refused(error) => {
                handle.record_peer_fault(fault, &error);
                OpenRefusal::Peer(error)
            }
            Self::Late => {
                handle.record_peer_fault_tuple(fault, fault.stage(), PeerFaultCause::Deadline);
                OpenRefusal::Peer(PeerRuntimeError::Closed)
            }
        }
    }
}

/// An owner's answer to a request that followed its envelope at once, when
/// it is not an admission.  Only a request that is `not_dispatched` may be sent
/// again; any other may have run.
pub(super) struct EarlyRefusal {
    answer: OpenRefusal,
    not_dispatched: bool,
}

/// What the wait for an owner's answer needs.
pub(super) struct PendingAnswer {
    answer_by: tokio::time::Instant,
    /// The call's own RESET, whether or not its FIN went first.
    given_up: ResetSignal,
    handle: RelayHandle,
    fault: PeerFaultObserver,
    asked_body_zstd: AskBodyZstd,
    request_id: String,
    /// Told before any response bytes are read.
    body_zstd: BodyZstdAnswer,
    tell: tokio::sync::oneshot::Sender<Option<EarlyRefusal>>,
    watch: Option<Arc<CallWatch>>,
}

/// Keep what an owner says of its exit, where calls are counted.
pub(super) fn hear_exit(watch: Option<&Arc<CallWatch>>, accepted: &http::Response<()>) {
    if let (Some(watch), Some(told)) = (watch, accepted.extensions().get()) {
        watch.hear(*told);
    }
}

/// Whether an ingress hop's owner has admitted the request.
///
/// | state        | event                          | next       |
/// |--------------|--------------------------------|------------|
/// | `Unanswered` | the owner admits               | `Admitted` |
/// | `Unanswered` | refusal, failure or deadline   | `Refused`  |
/// | `Unanswered` | the call ends here first       | `GivenUp`  |
///
/// Leaving `Unanswered` records any fault and tells the call, once.  A call
/// that ended here is no fault of the owner, and is told nothing.  Only
/// `Admitted` reads records.
pub(super) enum OwnerAnswer {
    Unanswered(Box<PendingAnswer>),
    Admitted,
    Refused,
    GivenUp,
}

/// The receive half of an ingress hop.
pub(super) struct OwnerRecv {
    recv: PeerExchangeRecv,
    answer: OwnerAnswer,
}

impl PeerRecvHalf for OwnerRecv {
    fn is_admitted(&self) -> bool {
        matches!(self.answer, OwnerAnswer::Admitted)
    }

    async fn answered(&mut self, deadline: tokio::time::Instant) {
        let OwnerAnswer::Unanswered(pending) = &mut self.answer else {
            return;
        };
        let answer_by = pending.answer_by.min(deadline);
        let head = {
            let mut head = pin!(self.recv.accept_response());
            let head = tokio::time::timeout_at(answer_by, async {
                let reset = tokio::select! {
                    biased;
                    head = &mut head => return Some(head),
                    reset = pending.given_up.wait() => reset.detail,
                };
                // Nothing that waits here, its FIN and RESET included, can
                // reach an owner that does not read.  But an owner that
                // refuses interrupts the call too, and its answer may be
                // just behind.
                if reset.code != HttpErrorCode::StreamInterrupted {
                    return None;
                }
                tokio::time::timeout(RELAY_TERMINAL_GRACE, head).await.ok()
            });
            head.await
        };
        let (next, unanswered) = match head {
            Ok(None) => (OwnerAnswer::GivenUp, None),
            Ok(Some(Ok(response))) => {
                hear_exit(pending.watch.as_ref(), &response);
                open_retry::tell_body_zstd(
                    &pending.handle,
                    pending.asked_body_zstd,
                    &response,
                    &pending.request_id,
                    &pending.body_zstd,
                );
                (OwnerAnswer::Admitted, None)
            }
            Ok(Some(Err(error))) => (OwnerAnswer::Refused, Some(Unanswered::Refused(error))),
            Err(_) => (OwnerAnswer::Refused, Some(Unanswered::Late)),
        };
        let OwnerAnswer::Unanswered(pending) = std::mem::replace(&mut self.answer, next) else {
            return;
        };
        if matches!(self.answer, OwnerAnswer::GivenUp) {
            self.recv.cancel();
            return;
        }
        let refusal = unanswered.map(|unanswered| EarlyRefusal {
            not_dispatched: unanswered.not_dispatched(),
            answer: unanswered.refusal(&pending.handle, &pending.fault),
        });
        if refusal.is_some() {
            self.recv.cancel();
        } else {
            pending.fault.mark(PeerOpenDiagnosticStage::Body);
        }
        let _ = pending.tell.send(refusal);
    }

    async fn recv_record(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        if !self.is_admitted() {
            return Err(PeerRuntimeError::Closed);
        }
        self.recv.recv_record(deadline).await
    }

    fn cancel(&mut self) {
        PeerRecvHalf::cancel(&mut self.recv);
    }
}

/// Wait for the owner's answer, but not past a call that has already ended
/// here, as one with a broken body has: that call's own head is returned.
///
/// An owner that refuses also stops the request's stream, and that end can be
/// seen first.  So an interrupted call gives the refusal a moment to arrive,
/// since it says more.
pub(super) async fn first_answer(
    mut answer: tokio::sync::oneshot::Receiver<Option<EarlyRefusal>>,
    head: &mut PendingHead,
) -> (Option<EarlyRefusal>, Option<http::Response<ChannelBody>>) {
    let response = tokio::select! {
        biased;
        // An `Err` is a hop stopped before the owner answered; the call's own
        // head says how that ended.
        told = &mut answer => return (told.ok().flatten(), None),
        response = head => response,
    };
    // A body that the consumer broke off has the same code, and is a 400.
    let hop_ended = response.status().is_server_error()
        && response
            .extensions()
            .get::<GatewayError>()
            .is_some_and(|error| error.code == HttpErrorCode::StreamInterrupted);
    let refusal = if hop_ended {
        let told = tokio::time::timeout(RELAY_TERMINAL_GRACE, answer).await;
        told.ok().and_then(Result::ok).flatten()
    } else {
        None
    };
    (refusal, Some(response))
}

// ---------------------------------------------------------------------------
// Owner side of a forwarded HTTP exchange.

/// Wraps a writer so the relay can observe that FIN was accepted.
pub(super) struct FinObserved<W> {
    pub(super) inner: W,
    pub(super) finished: watch::Sender<bool>,
}

impl<W: CarrierWriter> CarrierWriter for FinObserved<W> {
    fn hold_handoff_credit(&self) -> bool {
        self.inner.hold_handoff_credit()
    }

    fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        self.inner.data(data)
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let finished = self.finished.clone();
        let finish = self.inner.finish();
        async move {
            let result = finish.await;
            if result.is_ok() {
                finished.send_replace(true);
            }
            result
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        self.inner.reset(detail)
    }
}

pub(super) async fn both_finished(
    up: &mut watch::Receiver<bool>,
    down: &mut watch::Receiver<bool>,
) -> bool {
    // A failed pump drops its sender too. Let its JoinHandle report the
    // failure and give the other pump its terminal grace period.
    if up.wait_for(|finished| *finished).await.is_err() {
        return false;
    }
    down.wait_for(|finished| *finished).await.is_ok()
}

pub(super) fn owner_outcome(end: Option<OutboundEnd>, fin_observed: bool) -> Outcome {
    // Deadline and admission cancellation can stop either pump before FIN.
    match end {
        Some(OutboundEnd::Finished) => Outcome::Complete,
        None if fin_observed => Outcome::Complete,
        _ => Outcome::Aborted,
    }
}

/// [`pump_inbound`] for a direction whose sender is shared.
///
/// `pump_inbound` reports a carrier that ended without FIN or RESET by
/// dropping its sender, which the bridge sees as the direction's end only
/// when that sender was the last one.  On the owner relay it is not: each
/// owner writer keeps a clone of the *other* direction's sender so a
/// validation failure can reset both, so a lost carrier left the direction
/// open, both outbound pumps waiting on each other, and the exchange held
/// until the peer admission was invalidated (task row M8-C14).  The loss is
/// therefore stated as an explicit RESET.
pub(super) async fn pump_inbound_shared<R: CarrierReader>(
    reader: R,
    to_bridge: FrameSender,
) -> InboundEnd {
    let end = pump_inbound(reader, to_bridge.clone()).await;
    if end == InboundEnd::CarrierClosed {
        to_bridge.reset(ResetDetail {
            code: HttpErrorCode::StreamInterrupted,
            execution: Execution::Unknown,
        });
    }
    end
}

/// Relay one forwarded HTTP exchange between the peer hop and the owner
/// actor.  The owner admits the stream itself (after checking the forwarded
/// caller context and re-authorizing the grant), remains the only authority
/// for its tunnel sequences, and re-validates both record directions against
/// its own copy of the export profile.  An owner without an export profile
/// cannot validate and refuses the stream before admitting it.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn handle_peer_http_stream(
    request: InboundPeerRequest,
    handle: RelayHandle,
    consumer: tunnel_catalog::AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    grant: tunnel_catalog::GrantSnapshot,
    consumer_expires_at: chrono::DateTime<Utc>,
    fault: &PeerFaultObserver,
    export: Option<HttpForwardExport>,
    connects: bool,
    watch_exit: Option<Arc<CallWatch>>,
) -> Result<(), PeerRuntimeError> {
    let Some(export) = export else {
        tracing::debug!(phase = "http_forward_owner_without_profile");
        return Err(PeerRuntimeError::Closed);
    };
    // M3-04: derived here, from the identifiers this owner authorized for
    // itself, before `consumer` is handed to the registration.  A binding
    // relayed by an ingress is never adopted, only compared.
    let owner_principal_binding = export
        .profile
        .request
        .headers
        .allows(tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING)
        .then(|| {
            (
                tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING,
                principal_binding(
                    grant.tenant_id,
                    consumer.principal_id,
                    device_id,
                    service_id,
                ),
            )
        });
    let request_id = request.envelope().request_id.clone();
    let source_node = request.envelope().source.node_id.clone();
    let admission_context = request.admission_cancellation_context();
    // Before the stream is registered: without the peer's shared aggregate
    // the hop would be unbounded across streams, so it is refused.
    let Some(aggregate) = handle.http_hop_aggregates().for_peer(&source_node).await else {
        return Err(PeerRuntimeError::Closed);
    };
    let watch = watches_principal_sessions(&export).then(|| (consumer.clone(), grant.tenant_id));
    let asked_body_zstd = PeerBodyZstd::read(request.request().headers());
    let opening = if connects {
        HttpOpening::Connect
    } else {
        ForwardHints::opening(request.request().headers())
    };
    let ingress_reopens = ForwardHints::reopens(request.request().headers());
    let mut registration = match handle
        .open_http_stream(
            consumer,
            device_id,
            service_id,
            grant,
            consumer_expires_at,
            HttpRoute::Forwarded(request_id.clone(), opening, admission_context.clone()),
            asked_body_zstd == PeerBodyZstd::V1 && export.body_zstd,
        )
        .await
    {
        Ok(registration) => registration,
        Err(RelayError::OwnerNotReady) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::OwnerNotReady,
            );
            return request.reject_owner_not_ready().await;
        }
        Err(RelayError::RotationFreeze) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::RotationFreeze,
            );
            return request.reject_rotation_freeze().await;
        }
        Err(RelayError::StreamLimit) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::Capacity,
            );
            return request.reject_stream_limit().await;
        }
        // M6-C144: the owner lost the device's session after the ingress
        // resolved it here.  Nothing was dispatched, so the ingress gets the
        // retryable owner-not-ready refusal rather than a closed exchange it
        // must report as `unknown`.
        Err(RelayError::DeviceOffline) => {
            handle.record_peer_fault_tuple(
                fault,
                PeerOpenDiagnosticStage::Owner,
                PeerFaultCause::OwnerNotReady,
            );
            return request.reject_owner_not_ready().await;
        }
        Err(_) => return Err(PeerRuntimeError::Closed),
    };
    let key = registration.base.key.clone();
    if let Some((consumer, tenant_id)) = watch {
        handle.watch_principal_sessions(key.clone(), consumer, service_id, tenant_id);
    }
    let stream_id = registration.base.stream_id;
    let operation_id = registration.base.operation_id.clone();
    let body_zstd = registration.body_zstd;
    handle.http_forward_diagnostics().body_zstd().hop(
        HopOutcome::at_owner(asked_body_zstd, export.body_zstd, body_zstd),
        &request_id,
    );
    let mut cleanup = handle.echo_cleanup_guard(
        key.clone(),
        stream_id,
        operation_id.clone(),
        registration.base.place.take(),
        admission_context.clone(),
    );
    let (mut send, recv) = request.split();
    if let Err(error) = send
        .accept_http_stream(body_zstd, watch_exit.as_ref().map(|watch| watch.tell()))
        .await
    {
        let _ = handle
            .close_echo_stream_with_cause(key, stream_id, operation_id, None)
            .await;
        cleanup.disarm();
        return Err(error);
    }
    fault.mark(PeerOpenDiagnosticStage::Body);
    let token_remaining = (consumer_expires_at - Utc::now())
        .to_std()
        .unwrap_or_default()
        .min(tunnel_http_bridge::MAX_DEADLINE);
    let deadline = tokio::time::Instant::now() + token_remaining;
    let (hop_writer, hop_reader, hop) = spawn_peer_hop(send, recv, deadline, aggregate);
    // A refused OPEN is told to the ingress before this direction's RESET
    // (task row M6-C213).
    let hop_writer = hop_writer
        .with_open_refusal(registration.base.open_refusal_handle())
        .with_peer_reopens(ingress_reopens);
    // Publish the owner end of this hop's live pair for the duration of the
    // exchange, so simultaneity is observable before the record exists
    // (task row M8-C22).
    handle.http_forward_diagnostics().register_live_hop(
        "owner_peer",
        Some(request_id.clone()),
        Some(stream_id),
        PEER_HOP_WINDOW_BYTES,
        hop.live_pair(),
    );
    let (up_tx, up_rx, up_stats) = channel(registration.request_handoff_capacity);
    let handle = Arc::new(handle);
    let (actor_writer, actor_reader, signal_task, freeze) = actor_carriers(&handle, registration);
    // The ingress's progress clocks pause for exactly this owner's freeze.
    let pause_task = tokio::spawn(hop_writer.pauser().relay(freeze));
    let (up_finished_tx, mut up_finished) = watch::channel(false);
    let (down_finished_tx, mut down_finished) = watch::channel(false);
    let (down_tx, down_rx, down_stats) = channel(HANDOFF_CAPACITY);
    let verdict = Arc::new(OwnerVerdict::default());
    let method = Arc::new(std::sync::OnceLock::new());
    let request_writer = OwnerRequestWriter::new(
        actor_writer,
        export.profile.request.clone(),
        Arc::clone(&method),
        export.interposer.clone(),
        Arc::clone(&verdict),
        owner_principal_binding,
        down_tx.clone(),
    )
    .with_body_zstd(body_zstd);
    let response_writer = OwnerResponseWriter::new(
        hop_writer,
        export.profile.response.clone(),
        method,
        Arc::clone(&verdict),
        up_tx.clone(),
    )
    .with_watch(watch_exit)
    .with_body_zstd(body_zstd);
    let request_trace =
        crate::http_forward_diagnostics::exchange_log_enabled().then(|| request_id.clone());
    let up_in = tokio::spawn(async move {
        let end = pump_inbound_shared(hop_reader, up_tx).await;
        if let Some(request_id) = request_trace
            && end != InboundEnd::Finished
        {
            tracing::warn!(
                target: "tunnel_relay::http_forward_exchange",
                phase = "http_forward_owner_request_ingress_ended",
                request_id,
                stream_id,
                ?end,
            );
        }
        end
    });
    let up_out = tokio::spawn(pump_outbound(
        up_rx,
        FinObserved {
            inner: request_writer,
            finished: up_finished_tx,
        },
    ));
    let down_in = tokio::spawn(pump_inbound_shared(actor_reader, down_tx));
    let down_out = tokio::spawn(pump_outbound(
        down_rx,
        FinObserved {
            inner: response_writer,
            finished: down_finished_tx,
        },
    ));
    let admission_cancelled = async {
        match admission_context {
            Some(admission) => admission.cancelled().await,
            None => std::future::pending::<()>().await,
        }
    };
    // Cancellation of the owner request can drop this future at either
    // wait below. Keep the same teardown as the explicit exit path even
    // when a pump is parked on the actor or its opposite direction.
    let signal_task = AbortOnDropHandle::new(signal_task);
    let pause_task = AbortOnDropHandle::new(pause_task);
    let up_in = AbortOnDropHandle::new(up_in);
    let down_in = AbortOnDropHandle::new(down_in);
    let mut up_out = AbortOnDropHandle::new(up_out);
    let mut down_out = AbortOnDropHandle::new(down_out);
    let (mut up_end, mut down_end) = (None::<OutboundEnd>, None::<OutboundEnd>);
    tokio::select! {
        true = both_finished(&mut up_finished, &mut down_finished) => {}
        () = tokio::time::sleep_until(deadline) => {}
        () = admission_cancelled => {}
        end = &mut up_out => {
            up_end = end.ok();
            let _ = tokio::time::timeout(RELAY_TERMINAL_GRACE, &mut down_out).await.map(|end| down_end = end.ok());
        }
        end = &mut down_out => {
            down_end = end.ok();
            let _ = tokio::time::timeout(RELAY_TERMINAL_GRACE, &mut up_out).await.map(|end| up_end = end.ok());
        }
    }
    for task in [&up_out, &down_out] {
        task.abort();
    }
    up_in.abort();
    down_in.abort();
    signal_task.abort();
    pause_task.abort();
    let _ = pause_task.await;
    let send_high_water = hop.send_in_flight_high_water();
    let receive_high_water = hop.receive_queue_high_water();
    let coincident = hop.coincident();
    let (aggregate_send, aggregate_receive) = hop.aggregate_high_water();
    handle
        .http_forward_diagnostics()
        .note_hop_aggregate(aggregate_send, aggregate_receive);
    let refused_record = verdict.refused_record();
    if let Some((direction, refusal)) = refused_record {
        let call = RefusedCall {
            role: "owner_peer",
            direction,
            tenant_id: key.tenant_id,
            device_id: key.device_id,
            session: Some((&key, stream_id)),
            request_id: Some(&request_id),
        };
        log_refused_call(&call, refusal);
    }
    let closed = timeout(
        Duration::from_secs(5),
        handle.close_echo_stream_with_cause(key, stream_id, operation_id, None),
    )
    .await;
    if matches!(closed, Ok(true)) {
        cleanup.disarm();
    }
    let failure = hop.finish_owner(handle.http_hop_aggregates()).await;
    let response_outcome = if let Some(cause) = failure {
        handle.record_peer_fault_tuple(fault, PeerOpenDiagnosticStage::Body, cause);
        Outcome::Aborted
    } else {
        owner_outcome(down_end, *down_finished.borrow())
    };
    let verdict = verdict.get();
    handle
        .http_forward_diagnostics()
        .record_exchange(HttpExchangeRecord {
            role: "owner_peer",
            request_id: Some(request_id),
            stream_id: Some(stream_id),
            request_handoff_high_water: up_stats.high_water(),
            response_handoff_high_water: down_stats.high_water(),
            response_body_high_water: 0,
            peer_send_in_flight_high_water: send_high_water,
            peer_receive_queue_high_water: receive_high_water,
            peer_coincident: coincident,
            peer_window: PEER_HOP_WINDOW_BYTES,
            request_outcome: outcome_label(owner_outcome(up_end, *up_finished.borrow())),
            response_outcome: outcome_label(response_outcome),
            error_code: verdict
                .map(|detail| detail.code.as_str())
                .or_else(|| failure.map(|_| HttpErrorCode::StreamInterrupted.as_str())),
            execution: verdict
                .map_or(Execution::Unknown, |detail| detail.execution)
                .as_str(),
            progress_expired: None,
            body_zstd: exchange_label(body_zstd, refused_record.map(|(_, refusal)| refusal)),
        });
    Ok(())
}
