use super::*;

// ---------------------------------------------------------------------------
// Owner actor carriers.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ActorWriteMode {
    /// M6-C190: preserve the filesystem session's own close code on refusal.
    Filesystem,
    Http,
    LargeProxyUpload,
}

impl ActorWriteMode {
    pub(super) fn for_request(proxy: bool, declared: Option<u64>) -> Self {
        // Small and open-ended requests keep their existing write boundaries.
        // A size hint here never changes the bridge's body checks or limits.
        if proxy && declared.is_some_and(|len| len > HANDOFF_CAPACITY as u64) {
            Self::LargeProxyUpload
        } else {
            Self::Http
        }
    }
}

/// Writes DATA/FIN/RESET to the owner actor's logical stream.
pub(crate) struct ActorWriter {
    pub(super) handle: Arc<RelayHandle>,
    pub(super) key: SessionKey,
    pub(super) stream_id: u64,
    pub(super) operation_id: String,
    /// M6-C190: reset the stream when the actor refuses a write.  Only an
    /// `http-forward/1` exchange does: a filesystem session's close code is
    /// decided by the device's own RESET reason (`AUTHORIZATION_EXPIRED` is
    /// 1008) or the grant timer, and a relay RESET would end its reader with
    /// no code first.
    pub(super) mode: ActorWriteMode,
}

#[cfg(test)]
impl ActorWriter {
    pub(crate) fn for_large_proxy_upload_test(
        handle: RelayHandle,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
    ) -> Self {
        Self {
            handle: Arc::new(handle),
            key,
            stream_id,
            operation_id,
            mode: ActorWriteMode::LargeProxyUpload,
        }
    }
}

impl ActorWriter {
    async fn write(&mut self, data: Bytes, finish: bool) -> Result<(), CarrierClosed> {
        // The registration creates one non-cloneable writer. Borrow it
        // until admission finishes so a later chunk cannot overtake a wait.
        let handle = &self.handle;
        let stream_id = self.stream_id;
        let reset_on_refusal = self.mode != ActorWriteMode::Filesystem;
        let body = tunnel_http_bridge::carrier::into_payload(data);
        let result = if reset_on_refusal {
            handle
                .write_http_stream(&self.key, stream_id, &self.operation_id, body, finish)
                .await
        } else {
            // The filesystem carrier retains its own refusal and close
            // handling. It shares the raw DATA codec with HTTP.
            handle
                .write_echo_stream(self.key.clone(), stream_id, self.operation_id.clone(), body)
                .await
                .map(|_| true)
        };
        match result {
            Ok(false) => Err(CarrierClosed),
            Ok(true) if finish && !reset_on_refusal => self.finish().await,
            Ok(true) => Ok(()),
            Err(error) => {
                // M6-C190: a closed code only, never the outcome's
                // bytes.
                let code = match error {
                    crate::actor::EchoOutcome::Failure { code, .. } => code,
                    crate::actor::EchoOutcome::Success(_) => "UNEXPECTED_SUCCESS",
                };
                if crate::http_forward_diagnostics::exchange_log_enabled() {
                    tracing::warn!(
                        target: "tunnel_relay::http_forward_exchange",
                        stream_id,
                        operation_id = self.operation_id,
                        code,
                        phase = "http_forward_actor_write_refused",
                    );
                }
                if !reset_on_refusal {
                    return Err(CarrierClosed);
                }
                // M6-C190: a refused chunk leaves the device holding a
                // truncated request it would otherwise wait out for its
                // 10 s record budget or 30 s operation deadline.  Reset
                // the stream so the device stops at once and the
                // consumer is answered now, as an explicit interrupted
                // exchange whose execution stays `unknown` once any of
                // the request may have reached the device.  Nothing is
                // retried.
                let _ = handle
                    .reset_http_stream(
                        self.key.clone(),
                        stream_id,
                        self.operation_id.clone(),
                        reset_reason_for(ResetDetail {
                            code: HttpErrorCode::StreamInterrupted,
                            execution: Execution::Unknown,
                        }),
                    )
                    .await;
                Err(CarrierClosed)
            }
        }
    }
}

impl CarrierWriter for ActorWriter {
    fn hold_handoff_credit(&self) -> bool {
        self.mode != ActorWriteMode::Filesystem
    }

    fn ready_data_limit(&self) -> usize {
        // The handoff semaphore further limits the total to what the
        // session can admit, including both payload and encoded frame.
        if self.mode == ActorWriteMode::LargeProxyUpload {
            HANDOFF_CAPACITY
        } else {
            0
        }
    }

    fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        self.write(data, false)
    }

    fn last(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        self.write(data, true)
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let handle = self.handle.clone();
        let key = self.key.clone();
        let stream_id = self.stream_id;
        let operation_id = self.operation_id.clone();
        async move {
            if handle
                .finish_http_stream(key, stream_id, operation_id)
                .await
            {
                Ok(())
            } else {
                Err(CarrierClosed)
            }
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        let handle = self.handle.clone();
        let key = self.key.clone();
        let stream_id = self.stream_id;
        let operation_id = self.operation_id.clone();
        async move {
            if crate::http_forward_diagnostics::exchange_log_enabled() {
                tracing::warn!(
                    target: "tunnel_relay::http_forward_exchange",
                    stream_id,
                    operation_id,
                    code = detail.code.as_str(),
                    execution = detail.execution.as_str(),
                    phase = "http_forward_actor_carrier_reset",
                );
            }
            let _ = handle
                .reset_http_stream(key, stream_id, operation_id, reset_reason_for(detail))
                .await;
        }
    }
}

/// Reads the owner actor's logical stream.
pub(crate) struct ActorReader {
    handle: Arc<RelayHandle>,
    key: SessionKey,
    stream_id: u64,
    operation_id: String,
    status: watch::Receiver<Option<ResultDetail>>,
    open_refusal: crate::actor::StreamOpenRefusal,
    /// The actor's record of the connector RESET.  A read that finds the
    /// stream already released consults it, so an accepted RESET is never
    /// reported as a carrier loss (task row M8-C14).
    peer_reset: watch::Receiver<Option<HttpPeerReset>>,
    signal: ResetSignal,
    pending: Option<tokio::sync::oneshot::Receiver<HttpRead>>,
    /// The FIN came with the last bytes and is still to be passed on.
    pending_fin: bool,
    pending_reset: Option<u16>,
    /// The protocol reason code of the most recent RESET this reader produced.
    ///
    /// `CarrierEvent::Reset` carries a `ResetDetail`, which is HTTP-shaped and
    /// deliberately narrow: `detail_with_status` folds every reason that is not
    /// cancellation into one `StreamInterrupted`. That is the right vocabulary
    /// for `http-forward/1` and the wrong one for a filesystem session, where
    /// `AUTHORIZATION_EXPIRED` has to become a 1008 close and everything else a
    /// 1011. Keeping the raw code lets the filesystem endpoint make that
    /// distinction without widening `ResetDetail` for a reason only it needs.
    last_reset_reason: Option<u16>,
}

impl ActorReader {
    /// The protocol reason code of the most recent RESET, if there was one.
    pub(crate) const fn last_reset_reason(&self) -> Option<u16> {
        self.last_reset_reason
    }
}

/// The RESET reason a read must report instead of a carrier loss.
///
/// The actor accepts a connector RESET into the stream's state, publishes it
/// on `peer_reset`, and may then release the stream (terminal bookkeeping,
/// FORGET) before this relay's reader or signal task has observed it.  A
/// read of a released stream answers `Closed`, so without this check the
/// RESET the device sent is lost and the exchange ends as a carrier failure
/// (task row M8-C14).
pub(super) fn reset_behind_close(
    peer_reset: &watch::Receiver<Option<HttpPeerReset>>,
) -> Option<u16> {
    peer_reset.borrow().map(|peer| peer.reason)
}

/// The detail of a status that proves no handler ran.
pub(super) fn not_dispatched(
    status: &watch::Receiver<Option<ResultDetail>>,
) -> Option<ResetDetail> {
    status
        .borrow()
        .as_ref()
        .and_then(|detail| detail_from_status(&detail.code, &detail.execution))
        .filter(|detail| detail.execution == Execution::NotDispatched)
}

/// A stream closed without a RESET. Keep the proof that nothing ran, which a
/// plain carrier loss would turn into an unknown outcome (task row M6-C821).
pub(super) fn closed_event(status: &watch::Receiver<Option<ResultDetail>>) -> CarrierEvent {
    not_dispatched(status).map_or(CarrierEvent::Closed, CarrierEvent::Reset)
}

/// Wait for the connector RESET the actor accepted, or for the stream to be
/// released without one.  A RESET published before the release is always
/// reported, however the two wakeups are ordered (task row M8-C14).
pub(super) async fn accepted_peer_reset(
    closed: CancellationToken,
    mut peer_reset: watch::Receiver<Option<HttpPeerReset>>,
) -> Option<HttpPeerReset> {
    let observed = tokio::select! {
        biased;
        observed = peer_reset.wait_for(Option::is_some) => observed.ok().and_then(|value| *value),
        () = closed.cancelled() => None,
    };
    observed.or_else(|| *peer_reset.borrow())
}

pub(super) async fn detail_with_status(
    reason: u16,
    status: &mut watch::Receiver<Option<ResultDetail>>,
    open_refusal: &crate::actor::StreamOpenRefusal,
) -> ResetDetail {
    let current = status.borrow().clone();
    let detail = match current {
        Some(detail) => Some(detail),
        // A refused OPEN has no status: its refusal is the explanation.
        None => tokio::select! {
            biased;
            value = status.wait_for(Option::is_some) => {
                value.ok().and_then(|value| value.clone())
            }
            () = open_refusal.refused() => None,
            () = tokio::time::sleep_until(open_refusal.grace_ends()) => None,
        },
    };
    detail
        .and_then(|detail| detail_from_status(&detail.code, &detail.execution))
        .unwrap_or_else(|| detail_from_reason(reason))
}

impl CarrierReader for ActorReader {
    /// Cancel-safe: an outstanding actor read and a RESET still waiting for
    /// its `RESULT_STATUS` are kept across calls, so a pump that drops this
    /// future (to watch another event) never loses a chunk the actor has
    /// already released.
    #[allow(clippy::manual_async_fn)]
    fn next(&mut self) -> impl Future<Output = CarrierEvent> + Send {
        async move {
            loop {
                if let Some(reason) = self.pending_reset {
                    let detail =
                        detail_with_status(reason, &mut self.status, &self.open_refusal).await;
                    self.pending_reset = None;
                    self.last_reset_reason = Some(reason);
                    return CarrierEvent::Reset(detail);
                }
                if std::mem::take(&mut self.pending_fin) {
                    return CarrierEvent::Fin;
                }
                if self.pending.is_none() {
                    match self
                        .handle
                        .begin_read_http_stream(
                            self.key.clone(),
                            self.stream_id,
                            self.operation_id.clone(),
                        )
                        .await
                    {
                        Some(receiver) => self.pending = Some(receiver),
                        None => match reset_behind_close(&self.peer_reset) {
                            Some(reason) => {
                                self.pending_reset = Some(reason);
                                continue;
                            }
                            None => return closed_event(&self.status),
                        },
                    }
                }
                let Some(receiver) = self.pending.as_mut() else {
                    return CarrierEvent::Closed;
                };
                // Bounded by the actor's completion (task row M6-C162): a read
                // stranded behind an actor that has ended reads as Closed.
                let read = self
                    .handle
                    .http_read_reply(receiver)
                    .await
                    .unwrap_or(HttpRead::Closed);
                self.pending = None;
                match read {
                    HttpRead::Data(data) => return CarrierEvent::Data(Bytes::from(data)),
                    HttpRead::Last(data) => {
                        self.pending_fin = true;
                        return CarrierEvent::Data(Bytes::from(data));
                    }
                    HttpRead::Fin => return CarrierEvent::Fin,
                    HttpRead::Reset(reason) => self.pending_reset = Some(reason),
                    HttpRead::Closed => match reset_behind_close(&self.peer_reset) {
                        Some(reason) => self.pending_reset = Some(reason),
                        None => return closed_event(&self.status),
                    },
                }
            }
        }
    }

    fn reset_signal(&self) -> ResetSignal {
        self.signal.clone()
    }
}

/// Build both carriers for an admitted HTTP stream plus the task that turns
/// the actor's out-of-band RESET observation into the bridge signal.
pub(crate) fn actor_carriers(
    handle: &Arc<RelayHandle>,
    registration: HttpStreamRegistration,
) -> (ActorWriter, ActorReader, JoinHandle<()>, PauseSignal) {
    carriers(handle, registration, ActorWriteMode::Http)
}

/// [`actor_carriers`] for a filesystem session: a refused write ends the
/// consumer direction without a relay RESET, so the session's close code is
/// still the device's (M6-C190 review).
pub(crate) fn actor_carriers_without_refusal_reset(
    handle: &Arc<RelayHandle>,
    registration: HttpStreamRegistration,
) -> (ActorWriter, ActorReader, JoinHandle<()>, PauseSignal) {
    carriers(handle, registration, ActorWriteMode::Filesystem)
}

pub(super) fn carriers(
    handle: &Arc<RelayHandle>,
    registration: HttpStreamRegistration,
    mode: ActorWriteMode,
) -> (ActorWriter, ActorReader, JoinHandle<()>, PauseSignal) {
    let HttpStreamRegistration {
        base,
        request_handoff_capacity: _,
        peer_reset,
        // http-forward states its own terminal reasons through RESET and
        // RESULT_STATUS; it has no close code to derive from a teardown cause.
        terminal: _,
        result_status,
        freeze,
        body_zstd: _,
    } = registration;
    let (notifier, signal) = reset_signal_pair();
    let closed = base.closed.clone();
    let mut status = result_status.clone();
    let reader_peer_reset = peer_reset.clone();
    let open_refusal = base.open_refusal_handle();
    let reader_refusal = Arc::clone(&open_refusal);
    let task = tokio::spawn(async move {
        let Some(peer) = accepted_peer_reset(closed, peer_reset).await else {
            return;
        };
        let detail = detail_with_status(peer.reason, &mut status, &open_refusal).await;
        notifier.notify(SignaledReset {
            detail,
            after_fin: peer.after_fin,
        });
    });
    // Both pumps can outlive the request task. Share its handle without
    // cloning every actor channel, supervisor and diagnostic for each pump.
    (
        ActorWriter {
            handle: Arc::clone(handle),
            key: base.key.clone(),
            stream_id: base.stream_id,
            operation_id: base.operation_id.clone(),
            mode,
        },
        ActorReader {
            handle: Arc::clone(handle),
            key: base.key,
            stream_id: base.stream_id,
            operation_id: base.operation_id,
            status: result_status,
            open_refusal: reader_refusal,
            peer_reset: reader_peer_reset,
            signal,
            pending: None,
            pending_fin: false,
            pending_reset: None,
            last_reset_reason: None,
        },
        task,
        freeze,
    )
}
