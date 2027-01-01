use super::*;

const MAX_RESPONSE_RECORD_BODY_BYTES: usize =
    wire::MAX_BODY_BYTES.saturating_add(MAX_ECHO_RESPONSE_EXTRA_BYTES);
const RESPONSE_RECORD_HEADER_BYTES: usize = 4;
const MAX_RESPONSE_REASSEMBLY_BYTES: usize =
    MAX_RESPONSE_RECORD_BODY_BYTES.saturating_add(RESPONSE_RECORD_HEADER_BYTES);

/// Coalesce credit for small echo replies only while the connector can
/// still finish any legal response, including its length and canary. The
/// ACK for each DATA frame is independent. Keep unadvertised bytes out of
/// the receive cursor so a rotation reissues exactly the current grant.
fn release_echo_credit(
    stream: &mut M2Stream,
    carrier: &CarrierKey,
    stream_id: u64,
    released: usize,
    can_coalesce: bool,
) -> Result<Option<Vec<u8>>, tunnel_protocol::SequenceError> {
    let exhausted = || tunnel_protocol::SequenceError::CounterExhausted {
        counter: "echo response credit",
    };
    let receive = stream.sequence.direction(Direction::ConnectorToRelay);
    let current = receive.receive_credit();
    let owed = stream
        .echo_credit_owed
        .checked_add(u64::try_from(released).map_err(|_| exhausted())?)
        .ok_or_else(exhausted)?;
    let limit = current.checked_add(owed).ok_or_else(exhausted)?;
    if can_coalesce
        && !stream.terminal
        && !stream.credit_reissue_pending
        && current.saturating_sub(receive.received_bytes()) >= MAX_RESPONSE_REASSEMBLY_BYTES as u64
    {
        stream.echo_credit_owed = owed;
        return Ok(None);
    }
    let update = Frame::window_update(carrier.session.epoch, carrier.generation, stream_id, limit);
    let bytes = update.encode()?;
    stream
        .sequence
        .send_frame(Direction::RelayToConnector, &update)?;
    stream.echo_credit_owed = 0;
    Ok(Some(bytes))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponseRecordLengthError {
    TooLarge,
    Overflow,
}

/// Read the bounded size of a single reply. A complete header is enough
/// to validate its length, but never a reason to reserve its whole body.
fn response_record_size(bytes: &[u8]) -> Result<Option<usize>, ResponseRecordLengthError> {
    let Some(header) = bytes.first_chunk::<RESPONSE_RECORD_HEADER_BYTES>() else {
        return Ok(None);
    };
    let declared = u32::from_be_bytes(*header) as usize;
    if declared > MAX_RESPONSE_RECORD_BODY_BYTES {
        return Err(ResponseRecordLengthError::TooLarge);
    }
    declared
        .checked_add(RESPONSE_RECORD_HEADER_BYTES)
        .map(Some)
        .ok_or(ResponseRecordLengthError::Overflow)
}

/// Grow only with received bytes. A final short fragment must not double
/// a nearly complete maximum-size reply.
fn extend_response(partial: &mut Vec<u8>, bytes: &[u8]) {
    let new_len = partial.len() + bytes.len();
    debug_assert!(new_len <= MAX_RESPONSE_REASSEMBLY_BYTES);
    if new_len > partial.capacity() {
        let capacity = (2 * partial.capacity())
            .max(new_len)
            .min(MAX_RESPONSE_REASSEMBLY_BYTES);
        partial.reserve_exact(capacity - partial.len());
    }
    partial.extend_from_slice(bytes);
}

/// Drain each DATA frame before taking the next one from the sequence
/// queue. A gap can promote many records, and one frame can both finish
/// a maximum-size record and contain the next header. The reassembly
/// bound applies only to the incomplete record, never the combined batch.
fn visit_echo_responses(
    partial: &mut Vec<u8>,
    mut payload: Vec<u8>,
    mut accept: impl FnMut(std::borrow::Cow<'_, [u8]>) -> bool,
) -> bool {
    use std::borrow::Cow;

    let mut offset = 0;
    if !partial.is_empty() {
        let header = RESPONSE_RECORD_HEADER_BYTES
            .saturating_sub(partial.len())
            .min(payload.len());
        extend_response(partial, &payload[..header]);
        let total = match response_record_size(partial) {
            Ok(None) => return true,
            Ok(Some(total)) => total,
            Err(_) => return false,
        };
        let Some(missing) = total.checked_sub(partial.len()) else {
            return false;
        };
        offset = header + missing.min(payload.len() - header);
        extend_response(partial, &payload[header..offset]);
        if partial.len() < total {
            return true;
        }
        if !accept(Cow::Owned(std::mem::take(partial))) {
            return false;
        }
    }
    while offset < payload.len() {
        let bytes = &payload[offset..];
        let total = match response_record_size(bytes) {
            Ok(Some(total)) if total <= bytes.len() => total,
            Err(_) => return false,
            _ => {
                // Keep an intact first fragment. A suffix must not pin
                // the preceding records' storage on an idle stream.
                *partial = if offset == 0 { payload } else { bytes.to_vec() };
                return true;
            }
        };
        let end = offset + total;
        if end == payload.len() && offset <= total {
            // Includes the usual one-record case. A larger consumed
            // prefix would leave a small reply holding the entire batch.
            if offset != 0 {
                payload.copy_within(offset.., 0);
                payload.truncate(total);
            }
            return accept(Cow::Owned(payload));
        }
        if total > payload.len() / 2 {
            // Transfer the largest record, copying only its shorter tail.
            let tail = payload.split_off(end);
            if offset > 0 {
                payload.copy_within(offset.., 0);
                payload.truncate(total);
            }
            if !accept(Cow::Owned(payload)) {
                return false;
            }
            payload = tail;
            offset = 0;
        } else {
            // Advance a cursor instead of shifting the entire tail after
            // each short record. A late reply can be discarded in place.
            if !accept(Cow::Borrowed(&payload[offset..end])) {
                return false;
            }
            offset = end;
        }
    }
    true
}

fn accept_echo_response(
    stream: &mut M2Stream,
    queue_budget: &QueueBudget,
    key: &SessionKey,
    payload: Vec<u8>,
    released_receive_bytes: &mut usize,
) -> bool {
    let received_stream_id = stream.sequence.stream_id();
    let mut partial = std::mem::take(&mut stream.response_bytes);
    let valid = visit_echo_responses(&mut partial, payload, |record| {
        let total = record.len();
        let declared = total - RESPONSE_RECORD_HEADER_BYTES;
        let waiter = match stream.response_records.pop_front() {
            Some(waiter) => Some(waiter),
            None if stream.orphaned_response_records > 0 => {
                // A close or revocation already failed this waiter after
                // dispatch. Consume its allowance and advance ACK and credit
                // just as for a delivered record.
                stream.orphaned_response_records -= 1;
                stream.late_response_records = stream.late_response_records.saturating_add(1);
                tracing::debug!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    stream_id = received_stream_id,
                    record_bytes = total,
                    stage = "m2_late_response_discarded",
                );
                None
            }
            None => {
                return false;
            }
        };
        release_m2_bytes(queue_budget, stream, total);
        stream.receive_bytes = stream.receive_bytes.saturating_add(declared);
        *released_receive_bytes = match released_receive_bytes.checked_add(total) {
            Some(bytes) => bytes,
            None => {
                return false;
            }
        };
        if let Some(waiter) = waiter
            && !waiter.is_closed()
        {
            let _ = waiter.send(Ok(record.into_owned()));
        }

        true
    });
    stream.response_bytes = partial;
    valid
}

/// Reclaim capacity left by coalesced records once all complete records have
/// been handled. A short partial next record remains bounded by its actual
/// bytes instead of the preceding large record's allocation.
fn trim_response_reassembly(response_bytes: &mut Vec<u8>) {
    response_bytes.shrink_to_fit();
}

/// Drop all reassembly storage while returning the byte count for the
/// existing queue-budget release path.
fn clear_response_reassembly(response_bytes: &mut Vec<u8>) -> usize {
    std::mem::take(response_bytes).len()
}

impl RelayActor {
    pub(super) async fn inbound_control(&mut self, key: SessionKey, message: ControlMessage) {
        let Some(session) = self.session_for(&key) else {
            return;
        };
        // A normal (non-reserved) challenge may also prove admission. Keep
        // the fast path free of extra lookups and key copies.
        let settling = (session.settling_opens()
            && matches!(
                &message,
                ControlMessage::Opened(_)
                    | ControlMessage::Rejected(_)
                    | ControlMessage::AuthorizationChallenge(_)
            ))
        .then(|| key.clone());
        // Task row M7-C178: the connector's loss report can overtake the
        // physical close of a carrier another relay terminates.  Apply it as
        // that close before anything else classifies the request, so the
        // request below is journaled and consumed as the recovery's loss
        // notification instead of starting a scheduled rotation.
        if let ControlMessage::RotateRequest(request) = &message
            && let Some(carrier) = self.connector_reported_active_loss(&key, request)
        {
            self.disconnect_data(carrier).await;
            if self.session_for(&key).is_none() {
                return;
            }
        }
        let starts_new_rotation = matches!(&message, ControlMessage::RotateRequest(_))
            && self.session_for(&key).is_some_and(|session| {
                session.rotation.as_ref().is_some_and(|rotation| {
                    rotation.attempt.is_none() && rotation.state.phase() == RotationPhase::Active
                })
            });
        if is_rotation_message(&message) {
            if !self.rotation_context_is_valid(&key, &message) {
                return;
            }
            // The first request of a new attempt must be journaled after
            // `start_rotation` installs that attempt's fresh deadline.  The
            // admission journal may have expired while the session remained
            // idle; observing it first would incorrectly reject a valid new
            // request and then reset the journal underneath the transition.
            if !starts_new_rotation {
                if let ControlMessage::RotateRequest(request) = &message
                    && self.pending_catalog_rotation_request_matches(&key, request)
                {
                    // The first catalog-backed request owns the pending
                    // ticket and will complete its journal entry when the
                    // authority callback arrives. An identical retry before
                    // that callback must not create a second pending journal
                    // entry, or the original completion would be treated as
                    // a conflicting duplicate.
                    return;
                }
                match self.observe_rotation_message(&key, &message) {
                    RotationJournalDecision::New => {}
                    RotationJournalDecision::PendingDuplicate => return,
                    RotationJournalDecision::CompletedDuplicate(responses) => {
                        // Some phase acknowledgements have no wire reply;
                        // their completed empty journal value is still useful
                        // for suppressing redispatch, but there is nothing to
                        // enqueue on the control socket.  Progressive replies
                        // are replayed in their original append order.
                        for response in responses {
                            if response.is_empty() {
                                continue;
                            }
                            let Ok(text) = axum::extract::ws::Utf8Bytes::try_from(response) else {
                                self.protocol_failure(&key, "ROTATION_JOURNAL_RESPONSE")
                                    .await;
                                return;
                            };
                            let queued = self
                                .session_for(&key)
                                .map(|session| {
                                    reserve_control_slot(
                                        &session.control_tx,
                                        &session.queue_budget,
                                        text,
                                    )
                                    .map(ControlSlot::send)
                                    .is_ok()
                                })
                                .unwrap_or(false);
                            if !queued {
                                self.protocol_failure(&key, "ROTATION_JOURNAL_REPLAY").await;
                                return;
                            }
                        }
                        return;
                    }
                    // The handler checks the closed connection, and the first
                    // answer ends the wait for another one.
                    RotationJournalDecision::Error(JournalError::Expired)
                        if self.is_awaited_retired(&key, &message) => {}
                    RotationJournalDecision::Error(error) => {
                        tracing::warn!(
                            device_id = %key.device_id,
                            session_id = %key.session_id,
                            epoch = key.epoch,
                            phase = ?self
                                .session_for(&key)
                                .and_then(|session| session.rotation.as_ref())
                                .map(|rotation| rotation.state.phase()),
                            stage = "rotation_journal_observe",
                            error = %error,
                        );
                        self.protocol_failure(&key, "ROTATION_JOURNAL_INVALID")
                            .await;
                        return;
                    }
                }
            }
        }
        match message {
            ControlMessage::OwnerFenced(fenced) => {
                self.handle_owner_fenced(&key, fenced).await;
            }
            ControlMessage::AuthorizationChallenge(challenge) => {
                self.begin_device_challenge(key, challenge);
            }
            ControlMessage::Opened(opened) => {
                if opened.session_id != key.session_id || opened.epoch != key.epoch {
                    self.protocol_failure(&key, "STALE_CONTROL").await;
                } else {
                    if let Some(session) = self.session_mut(&key) {
                        session.observe_http_offer(&opened);
                        session.mark_freeze(FreezeStep::FirstOpened);
                    }
                    let detached = self
                        .session_for(&key)
                        .and_then(|session| session.streams.get(&opened.stream_id))
                        .filter(|stream| {
                            stream.operation_id == opened.operation_id
                                && stream.open_message_id == opened.reply_to
                        })
                        .map(|stream| stream.admission.registration_dropped())
                        .unwrap_or(false);
                    if let Some(session) = self.session_mut(&key)
                        && let Some(stream) = session.streams.get_mut(&opened.stream_id)
                        && stream.operation_id == opened.operation_id
                        && stream.open_message_id == opened.reply_to
                    {
                        let newly_admitted = stream.admission.apply(AdmissionEvent::Admitted);
                        if let Some(http) = &mut stream.http {
                            http.undecided = None;
                        }
                        if newly_admitted && stream.reserved_http() && !detached {
                            self.retry_pending_echo_records(&key, opened.stream_id);
                        }
                    }
                    // A unary echo's OPENED: the connector now holds a stream
                    // an abandoned exchange must end (task row M7-C94).
                    let unary_abandoned = self.session_mut(&key).is_some_and(|session| {
                        session
                            .pending
                            .get_mut(&opened.stream_id)
                            .filter(|pending| {
                                pending.operation_id == opened.operation_id
                                    && pending.forget.open_message_id == opened.reply_to
                            })
                            .is_some_and(|pending| {
                                pending.connector.apply(UnaryConnectorEvent::Admitted);
                                pending.exchange.abandoned()
                            })
                    });
                    if unary_abandoned {
                        self.advance_abandoned_unary(&key, opened.stream_id);
                    }
                    if detached {
                        // The OPEN was admitted after the public registration
                        // disappeared. Reconcile it with a real local FIN;
                        // only a matching REJECTED may use no-stream FORGET.
                        // The cause recorded by the deferred close, if any,
                        // labels this exact terminal transition.
                        let cause = self
                            .session_for(&key)
                            .and_then(|session| session.streams.get(&opened.stream_id))
                            .and_then(|stream| stream.admission.deferred_terminal_cause());
                        self.close_echo_stream_with_cause(
                            &key,
                            opened.stream_id,
                            &opened.operation_id,
                            cause,
                        );
                        let _ = self.flush_owner_stream_forgets(&key);
                    }
                }
            }
            ControlMessage::Pong(pong) => {
                if pong.session_id != key.session_id || pong.epoch != key.epoch {
                    self.protocol_failure(&key, "STALE_CONTROL").await;
                }
            }
            ControlMessage::Rejected(rejected) => {
                if rejected.session_id != key.session_id || rejected.epoch != key.epoch {
                    return;
                }
                // M7-C160: what the diagnostic below reports, captured before
                // this REJECTED changes the session.
                let rotation_phase = self.session_for(&key).and_then(|session| {
                    session
                        .rotation
                        .as_ref()
                        .map(|rotation| rotation.state.phase())
                });
                let mut matched = "none";
                let mut relay_code = "none";
                let mut unary_rejected = false;
                if let Some(session) = self.session_mut(&key)
                    && session
                        .pending
                        .get(&rejected.stream_id)
                        .is_some_and(|pending| pending.operation_id == rejected.operation_id)
                    && let Some(pending) = session.pending.remove(&rejected.stream_id)
                {
                    tracing::debug!(
                        tenant_id = %session.identity.tenant_id,
                        device_id = %key.device_id,
                        session_id = %key.session_id,
                        epoch = key.epoch,
                        stream_id = rejected.stream_id,
                        operation_id = %rejected.operation_id,
                        phase = "stream_rejected",
                    );
                    release_pending_budget(session, &pending);
                    // The connector journals most refusals, and that entry is
                    // released only by the owner's STREAM_FORGET for this
                    // exact OPEN; an unjournaled refusal makes the same
                    // FORGET benign.  Retain the no-stream identity only for
                    // the REJECTED that answers this OPEN's own message ID
                    // (M7-C92), as the M2 path below does.
                    if session.profile.supports_rotation()
                        && !pending.forget.open_message_id.is_empty()
                        && pending.forget.open_message_id == rejected.reply_to
                    {
                        session.unary_tombstones.insert(
                            rejected.stream_id,
                            UnaryTombstone {
                                operation_id: pending.operation_id.clone(),
                                evidence: UnaryTombstoneEvidence::Rejected,
                                frozen_snapshot_id: Self::frozen_snapshot_id(session),
                            },
                        );
                        unary_rejected = true;
                    }
                    // One mapping for a unary echo and a stream alike
                    // (`connector_open_refusal_code`, task rows M6-C120,
                    // M6-C204 and M6-C210).  In recovery the loss of the
                    // active carrier has already answered every pending echo.
                    let code = connector_open_refusal_code(
                        &rejected.code,
                        freeze_hold::attempt_frozen(session),
                    );
                    matched = "unary";
                    relay_code = code;
                    let _ = pending.response.send(EchoOutcome::Failure {
                        code,
                        execution: "not_dispatched",
                    });
                }
                if unary_rejected {
                    let _ = self.flush_owner_stream_forgets(&key);
                }
                // M2 OPENs are represented by `session.streams`, not the M1
                // `pending` map. A connector can reject an OPEN after the
                // relay has returned the consumer registration; keep the
                // exact operation and OPEN correlation until an ordered owner
                // FORGET is accepted by the control queue. Never match by
                // stream ID alone, and never reclaim before that control item
                // is queued.
                let rejected_m2 = self
                    .session_for(&key)
                    .and_then(|session| session.streams.get(&rejected.stream_id))
                    .is_some_and(|stream| stream.operation_id == rejected.operation_id);
                if rejected_m2 {
                    matched = "stream";
                    let pending = self
                        .session_for(&key)
                        .and_then(|session| session.streams.get(&rejected.stream_id))
                        .is_some_and(|stream| {
                            stream.admission.open_pending()
                                && !stream.open_message_id.is_empty()
                                && stream.operation_id == rejected.operation_id
                                && stream.open_message_id == rejected.reply_to
                        });
                    if pending {
                        relay_code = "stream_closed";
                        // The connector refused this exact OPEN, so nothing
                        // on the stream ran: answer its consumer now, with
                        // the unary echo's mapping (task row M6-C210).  The
                        // roster entry and its no-stream FORGET are
                        // unchanged; during a freeze the FORGET still waits
                        // for the attempt, but the consumer no longer does.
                        // Before M6-C210 the consumer heard nothing until the
                        // FORGET was published, and then each parked record
                        // was answered `REVERSE_CHANNEL_INTERRUPTED`/`unknown`
                        // and the stream closed with no cause.
                        let mut rejected_http = false;
                        if let Some(session) = self.session_mut(&key) {
                            let frozen = freeze_hold::attempt_frozen(session);
                            let queue_budget = session.queue_budget.clone();
                            if let Some(stream) = session.streams.get_mut(&rejected.stream_id) {
                                let on_offer = stream.reserved_http();
                                let code = stream_open_refusal_code(&rejected, on_offer, frozen);
                                // The operation ID correlates the request. The raw
                                // stream state distinguishes HTTP from echo and 9P.
                                rejected_http = stream.open_refusal.set(code).is_ok()
                                    && stream
                                        .http
                                        .as_deref()
                                        .is_some_and(HttpStreamState::is_http_forward);
                                for (_, waiter) in stream.pending_records.drain() {
                                    let _ = waiter.send(Err(EchoOutcome::Failure {
                                        code,
                                        execution: "not_dispatched",
                                    }));
                                }
                                // As a consumer close of a pending OPEN does
                                // (`close_echo_stream_with_cause`): the budget
                                // charge stays until the FORGET removes it.
                                Self::release_echo_stream_state(stream, &queue_budget, false);
                            }
                        }
                        if rejected_http {
                            self.http_maintenance
                                .note_open_refusal(&rejected.code, &rejected.reason);
                        }
                        let final_state = ResumeDirectionState {
                            stream_id: rejected.stream_id,
                            ..ResumeDirectionState::default()
                        };
                        let staged = self.stage_owner_stream_forget(
                            &key,
                            rejected.stream_id,
                            &rejected.operation_id,
                            Direction::RelayToConnector,
                            final_state,
                        );
                        if !staged {
                            self.arm_owner_forget_deadline(&key);
                        }
                        let _ = self.flush_owner_stream_forgets(&key);
                    }
                }
                // Only a live session's REJECTED reaches here; charge its
                // session and tenant budgets (M7-C160).
                let live_tenants: std::collections::HashSet<Uuid> =
                    if self.connector_rejected_tenants.contains(&key.tenant_id) {
                        std::collections::HashSet::new()
                    } else {
                        self.sessions.keys().map(|scope| scope.tenant_id).collect()
                    };
                let Some(session) = self
                    .sessions
                    .get_mut(&key.scope())
                    .filter(|session| session.key == key)
                else {
                    return;
                };
                let session_log = &mut session.connector_rejected_log;
                let tenant_log = self
                    .connector_rejected_tenants
                    .budget(key.tenant_id, |tenant| live_tenants.contains(tenant));
                connector_rejected::log_connector_rejected(
                    connector_rejected::RejectedLogBudgets {
                        session: session_log,
                        tenant: tenant_log,
                    },
                    &connector_rejected::ConnectorRejectedContext {
                        tenant_id: &key.tenant_id,
                        device_id: &key.device_id,
                        session_id: &key.session_id,
                        epoch: key.epoch,
                        stream_id: rejected.stream_id,
                        // Echoed by the device: logged only when it equals
                        // the relay's own record for this stream.
                        operation_id: if matched == "none" {
                            "unmatched"
                        } else {
                            &rejected.operation_id
                        },
                        rotation_phase,
                        matched,
                        relay_code,
                    },
                    &rejected.code,
                    &rejected.reason,
                );
            }
            ControlMessage::AuthorizationInvalidated(invalidated) => {
                if invalidated.session_id != key.session_id || invalidated.epoch != key.epoch {
                    return;
                }
                if self
                    .session_for(&key)
                    .and_then(|session| session.pending.get(&invalidated.stream_id))
                    .is_some_and(|pending| {
                        pending.challenge_id.as_deref() == Some(invalidated.challenge_id.as_str())
                            && pending.permission.revision == invalidated.grant_revision
                    })
                {
                    // The connector ends its stream with RESET; the entry
                    // stays until that is proved and forgotten (M7-C94).
                    self.fail_pending(
                        &key,
                        invalidated.stream_id,
                        "AUTHORIZATION_REVOKED",
                        "not_dispatched",
                    );
                }
            }
            ControlMessage::ResultStatus(status) => {
                if status.session_id != key.session_id || status.epoch != key.epoch {
                    return;
                }
                self.accept_http_result_status(&key, &status);
            }
            ControlMessage::Cancel(cancel) => {
                if cancel.session_id != key.session_id || cancel.epoch != key.epoch {
                    return;
                }
                self.cancel(&key, cancel.stream_id, cancel.operation_id)
                    .await;
            }
            ControlMessage::RotateRequest(request) => {
                if request.session_id == key.session_id {
                    // A data-loss request can arrive after the relay has
                    // already observed the carrier close and entered the
                    // retained recovery episode.  It is the same
                    // authenticated loss notification, not a second
                    // rotation.  Complete its journal entry with an empty
                    // response so retransmission is suppressed without
                    // issuing a fresh attempt.
                    match self.recovery_already_consumed_loss_request(&key, &request) {
                        Ok(true) => return,
                        Ok(false) => {}
                        Err(error) => {
                            tracing::warn!(
                                device_id = %key.device_id,
                                session_id = %key.session_id,
                                epoch = key.epoch,
                                stage = "rotation_journal_recovery_loss",
                                error = %error,
                            );
                            self.protocol_failure(&key, "ROTATION_JOURNAL_RECOVERY_LOSS")
                                .await;
                            return;
                        }
                    }
                    let request_message = ControlMessage::RotateRequest(request);
                    let response = self.start_rotation(
                        &key,
                        Some(request_message.message_id().to_owned()),
                        "client_request",
                        Some(&request_message),
                    );
                    if starts_new_rotation {
                        match response {
                            RotationStart::Started(response) => {
                                if let Err(error) = self.record_rotation_request_response(
                                    &key,
                                    &request_message,
                                    response.as_bytes(),
                                ) {
                                    tracing::warn!(
                                        device_id = %key.device_id,
                                        session_id = %key.session_id,
                                        epoch = key.epoch,
                                        phase = ?self
                                            .session_for(&key)
                                            .and_then(|session| session.rotation.as_ref())
                                            .map(|rotation| rotation.state.phase()),
                                        stage = "rotation_journal_complete_request",
                                        error = %error,
                                    );
                                    self.protocol_failure(&key, "ROTATION_JOURNAL_INVALID")
                                        .await;
                                }
                            }
                            RotationStart::Pending => {}
                            RotationStart::Rejected => {
                                self.protocol_failure(&key, "ROTATION_START_FAILED").await;
                            }
                            RotationStart::Failed(close_reason) => {
                                self.protocol_failure(&key, close_reason).await;
                            }
                        }
                    } else if matches!(response, RotationStart::Started(_)) {
                        self.protocol_failure(&key, "ROTATION_DUPLICATE_STATE")
                            .await;
                    } else if let RotationStart::Failed(close_reason) = response {
                        self.protocol_failure(&key, close_reason).await;
                    }
                }
            }
            ControlMessage::RotateFrozen(frozen) => {
                self.handle_rotate_frozen(&key, frozen).await;
            }
            ControlMessage::RotateDrained(drained) => {
                self.handle_rotate_drained(&key, drained).await;
            }
            ControlMessage::RotateCommitted(committed) => {
                self.handle_rotate_committed(&key, committed).await;
            }
            ControlMessage::RotateRetired(retired) => {
                self.handle_rotate_retired(&key, retired).await;
            }
            ControlMessage::RotateAbort(_) => {
                // The relay is the owner and the only endpoint permitted to
                // decide ABORT.  An authenticated connector must acknowledge
                // our decision with ROTATE_ABORTED; an inbound ABORT is a
                // protocol violation rather than a second state transition.
                self.protocol_failure(&key, "UNEXPECTED_ROTATE_ABORT").await;
            }
            ControlMessage::RotateAborted(aborted) => {
                self.handle_rotate_aborted(&key, aborted).await;
            }
            ControlMessage::RotateCandidateFailed(report) => {
                self.handle_rotate_candidate_failed(&key, report).await;
            }
            ControlMessage::RotateWarm(_) => {
                // Owner to connector only.
                self.protocol_failure(&key, "UNEXPECTED_ROTATE_WARM").await;
            }
            ControlMessage::DataParked(parked) => {
                self.handle_data_parked(&key, parked);
            }
            ControlMessage::DataWake(_) | ControlMessage::DataPark(_) => {
                self.protocol_failure(&key, "UNEXPECTED_DATA_PARK").await;
            }
            ControlMessage::RecoveryClosed(closed) => {
                self.handle_recovery_closed(&key, closed).await;
            }
            ControlMessage::RecoveryBegin(_) => {
                // The relay is the recovery coordinator.  A connector cannot
                // introduce a second episode or replace the immutable roster.
                self.protocol_failure(&key, "UNEXPECTED_RECOVERY_BEGIN")
                    .await;
            }
            ControlMessage::Resumed(resumed) => {
                self.handle_resumed(&key, resumed).await;
            }
            ControlMessage::HttpOpenOffer(offer) => {
                let now = Instant::now();
                let asked = self.http_maintenance.warm_exits.holds(&key, now);
                if offer.session_id != key.session_id || offer.epoch != key.epoch {
                    self.protocol_failure(&key, "STALE_CONTROL").await;
                } else if let Some(session) = self.session_mut(&key)
                    && session.take_renewed_offer(&offer, asked, now) == RenewedOffer::Unexpected
                {
                    self.protocol_failure(&key, "UNEXPECTED_HTTP_OPEN_OFFER")
                        .await;
                }
            }
            ControlMessage::StreamReclaimed(report) => {
                if report.session_id != key.session_id || report.epoch != key.epoch {
                    self.protocol_failure(&key, "STALE_CONTROL").await;
                } else if let Some(session) = self.session_mut(&key) {
                    if !session.http_reclaim.enabled() {
                        self.protocol_failure(&key, "UNEXPECTED_STREAM_RECLAIMED")
                            .await;
                    } else {
                        let was_full = session.http_reclaim.full(session.streams.len());
                        let count = session.http_reclaim.release(&report.stream_ids);
                        if count > 0 {
                            session.mark_freeze(FreezeStep::FirstReclaimed);
                            if was_full {
                                session.wake_http_admission();
                            }
                            let [released, batches, _] = &mut self.http_maintenance.reclamation;
                            *released = released.saturating_add(count as u64);
                            *batches = batches.saturating_add(1);
                        }
                    }
                }
            }
            ControlMessage::StreamForget(_) | ControlMessage::HttpStreamForget(_) => {
                // Only the owner can publish a retirement proof. A peer
                // cannot use either envelope to erase its own tombstone.
                self.protocol_failure(&key, "UNEXPECTED_STREAM_FORGET")
                    .await;
            }
            ControlMessage::Ping(ping) => {
                if ping.session_id != key.session_id || ping.epoch != key.epoch {
                    self.protocol_failure(&key, "STALE_CONTROL").await;
                } else {
                    let pong = ControlMessage::Pong(tunnel_protocol::Pong::new(
                        wire::random_token(),
                        ping.message_id,
                        key.session_id.clone(),
                        key.epoch,
                        ping.nonce,
                    ));
                    let _ = self.send_control(&key, pong);
                }
            }
            _ => {
                let _ = self.send_control(
                    &key,
                    wire::rejected(
                        &wire::random_token(),
                        &key.session_id,
                        key.epoch,
                        1,
                        "control",
                        "UNKNOWN_CONTROL",
                        "unsupported control message",
                    ),
                );
            }
        }
        if let Some(key) = settling
            && !self.publish_recovery_when_ready(&key, monotonic_millis())
        {
            self.close_session(&key, "RECOVERY_START_FAILED").await;
        }
    }

    /// The owner's active data carrier named by a current-context `data_loss`
    /// ROTATE_REQUEST, if the owner still holds it.  protocol.md, "Recovery
    /// control handshake": "Only the relay coordinates recovery; a connector
    /// reports data loss with a current-context ROTATE_REQUEST whose reason
    /// is `data_loss`."  The connector sends it only after it has closed that
    /// carrier, so the owner's side of it can carry nothing: the report is
    /// the same loss the physical close would deliver.  When the carrier is
    /// terminated by a non-owner relay, that close reaches the owner through
    /// a peer hop and the report, on the direct control socket, can win the
    /// race.  Treating the report as a scheduled request then issued a
    /// `rotation-candidate` ticket and PREPARE, and the connector dialed a
    /// doomed extra candidate carrier before the late close converted the
    /// attempt into recovery (task row M7-C178).
    pub(super) fn connector_reported_active_loss(
        &self,
        key: &SessionKey,
        request: &tunnel_protocol::rotation_control::RotateRequest,
    ) -> Option<CarrierKey> {
        if request.reason.as_deref() != Some("data_loss") {
            return None;
        }
        let session = self.session_for(key)?;
        if !session.profile.supports_rotation() || session.rotation.is_none() {
            return None;
        }
        if request.session_id != key.session_id
            || request.epoch != key.epoch
            || request.owner_id != runtime::owner_id(&session.owner)
            || request.generation != session.generation
            || request.connection_id != session.connection_id
        {
            return None;
        }
        let carrier = CarrierKey {
            session: key.clone(),
            generation: request.generation,
            connection_id: request.connection_id.clone(),
        };
        session
            .active_carrier
            .as_ref()
            .is_some_and(|active| active.context == carrier.context())
            .then_some(carrier)
    }

    pub(super) fn recovery_already_consumed_loss_request(
        &mut self,
        key: &SessionKey,
        request: &tunnel_protocol::rotation_control::RotateRequest,
    ) -> Result<bool, JournalError> {
        let matches_recovery = self.session_for(key).is_some_and(|session| {
            request.reason.as_deref() == Some("data_loss")
                && request.generation == session.generation
                && request.connection_id == session.connection_id
                && session
                    .rotation
                    .as_ref()
                    .is_some_and(|rotation| rotation.state.phase() == RotationPhase::Recovering)
        });
        if !matches_recovery {
            return Ok(false);
        }
        let Some(session) = self.session_mut(key) else {
            return Err(JournalError::MissingMessage);
        };
        let Some(rotation) = session.rotation.as_mut() else {
            return Err(JournalError::MissingMessage);
        };
        Self::complete_rotation_entry(rotation, &request.message_id, &[]).map(|()| true)
    }

    pub(super) fn pending_catalog_rotation_request_matches(
        &self,
        key: &SessionKey,
        request: &tunnel_protocol::rotation_control::RotateRequest,
    ) -> bool {
        self.session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .and_then(|rotation| rotation.pending_ticket.as_ref())
            .is_some_and(|pending| {
                pending.attempt.old_generation == request.generation
                    && pending.attempt.old_connection_id == request.connection_id
                    && matches!(
                        pending.request.as_ref(),
                        Some(ControlMessage::RotateRequest(pending_request))
                            if pending_request == request
                    )
            })
    }

    pub(super) fn rotation_context_is_valid(
        &self,
        key: &SessionKey,
        message: &ControlMessage,
    ) -> bool {
        let Some(session) = self.session_for(key) else {
            return false;
        };
        let Some(rotation) = session.rotation.as_ref() else {
            return false;
        };
        if let Some(attempt) = Self::message_attempt(message) {
            if attempt.session_id != key.session_id
                || attempt.epoch != key.epoch
                || attempt.owner_id != runtime::owner_id(&session.owner)
            {
                return false;
            }
            let now_ms = monotonic_millis();
            return rotation.attempt.as_ref() == Some(attempt)
                || rotation.tombstones.iter().any(|tombstone| {
                    tombstone.deadline_ms > now_ms && tombstone.attempt == *attempt
                });
        }
        match message {
            ControlMessage::RotateRequest(request) => {
                request.session_id == key.session_id
                    && request.epoch == key.epoch
                    && request.owner_id == runtime::owner_id(&session.owner)
                    && request.generation == session.generation
                    && request.connection_id == session.connection_id
            }
            ControlMessage::StreamForget(value) => {
                value.session_id == key.session_id && value.epoch == key.epoch
            }
            _ => false,
        }
    }

    pub(super) fn begin_device_challenge(
        &mut self,
        key: SessionKey,
        message: AuthorizationChallenge,
    ) {
        self.begin_device_challenge_at(key, message, None);
    }

    pub(super) fn begin_device_challenge_at(
        &mut self,
        key: SessionKey,
        message: AuthorizationChallenge,
        offered_at: Option<Instant>,
    ) {
        if message.session_id != key.session_id || message.epoch != key.epoch {
            return;
        }
        let challenge = DeviceChallenge {
            message_id: message.message_id,
            stream_id: message.stream_id,
            service_id: message.service_id,
            challenge_id: message.challenge_id,
            nonce: message.nonce,
            permission_digest: message.permission_digest,
            grant_revision: message.grant_revision,
            received_at: offered_at.unwrap_or_else(Instant::now),
            lifetime: self.options.challenge_interval.min(AUTHORIZATION_LIFETIME),
        };
        let authorization_started_at_ms = runtime::monotonic_millis_at(challenge.received_at);
        let authorization_deadline_ms = authorization_started_at_ms
            .saturating_add(u64::try_from(challenge.lifetime.as_millis()).unwrap_or(u64::MAX));
        // Which in-flight record rejected a mismatched challenge.  The pending
        // and admitted-stream paths carry different typed refusals, and both
        // must be applied after the session borrow below ends.
        enum MismatchedChallenge {
            Pending,
            Stream,
            /// The challenge names a stream that is already terminal.  It can
            /// never be confirmed, and the connector is still holding the
            /// stream while it waits for an answer, so it is refused with the
            /// exact typed invalidation instead of being dropped.
            TerminalStream,
            /// The challenge names a stream the relay ended with its own
            /// clean FIN (E1-27) and does not match its frozen identity.  It
            /// is refused like any mismatch, but with no stream-state change:
            /// the FIN was published normally and owes no FIN debt.
            CleanlyClosedStream,
        }
        let mut mismatched = None;
        // A challenge proves the connector admitted a unary echo's OPEN.  An
        // abandoned one is never authorized: the relay ends that stream
        // itself (task row M7-C94).
        let abandoned_unary = self.session_mut(&key).is_some_and(|session| {
            session
                .pending
                .get_mut(&message.stream_id)
                .is_some_and(|pending| {
                    pending.connector.apply(UnaryConnectorEvent::Admitted);
                    pending.exchange.abandoned()
                })
        });
        if abandoned_unary {
            self.advance_abandoned_unary(&key, message.stream_id);
            return;
        }
        let Some(session) = self
            .sessions
            .get_mut(&key.scope())
            .filter(|session| session.key == key)
        else {
            return;
        };
        let resolved = if let Some(pending) = session.pending.get_mut(&message.stream_id) {
            if pending.exchange.dispatched() || pending.exchange.authorization_in_flight() {
                return;
            }
            if challenge.permission_digest != pending.permission.digest
                || challenge.grant_revision != pending.permission.revision
                || !grant_digests::service_matches(pending.service_id, &challenge.service_id)
            {
                mismatched = Some(MismatchedChallenge::Pending);
                None
            } else {
                // Legal exactly here: not dispatched, none in flight, and an
                // abandoned exchange returned above.
                let _ = pending.exchange.apply(UnaryEvent::ChallengeAccepted);
                pending.challenge_id = Some(challenge.challenge_id.clone());
                Some((
                    pending.consumer.clone(),
                    pending.service_id,
                    // The dispatch authorization is a fresh read, exactly as
                    // for a streaming challenge below.  Reusing the
                    // admission read's start made the catalog's five-second
                    // read bound expire for any challenge arriving more than
                    // 5 s after admission -- a stopped or slow device -- and
                    // the unrevoked request was refused
                    // `AUTHORIZATION_REVOKED` (task row M6-C180).  The
                    // admission snapshot still fixes the revision and digest
                    // the challenge must match above.
                    Utc::now(),
                    session.identity.spki_fingerprint.clone(),
                ))
            }
        } else if let Some(stream) = session.streams.get_mut(&message.stream_id) {
            if stream.authorization_in_flight {
                if let Some(http) = stream.http.as_mut() {
                    http.trace.challenges_ignored_in_flight =
                        http.trace.challenges_ignored_in_flight.saturating_add(1);
                }
                return;
            }
            if let Some(http) = stream.http.as_mut() {
                http.trace.challenges_started = http.trace.challenges_started.saturating_add(1);
            }
            let identity_mismatch = challenge.permission_digest != stream.grant.digest()
                || challenge.grant_revision != stream.grant.revision()
                || !grant_digests::service_matches(stream.service_id, &challenge.service_id);
            // E1-27: a stream the relay ended with its own clean FIN still
            // has its refresh evaluated on its merits, by the same read and
            // the same checks as an open stream; see `CleanCloseRefresh`.
            let cleanly_closed = stream.terminal && stream.clean_close.offered();
            if stream.terminal && !cleanly_closed {
                mismatched = Some(MismatchedChallenge::TerminalStream);
                None
            } else if identity_mismatch && cleanly_closed {
                stream.clean_close.apply(CleanCloseEvent::RefreshRefused);
                mismatched = Some(MismatchedChallenge::CleanlyClosedStream);
                None
            } else if identity_mismatch {
                mismatched = Some(MismatchedChallenge::Stream);
                None
            } else {
                // A reservation is not an OPENED. Only the exit can report
                // actual admission or refusal of this specific stream.
                if !cleanly_closed && offered_at.is_none() {
                    stream.admission.apply(AdmissionEvent::Admitted);
                }
                stream.authorization_in_flight = true;
                stream.authorization_started_at_ms = Some(authorization_started_at_ms);
                stream.authorization_deadline_ms = Some(authorization_deadline_ms);
                stream.challenge_id = Some(challenge.challenge_id.clone());
                Some((
                    stream.consumer.clone(),
                    stream.service_id,
                    // A streaming challenge is a fresh authorization read.
                    // Redis bounds the catalog read to five seconds from
                    // `read_started_at`; reusing the initial grant's start
                    // time would make every later refresh appear stale even
                    // when the consumer and grant are still valid.
                    Utc::now(),
                    session.identity.spki_fingerprint.clone(),
                ))
            }
        } else {
            return;
        };
        // A mismatched challenge can never be confirmed, so the operation must
        // not keep waiting for its authorization deadline.  Both refusals reuse
        // the existing closed authorization-failure vocabulary: the reason maps
        // to `AUTHORIZATION_INVALIDATED` and the waiters receive the existing
        // `AUTHORIZATION_REVOKED` outcome.  The reason is a fixed literal, so no
        // payload or credential reaches the diagnostic.
        let Some((consumer, service_id, read_started_at, spki)) = resolved else {
            match mismatched {
                Some(MismatchedChallenge::Pending) => self.invalidate_pending(
                    &key,
                    message.stream_id,
                    &challenge,
                    CHALLENGE_MISMATCH_REASON,
                ),
                Some(MismatchedChallenge::Stream) => {
                    self.invalidate_stream_challenge(&key, &challenge, CHALLENGE_MISMATCH_REASON);
                }
                Some(MismatchedChallenge::TerminalStream) => {
                    self.answer_terminal_stream_challenge(
                        &key,
                        &challenge,
                        TERMINAL_STREAM_CHALLENGE_REASON,
                    );
                }
                Some(MismatchedChallenge::CleanlyClosedStream) => {
                    self.answer_terminal_stream_challenge(
                        &key,
                        &challenge,
                        CHALLENGE_MISMATCH_REASON,
                    );
                }
                None => {}
            }
            return;
        };
        self.spawn_challenge_read(key, challenge, consumer, service_id, read_started_at, spki);
    }

    /// Read the grant, owner and identity for one challenge. The actor still
    /// checks all three before confirming.
    pub(super) fn spawn_challenge_read(
        &mut self,
        key: SessionKey,
        challenge: DeviceChallenge,
        consumer: AuthenticatedConsumer,
        service_id: Uuid,
        read_started_at: chrono::DateTime<Utc>,
        spki: String,
    ) {
        let read = renewal_repeat::ChallengeRead {
            catalog: self.catalog.clone(),
            consumer,
            device_id: key.device_id,
            service_id,
            spki,
        };
        let repeats = self.renewal_repeats(&key, &challenge);
        let command_tx = self.command_tx.clone();
        let cancel = self.options.shutdown.clone();
        self.spawn_background(async move {
            let result = read.answer(read_started_at, repeats).await;
            send_background_command(
                &cancel,
                &command_tx,
                Command::ChallengeAuthorized {
                    key,
                    challenge: Box::new(challenge),
                    result: Box::new(result),
                },
            )
            .await;
        });
    }

    pub(super) fn finish_device_challenge(
        &mut self,
        key: SessionKey,
        mut challenge: DeviceChallenge,
        result: ChallengeAuthorizationResult,
    ) {
        let pending_exists = self
            .session_for(&key)
            .is_some_and(|session| session.pending.contains_key(&challenge.stream_id));
        if !pending_exists {
            self.finish_stream_challenge(key, challenge, result);
            return;
        }
        let Some(session) = self.session_for(&key) else {
            return;
        };
        let Some(pending) = session.pending.get(&challenge.stream_id) else {
            return;
        };
        if !pending.exchange.authorization_in_flight()
            || pending.exchange.dispatched()
            || pending.permission.revision != challenge.grant_revision
            || !grant_digests::service_matches(pending.service_id, &challenge.service_id)
        {
            return;
        }
        if Self::rotation_frozen(session) {
            // A frozen writer emits no sequenced frame (docs/protocol.md
            // "Freeze each writer").  Hold the result; `flush_frozen_writes`
            // re-applies it when the writer resumes, and every check below,
            // including authorization liveness, runs then.
            if let Some(session) = self.session_mut(&key)
                && let Some(pending) = session.pending.get_mut(&challenge.stream_id)
            {
                // Refused while a result is already held: the first is kept.
                let _ = pending
                    .exchange
                    .apply(UnaryEvent::ResultHeldByFreeze(Box::new((
                        challenge, result,
                    ))));
            }
            return;
        }
        // A result held across a freeze was read before it (task row
        // M6-C207).  The catalog bounds a read to five seconds from its start
        // and the relay confirms a challenge only inside its window, so after
        // a longer freeze the held result is stale although nothing changed:
        // applying it would refuse the request `AUTHORIZATION_REVOKED`.  Read
        // the catalog again instead, as M6-C180 does for a late challenge.
        // Only an authorizing result is re-read: a held refusal stands, and
        // the fresh read applies every check below, so a grant revoked during
        // the freeze is still refused.
        let freeze_authorization = pending.exchange.freeze_authorization();
        if freeze_authorization == FreezeAuthorization::Held
            && let Ok((Some(held), _, _, _)) = &result
            && (held.valid_until <= Utc::now()
                || challenge.received_at.elapsed() >= challenge.lifetime)
        {
            let consumer = pending.consumer.clone();
            let service_id = pending.service_id;
            let spki = session.identity.spki_fingerprint.clone();
            if let Some(session) = self.session_mut(&key)
                && let Some(pending) = session.pending.get_mut(&challenge.stream_id)
            {
                let _ = pending.exchange.apply(UnaryEvent::RereadStarted);
            }
            self.spawn_challenge_read(key, challenge, consumer, service_id, Utc::now(), spki);
            return;
        }
        let consumer_expires_at = pending.consumer_expires_at;
        let (current, owner, identity, owner_deadline) = match result {
            Ok(value) => value,
            Err(_) => {
                // A failed catalog read says nothing about the principal's
                // authorization (task row M6-C211): the consumer gets the
                // answer admission gives a catalog outage, the retryable
                // `AUTHORIZATION_UNAVAILABLE`/`not_dispatched`, not
                // `AUTHORIZATION_REVOKED`.  The connector is told as before.
                self.invalidate_pending_with(
                    &key,
                    challenge.stream_id,
                    &challenge,
                    "authorization unavailable",
                    "AUTHORIZATION_UNAVAILABLE",
                );
                return;
            }
        };
        let Some(current) = current else {
            self.invalidate_pending(&key, challenge.stream_id, &challenge, "grant unavailable");
            return;
        };
        let Some(owner) = owner else {
            // No owner claim: this relay lost the device's ownership, which
            // says nothing about the principal's authorization (task row
            // M6-C214).  The consumer gets admission's answer for an owner
            // that is not ready, the retryable `PEER_UNAVAILABLE`/
            // `not_dispatched`; the connector is told as before.
            self.invalidate_pending_with(
                &key,
                challenge.stream_id,
                &challenge,
                "owner unavailable",
                OWNER_UNAVAILABLE_CODE,
            );
            return;
        };
        let Some(identity) = identity else {
            self.invalidate_pending(
                &key,
                challenge.stream_id,
                &challenge,
                "device authorization unavailable",
            );
            return;
        };
        let confirmed_at = Instant::now();
        let now_wall = Utc::now();
        let digest_matches = self.grant_digests.matches(
            &current,
            &challenge.service_id,
            &challenge.permission_digest,
        );
        let Some(session) = self.session_for(&key) else {
            return;
        };
        if owner.token != session.owner
            || identity.tenant_id != key.tenant_id
            || identity.device_id != key.device_id
            || identity.spki_fingerprint != session.identity.spki_fingerprint
            || identity.device_version != session.identity.device_version
            || identity.owner_epoch != session.owner.epoch
            || !identity.device_active
            || !identity.credential_active
            || identity.credential_revoked_at.is_some()
            || identity.expires_at <= now_wall
            || current.tenant_id != key.tenant_id
            || current.device_id != key.device_id
            || current.revision != challenge.grant_revision
            || !digest_matches
            || current.valid_until <= now_wall
        {
            self.invalidate_pending(
                &key,
                challenge.stream_id,
                &challenge,
                "authorization changed",
            );
            return;
        }
        let challenge_age = confirmed_at.saturating_duration_since(challenge.received_at);
        let challenge_remaining = challenge.lifetime.saturating_sub(challenge_age);
        let snapshot_remaining = (current.valid_until - now_wall)
            .to_std()
            .unwrap_or_default();
        let token_remaining = (consumer_expires_at - now_wall)
            .to_std()
            .unwrap_or_default();
        let owner_remaining = owner_deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_default();
        let credential_remaining = (identity.expires_at - now_wall)
            .to_std()
            .unwrap_or_default();
        let budget = ConfirmationBudget::new(
            challenge.lifetime,
            challenge_age,
            snapshot_remaining
                .min(token_remaining)
                .min(owner_remaining)
                .min(credential_remaining),
        );
        if budget.relay_ms == 0 {
            // The challenge can no longer be confirmed; nothing was
            // dispatched.  Which bound lapsed decides the answer
            // ([`lapsed_challenge_code`], task rows M6-C207, M6-C211 and
            // M6-C214).  The connector is told "authorization expired".  A
            // bound with less than the one millisecond a confirmation can
            // carry is the one that lapsed.
            let open = |left: Duration| left >= Duration::from_millis(1);
            let code = lapsed_challenge_code(
                ChallengeBounds {
                    window: open(challenge_remaining),
                    snapshot: open(snapshot_remaining),
                    token: open(token_remaining),
                    owner: open(owner_remaining),
                    credential: open(credential_remaining),
                },
                freeze_authorization != FreezeAuthorization::NotHeld,
            );
            self.invalidate_pending_with(
                &key,
                challenge.stream_id,
                &challenge,
                "authorization expired",
                code,
            );
            return;
        }
        let dispatch_deadline = confirmed_at + Duration::from_millis(budget.relay_ms);
        #[cfg(test)]
        if let Some(delay) = self.dispatch_race_delay {
            std::thread::sleep(delay);
        }
        let owner_safe_until = owner.lease_expires_at - OWNER_LEASE_SAFETY_MARGIN_WALL;
        let grant_read_started_at = current.read_started_at;
        // Each bound still open now.  The dispatch deadline is the smallest
        // of the bounds above; the wall-clock bounds are re-read here, so a
        // passed deadline with every wall-clock bound open is the challenge
        // window (task row M6-C214).
        let live_bounds = || {
            let now = Utc::now();
            ChallengeBounds {
                window: Instant::now() < dispatch_deadline,
                snapshot: now >= grant_read_started_at && now < current.valid_until,
                token: now < consumer_expires_at,
                owner: now < owner_safe_until,
                credential: now < identity.expires_at,
            }
        };
        // A bound that passes between the checks above and the send is the
        // same lapse by another route (task row M6-C214): answered as above.
        let lapse_code = |bounds: ChallengeBounds| {
            lapsed_challenge_code(bounds, freeze_authorization != FreezeAuthorization::NotHeld)
        };

        if self
            .session_for(&key)
            .and_then(|session| session.data_tx())
            .is_none()
        {
            self.fail_pending(
                &key,
                challenge.stream_id,
                "DEVICE_OFFLINE",
                "not_dispatched",
            );
            return;
        }
        let (control_tx, data_tx, queue_budget, generation, send_sequence, body) = {
            let Some(session) = self.session_for(&key) else {
                return;
            };
            let Some(pending) = session.pending.get(&challenge.stream_id) else {
                return;
            };
            let data_tx = session
                .data_tx()
                .cloned()
                .expect("data socket checked above");
            (
                session.control_tx.clone(),
                data_tx,
                session.queue_budget.clone(),
                session.generation,
                pending.send_sequence,
                pending.body.as_slice(),
            )
        };
        if data_tx.is_closed() {
            self.fail_pending(
                &key,
                challenge.stream_id,
                "DEVICE_OFFLINE",
                "not_dispatched",
            );
            return;
        }
        let confirmed = challenge.take_confirmation(&key, budget.exit_ms);
        let Ok(confirmed) = wire::encode_control_message(&confirmed) else {
            self.fail_pending(&key, challenge.stream_id, "CONTROL_LIMIT", "not_dispatched");
            return;
        };
        let frame = match wire::data_frame(
            key.epoch,
            generation,
            challenge.stream_id,
            send_sequence,
            body,
        ) {
            Ok(frame) => frame,
            Err(_) => {
                self.fail_pending(&key, challenge.stream_id, "FRAME_LIMIT", "not_dispatched");
                return;
            }
        };
        let fin_sequence = match send_sequence.checked_add(1) {
            Some(sequence) => sequence,
            None => {
                self.fail_pending(&key, challenge.stream_id, "STREAM_LIMIT", "not_dispatched");
                return;
            }
        };
        let fin = match wire::fin_frame(key.epoch, generation, challenge.stream_id, fin_sequence) {
            Ok(frame) => frame,
            Err(_) => {
                self.fail_pending(&key, challenge.stream_id, "FRAME_LIMIT", "not_dispatched");
                return;
            }
        };
        let bounds = live_bounds();
        if !bounds.all_open() {
            self.invalidate_pending_with(
                &key,
                challenge.stream_id,
                &challenge,
                "authorization expired",
                lapse_code(bounds),
            );
            return;
        }
        if queue_control(&control_tx, &queue_budget, confirmed).is_err() {
            self.fail_pending(
                &key,
                challenge.stream_id,
                "CONTROL_UNAVAILABLE",
                "not_dispatched",
            );
            return;
        }
        let bounds = live_bounds();
        if !bounds.all_open() {
            self.invalidate_pending_with(
                &key,
                challenge.stream_id,
                &challenge,
                "authorization expired",
                lapse_code(bounds),
            );
            return;
        }
        // The request's DATA and FIN go out together or not at all (task row
        // M4-47, site 3).  Before, each was queued on its own and any refusal
        // -- the session's own data-lane budget and a momentarily full writer
        // as much as a closed carrier -- failed the call
        // `REVERSE_CHANNEL_UNAVAILABLE` and disconnected the device's control
        // socket.  Backpressure that refuses the pair before either frame is
        // queued refuses only this call: nothing reached the device, so it is
        // the retryable `RESOURCE_EXHAUSTED`, `not_dispatched`, and the
        // exchange is abandoned so the connector's confirmed stream is ended
        // by the relay's RESET (M7-C94).  A closed carrier, or a refusal
        // after the DATA went out, keeps the fence.
        // Only an M2 session can end the confirmed stream after refusing
        // the call: its abandon path sends the relay's RESET (M7-C94).  An
        // M1 connector never sweeps a stream the relay stops using, so on M1
        // a refusal here would permanently spend one of its `max_streams`
        // slots; M1 keeps the fence, as site 2 does.
        let ends_refused_stream = self
            .session_for(&key)
            .is_some_and(|session| session.profile.supports_rotation());
        match queue_data_pair(&data_tx, &queue_budget, frame, fin) {
            Ok(()) => {}
            Err(PairRefusal {
                refusal: QueueRefusal::Budget | QueueRefusal::Full,
                first_queued: false,
            }) if ends_refused_stream => {
                self.fail_pending(
                    &key,
                    challenge.stream_id,
                    "RESOURCE_EXHAUSTED",
                    "not_dispatched",
                );
                return;
            }
            Err(_) => {
                self.fail_pending(
                    &key,
                    challenge.stream_id,
                    "REVERSE_CHANNEL_UNAVAILABLE",
                    "unknown",
                );
                let _ = data_tx.try_send(DataOutbound::Close);
                let _ = control_tx.try_send(ControlOutbound::Close);
                let _ = self
                    .command_tx
                    .try_send(Command::DisconnectControl(key.clone()));
                return;
            }
        }
        let mut application_dispatched = false;
        if let Some(session) = self.session_mut(&key)
            && let Some(pending) = session.pending.get_mut(&challenge.stream_id)
        {
            let body_len = pending.body.len();
            // DATA and FIN now own their writer charges. Drop the request
            // allocation with its charge, even if the response is delayed.
            pending.body = Vec::new();
            // The authorization was in flight when this result was accepted
            // above and every exit since returned, so this is always legal.
            let dispatched = pending.exchange.apply(UnaryEvent::Dispatched).is_ok();
            debug_assert!(dispatched, "dispatch without an authorization in flight");
            session.queued_bytes = session.queued_bytes.saturating_sub(body_len);
            session.queue_budget.release(body_len);
            application_dispatched = true;
        }
        if application_dispatched {
            // Count the owner-local non-stream request only after the
            // authenticated body and FIN are both queued successfully.  This
            // is the same logical-dispatch boundary used by M2 records and
            // prevents failed authorization/queue paths or duplicate control
            // observations from inflating no-dispatch evidence.
            self.record_application_dispatch();
            self.note_freeze_data(&key, DataWay::Request, generation, challenge.stream_id);
        }
    }

    pub(super) fn finish_stream_challenge(
        &mut self,
        key: SessionKey,
        mut challenge: DeviceChallenge,
        result: ChallengeAuthorizationResult,
    ) {
        // E1-27: a stream the relay ended with its own clean FIN while this
        // read was outstanding (or before the challenge arrived) is still
        // answered on its merits.  Everything below -- the owner fence, the
        // device identity, the grant revision and digest, every expiry bound
        // -- runs unchanged for it; only the answer's delivery differs,
        // because a terminal stream has no relay stream state left to change
        // (`refuse_stream_challenge`, and the confirmation further down).
        let Some((consumer_expires_at, challenge_matches, cleanly_closed)) = self
            .session_for(&key)
            .and_then(|session| session.streams.get(&challenge.stream_id))
            .filter(|stream| {
                stream.authorization_in_flight
                    && (!stream.terminal || stream.clean_close.offered())
                    && stream.grant.revision() == challenge.grant_revision
                    && grant_digests::service_matches(stream.service_id, &challenge.service_id)
            })
            .map(|stream| {
                (
                    stream.consumer_expires_at,
                    stream.challenge_id.as_deref() == Some(challenge.challenge_id.as_str()),
                    stream.terminal,
                )
            })
        else {
            // The stream reached its terminal state while this authorization
            // was in flight to the catalog.  The connector is still holding
            // the stream open waiting for the answer to this exact challenge,
            // so answer it instead of dropping it; see
            // `answer_terminal_stream_challenge`.
            let stranded = self
                .session_for(&key)
                .and_then(|session| session.streams.get(&challenge.stream_id))
                .is_some_and(|stream| {
                    stream.terminal
                        && stream.challenge_id.as_deref() == Some(challenge.challenge_id.as_str())
                });
            if stranded {
                self.answer_terminal_stream_challenge(
                    &key,
                    &challenge,
                    TERMINAL_STREAM_CHALLENGE_REASON,
                );
            }
            return;
        };
        if !challenge_matches {
            return;
        }
        // A reserved read can finish after the caller has gone away, even
        // before the exit has acknowledged the OPEN. Do not release request
        // data or confirm dispatch. The matching OPENED still owes a real
        // terminal frame and a matching REJECTED still owns its no-stream
        // FORGET. Neither outcome can be inferred from the lost caller.
        if let Some(stream) = self
            .session_mut(&key)
            .and_then(|session| session.streams.get_mut(&challenge.stream_id))
            && stream.reserved_http()
            && stream.admission.open_pending()
            && stream.closed.is_cancelled()
        {
            stream.authorization_in_flight = false;
            stream.authorization_started_at_ms = None;
            stream.authorization_deadline_ms = None;
            if stream.open_refusal.get().is_none() {
                self.answer_terminal_stream_challenge(
                    &key,
                    &challenge,
                    TERMINAL_STREAM_CHALLENGE_REASON,
                );
            }
            return;
        }
        let (current, owner, identity, owner_deadline) = match result {
            Ok(value) => value,
            Err(_) => {
                self.refuse_stream_challenge(
                    &key,
                    &challenge,
                    cleanly_closed,
                    "authorization unavailable",
                );
                return;
            }
        };
        let Some(current) = current else {
            self.refuse_stream_challenge(&key, &challenge, cleanly_closed, "grant unavailable");
            return;
        };
        let Some(owner) = owner else {
            self.refuse_stream_challenge(&key, &challenge, cleanly_closed, "owner unavailable");
            return;
        };
        let Some(identity) = identity else {
            self.refuse_stream_challenge(
                &key,
                &challenge,
                cleanly_closed,
                "device authorization unavailable",
            );
            return;
        };
        // Anchor the confirmation before reading the wall clock that bounds
        // `remaining_ms`.  The retained admission deadline and dispatch gate
        // then never postdate the earliest real deadline they were derived
        // from, so an `AUTHORIZATION_EXPIRED` terminal can only be observed
        // at or after the retained deadline, never before it.
        let confirmed_at = Instant::now();
        let now_wall = Utc::now();
        let digest_matches = self.grant_digests.matches(
            &current,
            &challenge.service_id,
            &challenge.permission_digest,
        );
        let valid = self.session_for(&key).is_some_and(|session| {
            owner.token == session.owner
                && identity.tenant_id == key.tenant_id
                && identity.device_id == key.device_id
                && identity.spki_fingerprint == session.identity.spki_fingerprint
                && identity.device_version == session.identity.device_version
                && identity.owner_epoch == session.owner.epoch
                && identity.device_active
                && identity.credential_active
                && identity.credential_revoked_at.is_none()
                && identity.expires_at > now_wall
                && current.tenant_id == key.tenant_id
                && current.device_id == key.device_id
                && current.revision == challenge.grant_revision
                && digest_matches
                && current.valid_until > now_wall
                && session
                    .streams
                    .get(&challenge.stream_id)
                    .is_some_and(|stream| stream.grant.same_scope(&current))
        });
        if !valid {
            self.refuse_stream_challenge(&key, &challenge, cleanly_closed, "authorization changed");
            return;
        }
        let challenge_age = confirmed_at.saturating_duration_since(challenge.received_at);
        let challenge_remaining = challenge.lifetime.saturating_sub(challenge_age);
        let snapshot_remaining = (current.valid_until - now_wall)
            .to_std()
            .unwrap_or_default();
        let token_remaining = (consumer_expires_at - now_wall)
            .to_std()
            .unwrap_or_default();
        let owner_remaining = owner_deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_default();
        let credential_remaining = (identity.expires_at - now_wall)
            .to_std()
            .unwrap_or_default();
        let budget = ConfirmationBudget::new(
            challenge.lifetime,
            challenge_age,
            snapshot_remaining
                .min(token_remaining)
                .min(owner_remaining)
                .min(credential_remaining),
        );
        if budget.relay_ms == 0 {
            // Apply the unary path's precedence: actual authority expiry wins
            // over owner liveness, which wins over a stale challenge window.
            // A sub-millisecond bound cannot authorize a millisecond wire lease.
            let bounds = ChallengeBounds {
                window: challenge_remaining.as_millis() > 0,
                snapshot: snapshot_remaining.as_millis() > 0,
                token: token_remaining.as_millis() > 0,
                owner: owner_remaining.as_millis() > 0,
                credential: credential_remaining.as_millis() > 0,
            };
            let reason = match lapsed_challenge_code(bounds, false) {
                "AUTHORIZATION_REVOKED" => "authorization expired",
                OWNER_UNAVAILABLE_CODE => "owner unavailable",
                _ => "authorization stale",
            };
            self.refuse_stream_challenge(&key, &challenge, cleanly_closed, reason);
            return;
        }
        let confirmation = challenge.take_confirmation(&key, budget.exit_ms);
        if self.send_control(&key, confirmation).is_err() {
            self.refuse_stream_challenge(&key, &challenge, cleanly_closed, "control unavailable");
            return;
        }
        if cleanly_closed {
            // The confirmation is the whole effect: the connector dispatches
            // what it held, in order, under a real confirmation, then answers
            // the FIN.  The relay sends nothing more on this stream, so its
            // own dispatch gate, admission deadline and grant snapshot are
            // left as the terminal transition left them.  The offer stays
            // open until the connector's terminal frame arrives.
            if let Some(session) = self.session_mut(&key)
                && let Some(stream) = session.streams.get_mut(&challenge.stream_id)
            {
                stream.authorization_in_flight = false;
                stream.authorization_started_at_ms = None;
                stream.authorization_deadline_ms = None;
            }
            return;
        }
        let pending = if let Some(session) = self.session_mut(&key)
            && let Some(stream) = session.streams.get_mut(&challenge.stream_id)
        {
            stream.authorization_in_flight = false;
            stream.authorization_started_at_ms = None;
            stream.authorization_deadline_ms = None;
            if let Some(http) = stream.http.as_mut() {
                http.trace.note_confirmation();
            }
            let authorized_until = confirmed_at + Duration::from_millis(budget.relay_ms);
            stream.authorization_admission_deadline_ms =
                Some(runtime::monotonic_millis_at(confirmed_at).saturating_add(budget.relay_ms));
            stream.authorized_until = Some(authorized_until);
            stream.challenge_id = Some(challenge.challenge_id);
            // Revision, digest, scope and constraints matched the fresh read.
            // Only its expiry can change on this stream.
            stream.grant.valid_until = current.valid_until;
            let pending_bytes = stream.pending_record_bytes;
            stream.pending_record_bytes = 0;
            session.queue_budget.release(pending_bytes);
            stream.budget_bytes = stream.budget_bytes.saturating_sub(pending_bytes);
            // Reclaim an idle pipeline's ring on renewal, keeping its
            // reusable slots on the normal per-record path.
            if stream.response_records.is_empty() {
                stream.response_records.clear();
            }
            stream.pending_records.drain()
        } else {
            return;
        };
        self.write_confirmed_records(&key, challenge.stream_id, pending);
    }

    /// Refuse one stream challenge after its catalog read.
    ///
    /// An open stream takes [`Self::invalidate_stream_challenge`].  A stream
    /// the relay already ended with its own clean FIN (E1-27) is answered
    /// with the same typed reason but no stream-state change -- its FIN was
    /// published normally, so it owes no FIN debt and arms no fail-closed
    /// deadline -- and its refresh offer ends: the connector resets what it
    /// held, an explicit outcome for every undispatched record.
    pub(super) fn refuse_stream_challenge(
        &mut self,
        key: &SessionKey,
        challenge: &DeviceChallenge,
        cleanly_closed: bool,
        reason: &str,
    ) {
        if !cleanly_closed {
            self.invalidate_stream_challenge(key, challenge, reason);
            return;
        }
        if let Some(session) = self.session_mut(key)
            && let Some(stream) = session.streams.get_mut(&challenge.stream_id)
        {
            stream.authorization_in_flight = false;
            stream.authorization_started_at_ms = None;
            stream.authorization_deadline_ms = None;
            stream.clean_close.apply(CleanCloseEvent::RefreshRefused);
        }
        self.answer_terminal_stream_challenge(key, challenge, reason);
    }

    pub(super) fn authorization_failure_code(reason: &str) -> &'static str {
        match reason {
            "authorization expired" => "AUTHORIZATION_EXPIRED",
            "authorization stale" => "AUTHORIZATION_STALE",
            "authorization changed" => "AUTHORIZATION_CHANGED",
            "authorization unavailable" | "control unavailable" => "AUTHORIZATION_UNAVAILABLE",
            "grant unavailable" => "GRANT_UNAVAILABLE",
            "owner unavailable" => "OWNER_UNAVAILABLE",
            "device authorization unavailable" => "DEVICE_AUTHORIZATION_UNAVAILABLE",
            _ => "AUTHORIZATION_INVALIDATED",
        }
    }

    /// Answer one device authorization request whose stream has already
    /// reached a terminal state.
    ///
    /// A stream can go terminal while its challenge is still outstanding: the
    /// public consumer registration is dropped, the unclaimed admission lease
    /// expires, or the stream closes normally, all of which can land between
    /// the connector's `AUTHORIZATION_CHALLENGE` and the relay's catalog
    /// answer.  (A record stream that closed normally with the relay's own
    /// FIN is first answered on its merits, E1-27; it reaches this function
    /// only for a refusal, with the reason an open stream would be given.)  The relay releases its own admission slot at that terminal
    /// transition, but the connector keeps the stream — and the slot it
    /// charges against its own `max_streams` — until it learns the outcome of
    /// its challenge; a silently dropped challenge therefore leaves the two
    /// sides disagreeing about capacity for the connector's whole grant
    /// deadline, and a replacement OPEN admitted by the relay is refused with
    /// `RESOURCE_EXHAUSTED` by the connector.
    ///
    /// The invalidation is the same typed outcome the connector reaches on
    /// its own deadline, delivered immediately and correlated to the exact
    /// challenge.  The stream is already terminal, so no relay stream state
    /// changes here: in particular this must not use
    /// `invalidate_stream_challenge`, which would record FIN debt and arm the
    /// fail-closed terminal-FIN deadline for a stream whose FIN was queued
    /// normally.
    pub(super) fn answer_terminal_stream_challenge(
        &mut self,
        key: &SessionKey,
        challenge: &DeviceChallenge,
        reason: &str,
    ) {
        let _ = self.send_control(
            key,
            wire::authorization_invalidated(
                &key.session_id,
                key.epoch,
                challenge.stream_id,
                &challenge.challenge_id,
                challenge.grant_revision,
                reason,
            ),
        );
    }

    pub(super) fn watch_principal(
        &mut self,
        key: SessionKey,
        consumer: AuthenticatedConsumer,
        service_id: Uuid,
        tenant_id: Uuid,
    ) {
        if self.session_for(&key).is_none() {
            return;
        }
        let watches = self.principal_watches.entry(key).or_default();
        let entry = (service_id, consumer.principal_id);
        if watches.contains_key(&entry) || watches.len() >= MAX_PRINCIPAL_WATCHES_PER_SESSION {
            return;
        }
        watches.insert(
            entry,
            PrincipalWatch {
                consumer,
                tenant_id,
                next_check: next_principal_watch_check(),
                in_flight: false,
            },
        );
    }

    /// Start one bounded catalog re-read for every watch that is due.
    pub(super) fn check_principal_watches(&mut self) {
        let now = Instant::now();
        if self.principal_watches.is_empty() {
            return;
        }
        self.principal_watches.retain(|key, _| {
            self.sessions
                .get(&key.scope())
                .is_some_and(|session| session.key == *key)
        });
        let in_flight = self
            .principal_watches
            .values()
            .flat_map(BTreeMap::values)
            .filter(|watch| watch.in_flight)
            .count();
        let budget = MAX_PRINCIPAL_WATCH_READS.saturating_sub(in_flight);
        let mut due = Vec::new();
        for (key, watches) in &mut self.principal_watches {
            for ((service_id, principal_id), watch) in watches.iter_mut() {
                if due.len() >= budget {
                    break;
                }
                if !watch.in_flight && now >= watch.next_check {
                    watch.in_flight = true;
                    due.push((
                        key.clone(),
                        *service_id,
                        *principal_id,
                        watch.consumer.clone(),
                    ));
                }
            }
        }
        for (key, service_id, principal_id, consumer) in due {
            let catalog = self.catalog.clone();
            let command_tx = self.command_tx.clone();
            let cancel = self.options.shutdown.clone();
            self.spawn_background(async move {
                let read_started_at = Utc::now();
                let authorized = catalog
                    .authorize(
                        &consumer,
                        key.device_id,
                        service_id,
                        read_started_at,
                        tunnel_catalog::wall_clock_since(read_started_at),
                    )
                    .await
                    .map(|grant| {
                        grant.is_some_and(|grant| {
                            grant.permissions.allows(crate::HTTP_FORWARD_OPERATION)
                                && grant.valid_until > Utc::now()
                        })
                    })
                    .map_err(|_| ());
                send_background_command(
                    &cancel,
                    &command_tx,
                    Command::PrincipalWatchChecked {
                        key,
                        service_id,
                        principal_id,
                        authorized,
                    },
                )
                .await;
            });
        }
    }

    /// A revoked watch sends `PRINCIPAL_SESSIONS_END` once and is dropped.
    /// An unavailable catalog proves nothing either way, so the watch stays
    /// and is re-read; the relay still refuses every request meanwhile.
    pub(super) fn finish_principal_watch(
        &mut self,
        key: &SessionKey,
        service_id: Uuid,
        principal_id: Uuid,
        authorized: Result<bool, ()>,
    ) {
        let Some(watches) = self.principal_watches.get_mut(key) else {
            return;
        };
        let entry = (service_id, principal_id);
        let Some(watch) = watches.get_mut(&entry) else {
            return;
        };
        watch.in_flight = false;
        watch.next_check = next_principal_watch_check();
        if authorized != Ok(false) {
            return;
        }
        let tenant_id = watch.tenant_id;
        watches.remove(&entry);
        // A request of this consumer held across a rotation freeze would
        // otherwise be admitted after it with the grant it was held with.
        let _ = self.freeze_hold.refuse_revoked(
            key,
            service_id,
            principal_id,
            tokio::time::Instant::now(),
        );
        // An older connector refuses an unknown control kind by ending its
        // whole session; it is never sent one (review of #173).
        if !self
            .session_for(key)
            .is_some_and(|session| session.principal_sessions_end)
        {
            self.http_forward_diagnostics
                .record_principal_sessions_end_unsupported();
            return;
        }
        let binding = crate::http::forward::principal_binding(
            tenant_id,
            principal_id,
            key.device_id,
            service_id,
        );
        let sent = self
            .send_control(
                key,
                wire::principal_sessions_end(
                    &key.session_id,
                    key.epoch,
                    service_id
                        .hyphenated()
                        .encode_lower(&mut Uuid::encode_buffer()),
                    &binding,
                    PRINCIPAL_SESSIONS_END_REASON,
                ),
            )
            .is_ok();
        self.http_forward_diagnostics
            .record_principal_sessions_end(sent);
    }

    pub(super) fn invalidate_stream_challenge(
        &mut self,
        key: &SessionKey,
        challenge: &DeviceChallenge,
        reason: &str,
    ) {
        // A stale challenge ends this stream without deciding that its grant
        // was revoked. Preserve the pending/dispatched distinction and never
        // replay either class automatically.
        let outcome_code = if reason == "authorization stale" {
            "AUTHORIZATION_STALE"
        } else {
            "AUTHORIZATION_REVOKED"
        };
        let _ = self.send_control(
            key,
            wire::authorization_invalidated(
                &key.session_id,
                key.epoch,
                challenge.stream_id,
                &challenge.challenge_id,
                challenge.grant_revision,
                reason,
            ),
        );
        let invalidated_stream = self
            .session_for(key)
            .is_some_and(|session| session.streams.contains_key(&challenge.stream_id));
        let mut transitioned = false;
        if let Some(session) = self.session_mut(key)
            && let Some(stream) = session.streams.get_mut(&challenge.stream_id)
        {
            stream.authorization_failure_code = Some(Self::authorization_failure_code(reason));
            stream.authorization_in_flight = false;
            stream.authorization_started_at_ms = None;
            stream.authorization_deadline_ms = None;
            stream.authorization_admission_deadline_ms = None;
            stream.authorized_until = None;
            transitioned = !stream.terminal;
            stream.end(&mut session.ended);
            stream.clean_close.apply(CleanCloseEvent::EndedOtherwise);
            let pending_bytes = stream.pending_record_bytes;
            stream.pending_record_bytes = 0;
            // Partial response bytes and their charge stay with the
            // tombstone so late records from the connector remain framed;
            // see `release_echo_stream_state`.
            session.queue_budget.release(pending_bytes);
            stream.budget_bytes = stream.budget_bytes.saturating_sub(pending_bytes);
            let execution = stream.parked_execution();
            for (_, waiter) in stream.pending_records.drain() {
                let _ = waiter.send(Err(EchoOutcome::Failure {
                    code: outcome_code,
                    execution,
                }));
            }
            stream.orphaned_response_records = stream
                .orphaned_response_records
                .saturating_add(stream.response_records.len());
            for waiter in stream.response_records.drain() {
                let _ = waiter.send(Err(EchoOutcome::Failure {
                    code: outcome_code,
                    execution: "unknown",
                }));
            }
            // Keep the partial bytes for late-record framing, but release any
            // unused capacity that is not covered by their existing charge.
            trim_response_reassembly(&mut stream.response_bytes);
            // Publish before cancelling `closed`: ingress can select that
            // token before an ordered connector RESET is delivered. Actual
            // authority loss keeps 4001 / terminal 1008; only the newly
            // classified challenge-window lapse publishes 4006 / retryable
            // 1011. Existing unavailable/control/protocol branches still
            // publish nothing and retain their 1011 close.
            //
            // `accept_reset` preserves the first reason and discards queued
            // bytes; release that charge exactly as the ordered RESET path.
            let reset_reason = match reason {
                "authorization expired" | "authorization changed" | "grant unavailable" => {
                    Some(tunnel_protocol::reset_reason::AUTHORIZATION_EXPIRED)
                }
                "authorization stale" => Some(tunnel_protocol::reset_reason::AUTHORIZATION_STALE),
                _ => None,
            };
            let discarded = reset_reason.map_or(0, |reason| {
                stream
                    .http
                    .as_mut()
                    .map_or(0, |http| http.accept_reset(reason))
            });
            release_m2_bytes(&session.queue_budget, stream, discarded);
            stream.publish_if_unsent();
            stream.closed.cancel();
        }
        if transitioned
            && let Some(stream) = self
                .session_for(key)
                .and_then(|session| session.streams.get(&challenge.stream_id))
            && let Some(event) = self.stream_terminal_event(
                key,
                challenge.stream_id,
                &stream.operation_id,
                outcome_code,
                None,
            )
        {
            self.retain_stream_terminal_event(event);
        }
        if invalidated_stream {
            self.mark_terminal_fin_failure(key, challenge.stream_id);
        }
    }

    #[cfg(test)]
    pub(super) async fn inbound_data(&mut self, carrier: CarrierKey, bytes: impl AsRef<[u8]>) {
        self.inbound_frames(&carrier, [prepare_carrier_data(bytes)])
            .await;
    }

    /// Apply frames of one carrier in their order, each with every check that
    /// it would get in a command of its own: one that ends the session or
    /// retires the carrier leaves the ones behind it nothing to act on.
    pub(super) async fn inbound_frames(
        &mut self,
        carrier: &CarrierKey,
        frames: impl IntoIterator<Item = Result<HeldFrame, &'static str>>,
    ) {
        self.due_readers.held = true;
        for prepared in frames {
            // A RESET discards what no reader has taken yet, so what came
            // before it goes to its reader first.
            if let Ok(held) = &prepared
                && held.frame().kind == FrameKind::Reset
            {
                self.serve_due_readers(&carrier.session);
                self.due_readers.held = true;
            }
            self.inbound_prepared_data(carrier, prepared).await;
        }
        self.serve_due_readers(&carrier.session);
    }

    pub(super) async fn inbound_prepared_data(
        &mut self,
        carrier: &CarrierKey,
        prepared: Result<HeldFrame, &'static str>,
    ) {
        let Some(session) = self.session_for(&carrier.session) else {
            return;
        };
        let carrier_is_active = session
            .active_carrier
            .as_ref()
            .is_some_and(|active| carrier.matches_context(&active.context));
        let carrier_is_candidate = session
            .rotation
            .as_ref()
            .and_then(|rotation| rotation.candidate.as_ref())
            .is_some_and(|candidate| carrier.matches_context(&candidate.context));
        if !carrier_is_active && !carrier_is_candidate {
            // A reader can finish before retirement but reach the actor
            // afterwards. Its errors are just as stale as its valid frames.
            return;
        }
        let held = match prepared {
            Ok(held) => held,
            Err(reason) => return self.protocol_failure(&carrier.session, reason).await,
        };
        let frame = held.frame();
        if frame.epoch != carrier.session.epoch
            || frame.generation != carrier.generation
            || (carrier_is_active && frame.generation != session.generation)
        {
            return self.protocol_failure(&carrier.session, "STALE_DATA").await;
        }
        session
            .queue_budget
            .pressure()
            .record_data_received(tunnel_protocol::HEADER_LEN + frame.payload.len());
        // A finished unary echo still waiting for the ACK of the relay's FIN
        // stays known to that ACK even after a later stream's FORGET raised
        // the watermark past it; no other frame kind reaches a tombstone.
        let stream_is_known = session.streams.contains_key(&frame.stream_id)
            || session.pending.contains_key(&frame.stream_id)
            || (frame.kind == FrameKind::Ack
                && session.unary_tombstones.contains_key(&frame.stream_id));
        if !stream_is_known && frame.stream_id <= session.forgotten_stream_through {
            // An authenticated owner FORGET has already compacted this
            // monotonic stream ID. Late DATA/FIN/RESET cannot be allowed to
            // turn an expected stale frame into a session-wide UNKNOWN_STREAM
            // failure or affect a successor stream.
            // The device may already write to a recovery candidate that this
            // relay has not activated; the ACK then waits for that.
            let (stream_id, sequence) = (frame.stream_id, frame.sequence);
            if frame.kind == FrameKind::Reset {
                if let Some(session) = self.session_mut(&carrier.session) {
                    session.late_resets.received(stream_id, sequence);
                }
                self.answer_late_resets(&carrier.session);
            }
            return;
        }
        let is_m2_stream =
            session.profile.supports_rotation() && session.streams.contains_key(&frame.stream_id);
        if frame.kind == FrameKind::Data {
            self.note_freeze_data(
                &carrier.session,
                DataWay::Reply,
                frame.generation,
                frame.stream_id,
            );
        }
        if is_m2_stream {
            self.inbound_m2_held_frame(carrier, held, carrier_is_candidate)
                .await;
            return;
        }
        let key = carrier.session.clone();
        // Unary exchanges check sequence and credit here. A frame whose
        // payload was omitted for a recovery fence cannot serve as a reply.
        let Some(frame) = held.into_complete_frame() else {
            self.protocol_failure(&key, "INVALID_FRAME").await;
            return;
        };
        let stream_id = frame.stream_id;
        let max_response_bytes = self
            .options
            .limits
            .max_body_bytes
            .saturating_add(MAX_ECHO_RESPONSE_EXTRA_BYTES);
        match frame.kind {
            FrameKind::Data | FrameKind::Fin => {
                if !self
                    .session_for(&key)
                    .is_some_and(|session| session.pending.contains_key(&stream_id))
                {
                    return self.protocol_failure(&key, "UNKNOWN_STREAM").await;
                }
                // A completed exchange on an M2 session leaves a tombstone
                // for its owner STREAM_FORGET; it is retained only once the
                // connector's FIN has been acknowledged below (M7-C92).
                let mut completed_forget = None;
                // An abandoned exchange's consumer already has its outcome
                // (M7-C94): its response bytes are acknowledged, not kept.
                let discard_response;
                // The response DATA was valid and inside its bounds, but the
                // session's data lane had no room to hold it (task row M4-47).
                let response_overloaded;
                let (update, data_tx, queue_budget, tenant_id) = {
                    let Some(session) = self.session_mut(&key) else {
                        return;
                    };
                    let forgets_unary = session.profile.supports_rotation();
                    let Some(pending) = session.pending.get_mut(&stream_id) else {
                        return;
                    };
                    let data_tx = if carrier_is_candidate {
                        session
                            .rotation
                            .as_ref()
                            .and_then(|rotation| rotation.candidate.as_ref())
                            .map(|candidate| candidate.tx.clone())
                    } else {
                        // Field access, not `data_tx()`: `pending` borrows
                        // another field of the session.
                        session
                            .active_carrier
                            .as_ref()
                            .map(|carrier| carrier.tx.clone())
                    };
                    let queue_budget = session.queue_budget.clone();
                    let tenant_id = session.identity.tenant_id;
                    discard_response = pending.exchange.abandoned();
                    let invalid_frame = !pending.exchange.dispatched()
                        || pending.connector.terminal()
                        || frame.ack > pending.send_sequence.saturating_add(1)
                        || frame.sequence <= pending.response_sequence
                        || frame.sequence != pending.response_sequence.saturating_add(1)
                        || (frame.kind == FrameKind::Data
                            && !discard_response
                            && pending
                                .response_body
                                .len()
                                .saturating_add(frame.payload.len())
                                > max_response_bytes);
                    // A valid response DATA the data lane cannot hold is the
                    // relay's own backpressure, not a peer violation (task
                    // row M4-47, site 2).  Before, it folded into
                    // `INVALID_SEQUENCE` and fenced the whole session.  On an
                    // M2 session the exchange is abandoned instead -- its
                    // consumer answered `RESOURCE_EXHAUSTED`, `unknown`
                    // because the device already ran it -- and this and every
                    // later response frame is acknowledged and discarded
                    // (M7-C94).  An M1 session keeps no journal and has no
                    // abandon path, so it keeps the fence.
                    let refused_charge = !invalid_frame
                        && frame.kind == FrameKind::Data
                        && !discard_response
                        && !queue_budget.reserve_data(frame.payload.len());
                    response_overloaded = refused_charge && forgets_unary;
                    let invalid_frame = invalid_frame || (refused_charge && !forgets_unary);
                    let update = if invalid_frame {
                        ResponseFrameUpdate::Invalid
                    } else {
                        pending.response_sequence = frame.sequence;
                        // Validated above as at most the relay's FIN.
                        pending.forget.peer_acked = pending.forget.peer_acked.max(frame.ack);
                        if frame.kind == FrameKind::Data {
                            if !discard_response && !response_overloaded {
                                session.queued_bytes =
                                    session.queued_bytes.saturating_add(frame.payload.len());
                                pending.append_response(frame.payload, max_response_bytes);
                            }
                            ResponseFrameUpdate::Accepted
                        } else {
                            let pending = session
                                .pending
                                .remove(&stream_id)
                                .expect("pending entry exists");
                            let body = pending.response_body;
                            let released = pending.body.len().saturating_add(body.len());
                            session.queued_bytes = session.queued_bytes.saturating_sub(released);
                            session.queue_budget.release(released);
                            if forgets_unary {
                                let mut identity = pending.forget;
                                identity.response_sequence = pending.response_sequence;
                                completed_forget =
                                    Some((identity, Self::frozen_snapshot_id(session)));
                            }
                            ResponseFrameUpdate::Complete {
                                body,
                                response: pending.response,
                                operation_id: pending.operation_id,
                            }
                        }
                    };
                    (update, data_tx, queue_budget, tenant_id)
                };
                if response_overloaded {
                    self.abandon_pending(&key, stream_id, "RESOURCE_EXHAUSTED", "unknown");
                }
                let ack_sequence = match &update {
                    ResponseFrameUpdate::Accepted | ResponseFrameUpdate::Complete { .. } => {
                        frame.sequence
                    }
                    ResponseFrameUpdate::Invalid => {
                        self.protocol_failure(&key, "INVALID_SEQUENCE").await;
                        return;
                    }
                };
                let Some(data_tx) = data_tx else {
                    if let ResponseFrameUpdate::Complete { response, .. } = update {
                        let _ = response.send(EchoOutcome::Failure {
                            code: "DEVICE_OFFLINE",
                            execution: "unknown",
                        });
                    }
                    self.protocol_failure(&key, "DEVICE_OFFLINE").await;
                    return;
                };
                let Ok(ack) = tunnel_protocol::Frame::ack(
                    key.epoch,
                    carrier.generation,
                    stream_id,
                    ack_sequence,
                )
                .encode() else {
                    self.protocol_failure(&key, "FRAME_LIMIT").await;
                    return;
                };
                if let Err(refusal) = self.queue_ack_or_owe(
                    &key,
                    &data_tx,
                    &queue_budget,
                    ack,
                    carrier.generation,
                    stream_id,
                    ack_sequence,
                ) {
                    if let ResponseFrameUpdate::Complete { response, .. } = update {
                        // The consumer is told the same thing the device is:
                        // a dead carrier, or the relay's own backpressure
                        // (M4-37 review follow-up).
                        let _ = response.send(EchoOutcome::Failure {
                            code: refusal,
                            execution: "unknown",
                        });
                    }
                    self.protocol_failure(&key, refusal).await;
                    return;
                }
                if let ResponseFrameUpdate::Complete {
                    body,
                    response,
                    operation_id,
                } = update
                {
                    let response_bytes = body.len();
                    tracing::debug!(
                        tenant_id = %tenant_id,
                        device_id = %key.device_id,
                        session_id = %key.session_id,
                        epoch = key.epoch,
                        stream_id,
                        operation_id = %operation_id,
                        bytes = response_bytes,
                        phase = "stream_completed",
                    );
                    // The connector's FIN was received contiguously, is being
                    // delivered and its ACK is queued: the owner holds no
                    // receive or replay reference to this exchange, so it is
                    // retained only until its STREAM_FORGET can be proved.
                    let completed_tombstone =
                        completed_forget.map(|(identity, frozen_snapshot_id)| UnaryTombstone {
                            operation_id,
                            evidence: UnaryTombstoneEvidence::Completed(identity),
                            frozen_snapshot_id,
                        });
                    if let Some(tombstone) = completed_tombstone
                        && let Some(session) = self.session_mut(&key)
                    {
                        session.unary_tombstones.insert(stream_id, tombstone);
                    }
                    let _ = response.send(EchoOutcome::Success(body));
                    let _ = self.flush_owner_stream_forgets(&key);
                }
            }
            FrameKind::Ack => {
                let stale_ack = self
                    .session_for(&key)
                    .and_then(|session| session.pending.get(&stream_id))
                    .is_some_and(|pending| {
                        pending.relay_last_emitted() == 0
                            || frame.ack > pending.relay_last_emitted()
                    });
                // An ACK can overtake the connector's response FIN or trail
                // it; either way it is the evidence the unary FORGET waits
                // for.  An ACK beyond the relay's own terminal is stale as
                // before: its FIN, or its RESET for an exchange abandoned
                // before dispatch (M7-C94).
                let stale_tombstone_ack = self
                    .session_for(&key)
                    .and_then(|session| session.unary_tombstones.get(&stream_id))
                    .is_some_and(|tombstone| {
                        frame.ack > tombstone.fence_sequence(Direction::RelayToConnector)
                    });
                if stale_ack || stale_tombstone_ack {
                    self.protocol_failure(&key, "STALE_ACK").await;
                    return;
                }
                let mut acked_tombstone = false;
                if let Some(session) = self.session_mut(&key) {
                    if let Some(pending) = session.pending.get_mut(&stream_id) {
                        pending.forget.peer_acked = pending.forget.peer_acked.max(frame.ack);
                    } else if let Some(identity) = session
                        .unary_tombstones
                        .get_mut(&stream_id)
                        .and_then(UnaryTombstone::identity_mut)
                    {
                        identity.peer_acked = identity.peer_acked.max(frame.ack);
                        acked_tombstone = true;
                    }
                }
                if acked_tombstone {
                    let _ = self.flush_owner_stream_forgets(&key);
                }
            }
            FrameKind::WindowUpdate => {
                // M1 has no receive-window state to update; the bounded queue is
                // governed by the per-session budget and the frame size limit.
            }
            FrameKind::Reset => {
                let forgets_unary = self
                    .session_for(&key)
                    .is_some_and(|session| session.profile.supports_rotation());
                // A connector RESET is valid in sequence, acknowledging no
                // more than the relay has emitted.  On an M2 session it may
                // also precede dispatch -- the connector's own authorization
                // or operation deadline, or its answer to an invalidation --
                // and it may reach an exchange the relay already abandoned
                // (task row M7-C94).
                let valid_reset = self
                    .session_for(&key)
                    .and_then(|session| session.pending.get(&stream_id))
                    .is_some_and(|pending| {
                        (pending.exchange.dispatched() || forgets_unary)
                            && !pending.connector.terminal()
                            && frame.ack <= pending.relay_last_emitted()
                            && pending.response_sequence.checked_add(1) == Some(frame.sequence)
                    });
                if !valid_reset {
                    self.protocol_failure(&key, "INVALID_RESET").await;
                    return;
                }
                if !forgets_unary {
                    self.fail_pending(&key, stream_id, "DEVICE_RESET", "unknown");
                    return;
                }
                // Record the connector's terminal and acknowledge it on the
                // carrier it arrived on: the connector's own sender proof for
                // a later STREAM_FORGET needs that ACK.
                let (data_tx, queue_budget) = {
                    let Some(session) = self.session_mut(&key) else {
                        return;
                    };
                    let data_tx = if carrier_is_candidate {
                        session
                            .rotation
                            .as_ref()
                            .and_then(|rotation| rotation.candidate.as_ref())
                            .map(|candidate| candidate.tx.clone())
                    } else {
                        session.data_tx().cloned()
                    };
                    let queue_budget = session.queue_budget.clone();
                    if let Some(pending) = session.pending.get_mut(&stream_id) {
                        pending.response_sequence = frame.sequence;
                        pending.forget.peer_acked = pending.forget.peer_acked.max(frame.ack);
                        // The connector's terminal also proves admission.
                        pending.connector.apply(UnaryConnectorEvent::Terminal);
                    }
                    (data_tx, queue_budget)
                };
                let Some(data_tx) = data_tx else {
                    self.fail_pending(&key, stream_id, "DEVICE_OFFLINE", "unknown");
                    self.protocol_failure(&key, "DEVICE_OFFLINE").await;
                    return;
                };
                let Ok(ack) = tunnel_protocol::Frame::ack(
                    key.epoch,
                    carrier.generation,
                    stream_id,
                    frame.sequence,
                )
                .encode() else {
                    self.protocol_failure(&key, "FRAME_LIMIT").await;
                    return;
                };
                if let Err(refusal) = self.queue_ack_or_owe(
                    &key,
                    &data_tx,
                    &queue_budget,
                    ack,
                    carrier.generation,
                    stream_id,
                    frame.sequence,
                ) {
                    self.fail_pending(&key, stream_id, "DEVICE_RESET", "unknown");
                    self.protocol_failure(&key, refusal).await;
                    return;
                }
                let execution = if self
                    .session_for(&key)
                    .and_then(|session| session.pending.get(&stream_id))
                    .is_some_and(|pending| pending.exchange.dispatched())
                {
                    "unknown"
                } else {
                    "not_dispatched"
                };
                // Answers the consumer unless it already was, then drives
                // the entry to its tombstone.
                self.abandon_pending(&key, stream_id, "DEVICE_RESET", execution);
                self.advance_abandoned_unary(&key, stream_id);
            }
        }
    }

    /// Release previously reserved bytes when the sequence state has
    /// abandoned DATA. The refused payload was never charged or stored.
    pub(super) fn abandon_overloaded_response(
        stream: &mut M2Stream,
        budget: &QueueBudget,
        discarded: usize,
    ) {
        let partial = clear_response_reassembly(&mut stream.response_bytes);
        let parked = std::mem::take(&mut stream.pending_record_bytes);
        release_m2_bytes(budget, stream, discarded + partial + parked);
        stream.orphaned_response_records = 0;
        for waiter in stream.response_records.drain() {
            let _ = waiter.send(Err(EchoOutcome::Failure {
                code: "RESOURCE_EXHAUSTED",
                execution: "unknown",
            }));
        }
        let execution = stream.parked_execution();
        for (_, waiter) in stream.pending_records.drain() {
            let _ = waiter.send(Err(EchoOutcome::Failure {
                code: "RESOURCE_EXHAUSTED",
                execution,
            }));
        }
    }

    pub(super) const fn should_ack_m2_frame(kind: FrameKind) -> bool {
        matches!(kind, FrameKind::Data | FrameKind::Fin | FrameKind::Reset)
    }

    #[cfg(test)]
    pub(super) async fn inbound_m2_stream_data(
        &mut self,
        carrier: CarrierKey,
        frame: Frame,
        carrier_is_candidate: bool,
    ) {
        self.inbound_m2_held_frame(&carrier, frame.into(), carrier_is_candidate)
            .await;
    }

    /// Apply one connector-to-relay M2 frame to the pure stream state, parse
    /// complete length-prefixed response records, and acknowledge receipt on
    /// the same physical carrier. Both response delivery and ACKs use bounded
    /// channels and never wait for a consumer or socket writer.
    pub(super) async fn inbound_m2_held_frame(
        &mut self,
        carrier: &CarrierKey,
        mut held: HeldFrame,
        carrier_is_candidate: bool,
    ) {
        let frame = held.frame();
        let key = &carrier.session;
        let received_stream_id = frame.stream_id;
        let retry_stream = (!carrier_is_candidate && frame.kind == FrameKind::WindowUpdate)
            .then_some(frame.stream_id);
        let retry_http_stream =
            (!carrier_is_candidate && frame.kind == FrameKind::Ack).then_some(frame.stream_id);
        let mut invalid = false;
        let mut deferred_rejected = false;
        let mut fence_violation = false;
        let (frame_kind, frame_sequence) = (frame.kind, frame.sequence);
        let deferred_limit = self.options.limits.max_queue_messages;
        let mut queue: Option<(mpsc::Sender<DataOutbound>, QueueBudget, Vec<u8>)> = None;
        let mut window_queue: Option<(mpsc::Sender<DataOutbound>, QueueBudget, Vec<u8>)> = None;
        let mut reset_queue = None;
        // The carrier generation and cumulative sequence of `queue`'s ACK,
        // so a backpressure refusal can owe it (task row M6-C160).
        let mut ack_owed_as: Option<(u64, u64)> = None;
        let mut released_receive_bytes = 0usize;
        let mut replayed_inbound = false;
        let mut peer_terminal: Option<Terminal> = None;
        let mut stream_terminal_transitioned = false;
        let mut status_grace_started = false;
        let mut stream_terminal_receipt_observed = false;
        let mut overloaded_operation = None;
        let hold_readers = self.due_readers.held;
        let mut reader_due = false;
        'data: {
            let Some(session) = self.session_mut(key) else {
                return;
            };
            let writer_frozen = Self::rotation_frozen(session);
            // docs/protocol.md "Freeze each writer": once the connector has
            // attested its immutable fence with ROTATE_FROZEN, no sequenced
            // frame may follow it on the old carrier unless the coordinator
            // aborts (which clears the fence).  Admitting one would move the
            // receive cursor above the fence and make the relay's own drain
            // proof unprovable (`AckAboveFence`), so it is a protocol
            // violation on the retiring carrier, not a late event
            // (docs/m7-edge-cases.md EC-044 post-drain rejection).
            //
            // The fence binds the *old* carrier only.  After COMMITTED the
            // attempt's new carrier is the relay's active writer and no
            // longer its candidate, and since M7-C98 the connector resumes
            // its writer there as soon as it has sent COMMITTED, so its new
            // sequences legitimately continue above the fence on that
            // carrier while the attempt is still `Retiring`.
            let on_new_carrier = session
                .rotation
                .as_ref()
                .and_then(|rotation| rotation.attempt.as_ref())
                .is_some_and(|attempt| carrier.connection_id == attempt.new_connection_id);
            if !carrier_is_candidate
                && !on_new_carrier
                && matches!(
                    frame.kind,
                    FrameKind::Data | FrameKind::Fin | FrameKind::Reset
                )
                && session
                    .rotation
                    .as_ref()
                    .and_then(|rotation| {
                        rotation.fences.remote(Direction::ConnectorToRelay.index())
                    })
                    .is_some_and(|fence| {
                        let attested = fence
                            .entries
                            .iter()
                            .find(|entry| {
                                entry.stream_id == frame.stream_id
                                    && entry.direction == Direction::ConnectorToRelay
                            })
                            .map_or(0, |entry| entry.last_emitted);
                        frame.sequence > attested
                    })
            {
                fence_violation = true;
                break 'data;
            }
            let c2r = Direction::ConnectorToRelay.index();
            if carrier_is_candidate
                && matches!(
                    frame.kind,
                    FrameKind::Data | FrameKind::Fin | FrameKind::Reset
                )
                && let Some(recovery) = session
                    .rotation
                    .as_mut()
                    .and_then(|rotation| rotation.recovery.as_mut())
                && !recovery.progress.activated()
                && recovery
                    .peer_input(frame.stream_id)
                    .is_none_or(|entry| frame.sequence > entry.last_emitted)
            {
                // Replay can overtake its control-socket snapshot (M4-48).
                // Before READY, only an as-yet unclassified frame may wait.
                // After READY a new write waits for activation. Neither can
                // change the receive cursor or the immutable fence here.
                let unclassified = !recovery.progress.ready_sent();
                if (unclassified && recovery.snapshot_reply_ids[c2r].is_some())
                    || recovery
                        .deferred_frames
                        .len()
                        .saturating_add(recovery.unclassified_frames.len())
                        >= deferred_limit
                {
                    deferred_rejected = true;
                    break 'data;
                }

                let Some(stream) = session.streams.get_mut(&frame.stream_id) else {
                    return;
                };
                let charged = if held.data_omitted() {
                    0
                } else if reserve_m2_inbound_bytes(
                    &session.queue_budget,
                    stream,
                    frame.kind,
                    frame.payload.len(),
                ) {
                    frame.payload.len()
                } else if frame.kind == FrameKind::Data {
                    if held.omit_data().is_err() {
                        invalid = true;
                        break 'data;
                    }
                    0
                } else {
                    deferred_rejected = true;
                    break 'data;
                };
                if unclassified {
                    recovery
                        .unclassified_frames
                        .push_back((carrier.clone(), held, charged));
                } else {
                    recovery.deferred_bytes = recovery.deferred_bytes.saturating_add(charged);
                    recovery
                        .deferred_frames
                        .push_back((carrier.clone(), held, charged));
                }
                return;
            }
            let data_tx = if carrier_is_candidate {
                session
                    .rotation
                    .as_ref()
                    .and_then(|rotation| rotation.candidate.as_ref())
                    .map(|candidate| candidate.tx.clone())
            } else {
                session.data_tx().cloned()
            };
            let Some(data_tx) = data_tx else {
                return;
            };
            let queue_budget = session.queue_budget.clone();
            let input_bytes = frame.payload.len();
            let is_retained_replay = carrier_is_candidate
                && matches!(
                    frame.kind,
                    FrameKind::Data | FrameKind::Fin | FrameKind::Reset
                )
                && session
                    .rotation
                    .as_ref()
                    .and_then(|rotation| rotation.recovery.as_ref())
                    .and_then(|recovery| recovery.peer_input(frame.stream_id))
                    .is_some_and(|entry| frame.sequence <= entry.last_emitted);
            let Some(stream) = session.streams.get_mut(&frame.stream_id) else {
                return;
            };
            // Preserve the omission bit for the rare HTTP pressure witness;
            // recovery may already have dropped the held payload.
            let data_omitted = held.data_omitted();
            let dropping_data = frame.kind == FrameKind::Data
                && stream
                    .sequence
                    .direction(Direction::ConnectorToRelay)
                    .discarding_data();
            let charged_input = !data_omitted
                && !dropping_data
                && (reserve_m2_inbound_bytes(&queue_budget, stream, frame.kind, input_bytes)
                    // The ACK that an answer carries can free the room that
                    // the answer needs.
                    || (frame.kind == FrameKind::Data
                        && stream.http.is_some()
                        && release_acknowledged(&queue_budget, stream, frame.ack)
                        && reserve_m2_bytes(&queue_budget, stream, input_bytes)));
            if !charged_input && (frame.kind != FrameKind::Data || held.omit_data().is_err()) {
                invalid = true;
                break 'data;
            }
            let frame_ack = held.frame().ack;
            let replay_before = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .replay_bytes();
            // Under DATA pressure, still validate every frame, including
            // its ACK, advertised credit and duplicate fingerprint. No
            // uncharged payload can survive this synchronous actor turn.
            let (disposition, discarded) = match stream
                .sequence
                .receive_owned_held_frame(Direction::ConnectorToRelay, held)
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    let receive = stream
                        .sequence
                        .direction(Direction::ConnectorToRelay)
                        .snapshot();
                    let send = stream
                        .sequence
                        .direction(Direction::RelayToConnector)
                        .snapshot();
                    tracing::warn!(
                        device_id = %key.device_id,
                        session_id = %key.session_id,
                        epoch = key.epoch,
                        stream_id = received_stream_id,
                        carrier_generation = carrier.generation,
                        carrier_connection_id = %carrier.connection_id,
                        frame_kind = ?frame_kind,
                        frame_sequence = frame_sequence,
                        frame_ack = frame_ack,
                        receive_contiguous = receive.recv_contiguous,
                        send_last_emitted = send.last_emitted,
                        error = %error,
                        stage = "m2_receive_sequence",
                    );
                    invalid = true;
                    (ReceiveDisposition::Duplicate, 0)
                }
            };
            let replay_after = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .replay_bytes();
            if replay_before > replay_after {
                release_m2_bytes(&queue_budget, stream, replay_before - replay_after);
            }
            if charged_input && (disposition == ReceiveDisposition::Duplicate || invalid) {
                release_m2_bytes(&queue_budget, stream, input_bytes);
            }
            if !invalid && disposition != ReceiveDisposition::Duplicate {
                if !charged_input && !dropping_data {
                    queue_budget.pressure().record_data_refusal();
                    if stream.http.is_some()
                        && crate::http_forward_diagnostics::exchange_log_enabled()
                    {
                        let ordinary_charge_bytes =
                            queue_budget.usage.bytes.load(Ordering::Acquire);
                        let borrowed_replay_bytes = queue_budget.borrowed_replay();
                        tracing::warn!(
                            target: "tunnel_relay::http_forward_exchange",
                            phase = "m3_56_http_response_data_pressure_abandoned",
                            device_id = %key.device_id,
                            session_id = %key.session_id,
                            epoch = key.epoch,
                            stream_id = received_stream_id,
                            carrier_generation = carrier.generation,
                            carrier_is_candidate,
                            operation_id = %stream.operation_id,
                            request_id = stream.request_id.as_deref().unwrap_or("none"),
                            frame_sequence,
                            frame_ack,
                            reset_reason = tunnel_protocol::reset_reason::ADAPTER_FAILURE,
                            retained_payload_bytes = input_bytes,
                            recovery_data_previously_omitted = data_omitted,
                            retained_recovery_replay = is_retained_replay,
                            budget_snapshot = "after_receive_before_discard",
                            stream_charge_bytes = stream.budget_bytes,
                            ordinary_charge_bytes,
                            borrowed_replay_bytes,
                            total_charge_bytes = ordinary_charge_bytes
                                .saturating_add(borrowed_replay_bytes),
                            ordinary_data_limit_bytes = queue_budget.data_limit(),
                            total_limit_bytes = queue_budget.limit(),
                            control_reserved_bytes = queue_budget.control_reserved(),
                            data_refusals = queue_budget
                                .pressure()
                                .data_refusals
                                .load(Ordering::Acquire),
                            pressure_source = if data_omitted {
                                "recovery_omitted_data"
                            } else {
                                "ordinary_data_budget_refusal"
                            },
                        );
                    }
                    Self::abandon_overloaded_response(stream, &queue_budget, discarded);
                    overloaded_operation = Some(stream.operation_id.clone());
                }
                replayed_inbound = is_retained_replay;
                while let Some(ready_frame) =
                    stream.sequence.take_next_ready(Direction::ConnectorToRelay)
                {
                    if stream
                        .sequence
                        .direction(Direction::ConnectorToRelay)
                        .discarding_data()
                    {
                        // Only ordered terminals are left. Never surface a
                        // successful FIN after discarding part of a response.
                        stream_terminal_receipt_observed = true;
                        stream.clean_close.apply(CleanCloseEvent::ConnectorTerminal);
                        continue;
                    }
                    if let Some(http) = stream.http.as_mut() {
                        // Raw record bytes wait for the reader, charged to
                        // the session budget and bounded by the advertised
                        // window; FIN half-closes only the response direction.
                        match ready_frame.kind {
                            FrameKind::Data => {
                                if !http.accept_data(ready_frame.payload) {
                                    invalid = true;
                                    break;
                                }
                            }
                            FrameKind::Fin => {
                                stream_terminal_receipt_observed = true;
                                stream.clean_close.apply(CleanCloseEvent::ConnectorTerminal);
                                http.accept_fin();
                            }
                            FrameKind::Reset => {
                                stream_terminal_receipt_observed = true;
                                stream.clean_close.apply(CleanCloseEvent::ConnectorTerminal);
                                let reason = ready_frame
                                    .reset_reason()
                                    .ok()
                                    .flatten()
                                    .unwrap_or(tunnel_protocol::reset_reason::PROTOCOL);
                                if !stream.terminal && http.begin_status_grace(reason) {
                                    status_grace_started = true;
                                }
                                let discarded = http.accept_reset(reason);
                                release_m2_bytes(&queue_budget, stream, discarded);
                                if !stream.terminal {
                                    stream_terminal_transitioned = true;
                                    stream.end(&mut session.ended);
                                }
                            }
                            FrameKind::Ack | FrameKind::WindowUpdate => {}
                        }
                        continue;
                    }
                    if ready_frame.kind == FrameKind::Data
                        && !accept_echo_response(
                            stream,
                            &queue_budget,
                            key,
                            ready_frame.payload,
                            &mut released_receive_bytes,
                        )
                    {
                        invalid = true;
                        break;
                    }
                    if matches!(ready_frame.kind, FrameKind::Fin | FrameKind::Reset) {
                        // The connector's terminal frame may arrive after the
                        // first logical terminal transition (for example when
                        // the public side closed first). Record a receipt for
                        // the actual FIN/RESET independently of that latch.
                        stream_terminal_receipt_observed = true;
                        // The connector has ended its direction: whatever it
                        // held behind a refresh is dispatched or discarded,
                        // so the clean-close offer (E1-27) ends here.
                        stream.clean_close.apply(CleanCloseEvent::ConnectorTerminal);
                        if !stream.terminal {
                            stream_terminal_transitioned = true;
                            stream.end(&mut session.ended);
                        }
                    }
                }
                let receive = stream.sequence.direction(Direction::ConnectorToRelay);
                // Omitted DATA carries ordering evidence but has no payload in
                // the ready queue. Drain that evidence only on the discard path.
                if receive.discarding_data()
                    && stream
                        .sequence
                        .mark_delivered(Direction::ConnectorToRelay, receive.recv_contiguous())
                        .is_err()
                {
                    invalid = true;
                }
            }
            if !invalid {
                peer_terminal = stream
                    .sequence
                    .direction(Direction::ConnectorToRelay)
                    .receive_terminal();
                // A local RESET may already be waiting for a writer slot.
                // Keep its first reason on both immediate and retried replies.
                if matches!(peer_terminal, Some(Terminal::Reset(_)))
                    && matches!(stream.pending_terminal, Some(Terminal::Reset(_)))
                {
                    peer_terminal = stream.pending_terminal;
                }
                if stream.http.is_some() && matches!(peer_terminal, Some(Terminal::Fin)) {
                    // An HTTP response FIN is a half-close: the upload may
                    // still be in progress, so the owner never answers it
                    // with a FIN of its own.
                    peer_terminal = None;
                }
                if peer_terminal.is_some() {
                    // The connector's terminal ends its side of the stream:
                    // a half-received response record can never complete
                    // and no orphaned reply can still arrive.  Release the
                    // partial bytes and their charge now so the tombstone
                    // is reclaimable by STREAM_FORGET instead of retained
                    // forever, and close the late-reply allowance.
                    let partial = clear_response_reassembly(&mut stream.response_bytes);
                    if partial > 0 {
                        release_m2_bytes(&queue_budget, stream, partial);
                    }
                    stream.orphaned_response_records = 0;
                    // Task row M6-C86: every record the connector has not
                    // answered now never will be, so its consumer waiter
                    // fails here, at once, with a typed outcome. Before this
                    // the waiter stayed parked and the consumer heard
                    // nothing until its own deadline -- 30 s in the M2 gate
                    // -- after the connector had reset the stream on an
                    // authorization lapse. A dispatched record's effect is
                    // unknown; a record still queued here was never sent.
                    let code = if matches!(peer_terminal, Some(Terminal::Reset(_))) {
                        "DEVICE_RESET"
                    } else {
                        "DEVICE_CLOSED"
                    };
                    for waiter in stream.response_records.drain() {
                        let _ = waiter.send(Err(EchoOutcome::Failure {
                            code,
                            execution: "unknown",
                        }));
                    }
                    // The unsequenced queue goes away now. Its bytes
                    // cannot be replayed and should not block siblings
                    // waiting for room until the terminal is acknowledged.
                    let parked = std::mem::take(&mut stream.pending_record_bytes);
                    release_m2_bytes(&queue_budget, stream, parked);
                    let execution = stream.parked_execution();
                    for (_, waiter) in stream.pending_records.drain() {
                        let _ = waiter.send(Err(EchoOutcome::Failure { code, execution }));
                    }
                }
            }
            if !invalid && Self::should_ack_m2_frame(frame_kind) {
                let ack_sequence = stream
                    .sequence
                    .direction(Direction::ConnectorToRelay)
                    .recv_contiguous();
                let ack = Frame::ack(
                    key.epoch,
                    carrier.generation,
                    received_stream_id,
                    ack_sequence,
                );
                if let Ok(bytes) = ack.encode() {
                    queue = Some((data_tx.clone(), queue_budget.clone(), bytes));
                    ack_owed_as = Some((carrier.generation, ack_sequence));
                } else {
                    invalid = true;
                }
            }
            if !invalid && released_receive_bytes > 0 {
                // A final frame can be ahead of its disconnect in the
                // mailbox. Publish that credit for the successor's redrive.
                match release_echo_credit(
                    stream,
                    carrier,
                    received_stream_id,
                    released_receive_bytes,
                    !writer_frozen && !carrier_is_candidate && !data_tx.is_closed(),
                ) {
                    Ok(Some(bytes)) => {
                        window_queue = Some((data_tx.clone(), queue_budget.clone(), bytes));
                    }
                    Ok(None) => {}
                    Err(_) => invalid = true,
                }
            }
            if !invalid
                && frame_kind == FrameKind::Reset
                && disposition == ReceiveDisposition::Accepted
                && let Some(Terminal::Reset(reason)) = peer_terminal
                && !writer_frozen
                && stream
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .send_terminal()
                    .is_none()
            {
                // While the writer is frozen, the relay's RESET reply is
                // deferred like any other terminal: the inline fast path is
                // skipped and `peer_terminal` (the connector's RESET) routes
                // through `queue_peer_terminal_reply`, which holds it until
                // activation.  docs/protocol.md "Freeze each writer".
                let send_direction = stream.sequence.direction(Direction::RelayToConnector);
                let Some(sequence) = send_direction.last_emitted().checked_add(1) else {
                    invalid = true;
                    break 'data;
                };
                let reset = Frame::reset(
                    key.epoch,
                    carrier.generation,
                    received_stream_id,
                    sequence,
                    stream
                        .sequence
                        .direction(Direction::ConnectorToRelay)
                        .recv_contiguous(),
                    reason,
                );
                // Preserve ACK and credit ordering. Reserve the writer and
                // replay reason at publication, without copying the stream's
                // unacknowledged DATA or receive history.
                reset_queue = Some((data_tx.clone(), reset));
            }
            // A RESET behind a gap can supersede DATA or FIN in this
            // batch. Wake once the final state is known. The next read
            // can only run after this command has handled its ACK.
            if !invalid && let Some(http) = stream.http.as_mut() {
                if !hold_readers {
                    http.wake_reader();
                } else if http.has_for_waiting_reader() {
                    reader_due = true;
                }
            }
        }
        if reader_due {
            self.due_readers.note(received_stream_id);
        }
        if status_grace_started {
            self.refresh_http_status_wake(key, tokio::time::Instant::now());
        }
        // Capture the first terminal transition before any later sequence or
        // reverse-channel error can close the session.  This latch is tied to
        // the exact stream/owner/request identity and remains in snapshots
        // after STREAM_FORGET removes the live stream.
        if stream_terminal_transitioned
            && let Some(operation_id) = self
                .session_for(key)
                .and_then(|session| session.streams.get(&received_stream_id))
                .map(|stream| stream.operation_id.clone())
            && let Some(event) = self.stream_terminal_event(
                key,
                received_stream_id,
                &operation_id,
                "STREAM_CLOSED",
                None,
            )
        {
            self.retain_stream_terminal_event(event);
        }
        // Capture an independent receipt for the actual connector FIN/RESET.
        // The first-terminal latch above is intentionally immutable and may
        // predate this frame, so a late DATA/FIN receipt needs its own record
        // with the final receive cursor before STREAM_FORGET can reclaim the
        // stream on the following ACK.
        if stream_terminal_receipt_observed
            && let Some(operation_id) = self
                .session_for(key)
                .and_then(|session| session.streams.get(&received_stream_id))
                .map(|stream| stream.operation_id.clone())
            && let Some(event) =
                self.stream_terminal_receipt_event(key, carrier, received_stream_id, &operation_id)
        {
            self.retain_stream_terminal_receipt_event(event);
        }
        if fence_violation {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stream_id = received_stream_id,
                carrier_generation = carrier.generation,
                carrier_connection_id = %carrier.connection_id,
                frame_kind = ?frame_kind,
                frame_sequence,
                stage = "m2_receive_beyond_frozen_fence",
            );
            self.protocol_failure(key, "FENCE_VIOLATION").await;
            return;
        }
        if deferred_rejected {
            self.protocol_failure(key, "RECOVERY_QUEUE_LIMIT").await;
            return;
        }
        if invalid {
            self.protocol_failure(key, "INVALID_SEQUENCE").await;
            return;
        }
        if replayed_inbound && let Some(session) = self.session_mut(key) {
            if let Some(rotation) = session.rotation.as_mut() {
                rotation.replayed_frames = rotation.replayed_frames.saturating_add(1);
            }
            session.total_replayed_frames = session.total_replayed_frames.saturating_add(1);
        }
        // ACK, WINDOW_UPDATE and the answering RESET are flow control: they
        // draw on the reserved capacity (M4-37). Unannounced loss still
        // fences. Keep a final frame ahead of its physical disconnect in
        // FIFO order, using the same deferred state as a full live writer:
        // the ACK is owed and retried, the WINDOW_UPDATE's absolute credit is
        // reissued by the tick's credit redrive, and a refused RESET reply
        // falls through to `queue_peer_terminal_reply`, which keeps it as the
        // stream's pending terminal and retries it in order.
        if let Some((data_tx, budget, bytes)) = queue
            && let Some((generation, sequence)) = ack_owed_as
            && let Err(refusal) = self.queue_ack_or_owe(
                key,
                &data_tx,
                &budget,
                bytes,
                generation,
                received_stream_id,
                sequence,
            )
        {
            self.protocol_failure(key, refusal).await;
            return;
        }
        if let Some((data_tx, budget, bytes)) = window_queue {
            match queue_flow_control(&data_tx, &budget, bytes) {
                Ok(()) => {}
                Err(QueueRefusal::Closed)
                    if !self.disconnect_pending(key, received_stream_id, &data_tx) =>
                {
                    self.protocol_failure(key, QueueRefusal::Closed.flow_control_close_reason())
                        .await;
                    return;
                }
                Err(QueueRefusal::Budget | QueueRefusal::Full | QueueRefusal::Closed) => {
                    if let Some(session) = self.session_mut(key)
                        && let Some(stream) = session.streams.get_mut(&received_stream_id)
                    {
                        stream.credit_reissue_pending = true;
                    }
                }
            }
        }
        if let Some((data_tx, reset)) = reset_queue {
            let Some(session) = self.session_mut(key) else {
                return;
            };
            let Some(stream) = session.streams.get_mut(&received_stream_id) else {
                return;
            };
            let retained = reset.payload.len();
            match try_queue_sequence_update(
                &data_tx,
                &session.queue_budget,
                &mut stream.sequence,
                reset,
                true,
            ) {
                Ok(()) => {
                    stream.budget_bytes += retained;
                    stream.terminal_published(carrier.generation);
                    Self::retire_terminal_fin_failure(session, received_stream_id);
                }
                Err(SequenceUpdateError::Invalid) => {
                    self.protocol_failure(key, "INVALID_SEQUENCE").await;
                    return;
                }
                Err(SequenceUpdateError::Refused(QueueRefusal::Closed))
                    if !self.disconnect_pending(key, received_stream_id, &data_tx) =>
                {
                    self.protocol_failure(key, QueueRefusal::Closed.flow_control_close_reason())
                        .await;
                    return;
                }
                // The terminal retry below keeps the RESET pending.
                Err(SequenceUpdateError::Refused(_)) => {}
            }
        }
        if let Some(operation) = overloaded_operation {
            self.close_echo_stream_with_cause(
                key,
                received_stream_id,
                &operation,
                Some(StreamTerminalCause::QueueExhausted),
            );
        } else if let Some(terminal) = peer_terminal {
            let _ = self.queue_peer_terminal_reply(key, received_stream_id, terminal);
        }
        // An HTTP chunk may be parked for replay capacity rather than credit;
        // the connector's ACK is what releases that capacity.
        if let Some(stream_id) = retry_http_stream
            && self.session_for(key).is_some_and(|session| {
                session
                    .streams
                    .get(&stream_id)
                    .is_some_and(|stream| stream.http.is_some())
            })
        {
            self.retry_pending_echo_records(key, stream_id);
            self.flush_pending_terminal(key, stream_id);
        }
        if let Some(stream_id) = retry_stream {
            self.retry_pending_echo_records(key, stream_id);
            // A WINDOW_UPDATE after activation may unblock a deferred terminal
            // that was held behind credit-bound records.
            self.flush_pending_terminal(key, stream_id);
        }
        // A peer FIN/RESET may have accounted for the final receive cursor.
        // Publish FORGET before rotation progress can enqueue QUIESCE.
        let _ = self.flush_owner_stream_forgets(key);
        if carrier_is_candidate
            && self.session_for(key).is_some_and(|session| {
                session
                    .rotation
                    .as_ref()
                    .is_some_and(|rotation| rotation.recovery.is_some())
            })
            && let Err(error) = self.send_recovery_ready(key)
        {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "recovery_ready_after_frame",
                error = %error,
            );
            self.close_session(key, "RECOVERY_READY_FAILED").await;
            return;
        }
        if let Err(error) = self.progress_rotation_drain(key) {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = ?self
                    .session_for(key)
                    .and_then(|session| session.rotation.as_ref())
                    .map(|rotation| rotation.state.phase()),
                stage = "drain_progress_after_data",
                error = %error,
            );
        }
    }

    /// Cancel one pending operation.  The consumer always receives the
    /// unknown `CANCELLED` outcome: cancellation is best effort and cannot
    /// prove what the device already executed.  The device must still learn
    /// of the cancellation, and docs/protocol.md reserves control capacity
    /// for exactly that; when the CANCEL nevertheless cannot enter the bounded
    /// control queue (slot bound reached or writer gone), the session is
    /// fenced with the typed `CANCEL_UNDELIVERABLE` close instead of silently
    /// leaving the device running an operation the consumer believes is
    /// cancelled (EC-038).
    pub(super) async fn cancel(&mut self, key: &SessionKey, stream_id: u64, operation_id: String) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        if session
            .pending
            .get(&stream_id)
            .is_none_or(|pending| pending.operation_id != operation_id)
        {
            return;
        }
        // Answer the consumer; on an M2 session keep the entry until the
        // connector's state is proved and forgotten (task row M7-C94).
        self.fail_pending(key, stream_id, "CANCELLED", "unknown");
        let Some(session) = self.session_mut(key) else {
            return;
        };
        let delivered = wire::encode_control_message(&wire::cancel(
            &key.session_id,
            key.epoch,
            stream_id,
            &operation_id,
        ))
        .is_ok_and(|message| {
            queue_control(&session.control_tx, &session.queue_budget, message).is_ok()
        });
        if !delivered {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stream_id,
                phase = "cancel_undeliverable",
                "CANCEL could not enter the control queue; fencing the session"
            );
            self.close_session(key, CANCEL_UNDELIVERABLE).await;
        }
    }
}

#[cfg(test)]
#[path = "inbound/response_reassembly_tests.rs"]
mod response_reassembly_tests;
