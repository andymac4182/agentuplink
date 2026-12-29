use super::super::*;

impl RelayActor {
    /// Build, sequence and queue one relay->connector terminal frame on the
    /// session's current data carrier.  Returns false only on a genuine
    /// publication failure (no writable carrier or a rejected writer queue);
    /// the sequence cursor is committed on the stream only after the encoded
    /// frame is accepted, so a full writer never leaves a phantom terminal.
    /// An already-terminal send direction is treated as done.
    pub(in crate::actor) fn queue_stream_terminal_frame(
        session: &mut DeviceSession,
        stream_id: u64,
        terminal: Terminal,
    ) -> bool {
        Self::queue_stream_terminal_frame_mode(session, stream_id, terminal, false)
    }

    /// Queue one relay->connector terminal frame.  An HTTP stream may follow
    /// its own FIN with a RESET (docs/protocol.md: RESET "may follow FIN
    /// solely to reset the stream"), so an unfinished response can still be
    /// aborted after the request half-closed; an echo stream keeps its first
    /// terminal.
    pub(in crate::actor) fn queue_stream_terminal_frame_mode(
        session: &mut DeviceSession,
        stream_id: u64,
        terminal: Terminal,
        reset_after_fin: bool,
    ) -> bool {
        let Some(data_tx) = session.data_tx().cloned() else {
            return false;
        };
        let queue_budget = session.queue_budget.clone();
        let generation = session.generation;
        let epoch = session.key.epoch;
        let Some(stream) = session.streams.get_mut(&stream_id) else {
            return true;
        };
        let send_direction = stream.sequence.direction(Direction::RelayToConnector);
        match send_direction.send_terminal() {
            None => {}
            Some(Terminal::Fin) if reset_after_fin && matches!(terminal, Terminal::Reset(_)) => {}
            Some(_) => return true,
        }
        let Some(sequence) = send_direction.last_emitted().checked_add(1) else {
            return false;
        };
        let ack = stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous();
        let frame = match terminal {
            Terminal::Fin => Frame::fin(epoch, generation, stream_id, sequence, ack),
            Terminal::Reset(reason) => {
                Frame::reset(epoch, generation, stream_id, sequence, ack, reason)
            }
        };
        // Every RESET retains its reason through ACK, independently of
        // the encoded writer copy. FIN has no retained payload. A deferred
        // peer RESET reply is flow control just like the inline reply, even
        // when the first attempt ran out of writer slots rather than bytes.
        let receive = stream.sequence.direction(Direction::ConnectorToRelay);
        let reserved_reset = matches!(terminal, Terminal::Reset(_))
            && (receive.discarding_data()
                || matches!(receive.receive_terminal(), Some(Terminal::Reset(_))));
        let retained = frame.payload.len();
        if !queue_sequence_update(
            &data_tx,
            &queue_budget,
            &mut stream.sequence,
            frame,
            reserved_reset,
        ) {
            return false;
        }
        stream.budget_bytes += retained;
        stream.terminal_published(generation);
        Self::retire_terminal_fin_failure(session, stream_id);
        true
    }

    /// After the relay writer resumes on a writable carrier (the candidate
    /// after COMMITTED, or the old carrier after a coordinated ABORTED), emit
    /// every frame held while the writer was frozen: deferred application
    /// records first, in FIFO order, then any deferred terminal, each with the
    /// continuing sequence.  A no-op while still frozen or without an active
    /// carrier, so it is safe to call opportunistically.
    pub(in crate::actor) fn flush_frozen_writes(&mut self, key: &SessionKey) {
        let ready = self
            .session_for(key)
            .is_some_and(|session| !Self::rotation_frozen(session) && session.data_tx().is_some());
        if !ready {
            return;
        }
        let stream_ids = self
            .session_for(key)
            .map(|session| {
                let mut ids: Vec<u64> = session.streams.keys().copied().collect();
                ids.sort_unstable();
                ids
            })
            .unwrap_or_default();
        for stream_id in stream_ids {
            self.retry_pending_echo_records(key, stream_id);
            self.flush_pending_terminal(key, stream_id);
        }
        // Unary echoes whose authorization completed while frozen (M7-C93).
        let deferred = self
            .session_mut(key)
            .map(|session| {
                let mut deferred: Vec<(u64, DeviceChallenge, ChallengeAuthorizationResult)> =
                    session
                        .pending
                        .iter_mut()
                        .filter_map(|(stream_id, pending)| {
                            let held = pending
                                .exchange
                                .apply(UnaryEvent::HeldResultTaken)
                                .ok()
                                .flatten()?;
                            let (challenge, result) = *held;
                            Some((*stream_id, challenge, result))
                        })
                        .collect();
                deferred.sort_unstable_by_key(|(stream_id, _, _)| *stream_id);
                deferred
            })
            .unwrap_or_default();
        for (_, challenge, result) in deferred {
            self.finish_device_challenge(key.clone(), challenge, result);
        }
        // Abandoned unary echoes whose RESET was held by the freeze (M7-C94).
        let abandoned = self
            .session_for(key)
            .map(|session| {
                let mut ids: Vec<u64> = session
                    .pending
                    .iter()
                    .filter(|(_, pending)| pending.exchange.abandoned())
                    .map(|(stream_id, _)| *stream_id)
                    .collect();
                ids.sort_unstable();
                ids
            })
            .unwrap_or_default();
        for stream_id in abandoned {
            if !self.advance_abandoned_unary(key, stream_id) {
                break;
            }
        }
    }

    /// Emit one stream's deferred terminal once every deferred application
    /// record ahead of it has been emitted and the writer is unfrozen.  The
    /// terminal keeps its place at the tail of the stream's sequence space.
    pub(in crate::actor) fn flush_pending_terminal(&mut self, key: &SessionKey, stream_id: u64) {
        let terminal = self.session_for(key).and_then(|session| {
            if Self::rotation_frozen(session)
                || session.data_tx().is_none()
                || session.active_disconnect_pending()
            {
                return None;
            }
            let stream = session.streams.get(&stream_id)?;
            if !stream.pending_records.is_empty() {
                return None;
            }
            stream.pending_terminal
        });
        let Some(terminal) = terminal else {
            return;
        };
        // An HTTP stream's deferred RESET may follow its own already
        // sequenced FIN (docs/protocol.md); an echo stream keeps its first
        // terminal.
        let emitted = self.session_mut(key).is_some_and(|session| {
            let reset_after_fin = session
                .streams
                .get(&stream_id)
                .is_some_and(|stream| stream.http.is_some());
            Self::queue_stream_terminal_frame_mode(session, stream_id, terminal, reset_after_fin)
        });
        if emitted {
            if let Some(session) = self.session_mut(key)
                && let Some(stream) = session.streams.get_mut(&stream_id)
            {
                stream.pending_terminal = None;
                stream.terminal_fin_failure = false;
                Self::retire_terminal_fin_failure(session, stream_id);
            }
        } else if !self
            .session_for(key)
            .is_some_and(DeviceSession::active_disconnect_pending)
        {
            if let Some(session) = self.session_mut(key)
                && let Some(stream) = session.streams.get_mut(&stream_id)
            {
                // E1-27: a FIN held behind a rotation freeze was offered at
                // the close; now that the carrier refused it, it is an
                // unpublished FIN.  A refresh confirmed here would have the
                // connector dispatch what it holds and then wait for a FIN
                // that may never come.  The withdrawal is final even if the
                // retry later publishes the FIN.
                stream.clean_close.apply(CleanCloseEvent::EndedOtherwise);
            }
            self.mark_terminal_fin_failure(key, stream_id);
        }
    }

    /// Queue one length-prefixed application record without waiting for a
    /// socket writer.  The shared queue budget charges every encoded frame;
    /// a dropped/retired candidate therefore cannot create a second budget.
    pub(in crate::actor) fn write_echo_stream(
        &mut self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        body: Vec<u8>,
        response: impl Into<StreamWriteReply>,
    ) {
        self.write_echo_stream_inner(key, stream_id, operation_id, body, response.into(), false);
    }

    pub(in crate::actor) fn write_echo_stream_inner(
        &mut self,
        key: SessionKey,
        stream_id: u64,
        operation_id: String,
        body: Vec<u8>,
        response: StreamWriteReply,
        from_pending_credit: bool,
    ) {
        if body.len() > wire::MAX_BODY_BYTES {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "BODY_LIMIT",
                execution: "not_dispatched",
            }));
            return;
        }
        let now = Utc::now();
        let [standard_records, large_records] =
            [false, true].map(|large| self.options.limits.records_per_stream(large));
        let configured_queue_bytes = self.options.limits.max_queue_bytes;
        let Some(session) = self.session_mut(&key) else {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            }));
            return;
        };
        let max_pending_operations = if session.http_openings.large_profile() {
            large_records
        } else {
            standard_records
        };
        let max_queue_bytes = configured_queue_bytes.min(session.queue_budget.limit());
        let can_recover = session.supports_data_recovery();
        let carrier = session.active_carrier.as_ref();
        let data_tx = carrier.map(|active| &active.tx);
        let recovering = session
            .rotation
            .as_ref()
            .is_some_and(|rotation| rotation.state.phase() == RotationPhase::Recovering);
        let writer_frozen = Self::rotation_frozen(session);
        if data_tx.is_none() && !recovering {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "DEVICE_OFFLINE",
                execution: "not_dispatched",
            }));
            return;
        }
        let queue_budget = session.queue_budget.clone();
        let generation = session.generation;
        let Some(stream) = session.streams.get_mut(&stream_id) else {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "STREAM_NOT_FOUND",
                execution: "not_dispatched",
            }));
            return;
        };
        // A record parked before the owner's FIN (for credit, replay room or
        // a full writer) was written before it, so it is still sequenced
        // ahead of that FIN (M6-C190); only a new write after the FIN, or
        // anything after a local RESET, is refused.
        let locally_ended = stream.http.as_ref().is_some_and(|http| {
            if from_pending_credit {
                http.local_reset_sent()
            } else {
                http.local_terminal()
            }
        });
        // A released stream (its `closed` fired: a refused OPEN, M6-C210, or
        // a consumer close of a pending OPEN) takes no new record, as its
        // read side delivers nothing more.
        if stream.operation_id != operation_id
            || stream.terminal
            || locally_ended
            || stream.closed.is_cancelled()
        {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "STREAM_NOT_FOUND",
                execution: "not_dispatched",
            }));
            return;
        }
        // An HTTP stream carries raw record bytes: no length prefix, and a
        // write completes when its chunk is sequenced.
        let raw = stream.http.is_some();
        if !raw
            && matches!(
                response,
                StreamWriteReply::Http(_) | StreamWriteReply::HttpLast(_)
            )
        {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "STREAM_NOT_FOUND",
                execution: "not_dispatched",
            }));
            return;
        }
        if stream.grant.valid_until <= now || stream.consumer_expires_at <= now {
            stream.authorization_failure_code = Some("AUTHORIZATION_EXPIRED");
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "AUTHORIZATION_EXPIRED",
                execution: "not_dispatched",
            }));
            return;
        }
        if !from_pending_credit
            && raw
            && stream.pending_records.is_empty()
            && data_tx.is_none_or(|tx| !tx.is_closed())
            && http_stream::waits(&queue_budget, body.len())
            && let (StreamWriteReply::Http(reply) | StreamWriteReply::HttpLast(reply)) = response
        {
            let _ = reply.send(HttpWrite::wait(
                key,
                operation_id,
                body,
                queue_budget,
                stream.closed.clone(),
            ));
            return;
        }
        if writer_frozen {
            // docs/protocol.md "Freeze each writer": from QUIESCE until the
            // candidate is activated by COMMITTED (or the old carrier resumes
            // after a coordinated ABORTED), and throughout recovery, the
            // relay->connector writer emits no sequenced frame.  Hold the
            // record in the existing bounded FIFO, charged to the session queue
            // budget, and flush it on the writable carrier afterwards with the
            // continuing sequence.  The record is never emitted on the frozen
            // carrier and never silently dropped; the bound produces the same
            // typed capacity refusal used elsewhere.
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream.pending_records.push_back((body, response));
            }
            return;
        }
        if stream
            .authorized_until
            .is_none_or(|deadline| deadline <= Instant::now())
            || !stream.early_http_room(body.len())
        {
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream.pending_records.push_back((body, response));
            }
            return;
        }
        let Some(data_tx) = data_tx else {
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream.pending_records.push_back((body, response));
            }
            return;
        };
        // A record already held for credit or a recovering carrier owns the
        // next logical response slot.  Queue subsequent writes behind it so
        // the public consumer cannot overtake the blocked prefix.
        if !from_pending_credit && !stream.pending_records.is_empty() {
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream.pending_records.push_back((body, response));
            }
            return;
        }
        let prefix_len = if raw { 0 } else { 4 };
        let Some(record_len) = body.len().checked_add(prefix_len) else {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "BODY_LIMIT",
                execution: "not_dispatched",
            }));
            return;
        };
        let Ok(record_len_u32) = u32::try_from(body.len()) else {
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "BODY_LIMIT",
                execution: "not_dispatched",
            }));
            return;
        };
        // A logical record may span multiple tunnel DATA frames.  Admit the
        // complete record against the cumulative send credit before emitting
        // its first chunk; otherwise a maximum record can partially emit and
        // turn a transient lack of WINDOW_UPDATE into a terminal consumer
        // failure.  Keep the whole record in the bounded FIFO until the
        // connector advertises enough absolute credit.
        let record_len_u64 = u64::try_from(record_len).unwrap_or(u64::MAX);
        let send_direction = stream.sequence.direction(Direction::RelayToConnector);
        let record_fits_credit = send_direction
            .sent_bytes()
            .checked_add(record_len_u64)
            .is_some_and(|attempted| attempted <= send_direction.send_credit())
            && (!raw || Self::http_chunk_fits_replay(send_direction, record_len));
        if !record_fits_credit {
            // Attribution only: the record is parked exactly as before, and
            // this marker records *why* it is parked so a terminal reached
            // while it is still parked can name delayed credit instead of a
            // generic close.  It changes no admission or queue decision.
            stream.credit_held = true;
            if stream.pending_records.len() >= max_pending_operations
                || stream.pending_record_bytes.saturating_add(body.len()) > max_queue_bytes
                || !reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            } else {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                let parked = stream.pending_record_bytes;
                if let Some(http) = stream.http.as_mut() {
                    http.note_parked(parked);
                }
                stream.pending_records.push_back((body, response));
            }
            return;
        }

        if raw {
            let starts_early = stream.reserved_http()
                && stream.admission.open_pending()
                && stream.send_bytes == 0
                && !body.is_empty();
            let body = match http_stream::enqueue_http_chunk(
                stream,
                key.epoch,
                generation,
                data_tx,
                &queue_budget,
                body,
            ) {
                Ok(()) => {
                    // A FIN that was already in the bridge can follow the
                    // DATA in this turn. Leave a busy session's ACKs,
                    // terminals, credit and parked writers their usual turn
                    // before the pump submits a separate FIN.
                    let room_for_fin = matches!(response, StreamWriteReply::HttpLast(_))
                        && stream.pending_records.is_empty()
                        && stream.pending_terminal.is_none()
                        && Self::http_chunk_fits_replay(
                            stream.sequence.direction(Direction::RelayToConnector),
                            0,
                        )
                        && session.owed_acks.is_empty()
                        && session.http_credit_waiting.is_empty()
                        && !session.terminal_fin_failure_deadline.is_armed()
                        && data_tx.capacity() != 0
                        && !data_tx.is_closed()
                        && queue_budget
                            .data_limit()
                            .saturating_sub(queue_budget.used())
                            >= tunnel_protocol::HEADER_LEN;
                    if starts_early {
                        let count = &mut self.http_maintenance.openings[2];
                        *count = count.saturating_add(1);
                    }
                    self.http_maintenance.clear_writer_held(&key, stream_id);
                    self.record_application_dispatch();
                    self.note_freeze_data(&key, DataWay::Request, generation, stream_id);
                    match response {
                        StreamWriteReply::HttpLast(reply)
                            if room_for_fin
                                && !self.http_maintenance.is_writer_held_session(&key)
                                && !reply.is_closed() =>
                        {
                            let queued = self.finish_http_stream(&key, stream_id, &operation_id);
                            let _ = reply.send(Ok(HttpWrite::Finished(queued)));
                        }
                        reply => {
                            let _ = reply.send(Ok(Vec::new()));
                        }
                    }
                    return;
                }
                Err(http_stream::HttpQueueError::WriterFull(body)) => body,
                // The physical registration publishes its loss before closing
                // the receiver. Check after try_reserve so a concurrent close
                // cannot turn an unsequenced POST chunk into a failed write.
                Err(http_stream::HttpQueueError::WriterClosed(body))
                    if can_recover && carrier.is_some_and(DataCarrier::closing_for_disconnect) =>
                {
                    body
                }
                Err(http_stream::HttpQueueError::WriterClosed(_)) => {
                    let _ = response.send(Err(EchoOutcome::Failure {
                        code: REVERSE_CHANNEL_UNAVAILABLE_REASON,
                        execution: "not_dispatched",
                    }));
                    return;
                }
                Err(http_stream::HttpQueueError::Refused(code)) => {
                    let _ = response.send(Err(EchoOutcome::Failure {
                        code,
                        execution: "not_dispatched",
                    }));
                    return;
                }
            };
            // M6-C190: before this, a chunk refused by a momentarily full
            // writer queue failed the write, the ingress's outbound pump
            // ended without telling the device, and the device waited out
            // its 10 s first-HEAD or record budget, or its 30 s operation
            // deadline, before the consumer learned anything (measured on
            // hosted load: 6 -- 59 `HTTP_DEADLINE_EXCEEDED` per 30 s MCP
            // step from 32 workers).  The chunk now parks at the head of the
            // stream's bounded FIFO, charged to the same budgets as a
            // credit-held record, and is retried in order after every
            // command and on the tick until the writer takes it.  Nothing is
            // sequenced, so there is no gap and nothing to replay.
            if stream.pending_records.len() < max_pending_operations
                && stream.pending_record_bytes.saturating_add(body.len()) <= max_queue_bytes
                && reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                let parked = stream.pending_record_bytes;
                let first_park = stream.http.as_mut().is_some_and(|http| {
                    http.note_parked(parked);
                    let first = !http.trace.head_writer_parked;
                    http.trace.head_writer_parked = true;
                    if first {
                        http.trace.writer_parks = http.trace.writer_parks.saturating_add(1);
                    }
                    first
                });
                // Either this record came off the head of the FIFO for a
                // retry, or the FIFO was empty (a later write queues behind
                // a non-empty one above): the head is its place either way.
                stream.pending_records.push_front((body, response));
                self.http_maintenance.note_writer_held(&key, stream_id);
                if first_park {
                    self.http_maintenance.writer_parks_total =
                        self.http_maintenance.writer_parks_total.saturating_add(1);
                } else {
                    self.http_maintenance.writer_reparks_total =
                        self.http_maintenance.writer_reparks_total.saturating_add(1);
                }
                return;
            }
            let _ = response.send(Err(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_UNAVAILABLE",
                execution: "not_dispatched",
            }));
            return;
        }

        let StreamWriteReply::Echo(response) = response else {
            return;
        };
        // MPATH-06: a live writer that is only full for a moment is back
        // pressure for an echo record too, as it is for a raw chunk above
        // (M6-C190).  Refusing it closed the consumer's stream when many
        // records were due at once, as after a handover on a busy machine.
        // Nothing is sequenced for a parked record.
        if echo_waits_for_writer(data_tx, record_len) {
            if stream.pending_records.len() < max_pending_operations
                && stream.pending_record_bytes.saturating_add(body.len()) <= max_queue_bytes
                && reserve_m2_bytes(&queue_budget, stream, body.len())
            {
                stream.pending_record_bytes =
                    stream.pending_record_bytes.saturating_add(body.len());
                stream
                    .pending_records
                    .push_front((body, StreamWriteReply::Echo(response)));
                self.http_maintenance.note_writer_held(&key, stream_id);
            } else {
                let _ = response.send(Err(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                }));
            }
            return;
        }
        let mut record = Vec::with_capacity(record_len);
        record.extend_from_slice(&record_len_u32.to_be_bytes());
        record.extend_from_slice(&body);
        // Sequence reservation and enqueue are one transaction for the whole
        // record (docs/m7-edge-cases.md EC-030): the sequence numbers are
        // taken on a candidate copy of the stream state, the stream and
        // session budgets are reserved for every chunk, and the writer slots
        // are reserved for every chunk before any frame is handed to the
        // carrier.  A refusal at any step releases everything and leaves
        // `last_emitted` and `sent_bytes` exactly where they were, so a frame
        // the carrier never accepted can neither consume a sequence number
        // (which would leave a permanent gap the connector waits on forever)
        // nor leave a partial record on the wire.
        let mut candidate_sequence = stream.sequence.clone();
        let mut encoded_chunks =
            Vec::with_capacity(record.len().div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN));
        let mut reserved_stream_bytes = 0usize;
        let mut failure: Option<EchoOutcome> = None;
        for chunk in record.chunks(tunnel_protocol::MAX_PAYLOAD_LEN) {
            let Some(sequence) = candidate_sequence
                .direction(Direction::RelayToConnector)
                .last_emitted()
                .checked_add(1)
            else {
                failure = Some(EchoOutcome::Failure {
                    code: "STREAM_LIMIT",
                    execution: "not_dispatched",
                });
                break;
            };
            let ack = candidate_sequence
                .direction(Direction::ConnectorToRelay)
                .recv_contiguous();
            let frame = Frame::data(
                key.epoch,
                generation,
                stream_id,
                sequence,
                ack,
                chunk.to_vec(),
            );
            if !reserve_m2_bytes(&queue_budget, stream, chunk.len()) {
                failure = Some(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                });
                break;
            }
            reserved_stream_bytes = reserved_stream_bytes.saturating_add(chunk.len());
            if candidate_sequence
                .send_frame(Direction::RelayToConnector, &frame)
                .is_err()
            {
                failure = Some(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                });
                break;
            }
            match frame.encode() {
                Ok(encoded) => encoded_chunks.push(encoded),
                Err(_) => {
                    failure = Some(EchoOutcome::Failure {
                        code: "FRAME_LIMIT",
                        execution: "not_dispatched",
                    });
                    break;
                }
            }
        }
        if failure.is_none() {
            let total_queued_bytes = encoded_chunks.iter().map(Vec::len).sum::<usize>();
            if !queue_budget.reserve_data(total_queued_bytes) {
                queue_budget.pressure().record_data_refusal();
                failure = Some(EchoOutcome::Failure {
                    code: "RESOURCE_EXHAUSTED",
                    execution: "not_dispatched",
                });
            } else {
                match data_tx.try_reserve_many(encoded_chunks.len()) {
                    Ok(permits) => {
                        let pressure = queue_budget.pressure();
                        for (permit, encoded) in permits.zip(encoded_chunks.drain(..)) {
                            let bytes = encoded.len();
                            permit.send(DataOutbound::Binary(QueuedBytes::new(
                                encoded,
                                queue_budget.clone(),
                            )));
                            pressure.record_data_enqueue(bytes);
                        }
                        pressure.latch_data_depth(data_occupancy(data_tx).depth);
                    }
                    Err(_) => {
                        queue_budget.release(total_queued_bytes);
                        queue_budget.pressure().record_data_refusal();
                        failure = Some(EchoOutcome::Failure {
                            code: "REVERSE_CHANNEL_UNAVAILABLE",
                            execution: "not_dispatched",
                        });
                    }
                }
            }
        }
        if let Some(outcome) = failure {
            release_m2_bytes(&queue_budget, stream, reserved_stream_bytes);
            let _ = response.send(Err(outcome));
            return;
        }
        stream.sequence = candidate_sequence;
        stream.send_bytes = stream.send_bytes.saturating_add(body.len());
        stream.response_records.push_back(response);
        self.record_application_dispatch();
        self.note_freeze_data(&key, DataWay::Request, generation, stream_id);
    }

    /// Whether one raw HTTP chunk fits the stream's retained replay capacity.
    /// Unlike an echo record, an HTTP write never waits for a response, so a
    /// chunk the replay buffer cannot retain parks until ACKs release it
    /// instead of failing the stream.
    pub(in crate::actor) fn http_chunk_fits_replay(
        direction: &tunnel_protocol::DirectionState,
        len: usize,
    ) -> bool {
        let limits = direction.limits();
        direction
            .replay_bytes()
            .checked_add(len)
            .is_some_and(|bytes| bytes <= limits.max_replay_bytes)
            && direction
                .replay_len()
                .checked_add(len.div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN).max(1))
                .is_some_and(|frames| frames <= limits.max_replay_frames)
    }

    /// Retry records held back by cumulative send credit in FIFO order.  The
    /// first record remains at the head until its complete length fits, so a
    /// later consumer write can never overtake a blocked maximum record.
    pub(in crate::actor) fn retry_pending_echo_records(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
    ) {
        loop {
            let Some((body_len, record_fits_credit, operation_id, needs_writer)) = self
                .session_for(key)
                .and_then(|session| {
                    // While the writer is frozen at its rotation fence, held
                    // records stay queued; flushing would emit on the old
                    // carrier past the fence.  They flush after activation.
                    if Self::rotation_frozen(session) {
                        return None;
                    }
                    Some((session, session.streams.get(&stream_id)?))
                })
                .and_then(|(session, stream)| {
                    let writer = session.data_tx()?;
                    if session.active_disconnect_pending()
                        || stream.pending_records.is_empty()
                        || stream.terminal
                        || stream.authorization_in_flight
                        || stream
                            .authorized_until
                            .is_none_or(|deadline| deadline <= Instant::now())
                    {
                        return None;
                    }
                    let (body, response) = stream.pending_records.front()?;
                    if !stream.early_http_room(body.len()) {
                        return None;
                    }
                    let raw = stream.http.is_some();
                    let record_len = body.len().checked_add(if raw { 0 } else { 4 })?;
                    let direction = stream.sequence.direction(Direction::RelayToConnector);
                    let fits_replay = !raw || Self::http_chunk_fits_replay(direction, record_len);
                    // M6-C190 review: the writer slots a raw record needs,
                    // checked before the record is popped, so a retry against
                    // a still-full writer costs one comparison instead of a
                    // copy of the stream's sequence state and an encode.
                    // A parked body is already charged. Keep it in place
                    // until its encoding would also fit. Never return a
                    // parked record to the pump or let a FIN pass it.
                    let needs_writer = if raw {
                        writer.capacity()
                            < record_len.div_ceil(tunnel_protocol::MAX_PAYLOAD_LEN).max(1)
                            || (matches!(
                                response,
                                StreamWriteReply::Http(_) | StreamWriteReply::HttpLast(_)
                            ) && !writer.is_closed()
                                && http_stream::temporarily_full(
                                    &session.queue_budget,
                                    record_len,
                                    body.len(),
                                ))
                    } else {
                        echo_waits_for_writer(writer, record_len)
                    };
                    let record_len = u64::try_from(record_len).ok()?;
                    Some((
                        body.len(),
                        fits_replay
                            && direction
                                .sent_bytes()
                                .checked_add(record_len)
                                .is_some_and(|attempted| attempted <= direction.send_credit()),
                        stream.operation_id.clone(),
                        needs_writer,
                    ))
                })
            else {
                return;
            };
            if !record_fits_credit {
                return;
            }
            if needs_writer {
                // Still full: keep the record where it is and look again
                // after the next command or tick.
                self.http_maintenance.note_writer_held(key, stream_id);
                return;
            }

            let Some((body, response)) = self.session_mut(key).and_then(|session| {
                let queue_budget = session.queue_budget.clone();
                let stream = session.streams.get_mut(&stream_id)?;
                let pending = stream.pending_records.pop_front()?;
                // The head record the credit decision parked is admitted now,
                // so the delayed-credit marker no longer describes this
                // stream.  `write_echo_stream_inner` re-arms it below if the
                // next record is parked for credit again.
                stream.credit_held = false;
                stream.pending_record_bytes = stream.pending_record_bytes.saturating_sub(body_len);
                release_m2_bytes(&queue_budget, stream, body_len);
                Some(pending)
            }) else {
                return;
            };
            self.write_echo_stream_inner(
                key.clone(),
                stream_id,
                operation_id,
                body,
                response,
                true,
            );
            // The writer queue is still full and the record went back to the
            // head (M6-C190): the next retry is after a later command.
            if self.http_maintenance.is_writer_held(key, stream_id) {
                return;
            }
        }
    }

    /// Retry every stream whose head record a full writer queue parked
    /// (M6-C190, MPATH-06), data first and then any terminal waiting behind it.  A
    /// no-op when nothing is parked.  This is the explicit fleet-wide pass;
    /// ordinary command and tick paths use [`Self::retry_writer_held_http_for`]
    /// so a parked session is not rescanned once per sibling session.
    ///
    /// Cost (M6-C190 review): a session whose writer has no free slot is
    /// skipped with one comparison, and within a session each stream's head
    /// record is checked against the writer's room before it is popped, so
    /// a command that frees nothing costs O(sessions with parked streams).
    ///
    /// Bound: a parked chunk waits for the writer to drain, which is noticed
    /// after the next command or within the 500 ms tick.  New writes run
    /// before the retry and can take freed slots first, so a parked chunk has
    /// no priority over them; how long it can stay parked is bounded not by
    /// this loop but by the device's own budgets (10 s first-HEAD or record,
    /// 30 s operation deadline), after which the device resets the stream,
    /// by a consumer or relay RESET, which discards the parked records, and
    /// by the session's own writer fences (a writer that accepts nothing for
    /// the flow-control or terminal-FIN window closes the session).
    #[cfg(test)]
    pub(in crate::actor) fn retry_writer_held_http(&mut self) {
        if self.http_maintenance.writer_held.is_empty() {
            return;
        }
        let keys: Vec<SessionKey> = self.http_maintenance.writer_held.keys().cloned().collect();
        for key in keys {
            self.retry_writer_held_http_for(&key);
        }
    }

    /// Retry parked HTTP records for one exact authenticated session key.
    /// Keeping this unit of work keyed is what lets the maintenance tick visit
    /// each parked session once instead of scanning the whole parked map from
    /// inside every session's tick work.  BTreeSet stream IDs retain the
    /// existing per-session FIFO/fairness rule.
    pub(in crate::actor) fn retry_writer_held_http_for(&mut self, key: &SessionKey) {
        if !self.http_maintenance.is_writer_held_session(key) {
            return;
        }
        // Owed ACKs first (M6-C190 review): they are flow control, and the
        // session is fenced if the carrier takes none of them for
        // `OWNER_FORGET_FAILURE_TIMEOUT`. Parked data retried ahead of them
        // on a slowly draining writer would take every freed slot and trip
        // that fence although the writer is making progress.
        self.retry_owed_acks(key);
        let room = self.session_for(key).map(|session| {
            (
                !Self::rotation_frozen(session)
                    && !session.active_disconnect_pending()
                    && session.owed_acks.is_empty(),
                session.data_tx().map_or(0, mpsc::Sender::capacity),
            )
        });
        match room {
            // The session is gone: nothing of it can be sent.
            None => {
                self.http_maintenance.writer_held.remove(key);
                return;
            }
            // Frozen (`flush_frozen_writes` sends its records after
            // activation), still owing ACKs, or still full: skip the whole
            // session.
            Some((false, _) | (_, 0)) => return,
            Some(_) => {}
        }
        let stream_ids: Vec<u64> = self
            .http_maintenance
            .writer_held
            .get(key)
            .map(|streams| streams.iter().copied().collect())
            .unwrap_or_default();
        for stream_id in stream_ids {
            self.http_maintenance.clear_writer_held(key, stream_id);
            self.retry_pending_echo_records(key, stream_id);
            self.flush_pending_terminal(key, stream_id);
            if self.http_maintenance.is_writer_held(key, stream_id) {
                // This stream's head still does not fit, and later streams
                // wait behind it in stream order.
                break;
            }
        }
    }

    /// Resolve the current full session identity for a device scope before a
    /// scoped command retry. Session replacement and close remove parked
    /// entries, so an absent current session has nothing to retry.
    pub(in crate::actor) fn retry_writer_held_http_for_scope(&mut self, scope: &DeviceScope) {
        // After every command, and most find nothing parked.
        if self.http_maintenance.writer_held.is_empty() {
            return;
        }
        let Some(key) = self.sessions.get(scope).map(|session| session.key.clone()) else {
            return;
        };
        self.retry_writer_held_http_for(&key);
    }

    #[cfg(test)]
    pub(in crate::actor) fn close_echo_stream(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
    ) -> bool {
        self.close_echo_stream_with_cause(key, stream_id, operation_id, None)
    }

    pub(in crate::actor) fn close_echo_stream_with_cause(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        cause: Option<StreamTerminalCause>,
    ) -> bool {
        self.close_echo_stream_from(
            key,
            stream_id,
            operation_id,
            cause,
            PeerAdmissionAtClose::LiveOrLocal,
        )
    }

    /// Close one consumer stream.  `cause` is the typed first cause the
    /// caller proved, and `peer_admission` what a forwarded stream's owner
    /// handler knew of its ingress's admission; both also decide whether the
    /// stream keeps answering a refresh (see [`CleanCloseFacts`]).
    pub(in crate::actor) fn close_echo_stream_from(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        cause: Option<StreamTerminalCause>,
        peer_admission: PeerAdmissionAtClose,
    ) -> bool {
        // A consumer can disappear while its OPEN is still pending admission:
        // the public handler was dropped before the 101, the socket closed
        // before OPENED, or the unclaimed lease expired. A reserved HTTP
        // opening may already have bounded, sequenced bytes on the other
        // carrier. They cannot prove admission. Ordinary openings have no
        // early frames. Keep the exact OPEN identity, stop the unclaimed-lease
        // path, and defer the real terminal transition until the owner proves
        // OPENED (a real FIN) or REJECTED (a no-stream FORGET).  The actor
        // tick fails the fenced session closed if neither arrives by the
        // admission deadline.  Repeated closes are idempotent here.
        //
        // EC-061: the diagnostic clock is cloned out before any session
        // borrow so both release sites below can stamp inside their borrow.
        // Stamping is attribution only; it takes no session lock.
        let fault_clock = self.peer_fault_diagnostics.clone();
        let tenant_id = key.tenant_id;
        let mut pending_unregister: Option<OwnerUnregisterEvent> = None;
        let mut released_pending_open = false;
        if let Some(session) = self.session_mut(key) {
            let queue_budget = session.queue_budget.clone();
            if let Some(stream) = session.streams.get_mut(&stream_id)
                && stream.operation_id == operation_id
                && stream.admission.open_pending()
                && !stream.terminal
            {
                // Idempotent for a repeated close; the first cause is kept.
                stream
                    .admission
                    .apply(AdmissionEvent::RegistrationDropped { cause });
                stream.admission_lease.cancel();
                // EC-061 ordering: every guard that decides this release has
                // already passed, and the release is the next statement.  A
                // closure tuple with a lower sequence is therefore provably
                // recorded before this registration was dropped.  Stamping
                // after the release would be unsound: a tuple recorded in the
                // window between them would still compare as ordered.
                pending_unregister = Some(Self::owner_unregister_event(
                    &fault_clock,
                    tenant_id,
                    key,
                    OwnerUnregisterKind::ConsumerStream,
                ));
                Self::release_echo_stream_state(stream, &queue_budget, false);
                released_pending_open = true;
            }
        }
        if let Some(event) = pending_unregister.take() {
            self.retain_owner_unregister_event(event);
        }
        if released_pending_open {
            return true;
        }
        // Set only by the terminal-frame refusal below, from state sampled at
        // the refusal itself.
        let mut queue_exhausted = false;
        // Set with it: the refusal found no live carrier at all.
        let mut carrier_lost = false;
        let mut close_terminal = Terminal::Fin;
        let disposition = {
            let Some(session) = self.session_mut(key) else {
                return true;
            };
            // The relay->connector writer is frozen at its immutable rotation
            // fence from QUIESCE until the candidate is activated (or the old
            // carrier resumes after a coordinated ABORTED); recovery freezes it
            // the same way. An announced physical loss is the same deferred
            // writer state until DisconnectData enters recovery: the closed
            // sender is not a publication refusal, and its terminal must stay
            // ordered for the successor carrier.
            // docs/protocol.md "Freeze each writer".
            let writer_deferred =
                Self::rotation_frozen(session) || session.active_disconnect_pending();
            let reset_sequenced = {
                let Some(stream) = session.streams.get_mut(&stream_id) else {
                    return true;
                };
                if stream.operation_id != operation_id {
                    return true;
                }
                if stream.terminal {
                    // A connector RESET already ended an HTTP stream; its
                    // bounded high-water record is still taken once here
                    // (or at reclamation while a terminal is deferred).
                    if stream.pending_terminal.is_none()
                        && let Some(record) = Self::http_owner_record(stream)
                    {
                        self.http_owner_records.stream(record);
                    }
                    return true;
                }
                // The public ingress also enforces the verified token deadline
                // and can close its peer stream before an in-flight
                // authorization refresh returns. Preserve the owner-held expiry
                // at this first terminal transition instead of losing it as a
                // generic close. An earlier explicit failure or terminal result
                // remains final.
                if stream.consumer_expires_at <= Utc::now()
                    && stream.authorization_failure_code.is_none()
                {
                    stream.authorization_failure_code = Some("AUTHORIZATION_EXPIRED");
                }
                // A handler can drop after requesting a RESET, even after
                // the writer froze. Keep the first reason and never turn
                // an adapter failure into an out-of-band CANCEL.
                let sent_reset = stream
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .send_terminal()
                    .filter(|terminal| matches!(terminal, Terminal::Reset(_)));
                if let Some(reset @ Terminal::Reset(_)) = sent_reset.or(stream.pending_terminal) {
                    close_terminal = reset;
                } else {
                    // An HTTP stream closes with FIN only when both directions
                    // already finished; anything else is a cancellation, so
                    // truncation can never look like a completed exchange.
                    if stream
                        .sequence
                        .direction(Direction::ConnectorToRelay)
                        .discarding_data()
                    {
                        let reason = tunnel_protocol::reset_reason::ADAPTER_FAILURE;
                        close_terminal = Terminal::Reset(reason);
                        if let Some(http) = stream.http.as_mut() {
                            http.mark_local_reset(reason);
                        }
                    } else if let Some(http) = stream.http.as_mut()
                        && !http.completed()
                    {
                        close_terminal = Terminal::Reset(tunnel_protocol::reset_reason::CANCELLED);
                        http.mark_local_reset(tunnel_protocol::reset_reason::CANCELLED);
                    }
                    if cause == Some(StreamTerminalCause::PermissionRanOut) {
                        let reason = tunnel_protocol::reset_reason::AUTHORIZATION_STALE;
                        close_terminal = Terminal::Reset(reason);
                    }
                }
                sent_reset.is_some()
            };
            if reset_sequenced
                || !writer_deferred
                    && Self::queue_stream_terminal_frame_mode(
                        session,
                        stream_id,
                        close_terminal,
                        matches!(close_terminal, Terminal::Reset(_)),
                    )
            {
                TerminalDisposition::Emitted
            } else if writer_deferred || session.active_disconnect_pending() {
                // Closure can race the queue attempt. Keep the terminal
                // behind earlier DATA until the successor is active.
                let stream = session
                    .streams
                    .get_mut(&stream_id)
                    .expect("stream checked above");
                if matches!(close_terminal, Terminal::Reset(_)) {
                    stream.pending_terminal = Some(close_terminal);
                    if let Some(http) = stream.http.as_mut() {
                        http.note_reset_deferred();
                    }
                } else {
                    stream.pending_terminal.get_or_insert(Terminal::Fin);
                }
                TerminalDisposition::Deferred
            } else {
                // Sampled at the refusal itself, not reconstructed later: a
                // *live* carrier whose bounded writer slots or data-lane byte
                // budget have no headroom is queue exhaustion.  A missing,
                // closed or unencodable carrier is carrier loss, which this
                // site deliberately leaves unclassified.
                let carrier_live = session
                    .data_tx()
                    .is_some_and(|data_tx| !data_tx.is_closed());
                let slots_full = session
                    .data_tx()
                    .is_some_and(|data_tx| data_tx.capacity() == 0);
                let budget_full = session.queue_budget.data_exhausted();
                queue_exhausted = carrier_live && (slots_full || budget_full);
                carrier_lost = !carrier_live;
                TerminalDisposition::Failed
            }
        };
        let fin_queued = !matches!(disposition, TerminalDisposition::Failed);
        if matches!(disposition, TerminalDisposition::Failed) {
            tracing::debug!(
                stream_id,
                operation_id = %operation_id,
                phase = "echo_terminal_without_fin",
                "echo close retained a terminal tombstone because the FIN was not queued"
            );
            // A terminal tombstone without an authenticated FIN cannot ever
            // satisfy owner_stream_forget_state. Start the same absolute
            // fail-closed window used by a blocked STREAM_FORGET so a closed
            // writer cannot retain the session indefinitely. The transactional
            // sequence above remains unchanged; no phantom FIN is published.
            // A *deferred* terminal is not a failure and arms no deadline.
            self.mark_terminal_fin_failure(key, stream_id);
            // An HTTP stream keeps its refused terminal for an ordered retry
            // while that deadline runs.  So does any stream whose terminal
            // was refused because the carrier is gone (E1-33): the close can
            // arrive after the carrier died and before the actor has frozen
            // the writer for the recovery that follows.  Retained, the
            // terminal is published on the successor carrier with the
            // continuing sequence, exactly as one deferred behind the freeze
            // is; dropped, nothing could ever publish it and the deadline was
            // certain to end a session that was about to recover.
            if let Some(stream) = self
                .session_mut(key)
                .and_then(|session| session.streams.get_mut(&stream_id))
                && (stream.http.is_some()
                    || stream
                        .sequence
                        .direction(Direction::ConnectorToRelay)
                        .discarding_data()
                    || !queue_exhausted && carrier_lost)
            {
                stream.pending_terminal = Some(close_terminal);
            }
        }
        // A cancellation that is not on the wire yet (deferred behind a
        // freeze or refused by the writer queue) also reaches the device out
        // of band, so the handler stops before the RESET's sequence slot.
        if !matches!(disposition, TerminalDisposition::Emitted)
            && let Terminal::Reset(reason) = close_terminal
        {
            self.cancel_http_if_needed(key, stream_id, reason);
        }
        // Keep the exact stream sequence as a bounded terminal tombstone so
        // a valid late ACK/FIN cannot become UNKNOWN_STREAM and tear down an
        // unrelated sibling.  Terminal entries do not count against the
        // active admission ceiling, but the total retained table is capped at
        // RETAINED_ECHO_STREAM_FACTOR * max_streams_per_device.  Once that
        // bound is reached, admission returns STREAM_LIMIT until the
        // connector's StreamForget proof removes a tombstone; no identity is
        // silently evicted while late frames remain possible.
        let mut transitioned = false;
        // Sampled inside the same borrow that flips the terminal flag, before
        // `release_echo_stream_state` drains the parked records, so the
        // close-site facts are read from live state and not reconstructed.
        let mut credit_held = false;
        let mut owner_record = None;
        if let Some(session) = self.session_mut(key) {
            let queue_budget = session.queue_budget.clone();
            if let Some(stream) = session.streams.get_mut(&stream_id)
                && stream.operation_id == operation_id
            {
                transitioned = !stream.terminal;
                if transitioned {
                    // EC-061 ordering: the first terminal transition is the
                    // one that actually releases this stream's owner-side
                    // registration.  Stamp here, after the guard that decides
                    // it and before any of the release runs; a repeat close
                    // releases nothing new and must not tombstone again.
                    pending_unregister = Some(Self::owner_unregister_event(
                        &fault_clock,
                        tenant_id,
                        key,
                        OwnerUnregisterKind::ConsumerStream,
                    ));
                }
                stream.end(&mut session.ended);
                credit_held = stream.credit_held && !stream.pending_records.is_empty();
                // E1-27: only a record stream ended by the relay's own FIN --
                // on the wire, or held behind a rotation freeze -- whose
                // authorization was confirmed at least once and has no
                // failure recorded keeps answering a refresh on its merits,
                // and only when the close is a consumer's: not one caused by
                // lost peer trust, a drain or another relay-side cause.  A
                // RESET, an unpublished FIN, an expired token (recorded just
                // above as `AUTHORIZATION_EXPIRED`), a stream that was never
                // confirmed (the relay dispatched nothing on it, so the
                // connector holds no record) and every HTTP stream end the
                // offer here.  The cause is the same one the terminal event
                // below records.
                let close_site_cause = if queue_exhausted {
                    Some(StreamTerminalCause::QueueExhausted)
                } else if credit_held {
                    Some(StreamTerminalCause::DelayedCredit)
                } else {
                    None
                };
                let terminal_cause = cause.or(close_site_cause);
                if transitioned && let Some(terminal_cause) = terminal_cause {
                    // Publish before `release_echo_stream_state` cancels the
                    // adapter.  The open-refusal and admitted-terminal
                    // latches are independent, so a valid DATA overload can
                    // never be relabelled as a pre-admission refusal.
                    let _ = stream.open_refusal.set_terminal(terminal_cause);
                }
                stream.clean_close.apply(
                    CleanCloseFacts {
                        relay_fin_published: fin_queued && matches!(close_terminal, Terminal::Fin),
                        record_stream: stream.http.is_none(),
                        confirmed_once: stream.authorized_until.is_some(),
                        authorization_failed: stream.authorization_failure_code.is_some(),
                        cause: terminal_cause,
                        peer_admission,
                    }
                    .event(),
                );
                Self::release_echo_stream_state(stream, &queue_budget, false);
                // A terminal still deferred behind a rotation freeze is
                // recorded when it is reclaimed, so the record carries the
                // sequence and carrier the terminal actually used.
                if stream.pending_terminal.is_none() {
                    owner_record = Self::http_owner_record(stream);
                }
            }
        }
        if let Some(record) = owner_record {
            self.http_owner_records.stream(record);
        }
        if let Some(event) = pending_unregister {
            self.retain_owner_unregister_event(event);
        }
        // A caller that proved a cause at its own close site always wins: the
        // membership/route transition, the physical write deadline and the
        // planned drain are established where they happen and are passed in.
        // Only when no such proof exists does this site classify from the two
        // facts it owns itself, in proximity order.  Anything else stays
        // deliberately unclassified rather than guessing.
        let close_site_cause = if queue_exhausted {
            Some(StreamTerminalCause::QueueExhausted)
        } else if credit_held {
            Some(StreamTerminalCause::DelayedCredit)
        } else {
            None
        };
        let terminal_cause = cause.or(close_site_cause);
        if transitioned
            && let Some(event) = self.stream_terminal_event(
                key,
                stream_id,
                operation_id,
                "STREAM_CLOSED",
                terminal_cause,
            )
        {
            self.retain_stream_terminal_event(event);
        }
        true
    }

    /// Complete the relay-to-connector half of a connector terminal event.
    /// A peer FIN/RESET is a half-close until the relay publishes its own
    /// terminal frame; queue and sequence publication stay transactional so a
    /// full writer cannot create a phantom terminal cursor.
    pub(in crate::actor) fn queue_peer_terminal_reply(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        terminal: Terminal,
    ) -> bool {
        let queued = {
            let Some(session) = self.session_mut(key) else {
                return true;
            };
            // While the relay writer is frozen at its rotation fence, or its
            // active carrier has announced physical loss, the reply to a peer
            // FIN/RESET is held (behind any deferred records) and emitted
            // after activation with the continuing sequence. Do not classify
            // the announced closed sender as a publication refusal before
            // DisconnectData enters recovery. docs/protocol.md "Freeze each
            // writer".
            let frozen = Self::rotation_frozen(session);
            if !frozen && Self::queue_stream_terminal_frame(session, stream_id, terminal) {
                return true;
            }
            if let Some(stream) = session.streams.get_mut(&stream_id) {
                // A peer RESET discards the parked upload. A request FIN
                // still waiting behind it cannot complete that upload or
                // draw on the reserved capacity for a RESET reply. Keep
                // any RESET reason already owed and never rewrite the wire.
                if stream.http.is_some()
                    && stream.pending_terminal == Some(Terminal::Fin)
                    && matches!(terminal, Terminal::Reset(_))
                {
                    stream.pending_terminal = Some(terminal);
                } else {
                    stream.pending_terminal.get_or_insert(terminal);
                }
            }
            frozen || session.active_disconnect_pending()
        };
        if !queued {
            self.mark_terminal_fin_failure(key, stream_id);
        }
        queued
    }
}
