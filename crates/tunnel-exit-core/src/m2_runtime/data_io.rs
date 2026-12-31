use super::*;

impl M2Actor {
    /// Return the aggregate bytes retained by every M2 data path.  Sequence
    /// replay, receive gaps/ready frames, authorization buffering, record
    /// reassembly, deferred output and carrier queues all draw from the same
    /// configured ceiling; per-stream sequence limits are only a second,
    /// local guard.
    pub(super) fn aggregate_retained_bytes(&self) -> usize {
        self.retained_without_writer()
            .saturating_add(self.data_budget.current())
    }

    /// A writer release can race a read of the budget. Count the rest
    /// independently instead of subtracting two different observations.
    pub(super) fn retained_without_writer(&self) -> usize {
        let mut total = self
            .pending_output_bytes
            .saturating_add(self.unframed_echo_bytes);
        total = total.saturating_add(self.openings.escrow_bytes);
        total = total.saturating_add(
            self.openings
                .pending_auth
                .values()
                .map(|answer| match answer {
                    PendingHttpAuthorization::Confirmed(confirmed) => {
                        confirmed.message_id.len()
                            + confirmed.reply_to.len()
                            + confirmed.challenge_id.len()
                            + confirmed.nonce.len()
                            + confirmed.permission_digest.len()
                    }
                    PendingHttpAuthorization::Invalidated(invalidated) => {
                        invalidated.message_id.len()
                            + invalidated.challenge_id.len()
                            + invalidated.reason.len()
                    }
                })
                .sum::<usize>(),
        );
        total.saturating_add(self.streams.totals().retained_bytes)
    }

    pub(super) fn ensure_bulk_retained_capacity(
        &self,
        additional: usize,
    ) -> Result<(), ClientError> {
        self.ensure_retained_capacity_with_reserve(additional, true)
    }

    /// Only a sequenced frame has an immutable size. Reserve room for
    /// its encoded copy before admitting new bulk bytes. Deferred output
    /// can still be framed to fit when it first leaves the FIFO.
    pub(super) fn bulk_headroom(&self) -> usize {
        self.bulk_headroom_after(0)
    }

    /// A new DATA prefix becomes immutable at sequencing. Check the
    /// resulting replay size before admitting its writer copy. Replaying
    /// an existing frame never increases this total.
    pub(super) fn bulk_headroom_after(&self, additional_replay: usize) -> usize {
        let reserved = critical_reserved_bytes(self.config.limits.max_queue_bytes);
        if reserved >= MAX_FRAME_LEN + M2_FEEDBACK_BYTES {
            return reserved;
        }
        let payload = self
            .streams
            .totals()
            .replay_bytes
            .saturating_add(additional_replay)
            .min(MAX_PAYLOAD_LEN);
        if payload == 0 {
            reserved
        } else {
            reserved.max(payload + tunnel_protocol::HEADER_LEN + M2_FEEDBACK_BYTES)
        }
    }

    /// A peer replay and our encoded replay can cross on the candidate.
    /// The latter already occupies the reserved bytes. The former must
    /// fit the permanent bulk allowance AND the live aggregate ceiling.
    pub(super) fn inbound_frame_fits(&self, key: &CarrierKey, frame: &Frame) -> bool {
        if frame.kind == FrameKind::Data
            && self
                .candidate
                .as_ref()
                .is_some_and(|candidate| candidate.key == *key)
            && self.recovery.as_ref().is_some_and(|recovery| {
                recovery
                    .peer_input(frame.stream_id)
                    .is_some_and(|peer| frame.sequence <= peer.last_emitted)
            })
        {
            let reserve = self.bulk_headroom().max(self.data_budget.current());
            return self
                .retained_without_writer()
                .checked_add(frame.payload.len())
                .is_some_and(|total| {
                    total <= self.config.limits.max_queue_bytes.saturating_sub(reserve)
                });
        }
        self.ensure_retained_capacity_with_reserve(
            frame.payload.len(),
            frame.kind != FrameKind::Reset,
        )
        .is_ok()
    }

    /// Only count payloads we still have to store. The receive byte
    /// cursor includes gaps, and an abandoned exchange still validates
    /// replay but retains no DATA. Recomputing from the immutable roster
    /// also follows ACKs, discards and replacement attempts without a
    /// second mutable debt counter. Ordinary traffic has no roster walk.
    pub(super) fn missing_peer_replay_bytes(&self) -> usize {
        let Some(recovery) = &self.recovery else {
            return 0;
        };
        let input = Direction::RelayToConnector;
        let mut missing = 0usize;
        for peer in &recovery.remote_snapshots[input.index()] {
            let Some(stream) = self.streams.get(&peer.stream_id) else {
                continue;
            };
            let receive = stream.sequence.direction(input);
            if !receive.discarding_data() {
                let bytes = peer.sent_bytes.saturating_sub(receive.received_bytes());
                missing = missing.saturating_add(usize::try_from(bytes).unwrap_or(usize::MAX));
            }
        }
        missing
    }

    /// New permanent growth (including adapter parking or canary
    /// expansion) must leave room for both sides of a pending replay.
    /// Incoming replay itself consumes the reservation in inbound_frame_fits.
    pub(super) fn fresh_bulk_reserve(&self, additional_replay: usize) -> usize {
        let projected = self.bulk_headroom_after(additional_replay);
        let missing = self.missing_peer_replay_bytes();
        if additional_replay > 0 && projected > self.bulk_headroom() {
            // A short suffix can raise the immutable reserve after the
            // writer dropped the previous copy but before its ACK. Keep
            // room for a peer frame that fits before this increase. The
            // new encoded copy already pays for part of that room.
            let encoded = additional_replay.saturating_add(tunnel_protocol::HEADER_LEN);
            return projected.saturating_add(missing.max(MAX_PAYLOAD_LEN.saturating_sub(encoded)));
        }
        projected.saturating_add(missing)
    }

    /// After a loss, the owner may already have sent DATA that we have
    /// never seen. Until both snapshots have been reconciled, keep a
    /// confirmed echo in its original input slot. Unlike a parked adapter
    /// write, expanding it would be irreversible once it joined the FIFO.
    pub(super) fn echo_growth_reserve(&self) -> usize {
        if self.recovery.as_ref().map_or_else(
            // The writer announces failure before the actor processes the
            // ordered loss event. The old key can still be installed here.
            || {
                is_recovery_placeholder(&self.active.key)
                    || self.active.writer_failure_announced.load(Ordering::Acquire)
                    || self.active.tx.is_closed()
            },
            |recovery| recovery.replay.is_none(),
        ) {
            self.config.limits.max_queue_bytes
        } else if self.streams.totals().replay_bytes > 0 {
            // Confirmation can win the turn immediately before a loss.
            // The prepared batch may emit a full DATA frame, raising the
            // replay reserve even if the older frame was slightly smaller.
            // Leave that projected reserve plus the first writer copy
            // (or the known peer debt while frozen). Use this threshold
            // for the initial check and for every writer or ACK retry.
            let projected = self.bulk_headroom_after(MAX_PAYLOAD_LEN);
            let needed = if self.recovery.is_some() {
                self.missing_peer_replay_bytes()
            } else {
                MAX_FRAME_LEN
            };
            projected.saturating_add(needed)
        } else {
            self.fresh_bulk_reserve(0)
        }
    }

    /// An encoded replay copy can use the writer reserve. Beyond it,
    /// leave the missing peer payloads and feedback space untouched.
    pub(super) fn writer_would_block_peer_replay(
        &self,
        key: &CarrierKey,
        bytes: usize,
        bulk: bool,
    ) -> bool {
        if self.recovery.is_none()
            || self
                .candidate
                .as_ref()
                .is_none_or(|candidate| candidate.key != *key)
        {
            return false;
        }
        let feedback = if bulk { M2_FEEDBACK_HEADERS } else { 0 };
        let writer = self
            .data_budget
            .current()
            .saturating_add(bytes)
            .saturating_add(feedback);
        writer > self.bulk_headroom()
            && self.missing_peer_replay_bytes()
                > self
                    .config
                    .limits
                    .max_queue_bytes
                    .saturating_sub(self.retained_without_writer())
                    .saturating_sub(writer)
    }

    pub(super) fn ensure_retained_capacity_with_reserve(
        &self,
        additional: usize,
        preserve_critical_bytes: bool,
    ) -> Result<(), ClientError> {
        self.ensure_retained_capacity_leaving(
            additional,
            if preserve_critical_bytes {
                self.fresh_bulk_reserve(0)
            } else {
                0
            },
        )
    }

    /// Frozen bytes cannot drain until replay completes. Allow one
    /// already-retained DATA frame onto an empty writer, still accounting
    /// for its encoded copy and leaving every feedback slot backed by bytes.
    /// After activation the deferred FIFO has the same dependency once
    /// there is no outstanding replay that a peer ACK could release.
    /// A deferred write must still fit the normal bulk limit on its own.
    pub(super) fn ensure_retained_data_copy(
        &self,
        encoded: usize,
        new_payload: Option<usize>,
    ) -> Result<(), ClientError> {
        let replay = new_payload.is_none();
        let charge = encoded.saturating_add(new_payload.unwrap_or(0));
        let limit = self.config.limits.max_queue_bytes;
        let drainable = charge <= limit.saturating_sub(critical_reserved_bytes(limit))
            && self.streams.totals().replay_bytes == 0;
        if self.data_budget.current() == 0 && (replay || drainable) {
            // On replay, any RESET reasons are already in the retained
            // total. Do not reserve those bytes for a second time.
            let feedback = if replay {
                M2_FEEDBACK_HEADERS
            } else {
                M2_FEEDBACK_BYTES
            };
            self.ensure_retained_capacity_leaving(charge, feedback)
        } else if let Some(payload) = new_payload {
            self.ensure_retained_capacity_leaving(charge, self.fresh_bulk_reserve(payload))
        } else {
            // A copy is transient. The candidate writer checks its actual
            // occupancy against missing peer DATA at reservation time.
            self.ensure_retained_capacity_leaving(charge, self.bulk_headroom())
        }
    }

    /// Once a RESET is sequenced its reason remains even after the
    /// writer drains. Defer it if that charge would strand earlier DATA
    /// on a replacement socket. Its reserved FIFO slot remains available.
    pub(super) fn ensure_reset_replay_capacity(
        &self,
        reason_bytes: usize,
    ) -> Result<(), ClientError> {
        let replay = self.streams.totals().replay_bytes;
        if replay == 0 {
            return Ok(());
        }
        let largest = replay.saturating_add(reason_bytes).min(MAX_PAYLOAD_LEN);
        self.ensure_retained_capacity_leaving(
            reason_bytes,
            largest + tunnel_protocol::HEADER_LEN + M2_FEEDBACK_HEADERS,
        )
    }

    pub(super) fn ensure_retained_capacity_leaving(
        &self,
        additional: usize,
        reserved: usize,
    ) -> Result<(), ClientError> {
        let maximum = self.config.limits.max_queue_bytes.saturating_sub(reserved);
        if self
            .aggregate_retained_bytes()
            .checked_add(additional)
            .is_none_or(|total| total > maximum)
        {
            #[cfg(test)]
            tests::c240_actor_loop::observe(self, Some(additional));
            return Err(ClientError::QueueLimit);
        }
        Ok(())
    }

    pub(super) async fn handle_carrier_event(
        &mut self,
        event: CarrierEvent,
    ) -> Result<(), ClientError> {
        match event {
            CarrierEvent::Message { key, message } => {
                self.handle_carrier_message(key, message).await
            }
            CarrierEvent::ReaderClosed {
                key,
                peer_closed,
                silent,
            } => {
                if silent {
                    self.socket_receive_timeouts = self.socket_receive_timeouts.saturating_add(1);
                    self.publish_status();
                }
                self.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &key);
                self.mark_carrier_closed(&key, false, peer_closed).await
            }
            CarrierEvent::WriterClosed { key } => {
                self.remember_recovery_trigger(RecoveryTriggerClass::WriterClosed, &key);
                self.mark_carrier_closed(&key, true, false).await
            }
            CarrierEvent::WriterFailed { key, detail } => {
                self.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &key);
                // Reader/writer tasks can race their terminal event with
                // replacement retirement.  Fence every physical identity
                // already owned by this actor; a late failure from a
                // retired carrier must never tear down the healthy session.
                let known_carrier = physical_key_is_tracked(
                    &key,
                    Some(&self.active.key),
                    self.candidate.as_ref().map(|candidate| &candidate.key),
                    self.retiring.as_ref().map(|retiring| &retiring.key),
                ) || self.pending_candidate.as_ref().is_some_and(|pending| {
                    pending.attempt.new_generation == key.generation
                        && pending.attempt.new_connection_id == key.connection_id
                }) || self.pending_candidate_close.as_ref().is_some_and(
                    |(attempt, _)| {
                        attempt.new_generation == key.generation
                            && attempt.new_connection_id == key.connection_id
                    },
                ) || self
                    .rotation
                    .attempt_status()
                    .is_some_and(|attempt| attempt_key_is_tracked(&key, attempt.identity))
                    || self.completed_rotation.as_ref().is_some_and(|completed| {
                        self.now_ms() < completed.deadline_ms
                            && attempt_key_is_tracked(&key, &completed.attempt)
                    })
                    || self.closed_for_recovery.contains_key(&key.connection_id);
                self.mark_carrier_closed(&key, false, false).await?;
                if known_carrier {
                    return Ok(());
                }
                Err(ClientError::Transport {
                    scope: "data writer",
                    detail: detail.to_owned(),
                })
            }
            CarrierEvent::BarrierComplete { key } => self.handle_barrier_complete(&key),
            CarrierEvent::CandidateOpened { attempt } => {
                let now = self.now_ms();
                let expired = self.candidate_deadline_elapsed(now);
                let Some(pending) = self
                    .pending_candidate
                    .as_mut()
                    .filter(|pending| pending.attempt == *attempt)
                else {
                    // Teardown already dropped the unclaimed socket.
                    return Ok(());
                };
                // The dial deposits the socket before publishing this event.
                let socket = pending.opened.try_recv().map_err(|_| {
                    ClientError::Protocol("candidate opened without a socket".to_owned())
                })?;
                let local_addr = socket_local_addr(&socket);
                match pending
                    .state
                    .transition(CandidateEvent::SocketOpened(socket))
                {
                    Ok(_) => pending.local_addr = local_addr,
                    Err(refused) => {
                        if let Some(socket) = refused.socket {
                            let _ =
                                close_unattached_socket(*socket, attempt.new_connection_id).await;
                        }
                    }
                }
                if expired {
                    return self.expire_pending_candidate().await;
                }
                self.maybe_install_candidate(now).await?;
                self.publish_status();
                Ok(())
            }
            CarrierEvent::CandidateFailed {
                attempt,
                refused_before_upgrade,
            } => {
                if self
                    .pending_candidate
                    .as_ref()
                    .is_some_and(|pending| pending.attempt == *attempt)
                {
                    let pending = self
                        .pending_candidate
                        .take()
                        .expect("candidate checked above");
                    let recovery_candidate = pending.recovery;
                    let (attempt, dial, socket) = pending.into_resources();
                    let connection_id = attempt.new_connection_id.clone();
                    let _ = tokio::time::timeout(M2_CLOSE_TIMEOUT, dial).await;
                    let had_socket = socket.is_some();
                    let evidence = if let Some(socket) = socket {
                        close_unattached_socket(*socket, connection_id.clone()).await
                    } else {
                        ClosureEvidence {
                            connection_id,
                            local_closed: true,
                            peer_closed: false,
                        }
                    };
                    if recovery_candidate {
                        return self.finish_recovery_candidate_loss(attempt, evidence).await;
                    }
                    // A socket in hand means a dial completed the upgrade,
                    // whatever the dial task reported afterwards.
                    let loss = if refused_before_upgrade && !had_socket {
                        CandidateLoss::RefusedBeforeUpgrade
                    } else {
                        CandidateLoss::DialFailed
                    };
                    self.defer_candidate_abort(attempt, evidence, loss)?;
                    return Ok(());
                }
                Ok(())
            }
        }
    }

    pub(super) async fn handle_carrier_message(
        &mut self,
        key: CarrierKey,
        message: impl Into<CarrierMessage>,
    ) -> Result<(), ClientError> {
        let is_active = self.active.key == key;
        let is_candidate = self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == key);
        if !is_active && !is_candidate {
            // The event belongs to a physically closed/stale carrier. Do not
            // let an old generation mutate stream state.
            return Ok(());
        }
        match message.into() {
            CarrierMessage::Binary(encoded) => {
                let recovery_candidate = is_candidate
                    && self.rotation.phase() == RotationPhase::Recovering
                    && self.recovery.is_some();
                if is_candidate
                    && self.rotation.phase() != RotationPhase::Active
                    && !recovery_candidate
                {
                    return Err(ClientError::Protocol(
                        "candidate emitted payload before ROTATE_COMMIT".to_owned(),
                    ));
                }
                let held = encoded
                    .and_then(HeldFrame::decode_owned)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                if held.frame().epoch != self.session.epoch
                    || held.frame().generation != key.generation
                {
                    return Err(ClientError::Protocol(
                        "data frame context does not match physical carrier".to_owned(),
                    ));
                }
                self.handle_frame(key, held).await
            }
            // The WebSocket layer has already queued the Pong ("Who answers
            // the relay's WebSocket Ping", above).  Nothing is sent from here.
            CarrierMessage::Keepalive => Ok(()),
            CarrierMessage::Text => Err(ClientError::Protocol(
                "text message on data socket".to_owned(),
            )),
            CarrierMessage::Close => {
                self.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &key);
                self.mark_carrier_closed(&key, false, true).await
            }
        }
    }

    pub(super) async fn handle_frame(
        &mut self,
        key: CarrierKey,
        frame: impl Into<HeldFrame>,
    ) -> Result<(), ClientError> {
        let mut held = frame.into();
        let frame = held.frame();
        let stream_id = frame.stream_id;
        let frame_kind = frame.kind;
        let mut status_kind = frame_kind;
        let payload_bytes = frame.payload.len();
        // Once terminal cursor evidence has started STREAM_FORGET cleanup,
        // late duplicate frames must not create fresh ACK/WINDOW debt or
        // application output behind the physical drain barriers.
        if self
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| !pending.proof.pending())
            || (stream_id <= self.forgotten_stream_through
                && !self.streams.contains_key(&stream_id))
        {
            return Ok(());
        }
        let Some(stream) = self.streams.get(&stream_id) else {
            // A refusal/overflow already published a terminal RESET for this
            // stream. Late DATA must not be reclassified under a still-live
            // overlapping anchor (nor emit a second unrostered RESET).
            self.expire_http_open_anchors()?;
            if self.http_open_rejected(stream_id) {
                return Ok(());
            }
            if key == self.active.key
                && let Some(expires) = self.anchor_for_early_frame(stream_id, key.generation)
            {
                return self.escrow_http_open_frame(key, held, expires);
            }
            if self.http_open_enabled && key == self.active.key {
                return self.reject_http_open_frame(&key, stream_id);
            }
            if self.admission.writes_frozen() {
                return Ok(());
            }
            return self.send_raw_reset(&key, stream_id, M2_RESET_PROTOCOL, 0);
        };
        let acknowledge_frame = should_ack_incoming_frame(frame_kind);
        let direction = Direction::RelayToConnector;
        // Replaying a contiguous or buffered sequence cannot cost another
        // byte. The sequence layer still checks the fingerprint and ACK.
        // A new RESET can use the critical reserve even with a full data lane.
        let incoming = stream.sequence.direction(direction);
        let refused = payload_bytes > 0
            && frame.sequence > incoming.recv_contiguous()
            && !incoming.is_buffered(frame.sequence)
            && !self.inbound_frame_fits(&key, frame);
        let Some(mut stream) = self.streams.get_mut(&stream_id) else {
            return self.send_raw_reset(&key, stream_id, M2_RESET_PROTOCOL, 0);
        };
        if refused {
            // Once a refused 9P response has abandoned its request,
            // outstanding request replay still needs sequence and credit
            // validation, but no new payload storage or second result.
            let abandoned_fs = stream.operation == FS_STREAM_OPERATION
                && stream.sequence.direction(direction).discarding_data();
            if frame_kind != FrameKind::Data
                || (stream.operation != HTTP_FORWARD_OPERATION && !abandoned_fs)
                || !stream.is_http()
            {
                return Err(ClientError::QueueLimit);
            }
            // Even under pressure validate the original wire length and
            // duplicate identity before deciding whether to reset a stream.
            held.omit_data()
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
        }
        let dropping = refused && stream.sequence.direction(direction).discarding_data();
        let (disposition, _) = stream
            .sequence
            .receive_owned_held_frame(direction, held)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        if refused && !dropping && disposition != tunnel_protocol::ReceiveDisposition::Duplicate {
            self.http_overload(stream_id).await?;
            let Some(current) = self.streams.get_mut(&stream_id) else {
                return Ok(());
            };
            stream = current;
        }
        let received_cursor = stream.sequence.direction(direction).recv_contiguous();
        let discarding = stream.sequence.direction(direction).discarding_data();
        let drain_ready = disposition != tunnel_protocol::ReceiveDisposition::Duplicate;
        let confirmed = stream.auth.confirmed();
        // An invalidated authorization can never be confirmed, so nothing
        // will ever drain this stream's buffered input: `dispatch_payload`
        // and `dispatch_fin` refuse an invalidated stream, and a later
        // confirmation is rejected for the same reason.  Buffering here would
        // therefore retain permanent adapter input debt on a stream the
        // connector has already reset, which the owner's STREAM_FORGET proof
        // then rejects as undrained.  The frames are still marked delivered
        // and acknowledged below, so the sequence evidence both sides compare
        // is unchanged.
        let invalidated = stream.auth.invalidated();
        // HTTP request bytes release receive credit only when the handler
        // side reads them (see `m2_http`), never on hand-off.
        let http_stream = stream.is_http();
        let mut peer_reset_reason = None;
        let mut reset_ready = false;
        let mut reset_delivered = false;
        // Sequence byte credit is cumulative.  Once a DATA frame has been
        // handed to the bounded adapter/pending queue, its payload no longer
        // occupies the sequence ready set and that exact number of bytes can
        // be returned to the peer's send window.  Count payload bytes here
        // rather than logical records: the sequence layer charges encoded
        // DATA payloads, including a length prefix or a fragmented record.
        let mut released_receive_bytes = 0usize;
        // What the relay's frames mean for a stream waiting on its terminal
        // frame after a refused refresh (`peer_close_awaited`).
        let mut awaited_close_fin = false;
        let mut awaited_close_record = false;
        if !confirmed {
            while drain_ready
                && let Some(ready_frame) =
                    stream.sequence.take_next_ready(Direction::RelayToConnector)
            {
                if ready_frame.kind == FrameKind::Reset {
                    peer_reset_reason = ready_frame.reset_reason().ok().flatten();
                }
                if ready_frame.kind == FrameKind::Data && !http_stream {
                    released_receive_bytes = released_receive_bytes
                        .checked_add(ready_frame.payload.len())
                        .ok_or_else(|| {
                            ClientError::Protocol("receive byte counter exhausted".to_owned())
                        })?;
                }
                match ready_frame.kind {
                    FrameKind::Data if invalidated => {
                        awaited_close_record |= stream.peer_close_awaited;
                    }
                    FrameKind::Data => {
                        let payload = ready_frame.payload;
                        if stream.pending_bytes.saturating_add(payload.len())
                            > self.config.limits.max_queue_bytes
                        {
                            // Retain the existing queue-limit terminal classification.
                            return self
                                .invalidate_stream(stream_id, M2_RESET_AUTH_EXPIRED)
                                .await;
                        }
                        stream.pending_bytes += payload.len();
                        stream.pending.push_back(BufferedInput::Data(payload));
                    }
                    FrameKind::Fin if invalidated => {
                        awaited_close_fin |= stream.peer_close_awaited;
                    }
                    FrameKind::Fin => stream.pending.push_back(BufferedInput::Fin),
                    FrameKind::Reset => {
                        stream.input.transition(InputEvent::Reset);
                        reset_ready = true;
                    }
                    FrameKind::Ack | FrameKind::WindowUpdate => {}
                }
            }
        } else {
            // Hand off each ordered payload before dispatch. Dispatch can borrow
            // the actor again, so release the stream borrow between frames.
            while drain_ready
                && let Some(ready_frame) = self
                    .streams
                    .get_mut(&stream_id)
                    .and_then(|stream| stream.sequence.take_next_ready(Direction::RelayToConnector))
            {
                let kind = ready_frame.kind;
                // A gap-closing DATA frame can also deliver an earlier terminal.
                if matches!(kind, FrameKind::Fin | FrameKind::Reset) {
                    status_kind = kind;
                }
                let payload = ready_frame.payload;
                if kind == FrameKind::Data && !http_stream {
                    released_receive_bytes = released_receive_bytes
                        .checked_add(payload.len())
                        .ok_or_else(|| {
                            ClientError::Protocol("receive byte counter exhausted".to_owned())
                        })?;
                }
                // A confirmed echo may still have older accepted bytes
                // waiting for an output slot. Keep the byte stream and FIN
                // in order, including frames promoted across a receive gap.
                if matches!(kind, FrameKind::Data | FrameKind::Fin)
                    && let Some(stream) = self.streams.get_mut(&stream_id)
                    && stream.is_echo()
                    // A cancelled grant can remember confirmation, but
                    // its adapter will never drain another input slot.
                    && stream.auth.is_current()
                    && (!stream.pending.is_empty()
                        || (kind == FrameKind::Data
                            && (stream.canary_len() > 0
                                || self.pending_outputs.len()
                                    >= self.config.limits.max_queue_frames.max(1))))
                {
                    // A confirmed canary uses the same preflight as held
                    // input. Its charge must be visible before expansion.
                    let try_now = stream.pending.is_empty() && stream.canary_len() > 0;
                    if kind == FrameKind::Fin {
                        stream.pending.push_back(BufferedInput::Fin);
                    } else if !payload.is_empty() || !stream.is_streaming() {
                        stream.pending_bytes += payload.len();
                        // Unary echo applies its canary once per DATA. Only
                        // the streaming adapter reassembles across frames.
                        if stream.is_streaming()
                            && stream.canary_len() == 0
                            && let Some(BufferedInput::Data(last)) = stream.pending.back_mut()
                            && last.len() + payload.len() <= MAX_PAYLOAD_LEN
                        {
                            last.extend(payload);
                        } else {
                            stream.pending.push_back(BufferedInput::Data(payload));
                        }
                    }
                    if try_now {
                        self.dispatch_buffered_inputs(stream_id, false).await?;
                    }
                    continue;
                }
                match kind {
                    FrameKind::Data => self.dispatch_payload(stream_id, payload).await?,
                    FrameKind::Fin => self.dispatch_fin(stream_id).await?,
                    FrameKind::Reset => {
                        if http_stream && payload.len() == 2 {
                            self.http_abort(
                                stream_id,
                                u16::from_be_bytes([payload[0], payload[1]]),
                            );
                        }
                        self.handle_peer_reset(stream_id).await?;
                        reset_delivered = true;
                    }
                    FrameKind::Ack | FrameKind::WindowUpdate => {}
                }
            }
        }
        // Abandoned DATA has a checked fingerprint and a receive cursor
        // but no entry in the ready queue. Settle the contiguous prefix
        // after processing any promoted terminals, without granting credit.
        if discarding
            && drain_ready
            && let Some(stream) = self.streams.get_mut(&stream_id)
        {
            stream
                .sequence
                .mark_delivered(direction, received_cursor)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
        }
        if awaited_close_record {
            // A record the refused refresh withholds for good: a FIN would
            // report it as part of a completed exchange.
            self.reset_stream_awaiting_peer_close(stream_id).await?;
        } else if awaited_close_fin {
            self.finish_stream_closed_during_refresh(stream_id).await?;
        }
        if reset_ready
            && !reset_delivered
            && let Some(stream) = self.streams.get_mut(&stream_id)
        {
            stream.peer_close_awaited = false;
            // The relay reset the request direction before this stream's
            // authorization was confirmed.  Input buffered for that
            // confirmation is discarded with the reset: the relay may already
            // have reached the terminal state that lets it send STREAM_FORGET
            // as soon as this RESET is acknowledged, and its answer to the
            // outstanding challenge travels on the control socket, so it can
            // arrive after that FORGET or not at all.  Kept, the input would
            // be adapter input debt nothing drains, and the FORGET proof
            // would end the whole session with a protocol error (task rows
            // M6-C256, M6-C296).  The frames were marked delivered above, so
            // the sequence evidence both sides compare is unchanged.
            //
            // Whether a record went with it is remembered: the refusal of
            // that challenge may still be on the control socket, and what it
            // counts must not depend on which socket was read first.
            stream.peer_reset_discarded_record |= stream
                .pending
                .iter()
                .any(|input| !matches!(input, BufferedInput::Fin));
            stream.pending.clear();
            stream.pending_bytes = 0;
        }
        if reset_ready && !reset_delivered {
            if http_stream {
                self.http_abort(stream_id, peer_reset_reason.unwrap_or(M2_RESET_PROTOCOL));
            }
            self.handle_peer_reset(stream_id).await?;
        }
        if http_stream && frame_kind == FrameKind::WindowUpdate {
            self.grow_response_limit(stream_id);
        }
        if http_stream && matches!(frame_kind, FrameKind::Ack | FrameKind::WindowUpdate) {
            self.retry_http_parked(stream_id).await?;
        }
        if acknowledge_frame {
            self.defer_ack(&key, stream_id, received_cursor)?;
            // The ACK of the relay's terminal is the last one this stream
            // needs, and the owner's STREAM_FORGET proof and this connector's
            // own FORGET validation both wait for it: send it now instead of
            // coalescing it until the 100 ms deadline tick.  Deferring it held
            // every finished echo's OPEN journal entry for up to a tick, which
            // capped one device near 128 entries per tick: about 565 echoes
            // per second, refused `RESOURCE_EXHAUSTED` beyond that (task row
            // M6-C159, M6-C149).  Feedback never overtakes this stream's own
            // retained output on the carrier, so while that FIFO holds frames
            // the ACK still waits for it.
            //
            // During recovery the owner also waits for the last replay ACK
            // before issuing READY. Flush at the contiguous snapshot fence
            // even if there is no FIN. Ordinary DATA still coalesces.
            let replay_fence = frame_kind == FrameKind::Data
                && disposition == tunnel_protocol::ReceiveDisposition::Accepted
                && self.recovery.as_ref().is_some_and(|recovery| {
                    self.candidate
                        .as_ref()
                        .is_some_and(|candidate| candidate.key == key)
                        && recovery
                            .peer_input(stream_id)
                            .is_some_and(|peer| peer.last_emitted == received_cursor)
                });
            // While the answer to an HTTP request is still to come, its first
            // frame can carry that ACK as well: the owner's proof also waits
            // for this connector's own terminal, and that frame acknowledges
            // all that was received. An answer that takes longer than a tick
            // leaves the ACK to the tick. Until then the relay keeps the
            // request's bytes, so only a small request may wait.
            let rides_with_the_answer = frame_kind == FrameKind::Fin
                && self.rotation.phase() == RotationPhase::Active
                && self.recovery.is_none()
                && self.streams.get(&stream_id).is_some_and(|stream| {
                    stream.operation == HTTP_FORWARD_OPERATION
                        && !stream.output.fin()
                        && !stream.output.reset()
                        && stream.whole_small_request()
                });
            if (replay_fence
                || matches!(frame_kind, FrameKind::Fin | FrameKind::Reset)
                    && !rides_with_the_answer)
                && !has_pending_output_for_stream(&self.pending_outputs, stream_id)
            {
                self.flush_pending_carrier_controls_matching(&key, Some(stream_id))?;
            }
        }
        if released_receive_bytes > 0 {
            self.defer_window_update(&key, stream_id, released_receive_bytes)?;
            self.expedite_echo_credit(&key, stream_id)?;
        }
        self.maybe_send_drain_proof()?;
        // Recovery READY may arrive before the peer's retained replay.  A
        // contiguous replayed prefix is the event that makes the previously
        // pending sequence plan activatable; keep the episode bounded and
        // retry the pure reconciliation after each delivered DATA frame.
        if self.recovery.is_some() {
            self.maybe_finish_recovery().await?;
        }
        // A FORGET that arrived on control before this data frame's final
        // ACK had its barrier reset when that barrier completed first.  The
        // ACK is the missing evidence: queue the barrier now rather than on
        // the next 100 ms deadline tick, which otherwise holds every such
        // FORGET's journal entry that long and caps one device near 128
        // entries per tick (task row M6-C159, measured on hosted Linux).
        self.refresh_forget_proofs_of(&[stream_id])?;
        self.publish_frame_status(stream_id, status_kind);
        Ok(())
    }

    pub(super) async fn handle_peer_reset(&mut self, stream_id: u64) -> Result<(), ClientError> {
        let should_emit = self.streams.get_mut(&stream_id).is_some_and(|stream| {
            stream.input.transition(InputEvent::Reset);
            // This also cancels a confirmed echo waiting for a FIFO slot.
            stream.pending.clear();
            stream.pending_bytes = 0;
            !stream.output.reset() && !stream.output.fin()
        });
        if should_emit {
            self.emit_terminal(PendingOutput {
                stream_id,
                kind: FrameKind::Reset,
                payload: Vec::new(),
                reset_reason: Some(M2_RESET_PROTOCOL),
            })
            .await?;
        }
        Ok(())
    }

    pub(super) fn carrier_for_key(&self, key: &CarrierKey) -> Option<&Carrier> {
        if self.active.key == *key {
            Some(&self.active)
        } else if self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            self.candidate.as_ref()
        } else {
            self.retiring.as_ref().filter(|carrier| carrier.key == *key)
        }
    }

    pub(super) fn carrier_for_key_mut(&mut self, key: &CarrierKey) -> Option<&mut Carrier> {
        if self.active.key == *key {
            Some(&mut self.active)
        } else if self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            self.candidate.as_mut()
        } else {
            self.retiring.as_mut().filter(|carrier| carrier.key == *key)
        }
    }

    pub(super) fn defer_ack(
        &mut self,
        key: &CarrierKey,
        stream_id: u64,
        acknowledged: u64,
    ) -> Result<(), ClientError> {
        let carrier = self
            .carrier_for_key_mut(key)
            .ok_or_else(|| ClientError::Protocol("stale data carrier".to_owned()))?;
        carrier
            .pending_controls
            .entry(stream_id)
            .or_default()
            .record_ack(acknowledged);
        Ok(())
    }

    /// A relay reserves credit for a whole echo record before sending its
    /// first frame. Return accumulated credit before the next maximum record
    /// can stall on the maintenance tick. For a smaller negotiated window,
    /// keep coalescing until at least half of that window has been spent.
    pub(super) fn expedite_echo_credit(
        &mut self,
        key: &CarrierKey,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        if self.active.key != *key || self.admission.writes_frozen() || self.recovery.is_some() {
            return Ok(());
        }
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        if !stream.is_streaming() || !stream.auth.is_current() {
            return Ok(());
        }
        let incoming = stream.sequence.direction(Direction::RelayToConnector);
        if incoming.receive_terminal_sequence() == Some(incoming.recv_contiguous()) {
            return Ok(());
        }
        let remaining = incoming
            .receive_credit()
            .saturating_sub(incoming.received_bytes());
        let maximum = (M2_RECORD_HEADER_BYTES + M2_MAX_RECORD_BYTES) as u64;
        if remaining >= maximum {
            return Ok(());
        }
        let Some(pending) = self.active.pending_controls.get_mut(&stream_id) else {
            return Ok(());
        };
        let Some(limit) = pending.window_limit else {
            return Ok(());
        };
        let released = limit.saturating_sub(incoming.receive_credit());
        if released < remaining && limit.saturating_sub(incoming.received_bytes()) < maximum {
            return Ok(());
        }
        // This early retry follows retained same-stream output. Normal
        // maintenance and carrier reissue must still deliver cumulative
        // controls independently, including while output is credit-blocked.
        pending.retry_on_capacity = true;
        if !has_pending_output_for_stream(&self.pending_outputs, stream_id) {
            self.flush_pending_carrier_controls_matching(key, Some(stream_id))?;
        }
        Ok(())
    }

    pub(super) fn defer_window_update(
        &mut self,
        key: &CarrierKey,
        stream_id: u64,
        released_bytes: usize,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return Err(ClientError::Protocol(
                "window update for unknown stream".to_owned(),
            ));
        };
        let incoming = stream.sequence.direction(Direction::RelayToConnector);
        if incoming.receive_terminal_sequence() == Some(incoming.recv_contiguous()) {
            // Everything has arrived. The relay has no use for more credit.
            return Ok(());
        }
        let mut current = incoming.receive_credit();
        // A replacement can still owe the previous limit. Add each fresh
        // release once to the largest outstanding limit, never to a stale
        // copy of the last advertised credit (M6-C561).
        if self.candidate.is_some() || self.retiring.is_some() {
            for other in [
                Some(&self.active),
                self.candidate.as_ref(),
                self.retiring.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if other.key != *key
                    && let Some(limit) = other
                        .pending_controls
                        .get(&stream_id)
                        .and_then(|pending| pending.window_limit)
                {
                    current = current.max(limit);
                }
            }
        }
        let carrier = self
            .carrier_for_key_mut(key)
            .ok_or_else(|| ClientError::Protocol("stale data carrier".to_owned()))?;
        carrier
            .pending_controls
            .entry(stream_id)
            .or_default()
            .record_window(current, released_bytes)
    }

    /// Capture the absolute receive state that must survive a carrier
    /// replacement.  A window update may already have advanced the logical
    /// sequence state when it was accepted by the old writer queue, yet the
    /// writer can still fail before putting that frame on the socket.  The
    /// new carrier therefore receives the current cumulative ACK and credit
    /// again; both are monotonic and idempotent on the wire.
    fn merge_receive_controls(&mut self) {
        for (&stream_id, stream) in self.streams.iter() {
            if self
                .pending_forgets
                .get(&stream_id)
                .is_some_and(|pending| !pending.proof.pending())
            {
                continue;
            }
            let direction = stream.sequence.direction(Direction::RelayToConnector);
            let mut control = PendingCarrierControl::default();
            if direction.recv_contiguous() > 0 {
                control.record_ack(direction.recv_contiguous());
            }
            if direction.receive_credit() > 0 {
                control.record_window_limit(direction.receive_credit());
            }
            for carrier in [self.candidate.as_ref(), self.retiring.as_ref()]
                .into_iter()
                .flatten()
            {
                let Some(pending) = carrier.pending_controls.get(&stream_id) else {
                    continue;
                };
                control.absorb(*pending);
            }
            if !control.is_empty() {
                self.active
                    .pending_controls
                    .entry(stream_id)
                    .or_default()
                    .absorb(control);
            }
        }
    }

    /// Make a recovery candidate the active carrier and return the carrier
    /// it replaces.  Receive credit and acknowledgements released while no
    /// data socket was live were recorded on the stand-in; they move to the
    /// successor here so the `reissue_active_receive_controls` that follows
    /// activation sends them, or the relay never learns of that credit (task
    /// row M4-50, the connector's half of M4-29).
    pub(super) fn install_recovery_successor(&mut self, successor: Carrier) -> Carrier {
        let mut old = std::mem::replace(&mut self.active, successor);
        for (stream_id, control) in std::mem::take(&mut old.pending_controls) {
            self.active
                .pending_controls
                .entry(stream_id)
                .or_default()
                .absorb(control);
        }
        old
    }

    pub(super) fn reissue_active_receive_controls(&mut self) -> Result<(), ClientError> {
        self.merge_receive_controls();
        let active_key = self.active.key.clone();
        self.flush_pending_carrier_controls_for_key(&active_key)?;
        // Retiring debt is cleared per stream and per control kind.  A
        // bounded active queue may accept stream A's cumulative ACK while
        // retaining stream B's controls. Retry either carrier with the same
        // cumulative limit even if the other writer made progress first.
        if let Some(retiring) = self.retiring.as_mut() {
            retiring.pending_controls.retain(|id, control| {
                // Use the same live, unforgotten stream set as the merge.
                // Debt outside that set still belongs to the old carrier.
                if !self.streams.contains_key(id)
                    || self
                        .pending_forgets
                        .get(id)
                        .is_some_and(|pending| !pending.proof.pending())
                {
                    return true;
                }
                let active = self
                    .active
                    .pending_controls
                    .get(id)
                    .copied()
                    .unwrap_or_default();
                if active.acknowledged.is_none() {
                    control.acknowledged = None;
                }
                if active.window_limit.is_none() {
                    control.window_limit = None;
                }
                !control.is_empty()
            });
        }
        Ok(())
    }

    pub(super) fn flush_pending_carrier_controls(&mut self) -> Result<(), ClientError> {
        // At most three carriers can coexist. Most ticks have no debt:
        // avoid allocating a list or cloning idle connection IDs.
        let due =
            |carrier: &Carrier| (!carrier.pending_controls.is_empty()).then(|| carrier.key.clone());
        let keys = [
            self.retiring.as_ref().and_then(due),
            due(&self.active),
            self.candidate.as_ref().and_then(due),
        ];
        for key in keys.into_iter().flatten() {
            self.flush_pending_carrier_controls_for_key(&key)?;
        }
        Ok(())
    }

    pub(super) fn flush_pending_carrier_controls_for_key(
        &mut self,
        key: &CarrierKey,
    ) -> Result<(), ClientError> {
        self.flush_pending_carrier_controls_matching(key, None)
    }

    /// Flush `key`'s deferred ACK/WINDOW_UPDATE debt, for one stream when
    /// `only` names it.
    pub(super) fn flush_pending_carrier_controls_matching(
        &mut self,
        key: &CarrierKey,
        only: Option<u64>,
    ) -> Result<(), ClientError> {
        // The recovery stand-in has no socket: its sender is closed by
        // construction, so flushing to it is not a transport failure but a
        // category error, and treating the refusal as fatal ended a healthy
        // session whenever a consumer read released credit mid-recovery (task
        // row M4-50, measured on hosted x86_64 Linux). Its debts wait on it and
        // move to the successor when recovery activates.
        if is_recovery_placeholder(key) {
            return Ok(());
        }
        // Advancing the lower bound before trying the writer visits every
        // entry once, even if that entry is removed or the writer is full.
        // A single-stream retry is just a closed one-element range.
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let mut lower = only.map_or(Unbounded, Included);
        let upper = lower;
        while let Some((&stream_id, pending)) = self
            .carrier_for_key_mut(key)
            .and_then(|carrier| carrier.pending_controls.range_mut((lower, upper)).next())
        {
            lower = Excluded(stream_id);
            // On success the entry is removed. A rejected ACK or window
            // stays on its original carrier for the next available slot.
            pending.retry_on_capacity = true;
            let pending = *pending;
            if !self.streams.contains_key(&stream_id) {
                if let Some(carrier) = self.carrier_for_key_mut(key) {
                    carrier.pending_controls.remove(&stream_id);
                }
                continue;
            }

            if let Some(acknowledged) = pending.acknowledged {
                let frame = Frame::ack(self.session.epoch, key.generation, stream_id, acknowledged);
                match self.reserve_feedback(key, &frame) {
                    Ok((permit, item)) => {
                        permit.send(CarrierCommand::Frame(item));
                        if let Some(carrier) = self.carrier_for_key_mut(key)
                            && let Some(control) = carrier.pending_controls.get_mut(&stream_id)
                            && control.acknowledged == Some(acknowledged)
                        {
                            control.acknowledged = None;
                        }
                    }
                    Err(ClientError::QueueLimit) => continue,
                    Err(error) => return Err(error),
                }
            }

            if let Some(limit) = pending.window_limit {
                let current_credit = self
                    .streams
                    .get(&stream_id)
                    .ok_or_else(|| {
                        ClientError::Protocol("window update for unknown stream".to_owned())
                    })?
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .receive_credit();
                let limit = limit.max(current_credit);
                let frame =
                    Frame::window_update(self.session.epoch, key.generation, stream_id, limit);
                let (permit, item) = match self.reserve_feedback(key, &frame) {
                    Ok(reservation) => reservation,
                    Err(ClientError::QueueLimit) => continue,
                    Err(error) => return Err(error),
                };
                self.streams
                    .get_mut(&stream_id)
                    .ok_or_else(|| {
                        ClientError::Protocol("window update for unknown stream".to_owned())
                    })?
                    .sequence
                    .send_frame(Direction::ConnectorToRelay, &frame)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                permit.send(CarrierCommand::Frame(item));
                if let Some(carrier) = self.carrier_for_key_mut(key)
                    && let Some(control) = carrier.pending_controls.get_mut(&stream_id)
                    && control.window_limit == pending.window_limit
                {
                    control.window_limit = None;
                }
            }

            if let Some(carrier) = self.carrier_for_key_mut(key)
                && carrier
                    .pending_controls
                    .get(&stream_id)
                    .is_some_and(|control| control.is_empty())
            {
                carrier.pending_controls.remove(&stream_id);
                if self.pending_forgets.contains_key(&stream_id) {
                    self.due_proofs.push(stream_id);
                }
            }
        }
        Ok(())
    }

    /// Leave feedback as counters until the bounded writer can take it.
    /// Dropping the item releases its charge on any later protocol error.
    fn reserve_feedback(
        &self,
        key: &CarrierKey,
        frame: &Frame,
    ) -> Result<(mpsc::OwnedPermit<CarrierCommand>, QueuedCarrierFrame), ClientError> {
        let bytes_len = frame.encoded_len();
        let (permit, budget) = self.reserve_carrier_frame(key, bytes_len, false)?;
        let mut item = QueuedCarrierFrame {
            bytes: Vec::new(),
            bytes_len,
            budget,
        };
        item.bytes = frame
            .encode()
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        Ok((permit, item))
    }

    pub(super) fn send_raw_reset(
        &self,
        key: &CarrierKey,
        stream_id: u64,
        reason: u16,
        ack: u64,
    ) -> Result<(), ClientError> {
        let frame = Frame::reset(
            self.session.epoch,
            key.generation,
            stream_id.max(1),
            1,
            ack,
            reason,
        );
        let encoded = frame
            .encode()
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        self.queue_reserved_carrier_bytes(key, encoded)
    }

    pub(super) fn queue_reserved_carrier_bytes(
        &self,
        key: &CarrierKey,
        bytes: Vec<u8>,
    ) -> Result<(), ClientError> {
        self.send_reserved_carrier_bytes(key, bytes, false)
    }

    pub(super) fn reserve_carrier_frame(
        &self,
        key: &CarrierKey,
        bytes_len: usize,
        preserve_reserved_slots: bool,
    ) -> Result<(mpsc::OwnedPermit<CarrierCommand>, Arc<QueueBudget>), ClientError> {
        let carrier = self
            .carrier_for_key(key)
            .ok_or_else(|| ClientError::Protocol("stale data carrier".to_owned()))?;
        if (preserve_reserved_slots && carrier.tx.capacity() <= M2_CARRIER_RESERVED_FRAMES)
            || self.writer_would_block_peer_replay(key, bytes_len, preserve_reserved_slots)
        {
            return Err(ClientError::QueueLimit);
        }
        if !preserve_reserved_slots {
            // Even feedback beyond its four reserved slots must fit beside
            // an in-flight replay copy and the frozen application backlog.
            self.ensure_retained_capacity_with_reserve(bytes_len, false)?;
        }
        let permit = match carrier.reserve_writer() {
            WriterReservation::Ready(permit) => permit,
            WriterReservation::Deferred => return Err(ClientError::QueueLimit),
            WriterReservation::Closed => {
                return Err(ClientError::Transport {
                    scope: "data writer",
                    detail: "data writer stopped".to_owned(),
                });
            }
        };
        if let Err(error) = self.reserve_carrier_budget(bytes_len, preserve_reserved_slots) {
            drop(permit);
            return Err(error);
        }
        Ok((permit, self.data_budget.clone()))
    }

    pub(super) fn reserve_carrier_budget(
        &self,
        bytes_len: usize,
        preserve_critical_bytes: bool,
    ) -> Result<(), ClientError> {
        let reserved = if preserve_critical_bytes {
            critical_reserved_bytes(self.data_budget.maximum)
        } else {
            0
        };
        let maximum = self.data_budget.maximum.saturating_sub(reserved);
        if bytes_len > maximum {
            return Err(ClientError::QueueLimit);
        }
        let mut current = self.data_budget.bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes_len) else {
                return Err(ClientError::QueueLimit);
            };
            if next > maximum {
                return Err(ClientError::QueueLimit);
            }
            match self.data_budget.bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => current = observed,
            }
        }
    }

    pub(super) fn send_reserved_carrier_bytes(
        &self,
        key: &CarrierKey,
        bytes: Vec<u8>,
        preserve_reserved_slots: bool,
    ) -> Result<(), ClientError> {
        let bytes_len = bytes.len();
        let (permit, budget) =
            self.reserve_carrier_frame(key, bytes_len, preserve_reserved_slots)?;
        let item = QueuedCarrierFrame {
            bytes,
            bytes_len,
            budget,
        };
        permit.send(CarrierCommand::Frame(item));
        Ok(())
    }

    pub(super) async fn dispatch_payload(
        &mut self,
        stream_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        if !stream.auth.confirmed()
            || stream.auth.invalidated()
            || stream.input.fin()
            || stream.input.reset()
        {
            return Ok(());
        }
        let deadline = stream.auth.deadline.min(stream.auth.operation_deadline);
        let streaming = stream.is_streaming();
        let http = stream.is_http();
        if deadline.expired() {
            return self.expire_stream(stream_id).await;
        }
        #[cfg(test)]
        tests::c240_actor_loop::dispatch(stream_id);
        if http {
            self.http_dispatch_payload(stream_id, payload);
            Ok(())
        } else if streaming {
            self.dispatch_stream_records(stream_id, payload).await
        } else {
            let canary = stream.device_canary.as_deref().unwrap_or_default();
            let output = if canary.is_empty() {
                payload
            } else if canary.len() <= payload.capacity() - payload.len() {
                // Owned DATA often has the frame header's space left over.
                // Keep that allocation through splitting and replay.
                let mut output = payload;
                let len = output.len();
                output.resize(len + canary.len(), 0);
                output.copy_within(..len, canary.len());
                output[..canary.len()].copy_from_slice(canary.as_bytes());
                output
            } else {
                let mut output = Vec::with_capacity(canary.len().saturating_add(payload.len()));
                output.extend_from_slice(canary.as_bytes());
                output.extend_from_slice(&payload);
                output
            };
            self.emit_echo_responses(stream_id, [output]).await
        }
    }

    pub(super) async fn dispatch_stream_records(
        &mut self,
        stream_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), ClientError> {
        // This input already passed admission and has just left the
        // sequence or authorization queue. Moving it into reassembly
        // still respects the absolute limit, even with feedback in flight.
        if !payload.is_empty() {
            self.ensure_retained_capacity_with_reserve(payload.len(), false)?;
        }
        let responses = {
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                return Ok(());
            };
            parse_echo_records(
                &mut stream.record_buffer,
                &mut stream.record_expected,
                stream.device_canary.as_deref().unwrap_or_default(),
                payload,
            )
        };
        let Ok(responses) = responses else {
            if let Some(stream) = self.streams.get_mut(&stream_id) {
                stream.record_buffer = Vec::new();
                stream.record_expected = None;
            }
            self.end_authorization_at_own_reset(stream_id);
            return self
                .emit_terminal(PendingOutput {
                    stream_id,
                    kind: FrameKind::Reset,
                    payload: Vec::new(),
                    reset_reason: Some(M2_RESET_RECORD_LIMIT),
                })
                .await;
        };
        self.emit_echo_responses(stream_id, responses).await
    }

    /// End a stream's authorization because this connector is about to
    /// reset the stream for a reason of its own -- a record over the limit,
    /// a request truncated inside a record, a failed HTTP handler, an owner
    /// CANCEL for an HTTP or filesystem exchange that is not settled.
    ///
    /// Such a stream has nothing left to authorize: its outcome is the RESET
    /// and nothing more is dispatched.  Left current, it was re-challenged
    /// by the next refresh pass and the relay's remaining frames were
    /// buffered behind that challenge; what the stream then counted depended
    /// on which arrived first, the relay's `stream closed` answer (an
    /// authorization lapse) or the owner's STREAM_FORGET (none) (task row
    /// E1-31, review).  Invalidated here, uncounted, it is never
    /// re-challenged, the relay's later frames are acknowledged and dropped
    /// as for any invalidated stream, an answer to a challenge already in
    /// flight changes nothing, and input already buffered behind such a
    /// challenge is dropped with it.
    ///
    /// A RESET that answers the relay's own RESET does not come through
    /// here: whether that one is a lapse is decided by the rule in
    /// `stream_closed_refusal_lost_nothing`.
    pub(super) fn end_authorization_at_own_reset(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            // An already invalidated authorization stays invalidated.
            let _ = stream.auth.transition(AuthEvent::Invalidate);
            // A filesystem provider reads this before every host call: it
            // must see the authorization end where the runtime ends it.
            if let Some(authority) = stream.stream_authority.as_ref() {
                authority.invalidate();
            }
            stream.peer_close_awaited = false;
            stream.pending.clear();
            stream.pending_bytes = 0;
        }
    }

    pub(super) async fn dispatch_fin(&mut self, stream_id: u64) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        let (blocked, incomplete_record) = (
            stream.auth.invalidated()
                || !stream.auth.confirmed()
                || stream.input.fin()
                || stream.output.fin()
                || stream.output.reset(),
            stream.is_streaming()
                && (stream.record_expected.is_some() || !stream.record_buffer.is_empty()),
        );
        // An HTTP response may finish before the upload does, so only the
        // request direction's own terminal state blocks its FIN.
        let http_blocked = stream.auth.invalidated()
            || !stream.auth.confirmed()
            || stream.input.fin()
            || stream.output.reset();
        if stream.is_http() {
            if http_blocked {
                return Ok(());
            }
            // The request FIN half-closes only the request direction.
            self.http_dispatch_fin(stream_id);
            return Ok(());
        }
        if blocked {
            return Ok(());
        }
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.input.transition(InputEvent::Fin);
        }
        if incomplete_record {
            self.end_authorization_at_own_reset(stream_id);
            return self
                .emit_terminal(PendingOutput {
                    stream_id,
                    kind: FrameKind::Reset,
                    payload: Vec::new(),
                    reset_reason: Some(M2_RESET_RECORD_LIMIT),
                })
                .await;
        }
        self.emit_terminal(PendingOutput {
            stream_id,
            kind: FrameKind::Fin,
            payload: Vec::new(),
            reset_reason: None,
        })
        .await
    }

    /// Transfer an echo batch from admitted input to the writer or FIFO.
    /// The input includes any prefix previously held in record reassembly.
    /// Canary growth was preflighted before moving any input. The
    /// transfer itself must still fit the hard aggregate ceiling.
    pub(super) async fn emit_echo_responses(
        &mut self,
        stream_id: u64,
        responses: impl AsRef<[Vec<u8>]> + IntoIterator<Item = Vec<u8>>,
    ) -> Result<(), ClientError> {
        let bytes = responses.as_ref().iter().map(Vec::len).sum::<usize>();
        if bytes == 0 {
            return Ok(());
        }
        self.ensure_retained_capacity_with_reserve(bytes, false)?;
        if responses
            .as_ref()
            .iter()
            .any(|r| r.len() > M2_MAX_STREAM_RESPONSE_BYTES)
            && self
                .streams
                .get(&stream_id)
                .is_some_and(|stream| stream.is_streaming())
        {
            return Err(ClientError::Protocol(
                "echo record output exceeded bound".to_owned(),
            ));
        }
        let slots = self
            .config
            .limits
            .max_queue_frames
            .max(1)
            .saturating_sub(self.pending_outputs.len());
        let chunks = responses
            .as_ref()
            .iter()
            .map(|r| r.len().div_ceil(MAX_PAYLOAD_LEN))
            .sum::<usize>();
        if chunks > slots {
            // Keep the batch in a single slot. A maximum response needs
            // two frames but already owns the complete allocation. For
            // several records only append the ones after the first.
            let mut records = responses.into_iter();
            let mut payload = records.next().expect("nonempty response batch");
            payload.reserve_exact(bytes - payload.len());
            for record in records {
                payload.extend_from_slice(&record);
            }
            let mut output = PendingOutput {
                stream_id,
                kind: FrameKind::Data,
                payload,
                reset_reason: None,
            };
            if slots == 0 {
                // Only the direct path dispatches with no FIFO slot. Reuse
                // the accepted input slot for the prepared batch. Its first
                // prefix leaves in this turn, with the rest charged in place.
                let stream = self.streams.get_mut(&stream_id).expect("confirmed echo");
                stream.pending_bytes += bytes;
                stream
                    .pending
                    .push_front(BufferedInput::EchoSuffix(Box::new(DeferredOutput {
                        head: output,
                        remaining: Vec::new(),
                    })));
                return Ok(());
            }
            return self
                .emit_or_defer_with(&mut output, OutputReservation::AcceptedInput)
                .await;
        }
        debug_assert_eq!(self.unframed_echo_bytes, 0);
        self.unframed_echo_bytes = bytes;
        for mut response in responses {
            // The head already owns the large allocation. Split off only
            // the short tail of a maximum record with its length and canary.
            let tail =
                (response.len() > MAX_PAYLOAD_LEN).then(|| response.split_off(MAX_PAYLOAD_LEN));
            for payload in std::iter::once(response).chain(tail) {
                self.unframed_echo_bytes -= payload.len();
                let mut pending = PendingOutput {
                    stream_id,
                    kind: FrameKind::Data,
                    payload,
                    reset_reason: None,
                };
                if let Err(error) = self
                    .emit_or_defer_with(&mut pending, OutputReservation::AcceptedInput)
                    .await
                {
                    self.unframed_echo_bytes = 0;
                    return Err(error);
                }
            }
        }
        debug_assert_eq!(self.unframed_echo_bytes, 0);
        Ok(())
    }

    /// Sequence an output now or retain it in the bounded pending-output
    /// queue.  A full queue refuses it with `QueueLimit`, which the device
    /// HTTP handler turns into a parked write or a held terminal (task row
    /// M6-C277).  Every other FIN and RESET goes through
    /// [`Self::emit_terminal`].
    pub(super) async fn emit_or_defer(
        &mut self,
        mut output: PendingOutput,
    ) -> Result<(), ClientError> {
        self.emit_or_defer_with(&mut output, OutputReservation::Ordinary)
            .await
    }

    /// Sequence a stream's FIN or RESET now or retain it, in order behind
    /// that stream's retained output, without ever refusing it for queue
    /// room (task row M6-C303).
    ///
    /// A terminal the full pending-output queue refused used to come back as
    /// `QueueLimit` to the actor loop and end the device session: one
    /// stream's authorization expiry, record-limit RESET, mirrored peer RESET
    /// or CANCEL, arriving while the data writer was behind, took every
    /// other stream with it.  Dropping it instead would leave the owner
    /// waiting for a terminal that never comes.  It takes the stream's
    /// reserved terminal slot (see [`Self::defer_pending_output_with`]).
    pub(super) async fn emit_terminal(
        &mut self,
        mut output: PendingOutput,
    ) -> Result<(), ClientError> {
        debug_assert!(matches!(output.kind, FrameKind::Fin | FrameKind::Reset));
        self.emit_or_defer_with(&mut output, OutputReservation::Terminal)
            .await
    }

    pub(super) async fn emit_or_defer_with(
        &mut self,
        output: &mut PendingOutput,
        reservation: OutputReservation,
    ) -> Result<(), ClientError> {
        if self
            .pending_forgets
            .get(&output.stream_id)
            .is_some_and(|pending| !pending.proof.pending())
        {
            return Ok(());
        }
        let is_reset = output.kind == FrameKind::Reset;
        let stream_terminal = self
            .streams
            .get(&output.stream_id)
            .is_none_or(|stream| output_blocked(stream, output.kind));
        if stream_terminal {
            return Ok(());
        }
        // Whoever asks for it: an exchange cancelled by the relay's RESET
        // reports that later, from its own task.  Once both directions have
        // ended the owner may have reclaimed the stream, and it never
        // acknowledges a RESET for one, which would end the whole session.
        if is_reset && self.http_stream_settled(output.stream_id) {
            self.unneeded_resets = self.unneeded_resets.saturating_add(1);
            return Ok(());
        }
        if is_reset {
            let Some(stream) = self.streams.get_mut(&output.stream_id) else {
                return Ok(());
            };
            if !queue_reset_once(stream) {
                return Ok(());
            }
            // A RESET ends record reassembly.  Every RESET of a known stream
            // is queued here, and each caller has already closed dispatch --
            // the input is reset or the authorization invalidated -- so
            // nothing refills the buffer.  Freed here, a partial record (up
            // to one maximum-size record) is not held until the owner's
            // STREAM_FORGET, which refuses a stream that still holds one
            // (task row E1-31).
            stream.record_buffer = Vec::new();
            stream.record_expected = None;
        }
        // A same-stream output already retained for the carrier must be sent
        // first.  Keeping the new output deferred preserves sequence order;
        // otherwise a newly available carrier slot could let FIN/RESET or a
        // later DATA overtake the retained prefix.
        if has_pending_output_for_stream(&self.pending_outputs, output.stream_id) {
            return self.defer_pending_output_with(output, reservation);
        }
        if self.admission.writes_frozen() {
            return self.defer_pending_output_with(output, reservation);
        }
        match self.emit_output_now(output) {
            Ok(()) => Ok(()),
            Err(ClientError::QueueLimit) => self.defer_pending_output_with(output, reservation),
            Err(error) => {
                if is_reset && let Some(stream) = self.streams.get_mut(&output.stream_id) {
                    let _ = stream.output.transition(OutputEvent::ResetUnqueued);
                }
                Err(error)
            }
        }
    }

    /// Retain an output for the carrier.  The queue holds at most
    /// `max_queue_frames` outputs and its bytes draw on the session budget;
    /// past either bound the output is refused with `QueueLimit`.
    ///
    /// With `OutputReservation::Terminal`, a FIN or RESET is never refused (task row
    /// M6-C303).  Each stream has one reserved slot for its FIN and one for
    /// its RESET beyond the frame bound, so the queue holds at most
    /// `max_queue_frames` plus two terminals for each stream in the retained
    /// table (`retained_stream_limit(max_streams)`); a terminal carries no
    /// payload, so the byte bound is untouched.  A second terminal of a kind
    /// the stream already has queued is the same frame and is not queued
    /// twice.  The terminal joins the back of the queue, behind every output
    /// its stream has retained, and leaves through the ordinary flush.
    pub(super) fn defer_pending_output_with(
        &mut self,
        output: &mut PendingOutput,
        reservation: OutputReservation,
    ) -> Result<(), ClientError> {
        if reservation == OutputReservation::Terminal
            && matches!(output.kind, FrameKind::Fin | FrameKind::Reset)
            && output.payload.is_empty()
        {
            if !self
                .pending_outputs
                .iter()
                .any(|queued| queued.stream_id == output.stream_id && queued.kind == output.kind)
            {
                self.pending_outputs.push_back(output.take_for_queue());
                self.publish_status();
            }
            return Ok(());
        }
        if self.pending_outputs.len() >= self.config.limits.max_queue_frames.max(1) {
            if output.kind == FrameKind::Reset
                && let Some(stream) = self.streams.get_mut(&output.stream_id)
            {
                let _ = stream.output.transition(OutputEvent::ResetUnqueued);
            }
            return Err(ClientError::QueueLimit);
        }
        let bytes = output.payload.len();
        let critical = matches!(
            output.kind,
            FrameKind::Ack | FrameKind::WindowUpdate | FrameKind::Fin | FrameKind::Reset
        );
        let bulk = !critical && reservation != OutputReservation::AcceptedInput;
        if let Err(error) = self.ensure_retained_capacity_with_reserve(bytes, bulk) {
            if output.kind == FrameKind::Reset
                && let Some(stream) = self.streams.get_mut(&output.stream_id)
            {
                let _ = stream.output.transition(OutputEvent::ResetUnqueued);
            }
            return Err(error);
        }
        self.pending_output_bytes = self.pending_output_bytes.saturating_add(bytes);
        self.pending_outputs.push_back(output.take_for_queue());
        self.publish_status();
        Ok(())
    }

    /// Every frame acknowledges what was received before it, so for a small
    /// request that is whole an ACK that waited on the same carrier has
    /// nothing left to say. During a request it has: a relay that holds a
    /// chunk back for room sends it on an ACK frame, not on the ACK in DATA.
    pub(super) fn settle_carried_ack(&mut self, stream_id: u64, ack: u64) {
        if !self
            .streams
            .get(&stream_id)
            .is_some_and(|stream| stream.whole_small_request())
        {
            return;
        }
        let std::collections::btree_map::Entry::Occupied(mut control) =
            self.active.pending_controls.entry(stream_id)
        else {
            return;
        };
        if control
            .get()
            .acknowledged
            .is_some_and(|waiting| waiting <= ack)
        {
            control.get_mut().acknowledged = None;
        }
        if control.get().is_empty() {
            control.remove();
            if self.pending_forgets.contains_key(&stream_id) {
                self.due_proofs.push(stream_id);
            }
        }
    }

    pub(super) fn emit_output_now(
        &mut self,
        output: &mut PendingOutput,
    ) -> Result<(), ClientError> {
        self.emit_output(output, None)
    }

    pub(super) fn emit_output(
        &mut self,
        output: &mut PendingOutput,
        deferred_prefix: Option<usize>,
    ) -> Result<(), ClientError> {
        let payload_len = match output.kind {
            FrameKind::Data => deferred_prefix.unwrap_or(output.payload.len()),
            FrameKind::Reset => size_of::<u16>(),
            FrameKind::Ack | FrameKind::WindowUpdate | FrameKind::Fin => 0,
        };
        let critical = matches!(
            output.kind,
            FrameKind::Ack | FrameKind::WindowUpdate | FrameKind::Fin | FrameKind::Reset
        );
        let (generation, key) = {
            let key = self.active.key.clone();
            (key.generation, key)
        };
        let (sequence, ack) = {
            let Some(stream) = self.streams.get_mut(&output.stream_id) else {
                return Ok(());
            };
            if output_blocked(stream, output.kind) {
                return Ok(());
            }
            if output.kind == FrameKind::Reset && !stream.output.reset_queued() {
                // Every RESET reaches this function through emit_or_defer,
                // which marks it before either immediate send or deferral.
                // A missing marker means a stale/internal duplicate and is
                // therefore suppressed rather than allocating a sequence.
                return Ok(());
            }
            if output.kind == FrameKind::Reset && stream.http_exchange_settled(false) {
                // The relay's terminal arrived while this RESET waited for a
                // full or frozen writer.  See `emit_or_defer_with`.
                let _ = stream.output.transition(OutputEvent::ResetUnqueued);
                self.unneeded_resets = self.unneeded_resets.saturating_add(1);
                return Ok(());
            }
            if output.kind == FrameKind::Data
                && !stream.is_http()
                && payload_len > stream.echo_data_room()
            {
                // Refuse before transferring the payload into replay.
                return Err(ClientError::QueueLimit);
            }
            let direction = Direction::ConnectorToRelay;
            let sequence = match output.kind {
                FrameKind::Ack | FrameKind::WindowUpdate => 0,
                FrameKind::Data | FrameKind::Fin | FrameKind::Reset => stream
                    .sequence
                    .direction(direction)
                    .last_emitted()
                    .checked_add(1)
                    .ok_or_else(|| {
                        ClientError::Protocol("outbound sequence exhausted".to_owned())
                    })?,
            };
            let ack = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .recv_contiguous();
            (sequence, ack)
        };
        // Reserve the exact prefix before constructing or copying it.
        // A refusal leaves the pending allocation and sequence untouched.
        if payload_len > M2_SMALL_PAYLOAD_BYTES && self.data_budget.current() >= M2_BULK_QUEUE_BYTES
        {
            return Err(ClientError::QueueLimit);
        }
        let bytes_len = payload_len.saturating_add(tunnel_protocol::HEADER_LEN);
        let charge = payload_len.saturating_add(bytes_len);
        if output.kind == FrameKind::Reset {
            self.ensure_reset_replay_capacity(payload_len)?;
        }
        if critical {
            self.ensure_retained_capacity_with_reserve(charge, false)?;
        } else if deferred_prefix.is_some() {
            self.ensure_retained_data_copy(bytes_len, Some(payload_len))?;
        } else {
            self.ensure_retained_capacity_leaving(charge, self.fresh_bulk_reserve(payload_len))?;
        }
        let (permit, budget) = self.reserve_carrier_frame(&key, bytes_len, !critical)?;
        // Even an unexpected encoding or sequence error releases the charge.
        let mut item = QueuedCarrierFrame {
            bytes: Vec::new(),
            bytes_len,
            budget,
        };
        let frame = match output.kind {
            FrameKind::Data => Frame::data(
                self.session.epoch,
                generation,
                output.stream_id,
                sequence,
                ack,
                if payload_len == output.payload.len() {
                    std::mem::take(&mut output.payload)
                } else {
                    output.payload[..payload_len].to_vec()
                },
            ),
            FrameKind::Fin => Frame::fin(
                self.session.epoch,
                generation,
                output.stream_id,
                sequence,
                ack,
            ),
            FrameKind::Reset => Frame::reset(
                self.session.epoch,
                generation,
                output.stream_id,
                sequence,
                ack,
                output.reset_reason.unwrap_or(M2_RESET_PROTOCOL),
            ),
            FrameKind::Ack => Frame::ack(self.session.epoch, generation, output.stream_id, ack),
            FrameKind::WindowUpdate => {
                Frame::window_update(self.session.epoch, generation, output.stream_id, 0)
            }
        };
        item.bytes = frame
            .encode()
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        debug_assert_eq!(bytes_len, item.bytes.len());
        {
            let stream = self
                .streams
                .get_mut(&output.stream_id)
                .expect("validated output stream");
            stream
                .sequence
                .send_owned_frame(Direction::ConnectorToRelay, frame)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            // `output_blocked` and the queued-RESET check above admitted
            // this terminal from the same state, so the transition is legal.
            let sequenced = match output.kind {
                FrameKind::Fin => stream.output.transition(OutputEvent::FinSequenced),
                FrameKind::Reset => stream.output.transition(OutputEvent::ResetSequenced),
                FrameKind::Data | FrameKind::Ack | FrameKind::WindowUpdate => Ok(()),
            };
            debug_assert!(sequenced.is_ok(), "{sequenced:?}");
        }
        permit.send(CarrierCommand::Frame(item));
        self.settle_carried_ack(output.stream_id, ack);
        self.publish_frame_status(output.stream_id, output.kind);
        Ok(())
    }

    pub(super) async fn resume_pending_outputs(&mut self) -> Result<(), ClientError> {
        self.flush_pending_outputs().await?;
        // HTTP and 9P park writes and FINs in the stream itself. A drained
        // stream may have credit but no more ACKs or updates to wake it.
        self.retry_all_http_parked().await
    }

    pub(super) async fn flush_maintenance_outputs(&mut self) -> Result<(), ClientError> {
        self.resume_pending_outputs().await?;
        // Include writes unblocked by the retry in this tick's snapshot.
        self.publish_status();
        Ok(())
    }

    /// Find the first eligible output and the size of its next prefix.
    /// Skip a stream waiting for peer ACK or credit without holding up
    /// siblings or rearming an already writable carrier. Only an explicit
    /// RESET can abort the unsequenced suffix when credit is exhausted.
    pub(super) fn next_pending_output(&self) -> Option<(usize, usize)> {
        let mut blocked = BTreeSet::new();
        let mut first_blocked = None;
        let mut entries = self.pending_outputs.iter().enumerate();
        while let Some((index, output)) = entries.next() {
            if first_blocked == Some(output.stream_id) || blocked.contains(&output.stream_id) {
                // A cancelled peer may never send another WINDOW_UPDATE.
                // RESET consumes no DATA credit. Once sequenced, the
                // ordinary terminal check discards only unsent DATA/FIN.
                // Already sequenced bytes stay in replay through their ACK.
                if output.kind == FrameKind::Reset {
                    let sent = self.streams[&output.stream_id]
                        .sequence
                        .direction(Direction::ConnectorToRelay);
                    if sent.sent_bytes() == sent.send_credit() {
                        return Some((index, 0));
                    }
                }
                continue;
            }
            let len = output.payload.len();
            if output.kind == FrameKind::Data
                && let Some(stream) = self.streams.get(&output.stream_id)
                && !stream.is_http()
                && !stream.terminal()
            {
                let room = stream.echo_data_room();
                if room == 0 {
                    if index == 0 {
                        // Credit and replay room are per stream. No DATA in
                        // this run can pass its head. Still examine every
                        // following terminal, including a cancelling RESET.
                        first_blocked = Some(output.stream_id);
                        if self.pending_outputs.front_data > 1 {
                            entries.nth(self.pending_outputs.front_data - 2);
                        }
                    } else {
                        blocked.insert(output.stream_id);
                    }
                    continue;
                }
                return Some((index, len.min(room)));
            }
            return Some((index, len));
        }
        None
    }

    /// All FIFO entries are waiting on peer credit. A confirmed sibling
    /// with its own credit can use the writer directly from its input slot.
    /// No reserved terminal slot or extra DATA slot is borrowed. Wait for
    /// the first ACK before advancing another prefix under this pressure.
    pub(super) fn full_fifo_echo(&self) -> Option<u64> {
        if self.pending_outputs.len() < self.config.limits.max_queue_frames.max(1)
            || self.streams.totals().buffered_inputs == 0
            || self.streams.totals().replay_bytes != 0
            || self.active.tx.max_capacity() <= M2_CARRIER_RESERVED_FRAMES
            || self.active.writer_failure_announced.load(Ordering::Acquire)
        {
            return None;
        }
        let growth_room = self.echo_progress_room();
        self.streams.iter().find_map(|(&id, stream)| {
            let item = stream.pending.front()?;
            (stream.is_echo()
                && stream.auth.is_current()
                && !stream.terminal()
                && !stream.input.reset()
                && !has_pending_output_for_stream(&self.pending_outputs, id)
                && (matches!(item, BufferedInput::Fin) || stream.echo_data_room() > 0)
                && (!matches!(item, BufferedInput::Data(_)) || stream.canary_len() <= growth_room))
                .then_some(id)
        })
    }

    /// Called only when the active writer has no eligible FIFO entry.
    /// Require an empty writer for the same progress reserve as a normal
    /// first prefix. A capacity wake never depends on the stalled stream.
    pub(super) async fn progress_full_fifo_echo(&mut self) -> Result<WriterWait, ClientError> {
        let Some(id) = self.full_fifo_echo() else {
            return Ok(self.echo_growth_wait());
        };
        let slots = M2_CARRIER_RESERVED_FRAMES + 1;
        if self.data_budget.current() != 0 {
            return Ok(WriterWait::Bytes(1));
        }
        if self.active.tx.capacity() < slots {
            return Ok(WriterWait::Slots(slots));
        }
        self.dispatch_buffered_inputs(id, true).await?;
        if self.streams.totals().replay_bytes == 0
            && self.streams.get(&id).is_some_and(|stream| {
                matches!(stream.pending.front(), Some(BufferedInput::EchoSuffix(_)))
            })
        {
            // The writer refused even with slots available. Do not spin
            // on an already-writable carrier awaiting a loss or an ACK.
            return Ok(WriterWait::Idle);
        }
        // An incomplete record or a terminal may have made another
        // sibling eligible without creating any replay to acknowledge.
        if let Some((index, _)) = self.next_pending_output() {
            return Ok(self
                .pending_writer_slots(index)
                .map_or(WriterWait::Idle, WriterWait::Slots));
        }
        Ok(if self.full_fifo_echo().is_some() {
            WriterWait::Slots(slots)
        } else {
            self.echo_growth_wait()
        })
    }

    /// Transfer just the sequenced bytes to replay. A refused reservation
    /// leaves the original input slot and its entire charge intact.
    pub(super) fn send_buffered_echo_prefix(
        &mut self,
        mut output: Box<DeferredOutput>,
    ) -> Result<(), ClientError> {
        let id = output.stream_id;
        let prefix =
            self.deferred_data_prefix(output.payload.len().min(self.streams[&id].echo_data_room()));
        debug_assert!(prefix > 0);
        self.streams
            .get_mut(&id)
            .expect("confirmed echo")
            .pending_bytes -= prefix;
        match self.emit_output(&mut output.head, Some(prefix)) {
            Ok(()) => {
                if !output.advance(prefix) {
                    return Ok(());
                }
            }
            Err(ClientError::QueueLimit) => {
                self.streams
                    .get_mut(&id)
                    .expect("confirmed echo")
                    .pending_bytes += prefix;
            }
            Err(error) => return Err(error),
        }
        self.streams
            .get_mut(&id)
            .expect("confirmed echo")
            .pending
            .push_front(BufferedInput::EchoSuffix(output));
        Ok(())
    }

    /// Number of writer slots needed to make progress without spending the
    /// feedback reserve on DATA. Never request an impossible reservation.
    pub(super) fn pending_writer_slots(&self, index: usize) -> Option<usize> {
        let slots = if self.pending_outputs[index].kind == FrameKind::Data {
            M2_CARRIER_RESERVED_FRAMES + 1
        } else {
            1
        };
        (slots <= self.active.tx.max_capacity() && !self.active.tx.is_closed()).then_some(slots)
    }

    /// Retry controls refused by this writer or urgent feedback held behind
    /// same-stream output. Ordinary DATA ACKs can still coalesce. Do not pass
    /// a retained same-stream prefix.
    pub(super) fn next_control_retry(&self) -> Option<u64> {
        self.active
            .pending_controls
            .iter()
            .find_map(|(&id, control)| {
                (control.retry_on_capacity
                    && !has_pending_output_for_stream(&self.pending_outputs, id))
                .then_some(id)
            })
    }

    /// One slot can advance an ACK even when DATA needs five. A partial
    /// turn (ACK sent, window refused) gets another chance on the next slot.
    pub(super) fn progress_pending_controls(&mut self) -> Result<WriterWait, ClientError> {
        for _ in 0..OUTPUT_PROGRESS_BATCH {
            let Some(id) = self.next_control_retry() else {
                return Ok(WriterWait::Idle);
            };
            if self.active.tx.capacity() == 0 {
                return Ok(WriterWait::Slots(1));
            }
            let before = self.data_budget.current();
            let had_ack = self.active.pending_controls[&id].acknowledged.is_some();
            let key = self.active.key.clone();
            self.flush_pending_carrier_controls_matching(&key, Some(id))?;
            if let Some(left) = self.active.pending_controls.get(&id) {
                if had_ack && left.acknowledged.is_none() {
                    return Ok(WriterWait::Slots(1));
                }
                // A slot was free, so another slot wake could spin.
                return Ok(WriterWait::after_byte_refusal(before));
            }
        }
        Ok(if self.next_control_retry().is_some() {
            WriterWait::Slots(1)
        } else {
            WriterWait::Idle
        })
    }

    /// A frame can be ready for the writer without another ACK due on
    /// that stream. Give the retained FIFO a bounded turn as space opens.
    /// The maintenance tick and activation still service the entire queue.
    pub(super) async fn progress_pending_outputs(&mut self) -> Result<WriterWait, ClientError> {
        if self.pending_echo_growth.is_some() {
            self.retry_buffered_echo_inputs(false).await?;
        }
        if self.admission.writes_frozen() || self.recovery.is_some() || self.active.tx.is_closed() {
            return Ok(self.echo_growth_wait());
        }
        if !self.active.pending_controls.is_empty() {
            let wait = self.progress_pending_controls()?;
            if wait != WriterWait::Idle {
                return Ok(wait);
            }
        }
        let turns = self.pending_outputs.len().min(OUTPUT_PROGRESS_BATCH);
        for _ in 0..turns {
            let Some((index, prefix)) = self.next_pending_output() else {
                return self.progress_full_fifo_echo().await;
            };
            let Some(slots) = self.pending_writer_slots(index) else {
                return Ok(self.echo_growth_wait());
            };
            if self.active.tx.capacity() < slots {
                return Ok(WriterWait::Slots(slots));
            }
            let before = self.data_budget.current();
            let Some(id) = self.flush_one_pending_output(index, prefix)? else {
                return Ok(WriterWait::after_byte_refusal(before));
            };
            self.retry_buffered_echo_inputs(true).await?;
            if self
                .streams
                .get(&id)
                .and_then(|stream| stream.http.as_deref())
                .is_some_and(DeviceHttpState::ready_for_writer_retry)
                && !has_pending_output_for_stream(&self.pending_outputs, id)
            {
                self.retry_http_parked(id).await?;
            }
            // Finishing a prefix may have made its feedback eligible.
            if self
                .active
                .pending_controls
                .get(&id)
                .is_some_and(|control| control.retry_on_capacity)
                && !has_pending_output_for_stream(&self.pending_outputs, id)
            {
                return Ok(WriterWait::Slots(1));
            }
        }
        let Some((index, _)) = self.next_pending_output() else {
            return self.progress_full_fifo_echo().await;
        };
        Ok(self
            .pending_writer_slots(index)
            .map_or_else(|| self.echo_growth_wait(), WriterWait::Slots))
    }

    pub(super) async fn flush_pending_outputs(&mut self) -> Result<(), ClientError> {
        if self.pending_echo_growth.is_some() {
            self.retry_buffered_echo_inputs(false).await?;
        }
        while !self.admission.writes_frozen()
            && let Some((index, prefix)) = self.next_pending_output()
        {
            if self.flush_one_pending_output(index, prefix)?.is_none() {
                break;
            }
            self.retry_buffered_echo_inputs(true).await?;
        }
        if !self.admission.writes_frozen()
            && self.recovery.is_none()
            && !self.active.tx.is_closed()
            && self.next_pending_output().is_none()
        {
            self.progress_full_fifo_echo().await?;
        }
        Ok(())
    }

    /// At the minimum queue size a fully charged input FIFO can leave
    /// exactly 64 KiB free. Shorten only the first sequencing of a DATA
    /// prefix. A retransmission always uses its original frame boundary.
    pub(super) fn deferred_data_prefix(&self, prefix: usize) -> usize {
        let mut prefix = prefix;
        if self.data_budget.current() == 0 && self.streams.totals().replay_bytes == 0 {
            let free = self
                .config
                .limits
                .max_queue_bytes
                .saturating_sub(self.aggregate_retained_bytes());
            // There is no earlier ACK to wait for. If the first DATA
            // would raise the reserve, shorten it enough to retain room
            // for one peer frame. Do not reserve more than the peer could
            // already send under the current bulk limit.
            let peer = free
                .saturating_sub(self.bulk_headroom())
                .min(MAX_PAYLOAD_LEN);
            let room = free
                .saturating_sub(peer)
                .saturating_sub(tunnel_protocol::HEADER_LEN + M2_FEEDBACK_BYTES);
            if room > 0 {
                prefix = prefix.min(room);
            }
        }
        // RESET reasons can leave a few bytes of replay after a DATA ACK.
        // Shorten only in that leftover-reason case; a retained DATA copy
        // must still wait for its ACK rather than spending the remainder.
        let reset_reasons_only =
            self.streams.totals().replay_bytes <= M2_CARRIER_RESERVED_FRAMES * size_of::<u16>();
        if self.data_budget.current() == 0
            && reset_reasons_only
            && prefix > 0
            && !self.deferred_data_fits(prefix)
        {
            let mut low = 0;
            let mut high = prefix;
            while low < high {
                let mid = (low + high).div_ceil(2);
                if self.deferred_data_fits(mid) {
                    low = mid;
                } else {
                    high = mid - 1;
                }
            }
            if low > 0 {
                prefix = low;
            }
        }
        prefix
    }

    /// Whether sequencing `payload` deferred DATA bytes would fit after
    /// the pending charge is lifted and the encoded copy is reserved.
    pub(super) fn deferred_data_fits(&self, payload: usize) -> bool {
        if payload == 0 {
            return false;
        }
        let encoded = payload.saturating_add(tunnel_protocol::HEADER_LEN);
        let charge = encoded.saturating_add(payload);
        let limit = self.config.limits.max_queue_bytes;
        let drainable = charge <= limit.saturating_sub(critical_reserved_bytes(limit))
            && self.streams.totals().replay_bytes == 0;
        let reserved = if self.data_budget.current() == 0 && drainable {
            M2_FEEDBACK_BYTES
        } else {
            self.fresh_bulk_reserve(payload)
        };
        self.retained_without_writer()
            .saturating_sub(payload)
            .saturating_add(charge)
            <= limit.saturating_sub(reserved)
    }

    /// Remove the pending charge before checking the frame's replay and
    /// encoded charges. A refusal restores the original payload in place.
    pub(super) fn flush_one_pending_output(
        &mut self,
        index: usize,
        mut prefix: usize,
    ) -> Result<Option<u64>, ClientError> {
        let mut output = self.pending_outputs.take_at(index);
        let len = output.payload.len();
        if output.kind == FrameKind::Data {
            prefix = self.deferred_data_prefix(prefix);
        }
        self.pending_output_bytes -= prefix;
        match self.emit_output(&mut output.head, Some(prefix)) {
            Ok(()) => {
                let id = output.stream_id;
                // A RESET can overtake a credit-blocked response. Its
                // unsequenced tail, like the head, is now obsolete.
                if output.kind == FrameKind::Data
                    && self.streams.get(&id).is_none_or(|stream| stream.terminal())
                {
                    self.pending_output_bytes -=
                        len - prefix + output.remaining.iter().map(Vec::len).sum::<usize>();
                } else if output.advance(prefix) {
                    self.pending_outputs.restore_at(index, output);
                }
                if index == 0 {
                    self.pending_outputs.refresh_front();
                }
                Ok(Some(id))
            }
            Err(ClientError::QueueLimit) => {
                self.pending_output_bytes += prefix;
                self.pending_outputs.restore_at(index, output);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}
