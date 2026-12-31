use super::*;

impl M2Actor {
    pub(super) fn encode_control_message(message: &ControlMessage) -> Result<Message, ClientError> {
        let bytes =
            encode_control(message).map_err(|error| ClientError::Protocol(error.to_string()))?;
        let text = String::from_utf8(bytes).map_err(|_| {
            ClientError::Protocol("control codec produced non-UTF-8 JSON".to_owned())
        })?;
        Ok(Message::Text(text.into()))
    }

    pub(super) fn require_control_turn(&self) -> Result<(), ClientError> {
        // Preserve the response order established by a deferred OPEN or a
        // previously spilled critical response. Callers that already have a
        // bounded retry path (notably authorization refresh) convert this
        // queue-full result into their retained state.
        if self.pending_open.is_some() || !self.pending_critical_controls.is_empty() {
            return Err(ClientError::QueueLimit);
        }
        Ok(())
    }

    pub(super) fn send_control(
        &self,
        message: ControlMessage,
        deadline: Option<DualDeadline>,
    ) -> Result<(), ClientError> {
        self.require_control_turn()?;
        self.control_queue
            .try_send_with_deadline(self.encode_control_message_for_session(&message)?, deadline)
    }

    /// [`Self::send_control`] for a message that nobody waits for: the writer
    /// leaves it out if it comes to it after `deadline`.
    pub(super) fn send_unless_late(
        &self,
        message: &ControlMessage,
        deadline: DualDeadline,
    ) -> Result<(), ClientError> {
        self.require_control_turn()?;
        self.control_queue
            .try_send_unless_late(self.encode_control_message_for_session(message)?, deadline)
    }

    /// A full writer leaves the batch in place behind critical traffic.
    /// A quiet session flushes even the last short batch on the next tick.
    /// Drain a backlog in this turn when space permits, up to 512 IDs.
    pub(super) fn flush_pending_http_reclaims(&mut self, force: bool) -> Result<(), ClientError> {
        let threshold = if force { 1 } else { M2_RECLAIM_BATCH_THRESHOLD };
        while self.pending_http_reclaims.len() >= threshold {
            let stream_ids = self
                .pending_http_reclaims
                .iter()
                .take(tunnel_protocol::http_open::MAX_RECLAIM_IDS)
                .copied()
                .collect::<Vec<_>>();
            let count = stream_ids.len();
            let notice = ControlMessage::StreamReclaimed(tunnel_protocol::StreamReclaimed {
                message_id: message_id(),
                session_id: self.session.session_id.clone(),
                epoch: self.session.epoch,
                stream_ids,
            });
            match self.send_control(notice, None) {
                Ok(()) => {
                    for _ in 0..count {
                        self.pending_http_reclaims.pop_first();
                    }
                }
                Err(ClientError::QueueLimit) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(super) fn critical_control_deadline(&self) -> Result<DualDeadline, ClientError> {
        DualDeadline::new(
            Instant::now(),
            SystemTime::now(),
            M2_CRITICAL_CONTROL_TIMEOUT,
        )
        .ok_or_else(|| ClientError::Protocol("critical control deadline overflow".to_owned()))
    }

    /// Queue a response that must remain ordered behind a deferred OPEN. The
    /// writer queue stays fixed at its configured bound; only a bounded,
    /// byte-accounted spill is retained while the atomic OPEN pair waits for
    /// two permits. A full spill still fails closed instead of growing with
    /// inbound control traffic. Every spilled response has an absolute
    /// fallback deadline, including responses whose caller did not already
    /// carry an authorization deadline.
    pub(super) fn send_critical_control(
        &mut self,
        message: ControlMessage,
        deadline: Option<DualDeadline>,
    ) -> Result<(), ClientError> {
        self.send_critical_message(self.encode_control_message_for_session(&message)?, deadline)
    }

    pub(super) fn send_critical_message(
        &mut self,
        encoded: Message,
        deadline: Option<DualDeadline>,
    ) -> Result<(), ClientError> {
        if self.pending_open.is_some() || !self.pending_critical_controls.is_empty() {
            let deadline = match deadline {
                Some(deadline) => deadline,
                None => self.critical_control_deadline()?,
            };
            return self.defer_critical_control(encoded, deadline);
        }
        match self
            .control_queue
            .try_send_with_deadline(encoded.clone(), deadline)
        {
            Ok(()) => Ok(()),
            Err(ClientError::QueueLimit) => {
                let deadline = match deadline {
                    Some(deadline) => deadline,
                    None => self.critical_control_deadline()?,
                };
                self.defer_critical_control(encoded, deadline)
            }
            Err(error) => Err(error),
        }
    }

    /// The critical spill's frame bound: the fixed critical allowance plus
    /// one OPEN refusal per retained stream slot (task row M6-C120).
    pub(super) fn pending_critical_control_frame_limit(&self) -> usize {
        M2_PENDING_CRITICAL_CONTROL_FRAMES
            .saturating_add(retained_stream_limit(self.stream_limit()))
    }

    /// The critical spill's byte bound, sized like its frame bound.
    pub(super) fn pending_critical_control_byte_limit(&self) -> usize {
        M2_PENDING_CRITICAL_CONTROL_BYTES
            .max(M2_CRITICAL_READ_HEADROOM_BYTES)
            .saturating_add(
                retained_stream_limit(self.stream_limit())
                    .saturating_mul(M2_PENDING_OPEN_REFUSAL_SPILL_BYTES),
            )
    }

    /// Whether the actor may read the next inbound control message.  One
    /// inbound message spills at most two critical replies of up to one
    /// maximum control frame each, so reading stops while fewer than the
    /// fixed critical allowance of frames, or two maximum frames of bytes,
    /// remain; the writer drains the spill on the deadline tick and reading
    /// resumes (task row M6-C120).
    pub(super) fn control_read_ready(&self) -> bool {
        self.pending_critical_controls
            .len()
            .saturating_add(M2_PENDING_CRITICAL_CONTROL_FRAMES)
            <= self.pending_critical_control_frame_limit()
            && self
                .pending_critical_control_bytes
                .saturating_add(M2_CRITICAL_READ_HEADROOM_BYTES)
                <= self.pending_critical_control_byte_limit()
    }

    pub(super) fn defer_critical_control(
        &mut self,
        message: Message,
        deadline: DualDeadline,
    ) -> Result<(), ClientError> {
        let bytes = message_size(&message);
        if self.pending_critical_controls.len() >= self.pending_critical_control_frame_limit()
            || self
                .pending_critical_control_bytes
                .checked_add(bytes)
                .is_none_or(|total| total > self.pending_critical_control_byte_limit())
        {
            return Err(ClientError::QueueLimit);
        }
        self.pending_critical_control_bytes =
            self.pending_critical_control_bytes.saturating_add(bytes);
        self.pending_critical_controls
            .push_back(PendingCriticalControl {
                message,
                deadline,
                bytes,
            });
        self.control_queue_counts.replies_deferred =
            self.control_queue_counts.replies_deferred.saturating_add(1);
        Ok(())
    }

    pub(super) fn encode_control_message_for_session(
        &self,
        message: &ControlMessage,
    ) -> Result<Message, ClientError> {
        Ok(Message::Text(self.encode_control_text(message)?.into()))
    }

    fn encode_control_text(&self, message: &ControlMessage) -> Result<String, ClientError> {
        let bytes = encode_control_with_roster_limit(message, self.max_roster_entries)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        String::from_utf8(bytes)
            .map_err(|_| ClientError::Protocol("control codec produced non-UTF-8 JSON".to_owned()))
    }

    pub(super) fn encode_open_response(
        &self,
        response: &ControlMessage,
    ) -> Result<Utf8Bytes, ClientError> {
        let mut text = self.encode_control_text(response)?;
        // The journal and the control writer share the same wire bytes.
        // Do not keep the encoder's spare capacity until STREAM_FORGET.
        text.shrink_to_fit();
        Ok(text.into())
    }

    pub(super) fn check_open_response(
        &mut self,
        request_id: &str,
        encoded_len: usize,
    ) -> Result<(), ClientError> {
        self.open_journal
            .response_charge(request_id, encoded_len)
            .map(|_| ())
            .map_err(|error| self.open_response_error(request_id, error))
    }

    pub(super) fn complete_open_journal(
        &mut self,
        request_id: &str,
        response: Utf8Bytes,
    ) -> Result<(), ClientError> {
        self.open_journal
            .complete(request_id, response)
            .map_err(|error| self.open_response_error(request_id, error))
    }

    fn open_response_error(&mut self, request_id: &str, error: OpenJournalError) -> ClientError {
        match error {
            OpenJournalError::Capacity | OpenJournalError::TombstoneCapacity => {
                self.open_retention_failure(request_id)
            }
            OpenJournalError::ConflictingMessage
            | OpenJournalError::MissingMessage
            | OpenJournalError::ConflictingResponse => {
                ClientError::Protocol("OPEN journal rejected its response transition".to_owned())
            }
        }
    }

    pub(super) fn open_retention_failure(&mut self, request_id: &str) -> ClientError {
        match self.open_journal.compact(request_id) {
            Ok(()) => ClientError::OpenRetentionFull,
            Err(_) => ClientError::Protocol("OPEN journal retention transition failed".to_owned()),
        }
    }

    /// Inspect deferred critical controls for expiry even while a pending OPEN
    /// remains the head. Enqueue them only after that atomic pair is admitted,
    /// preserving inbound response order and preventing one-slot
    /// PONG/rotation replies from starving the two-slot OPEN reservation;
    /// expired spill is reported as a bounded control failure rather than
    /// being reported as delivered.
    pub(super) fn flush_pending_critical_controls(&mut self) -> Result<(), ClientError> {
        loop {
            if let Some(pending) = self
                .pending_critical_controls
                .pop_front_if(|pending| pending.deadline.expired())
            {
                self.pending_critical_control_bytes = self
                    .pending_critical_control_bytes
                    .saturating_sub(pending.bytes);
                return Err(ClientError::Transport {
                    scope: "control response",
                    detail: "critical response deadline expired".to_owned(),
                });
            }
            if self.pending_open.is_some() {
                return Ok(());
            }
            let Some(pending) = self.pending_critical_controls.pop_front() else {
                return Ok(());
            };
            match self
                .control_queue
                .try_send_with_deadline(pending.message.clone(), Some(pending.deadline))
            {
                Ok(()) => {
                    self.pending_critical_control_bytes = self
                        .pending_critical_control_bytes
                        .saturating_sub(pending.bytes);
                }
                Err(ClientError::QueueLimit) => {
                    self.pending_critical_controls.push_front(pending);
                    return Ok(());
                }
                Err(error) => {
                    self.pending_critical_control_bytes = self
                        .pending_critical_control_bytes
                        .saturating_sub(pending.bytes);
                    return Err(error);
                }
            }
        }
    }

    pub(super) fn is_rotation_journal_message(message: &ControlMessage) -> bool {
        matches!(
            message,
            ControlMessage::DataReady(_)
                | ControlMessage::RotatePrepare(_)
                | ControlMessage::RotateQuiesce(_)
                | ControlMessage::RotateFrozen(_)
                | ControlMessage::RotateDrained(_)
                | ControlMessage::RotateCommit(_)
                | ControlMessage::RotateCommitted(_)
                | ControlMessage::RotateRetire(_)
                | ControlMessage::RotateRetired(_)
                | ControlMessage::RotateComplete(_)
                | ControlMessage::RotateAbort(_)
                | ControlMessage::RotateAborted(_)
        )
    }

    pub(super) fn should_journal_rotation(&self, message: &ControlMessage) -> bool {
        if !Self::is_rotation_journal_message(message) {
            return false;
        }
        match message {
            // Recovery has its own immutable episode journal.  A recovery
            // candidate must not leave a normal-rotation journal anchored to
            // its greater generation after the episode returns to Active.
            ControlMessage::RotatePrepare(prepare) => matches!(
                &prepare.attachment_purpose,
                DataAttachmentPurpose::RotationCandidate
            ),
            // A late readiness for a recovery candidate this episode already
            // released is not an ordinary rotation message either: it goes
            // unjournaled to `handle_candidate_ready`, which ignores exactly
            // that carrier (task row M7-C99).
            ControlMessage::DataReady(ready) => {
                !self.is_recovery_rotation_message(message)
                    && !self.is_released_recovery_candidate_ready(ready)
                    && !self.is_closed_rotation_candidate_ready(ready)
                    && !self.is_park_wake_ready(ready)
            }
            _ => true,
        }
    }

    /// A DATA_READY naming a recovery candidate that this episode has already
    /// closed.  The relay attaches a recovery candidate and queues its
    /// DATA_READY on the control socket; the candidate's data socket can be
    /// lost before its handshake response reaches this connector, and that
    /// loss travels on a different socket, so it can be observed first.  The
    /// readiness is then late, not foreign.
    pub(super) fn is_released_recovery_candidate_ready(&self, ready: &DataReady) -> bool {
        self.pending_candidate.is_none()
            && self.recovery.is_some()
            && ready.session_id == self.session.session_id
            && ready.epoch == self.session.epoch
            && self
                .closed_for_recovery
                .contains_key(ready.connection_id.as_str())
    }

    /// A DATA_READY naming the rotation candidate this attempt has already
    /// closed and is holding for the owner's ROTATE_ABORT.  A relay queues a
    /// candidate's DATA_READY on the control socket before it attaches the
    /// candidate, so a candidate that attached and was then lost has its
    /// readiness in flight on another socket, and the loss can be observed
    /// first: by `poll_unattached_candidate`, or by a dial that failed after
    /// a relay redeemed its ticket.  The readiness is then late, not
    /// foreign.  It must name the held closure's generation and connection
    /// and answer this attempt's ROTATE_PREPARE; nothing is remembered for
    /// it beyond the closure and the PREPARE ID the attempt already holds,
    /// and both go when the attempt ends.
    pub(super) fn is_closed_rotation_candidate_ready(&self, ready: &DataReady) -> bool {
        self.pending_candidate.is_none()
            && ready.session_id == self.session.session_id
            && ready.epoch == self.session.epoch
            && self
                .pending_candidate_close
                .as_ref()
                .is_some_and(|(attempt, _)| {
                    ready.generation == attempt.new_generation
                        && ready.connection_id == attempt.new_connection_id
                        && self
                            .rotation
                            .attempt_status()
                            .is_some_and(|s| s.identity == attempt)
                })
            && self.rotation_prepare_message_id.as_deref() == Some(ready.reply_to.as_str())
    }

    pub(super) fn is_recovery_rotation_message(&self, message: &ControlMessage) -> bool {
        match message {
            ControlMessage::RotatePrepare(prepare) => matches!(
                &prepare.attachment_purpose,
                DataAttachmentPurpose::Recovery { .. }
            ),
            ControlMessage::DataReady(ready) => {
                let active = self.pending_candidate.as_ref().is_some_and(|pending| {
                    pending.recovery
                        && pending.attempt.new_generation == ready.generation
                        && pending.attempt.new_connection_id == ready.connection_id
                        && pending.prepare_message_id == ready.reply_to
                });
                let completed = self.completed_recovery.as_ref().is_some_and(|recovery| {
                    recovery
                        .progress
                        .prepare_message_id()
                        .is_some_and(|prepare_id| prepare_id == ready.reply_to)
                        && recovery.begin.attempt.new_generation == ready.generation
                        && recovery.begin.attempt.new_connection_id == ready.connection_id
                });
                active || completed
            }
            _ => false,
        }
    }

    pub(super) fn rotation_message_attempt(
        &self,
        message: &ControlMessage,
    ) -> Option<RotationAttemptIdentity> {
        match message {
            ControlMessage::RotatePrepare(value) => Some(value.attempt.clone()),
            ControlMessage::RotateQuiesce(value) => Some(value.attempt.clone()),
            ControlMessage::RotateFrozen(value) => Some(value.attempt.clone()),
            ControlMessage::RotateDrained(value) => Some(value.attempt.clone()),
            ControlMessage::RotateCommit(value) => Some(value.attempt.clone()),
            ControlMessage::RotateCommitted(value) => Some(value.attempt.clone()),
            ControlMessage::RotateRetire(value) => Some(value.attempt.clone()),
            ControlMessage::RotateRetired(value) => Some(value.attempt.clone()),
            ControlMessage::RotateComplete(value) => Some(value.attempt.clone()),
            ControlMessage::RotateAbort(value) => Some(value.attempt.clone()),
            ControlMessage::RotateAborted(value) => Some(value.attempt.clone()),
            _ => None,
        }
    }

    pub(super) fn rotation_message_remaining(message: &ControlMessage) -> Option<u64> {
        match message {
            ControlMessage::RotatePrepare(value) => Some(value.remaining_ms),
            ControlMessage::RotateQuiesce(value) => Some(value.remaining_ms),
            ControlMessage::RotateAbort(value) => Some(value.remaining_ms),
            _ => None,
        }
    }

    pub(super) fn validate_rotation_deadline(
        &self,
        message: &ControlMessage,
        scope: RotationJournalScope,
    ) -> Result<(), ClientError> {
        let Some(remaining_ms) = Self::rotation_message_remaining(message) else {
            return Ok(());
        };
        let now = self.now_ms();
        if remaining_ms == 0 {
            return Err(ClientError::Protocol(
                "rotation message has an empty remaining deadline".to_owned(),
            ));
        }
        let _deadline = match scope {
            RotationJournalScope::Active => self
                .rotation_journal_deadline_ms
                .or_else(|| self.rotation.attempt_status().map(|a| a.deadline_ms))
                .or_else(|| match message {
                    ControlMessage::RotatePrepare(prepare) => {
                        self.rotation_deadline_cap(now, prepare.remaining_ms)
                    }
                    _ => None,
                }),
            RotationJournalScope::Completed => self
                .completed_rotation
                .as_ref()
                .map(|completed| completed.deadline_ms),
        }
        .ok_or_else(|| {
            ClientError::Protocol("rotation message has no immutable deadline".to_owned())
        })?;
        // `remaining_ms` is measured by the sender and can be slightly later
        // than this actor's monotonic sample after transit.  The journal's
        // first local deadline remains authoritative; later values are never
        // used to extend it.  Only the first PREPARE needs an overflow check
        // because it establishes that immutable local deadline.
        if matches!(message, ControlMessage::RotatePrepare(_))
            && self.rotation_journal_deadline_ms.is_none()
            && self.rotation.attempt_status().is_none()
        {
            self.rotation_deadline_cap(now, remaining_ms)
                .ok_or_else(|| {
                    ClientError::Protocol("rotation message deadline overflow".to_owned())
                })?;
        }
        Ok(())
    }

    pub(super) fn rotation_deadline_cap(&self, now_ms: u64, remaining_ms: u64) -> Option<u64> {
        now_ms.checked_add(remaining_ms.min(self.rotation.config().overlap_timeout_ms))
    }

    /// Validate the complete physical/session identity before the message ID
    /// enters the rotation journal.  This keeps a stale message from filling
    /// the bounded journal and, more importantly, prevents a duplicate ID from
    /// being used to bypass a newer attempt's phase checks.
    pub(super) fn rotation_journal_scope(
        &self,
        message: &ControlMessage,
    ) -> Result<RotationJournalScope, ClientError> {
        let now = self.now_ms();
        if let ControlMessage::DataReady(ready) = message {
            if ready.session_id != self.session.session_id || ready.epoch != self.session.epoch {
                return Err(ClientError::Protocol(
                    "DATA_READY session identity mismatch".to_owned(),
                ));
            }
            if let Some(pending) = self.pending_candidate.as_ref()
                && ready.generation == pending.attempt.new_generation
                && ready.connection_id == pending.attempt.new_connection_id
                && ready.reply_to == pending.prepare_message_id
                && self
                    .rotation
                    .status()
                    .attempt
                    .as_ref()
                    .is_some_and(|attempt| attempt == &pending.attempt)
            {
                return Ok(RotationJournalScope::Active);
            }
            if let Some(completed) = self.completed_rotation.as_ref()
                && now < completed.deadline_ms
                && ready.generation == completed.attempt.new_generation
                && ready.connection_id == completed.attempt.new_connection_id
                && completed
                    .prepare_message_id
                    .as_deref()
                    .is_some_and(|prepare_id| prepare_id == ready.reply_to)
            {
                return Ok(RotationJournalScope::Completed);
            }
            return Err(ClientError::Protocol(
                "DATA_READY does not bind a known rotation candidate".to_owned(),
            ));
        }

        let attempt = self.rotation_message_attempt(message).ok_or_else(|| {
            ClientError::Protocol("rotation journal received an untyped message".to_owned())
        })?;
        if attempt.session_id != self.session.session_id
            || attempt.epoch != self.session.epoch
            || attempt.owner_id.as_str() != self.owner_id.as_ref()
        {
            return Err(ClientError::Protocol(
                "rotation message session identity mismatch".to_owned(),
            ));
        }
        if let Some(completed) = self.completed_rotation.as_ref()
            && completed.attempt == attempt
        {
            if now >= completed.deadline_ms {
                return Err(ClientError::Protocol(
                    "rotation duplicate arrived after its retention deadline".to_owned(),
                ));
            }
            return Ok(RotationJournalScope::Completed);
        }
        if self
            .rotation
            .status()
            .attempt
            .as_ref()
            .is_some_and(|current| current == &attempt)
        {
            return Ok(RotationJournalScope::Active);
        }

        // The first PREPARE arrives while RotationState is still Active; it
        // is the message that creates the state-machine attempt.
        if matches!(message, ControlMessage::RotatePrepare(_))
            && self.rotation.phase() == RotationPhase::Active
            && attempt.old_generation == self.rotation.active_generation()
            && attempt.old_connection_id == self.rotation.active_connection_id()
        {
            if self
                .completed_rotation
                .as_ref()
                .is_some_and(|completed| now < completed.deadline_ms)
            {
                return Err(ClientError::Protocol(
                    "previous rotation journal is still retained".to_owned(),
                ));
            }
            return Ok(RotationJournalScope::Active);
        }
        Err(ClientError::Protocol(
            "rotation message does not bind the active attempt".to_owned(),
        ))
    }

    pub(super) fn observe_rotation_message(
        &mut self,
        message: &ControlMessage,
        scope: RotationJournalScope,
    ) -> Result<JournalObservation, ClientError> {
        let canonical = CanonicalRequest::new(message, self.max_roster_entries)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let now = self.now_ms();
        match scope {
            RotationJournalScope::Completed => {
                let completed = self.completed_rotation.as_mut().ok_or_else(|| {
                    ClientError::Protocol("completed rotation journal disappeared".to_owned())
                })?;
                completed
                    .journal
                    .observe_request(canonical, now)
                    .map_err(|error| {
                        ClientError::Protocol(format!("rotation journal rejected: {error}"))
                    })
            }
            RotationJournalScope::Active => {
                let attempt = self
                    .rotation_message_attempt(message)
                    .or_else(|| {
                        self.pending_candidate
                            .as_ref()
                            .map(|pending| pending.attempt.clone())
                    })
                    .ok_or_else(|| {
                        ClientError::Protocol(
                            "active rotation message has no attempt identity".to_owned(),
                        )
                    })?;
                if let Some(existing) = self.rotation_journal_attempt.as_ref()
                    && existing != &attempt
                {
                    return Err(ClientError::Protocol(
                        "rotation journal attempt changed".to_owned(),
                    ));
                }
                if self.rotation_journal.is_none() {
                    // A stale completed tombstone may safely be released only
                    // when its immutable overlap deadline has elapsed.
                    if self
                        .completed_rotation
                        .as_ref()
                        .is_some_and(|completed| now >= completed.deadline_ms)
                    {
                        self.completed_rotation = None;
                    }
                    let deadline = self
                        .rotation_journal_deadline_ms
                        .or_else(|| self.rotation.attempt_status().map(|a| a.deadline_ms))
                        .or_else(|| match message {
                            ControlMessage::RotatePrepare(prepare) => {
                                self.rotation_deadline_cap(now, prepare.remaining_ms)
                            }
                            _ => None,
                        })
                        .ok_or_else(|| {
                            ClientError::Protocol(
                                "rotation journal has no immutable deadline".to_owned(),
                            )
                        })?;
                    if deadline <= now {
                        return Err(ClientError::Protocol(
                            "rotation journal deadline already expired".to_owned(),
                        ));
                    }
                    let max_bytes = self.config.limits.max_queue_bytes.min(4 * 1024 * 1024);
                    let journal =
                        ControlJournal::new(MAX_JOURNAL_ENTRIES, max_bytes, now, deadline)
                            .map_err(|error| {
                                ClientError::Protocol(format!(
                                    "rotation journal unavailable: {error}"
                                ))
                            })?;
                    self.rotation_journal = Some(journal);
                    self.rotation_journal_attempt = Some(attempt);
                    self.rotation_journal_deadline_ms = Some(deadline);
                }
                self.rotation_journal
                    .as_mut()
                    .expect("rotation journal initialized above")
                    .observe_request(canonical, now)
                    .map_err(|error| {
                        ClientError::Protocol(format!("rotation journal rejected: {error}"))
                    })
            }
        }
    }

    fn journal_text(bytes: bytes::Bytes) -> Result<Message, ClientError> {
        let text = bytes
            .try_into()
            .map_err(|_| ClientError::Protocol("invalid control journal encoding".to_owned()))?;
        Ok(Message::Text(text))
    }

    /// Complete before publishing. The control writer and journal share
    /// the validated UTF-8 encoding, including when the writer has to wait.
    pub(super) fn journal_reply(
        journal: Option<&mut ControlJournal>,
        request_id: &str,
        response: &ControlMessage,
        maximum: usize,
        now: u64,
    ) -> Result<Message, ClientError> {
        let journal =
            journal.ok_or_else(|| ClientError::Protocol("missing control journal".to_owned()))?;
        let encoded = encode_control_with_roster_limit(response, maximum)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let bytes = journal
            .complete_owned(request_id, encoded, now)
            .map_err(|error| {
                ClientError::Protocol(format!("control journal completion failed: {error}"))
            })?;
        Self::journal_text(bytes)
    }

    pub(super) fn send_rotation_reply(
        &mut self,
        request_id: &str,
        response: ControlMessage,
    ) -> Result<(), ClientError> {
        let now = self.now_ms();
        let reply = Self::journal_reply(
            self.rotation_journal.as_mut(),
            request_id,
            &response,
            self.max_roster_entries,
            now,
        )?;
        self.send_critical_message(reply, None)
    }

    pub(super) fn resend_rotation_reply(
        &mut self,
        message_id: &str,
        scope: RotationJournalScope,
    ) -> Result<(), ClientError> {
        let now = self.now_ms();
        let journal = match scope {
            RotationJournalScope::Active => self.rotation_journal.as_mut(),
            RotationJournalScope::Completed => self
                .completed_rotation
                .as_mut()
                .map(|done| &mut done.journal),
        };
        let bytes = journal
            .ok_or_else(|| ClientError::Protocol("missing rotation journal".to_owned()))?
            .response_bytes(message_id, now)
            .map_err(|error| ClientError::Protocol(error.to_string()))?
            .ok_or_else(|| ClientError::Protocol("missing completed rotation reply".to_owned()))?;
        if !bytes.is_empty() {
            let reply = Self::journal_text(bytes.clone())?;
            self.send_critical_message(reply, None)?;
        }
        Ok(())
    }

    pub(super) fn finish_rotation_tombstone(&mut self) -> Result<(), ClientError> {
        let Some(journal) = self.rotation_journal.take() else {
            return Ok(());
        };
        let attempt = self.rotation_journal_attempt.take().ok_or_else(|| {
            ClientError::Protocol("rotation journal lost its attempt identity".to_owned())
        })?;
        let deadline_ms = self.rotation_journal_deadline_ms.take().ok_or_else(|| {
            ClientError::Protocol("rotation journal lost its deadline".to_owned())
        })?;
        if self
            .completed_rotation
            .as_ref()
            .is_some_and(|completed| self.now_ms() < completed.deadline_ms)
        {
            return Err(ClientError::Protocol(
                "completed rotation journal would be evicted before its deadline".to_owned(),
            ));
        }
        let prepare_message_id = self.rotation_prepare_message_id.take();
        self.phase_ids.clear();
        self.completed_rotation = Some(RotationJournalTombstone {
            attempt,
            deadline_ms,
            prepare_message_id,
            journal,
        });
        Ok(())
    }

    pub(super) fn rotation_journal_expired(&self) -> bool {
        self.rotation_journal_deadline_ms
            .is_some_and(|deadline_ms| self.now_ms() >= deadline_ms)
    }

    pub(super) fn actor_deadline(&self, deadline_ms: u64) -> tokio::time::Instant {
        self.rotation_started
            .checked_add(Duration::from_millis(deadline_ms))
            .unwrap_or(self.rotation_started)
            .into()
    }

    pub(super) fn rotation_close_deadline(&self) -> tokio::time::Instant {
        self.actor_deadline(
            self.rotation_journal_deadline_ms
                .or_else(|| self.rotation.attempt_status().map(|a| a.deadline_ms))
                .unwrap_or_default(),
        )
    }

    /// Whether a message for the current attempt is still taken after the
    /// attempt's journal has expired. The switch is long done by then.
    ///
    /// * ROTATE_COMPLETE: the owner sends it late when it had to force the
    ///   retirement, or when its control queue was full. It cannot be a
    ///   duplicate. The first one ends the attempt, and a second then names
    ///   no active attempt.
    /// * ROTATE_RETIRE: it was sent in time and read late. It only closes the
    ///   old connection, which the deadline does anyway, so a repeat changes
    ///   nothing.
    ///
    /// Their handlers check the attempt, reply target and snapshot as usual.
    pub(super) fn is_taken_past_the_deadline(message: &ControlMessage) -> bool {
        matches!(
            message,
            ControlMessage::RotateRetire(_) | ControlMessage::RotateComplete(_)
        )
    }

    pub(super) async fn handle_rotation_control(
        &mut self,
        message: ControlMessage,
    ) -> Result<(), ClientError> {
        let scope = self.rotation_journal_scope(&message)?;
        if scope == RotationJournalScope::Active
            && Self::is_taken_past_the_deadline(&message)
            && self.rotation_journal_expired()
        {
            let completes = matches!(message, ControlMessage::RotateComplete(_));
            self.handle_control_unjournaled(message).await?;
            if completes {
                self.finish_rotation_tombstone()?;
            }
            return Ok(());
        }
        self.validate_rotation_deadline(&message, scope)?;
        let observation = self.observe_rotation_message(&message, scope)?;
        match observation {
            JournalObservation::CompletedDuplicate => {
                self.resend_rotation_reply(message.message_id(), scope)?;
                return Ok(());
            }
            JournalObservation::PendingDuplicate => return Ok(()),
            JournalObservation::New => {
                if scope == RotationJournalScope::Completed {
                    return Err(ClientError::Protocol(
                        "new message arrived for a completed rotation".to_owned(),
                    ));
                }
            }
        }
        let request_id = message.message_id().to_owned();
        let barrier = matches!(
            message,
            ControlMessage::RotateQuiesce(_) | ControlMessage::RotateFrozen(_)
        );
        let retire = matches!(message, ControlMessage::RotateRetire(_));
        let late_allowed = Self::is_taken_past_the_deadline(&message);
        let finish = matches!(
            message,
            ControlMessage::RotateComplete(_) | ControlMessage::RotateAborted(_)
        );
        self.handle_control_unjournaled(message).await?;
        // A barrier/drain or a pending retirement can still owe an answer.
        // Closing the old carrier may also have crossed the deadline.
        // Complete a one-way message only if no handler wrote a reply.
        let pending_reply = barrier || (retire && self.pending_retire.is_some());
        let expired = late_allowed && self.rotation_journal_expired();
        if !pending_reply && !expired {
            let now = self.now_ms();
            self.rotation_journal
                .as_mut()
                .ok_or_else(|| {
                    ClientError::Protocol("rotation response was not journaled".to_owned())
                })?
                .complete_unanswered(&request_id, now)
                .map_err(|error| {
                    ClientError::Protocol(format!("rotation journal completion failed: {error}"))
                })?;
        }
        if finish {
            self.finish_rotation_tombstone()?;
        }
        Ok(())
    }

    /// Observe a fully validated recovery request before mutating any actor
    /// state.  The journal has the same immutable episode deadline as the
    /// rotation state and retains bounded canonical fingerprints so a retry
    /// can be answered without applying its effects a second time.
    pub(super) fn observe_recovery_message(
        &mut self,
        message: &ControlMessage,
        deadline_ms: u64,
    ) -> Result<JournalObservation, ClientError> {
        let canonical = CanonicalRequest::new(message, self.max_roster_entries)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let now = self.now_ms();
        if self.control_journal.is_none() {
            let max_bytes = self.config.limits.max_queue_bytes.min(4 * 1024 * 1024);
            self.control_journal = Some(
                ControlJournal::new(MAX_JOURNAL_ENTRIES, max_bytes, now, deadline_ms).map_err(
                    |error| ClientError::Protocol(format!("control journal unavailable: {error}")),
                )?,
            );
        }
        self.control_journal
            .as_mut()
            .expect("control journal was initialized above")
            .observe_request(canonical, now)
            .map_err(|error| ClientError::Protocol(format!("control journal rejected: {error}")))
    }

    pub(super) fn complete_recovery_message(
        &mut self,
        request_id: &str,
        encoded: &[u8],
    ) -> Result<(), ClientError> {
        let now = self.now_ms();
        let Some(journal) = self.control_journal.as_mut() else {
            return Err(ClientError::Protocol(
                "recovery response was not journaled".to_owned(),
            ));
        };
        journal.complete(request_id, encoded, now).map_err(|error| {
            ClientError::Protocol(format!("control journal completion failed: {error}"))
        })
    }

    pub(super) fn recovery_rotation_scope(
        &self,
        message: &ControlMessage,
    ) -> Result<RotationJournalScope, ClientError> {
        let now = self.now_ms();
        match message {
            ControlMessage::RotatePrepare(prepare) => {
                let DataAttachmentPurpose::Recovery {
                    episode_id,
                    attempt_no,
                    closure_digest,
                } = &prepare.attachment_purpose
                else {
                    return Err(ClientError::Protocol(
                        "ordinary rotation message entered recovery journal".to_owned(),
                    ));
                };
                if let Some(recovery) = self.recovery.as_ref()
                    && now < recovery.deadline_ms
                    && prepare.attempt == recovery.begin.attempt
                    && prepare.reply_to == recovery.local_closed.message_id.as_str()
                    && episode_id == &recovery.begin.episode_id
                    && *attempt_no == recovery.begin.attempt_no
                    && recovery.progress.combined_digest() == Some(closure_digest.as_str())
                {
                    return Ok(RotationJournalScope::Active);
                }
                if let Some(recovery) = self.completed_recovery.as_ref()
                    && now < recovery.deadline_ms
                    && prepare.attempt == recovery.begin.attempt
                    && prepare.reply_to == recovery.local_closed.message_id.as_str()
                    && episode_id == &recovery.begin.episode_id
                    && *attempt_no == recovery.begin.attempt_no
                    && recovery.progress.combined_digest() == Some(closure_digest.as_str())
                {
                    return Ok(RotationJournalScope::Completed);
                }
                Err(ClientError::Protocol(
                    "recovery candidate PREPARE does not bind the episode".to_owned(),
                ))
            }
            ControlMessage::DataReady(ready) => {
                if ready.session_id != self.session.session_id || ready.epoch != self.session.epoch
                {
                    return Err(ClientError::Protocol(
                        "recovery DATA_READY session identity mismatch".to_owned(),
                    ));
                }
                if let Some(pending) = self.pending_candidate.as_ref()
                    && pending.recovery
                    && pending.attempt.new_generation == ready.generation
                    && pending.attempt.new_connection_id == ready.connection_id
                    && pending.prepare_message_id == ready.reply_to
                    && self
                        .recovery
                        .as_ref()
                        .is_some_and(|recovery| now < recovery.deadline_ms)
                {
                    return Ok(RotationJournalScope::Active);
                }
                if let Some(recovery) = self.completed_recovery.as_ref()
                    && now < recovery.deadline_ms
                    && recovery.begin.attempt.new_generation == ready.generation
                    && recovery.begin.attempt.new_connection_id == ready.connection_id
                    && recovery
                        .progress
                        .prepare_message_id()
                        .is_some_and(|prepare_id| prepare_id == ready.reply_to)
                {
                    return Ok(RotationJournalScope::Completed);
                }
                Err(ClientError::Protocol(
                    "recovery DATA_READY does not bind the candidate".to_owned(),
                ))
            }
            _ => Err(ClientError::Protocol(
                "unexpected recovery rotation message".to_owned(),
            )),
        }
    }

    pub(super) async fn handle_recovery_rotation_control(
        &mut self,
        message: ControlMessage,
    ) -> Result<(), ClientError> {
        let scope = self.recovery_rotation_scope(&message)?;
        let deadline_ms = match scope {
            RotationJournalScope::Active => self
                .recovery
                .as_ref()
                .map(|recovery| recovery.deadline_ms)
                .ok_or_else(|| {
                    ClientError::Protocol("active recovery journal disappeared".to_owned())
                })?,
            RotationJournalScope::Completed => self
                .completed_recovery
                .as_ref()
                .map(|recovery| recovery.deadline_ms)
                .ok_or_else(|| {
                    ClientError::Protocol("completed recovery journal disappeared".to_owned())
                })?,
        };
        let observation = self.observe_recovery_message(&message, deadline_ms)?;
        match observation {
            JournalObservation::CompletedDuplicate | JournalObservation::PendingDuplicate => {
                return Ok(());
            }
            JournalObservation::New if scope == RotationJournalScope::Completed => {
                return Err(ClientError::Protocol(
                    "new message arrived for a completed recovery candidate".to_owned(),
                ));
            }
            JournalObservation::New => {}
        }
        let request_id = message.message_id().to_owned();
        self.handle_control_unjournaled(message).await?;
        self.complete_recovery_message(&request_id, &[])
    }

    pub(super) fn resend_recovery_reply(
        &mut self,
        message: &ControlMessage,
    ) -> Result<(), ClientError> {
        let recovery = self.recovery.as_ref().or(self.completed_recovery.as_ref());
        let Some(recovery) = recovery else {
            return Ok(());
        };
        match message {
            ControlMessage::RecoveryBegin(_) => {
                let reply = ControlMessage::RecoveryClosed(recovery.local_closed.clone());
                self.send_critical_control(reply, None)?;
            }
            ControlMessage::Resume(resume) => {
                let index = resume.direction.index();
                let sent = match resume.stage {
                    ResumeStage::Snapshot => recovery.progress.snapshot_replied(index),
                    ResumeStage::Ready => recovery.progress.ready_replied(index),
                };
                if sent {
                    // The request fingerprint and stage were checked before
                    // replay. Use the exact bytes accepted by the first writer.
                    let now = self.now_ms();
                    let bytes = self
                        .control_journal
                        .as_mut()
                        .ok_or_else(|| {
                            ClientError::Protocol("missing recovery journal".to_owned())
                        })?
                        .response_bytes(&resume.message_id, now)
                        .map_err(|error| ClientError::Protocol(error.to_string()))?
                        .ok_or_else(|| {
                            ClientError::Protocol("missing recovery reply".to_owned())
                        })?;
                    let reply = Self::journal_text(bytes.clone())?;
                    self.send_critical_message(reply, None)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) async fn handle_control_message(
        &mut self,
        message: Message,
    ) -> Result<(), ClientError> {
        match message {
            Message::Text(text) => {
                let control =
                    decode_control_with_roster_limit(text.as_bytes(), self.max_roster_entries)
                        .map_err(|error| ClientError::Protocol(error.to_string()))?;
                self.handle_control(control).await
            }
            Message::Binary(_) => Err(ClientError::Protocol(
                "binary message on control socket".to_owned(),
            )),
            // The WebSocket layer has already queued the Pong ("Who answers
            // the relay's WebSocket Ping", above).  Nothing is sent from here.
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => Ok(()),
            Message::Close(_) => Err(self.control_lost_error("control socket closed".to_owned())),
        }
    }

    /// Classify a lost control socket.  Outside recovery it is the generic
    /// control transport failure.  During a retained recovery episode the
    /// coordinator (relay) is the only endpoint that can end the episode,
    /// for example after the last permitted candidate attempt failed, so
    /// the terminal diagnostic must keep the original data-carrier trigger
    /// and the attempt number instead of collapsing into an anonymous
    /// control failure that looks like a fresh abnormal close.
    /// The control socket passed its receive deadline: counted, published,
    /// and a retryable transport error whatever else the session was doing.
    pub(super) fn control_silent_error(&mut self) -> ClientError {
        self.socket_receive_timeouts = self.socket_receive_timeouts.saturating_add(1);
        self.publish_status();
        ClientError::Transport {
            scope: crate::DEVICE_SOCKET_SILENT_SCOPE,
            detail: format!(
                "no frame arrived on the control socket for {} s after the relay's keepalive started",
                crate::DEVICE_SOCKET_RECEIVE_TIMEOUT.as_secs()
            ),
        }
    }

    pub(super) fn control_lost_error(&self, detail: String) -> ClientError {
        if let Some(scope) = self.relay_stopping {
            return ClientError::Transport { scope, detail };
        }
        let Some(recovery) = self.recovery.as_ref() else {
            return ClientError::Transport {
                scope: "control read",
                detail,
            };
        };
        let detail =
            self.retained_recovery_detail("control socket closed during retained recovery");
        ClientError::Transport {
            scope: "retained recovery",
            detail: format!("{detail}; recovery_attempt={}", recovery.begin.attempt_no),
        }
    }

    pub(super) async fn handle_control(
        &mut self,
        message: ControlMessage,
    ) -> Result<(), ClientError> {
        // M6-06: a `test-hooks` build can drop a named inbound rotation step
        // so the shutdown gate can pin a phase; a constant `false` otherwise.
        if crate::rotation_hooks::holds(message.kind_name()) {
            return Ok(());
        }
        if self.is_recovery_rotation_message(&message) {
            return self.handle_recovery_rotation_control(message).await;
        }
        if self.should_journal_rotation(&message) {
            return self.handle_rotation_control(message).await;
        }
        self.handle_control_unjournaled(message).await
    }

    pub(super) async fn handle_control_unjournaled(
        &mut self,
        message: ControlMessage,
    ) -> Result<(), ClientError> {
        match message {
            ControlMessage::Open(open) => self.handle_open(open),
            ControlMessage::AuthorizationConfirmed(confirmed) => {
                self.handle_authorization_confirmed(confirmed).await
            }
            ControlMessage::AuthorizationInvalidated(invalidated) => {
                self.handle_authorization_invalidated(invalidated).await
            }
            ControlMessage::Cancel(cancel) => self.handle_cancel(cancel).await,
            ControlMessage::Ping(ping) => self.handle_ping(ping),
            ControlMessage::DataReady(ready) => self.handle_candidate_ready(ready).await,
            ControlMessage::RotatePrepare(prepare) => self.handle_rotate_prepare(prepare).await,
            ControlMessage::RotateQuiesce(quiesce) => self.handle_rotate_quiesce(quiesce),
            ControlMessage::RotateFrozen(frozen) => self.handle_rotate_frozen(frozen),
            ControlMessage::RotateDrained(drained) => self.handle_rotate_drained(drained),
            ControlMessage::RotateCommit(commit) => self.handle_rotate_commit(commit).await,
            ControlMessage::RotateCommitted(committed) => self.handle_rotate_committed(committed),
            ControlMessage::RotateRetire(retire) => self.handle_rotate_retire(retire).await,
            ControlMessage::RotateRetired(retired) => self.handle_rotate_retired(retired),
            ControlMessage::RotateComplete(complete) => self.handle_rotate_complete(complete).await,
            ControlMessage::RotateAbort(abort) => self.handle_rotate_abort(abort).await,
            ControlMessage::RotateAborted(aborted) => self.handle_rotate_aborted(aborted).await,
            ControlMessage::Resume(resume) => self.handle_resume(resume).await,
            ControlMessage::Resumed(resumed) => self.handle_resumed(resumed),
            ControlMessage::GoAway(goaway) => {
                if goaway.session_id == self.session.session_id
                    && goaway.epoch == self.session.epoch
                {
                    self.apply_admission(AdmissionEvent::GoAway);
                }
                Ok(())
            }
            // The relay's last words on a session, before it closes it.  What
            // it still has queued for this device may follow on the data
            // socket, so the session goes on until then.
            ControlMessage::Rejected(rejected) => {
                if cfg!(feature = "rolling-update")
                    && rejected.operation_id == "session"
                    && rejected.session_id == self.session.session_id
                    && rejected.epoch == self.session.epoch
                {
                    self.relay_stopping = match rejected.code.as_str() {
                        RELAY_STOPPING_CODE => Some(crate::RELAY_STOPPING_SCOPE),
                        RELAY_LET_GO_CODE => Some(crate::RELAY_LET_GO_SCOPE),
                        _ => self.relay_stopping,
                    };
                }
                Ok(())
            }
            ControlMessage::Welcome(_)
            | ControlMessage::Opened(_)
            | ControlMessage::Hello(_)
            | ControlMessage::Pong(_)
            | ControlMessage::AuthorizationChallenge(_) => Ok(()),
            ControlMessage::StreamForget(forget) => self.handle_stream_forget(forget),
            ControlMessage::HttpStreamForget(message) => {
                self.handle_stream_forget_with_ack(message.forget, Some(message.ack))
            }
            // STREAM_RECLAIMED is connector-to-owner only. A notice arriving
            // on this control socket is a reverse-direction protocol error;
            // it is never treated as an acknowledgement or replay input.
            ControlMessage::StreamReclaimed(_) => Err(ClientError::Protocol(
                "connector received an unsolicited STREAM_RECLAIMED".to_owned(),
            )),
            ControlMessage::HttpOpenOffer(_) => Err(ClientError::Protocol(
                "connector received an HTTP_OPEN_OFFER".to_owned(),
            )),
            ControlMessage::PrincipalSessionsEnd(end) => {
                // M3-16: advisory and idempotent.  A message for another
                // session or epoch is stale and ignored; authorization itself
                // is enforced by the relay on every request, not here.
                if end.session_id == self.session.session_id && end.epoch == self.session.epoch {
                    // The count lands in the export's `sessions_revoked`.
                    let _ = self
                        .service_registry
                        .end_principal_sessions(&end.service_id, &end.principal_binding);
                }
                Ok(())
            }
            ControlMessage::RecoveryBegin(begin) => self.handle_recovery_begin(begin).await,
            ControlMessage::RecoveryClosed(closed) => self.handle_recovery_closed(closed),
            ControlMessage::OwnerFence(_) | ControlMessage::OwnerFenced(_) => {
                if self.owner_fence.is_some() {
                    Err(ClientError::Protocol(
                        "owner fencing requires a fresh control session".to_owned(),
                    ))
                } else {
                    Err(ClientError::Protocol(
                        "OWNER_FENCE was not negotiated for this session".to_owned(),
                    ))
                }
            }
            ControlMessage::RotateRequest(_) => Err(ClientError::Protocol(
                "connector received an unsolicited ROTATE_REQUEST".to_owned(),
            )),
            // Connector to owner only (task rows E1-41, E1-51).
            ControlMessage::RotateCandidateFailed(_) => Err(ClientError::Protocol(
                "connector received a ROTATE_CANDIDATE_FAILED".to_owned(),
            )),
            ControlMessage::RotateWarm(warm) => self.handle_rotate_warm(warm),
            ControlMessage::DataPark(park) => self.handle_data_park(park).await,
            ControlMessage::DataWake(wake) => self.handle_data_wake(wake).await,
            ControlMessage::DataParked(_) => Err(ClientError::Protocol(
                "connector received an unsolicited DATA_PARKED".to_owned(),
            )),
            // Only the device reports adapter outcomes; the owner never sends
            // RESULT_STATUS to a connector.
            ControlMessage::ResultStatus(_) => Err(ClientError::Protocol(
                "connector received an unsolicited RESULT_STATUS".to_owned(),
            )),
        }
    }

    pub(super) fn is_park_wake_ready(&self, ready: &DataReady) -> bool {
        self.pending_wake.as_ref().is_some_and(|wake| {
            ready.session_id == wake.session_id
                && ready.epoch == wake.epoch
                && ready.generation == wake.generation
                && ready.connection_id == wake.connection_id
                && ready.reply_to == wake.message_id
        })
    }

    pub(super) async fn handle_data_park(&mut self, park: DataPark) -> Result<(), ClientError> {
        if !self.idle_park_selected {
            return Err(ClientError::Protocol(
                "DATA_PARK was not negotiated for this session".to_owned(),
            ));
        }
        if park.session_id != self.session.session_id || park.epoch != self.session.epoch {
            return Err(ClientError::Protocol(
                "DATA_PARK session identity mismatch".to_owned(),
            ));
        }
        if self.data_parked {
            return Ok(());
        }
        if park.generation != self.active.key.generation
            || park.connection_id != self.active.key.connection_id
        {
            return Err(ClientError::Protocol(
                "DATA_PARK does not name the active data socket".to_owned(),
            ));
        }
        if self.candidate.is_some() || self.pending_candidate.is_some() || self.recovery.is_some() {
            return Err(ClientError::Protocol(
                "DATA_PARK during rotation or recovery".to_owned(),
            ));
        }
        let carried_controls = std::mem::take(&mut self.active.pending_controls);
        let active = std::mem::replace(&mut self.active, recovery_placeholder(carried_controls));
        let _ = close_carrier(active).await;
        self.data_parked = true;
        self.send_control(
            ControlMessage::DataParked(DataParked {
                message_id: message_id(),
                reply_to: park.message_id,
                session_id: self.session.session_id.clone(),
                epoch: self.session.epoch,
                generation: park.generation,
                connection_id: park.connection_id,
            }),
            None,
        )?;
        self.publish_status();
        Ok(())
    }

    pub(super) async fn handle_data_wake(&mut self, wake: DataWake) -> Result<(), ClientError> {
        if !self.idle_park_selected {
            return Err(ClientError::Protocol(
                "DATA_WAKE was not negotiated for this session".to_owned(),
            ));
        }
        if wake.session_id != self.session.session_id || wake.epoch != self.session.epoch {
            return Err(ClientError::Protocol(
                "DATA_WAKE session identity mismatch".to_owned(),
            ));
        }
        if let Some(pending) = self.pending_wake.as_ref() {
            if pending.generation == wake.generation && pending.connection_id == wake.connection_id
            {
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "DATA_WAKE changed while a wake is pending".to_owned(),
            ));
        }
        if !self.data_parked {
            return Err(ClientError::Protocol(
                "DATA_WAKE without a parked data socket".to_owned(),
            ));
        }
        let transport = self.transport.clone().ok_or(ClientError::Invalid(
            "missing device transport for DATA_WAKE",
        ))?;
        let control_url = Url::parse(&self.config.relay_url)
            .map_err(|_| ClientError::Invalid("relay_url is not a valid URL"))?;
        let data_url = data_url_for(&control_url);
        let socket = open_socket(
            &data_url,
            transport,
            Some(&wake.attachment_ticket),
            crate::DATA_SUBPROTOCOL,
            MAX_FRAME_LEN,
            &self.cancellation,
        )
        .await?;
        let local_addr = socket_local_addr(&socket);
        let (data_sink, data_stream) = split_device_socket(socket);
        let key = CarrierKey::new(wake.generation, wake.connection_id.clone());
        self.active = spawn_carrier(
            key,
            data_sink,
            data_stream,
            self.events.clone(),
            self.cancellation.clone(),
            local_addr,
            None,
        );
        self.pending_wake = Some(wake);
        self.publish_status();
        Ok(())
    }

    pub(super) async fn finish_park_wake(&mut self, ready: DataReady) -> Result<(), ClientError> {
        let Some(wake) = self.pending_wake.take() else {
            return Err(ClientError::Protocol("unexpected DATA_READY".to_owned()));
        };
        ready
            .validate_context(
                &self.session.session_id,
                self.session.epoch,
                wake.generation,
                &wake.connection_id,
            )
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        self.rotation
            .adopt_parked_wake(wake.generation, wake.connection_id.clone())
            .map_err(|error| ClientError::Protocol(format!("park wake rejected: {error}")))?;
        self.session.generation = wake.generation;
        self.data_parked = false;
        self.publish_status();
        Ok(())
    }

    /// The owner allows filler on this attempt's candidate. The order waits
    /// for the candidate if that is not installed yet. It has no effect after
    /// the candidate closed or the handover began, nor when repeated.
    pub(super) fn handle_rotate_warm(&mut self, warm: RotateWarm) -> Result<(), ClientError> {
        if !self.warms_candidates {
            return Err(ClientError::Protocol(
                "ROTATE_WARM was not negotiated for this session".to_owned(),
            ));
        }
        match self.candidate_warm.as_ref() {
            Some(candidate) if candidate.attempt() == &warm.attempt => {
                candidate.apply(WarmEvent::Allowed {
                    bytes_per_second: warm.bytes_per_second,
                });
                Ok(())
            }
            _ => Err(ClientError::Protocol(
                "ROTATE_WARM attempt mismatch".to_owned(),
            )),
        }
    }

    pub(super) fn handle_ping(&mut self, ping: Ping) -> Result<(), ClientError> {
        if ping.session_id != self.session.session_id || ping.epoch != self.session.epoch {
            return Err(ClientError::Protocol("PING context mismatch".to_owned()));
        }
        self.send_critical_control(
            ControlMessage::Pong(Pong::new(
                message_id(),
                ping.message_id,
                self.session.session_id.clone(),
                self.session.epoch,
                ping.nonce,
            )),
            None,
        )
    }
}
