use super::*;

impl EchoPairBytes {
    fn measured(opened: &Utf8Bytes, challenge: &Message) -> Option<Self> {
        Some(Self {
            opened: opened.len().try_into().ok()?,
            challenge: crate::message_size(challenge).try_into().ok()?,
        })
    }

    fn still_blocked(self, queue: &OutboundQueue) -> bool {
        let required = usize::from(self.opened) + usize::from(self.challenge);
        // Let the actual send classify a closed writer. A snapshot can
        // only defer a retry. It never grants room or reserves any bytes.
        !queue.sender.is_closed()
            && (queue.sender.capacity() < 2
                || required > queue.budget.maximum.saturating_sub(queue.budget.current()))
    }
}

impl PendingAuthorization {
    /// The wire types own their fields. Lend them the validated OPEN and
    /// grant strings for the synchronous encode, then return every field
    /// before propagating an error, parking, or preparing an exporter.
    fn encode_opened(
        &mut self,
        actor: &M2Actor,
        open: &mut Open,
        http_open_generation: Option<u64>,
    ) -> Result<Utf8Bytes, ClientError> {
        use std::mem::take;
        let mut reply = Opened::new(
            take(&mut self.opened_message_id),
            take(&mut open.message_id),
            take(&mut open.session_id),
            open.epoch,
            open.stream_id,
            take(&mut open.operation_id),
            open.initial_receive_window,
            open.initial_send_window,
        );
        reply.http_open_generation = http_open_generation;
        let message = ControlMessage::Opened(reply);
        let result = actor.encode_open_response(&message);
        let ControlMessage::Opened(reply) = message else {
            unreachable!("constructed an OPENED")
        };
        self.opened_message_id = reply.message_id;
        open.message_id = reply.reply_to;
        open.session_id = reply.session_id;
        open.operation_id = reply.operation_id;
        result
    }

    fn encode_challenge(
        &mut self,
        actor: &M2Actor,
        open: &mut Open,
    ) -> Result<Option<Message>, ClientError> {
        use std::mem::take;
        let Some(id) = self.challenge_message_id else {
            return Ok(None);
        };
        let message = ControlMessage::AuthorizationChallenge(AuthorizationChallenge::new(
            id.to_string(),
            take(&mut open.session_id),
            open.epoch,
            open.stream_id,
            take(&mut self.challenge_id),
            take(&mut self.nonce),
            take(&mut open.service_id),
            take(&mut self.permission_digest),
            self.grant_revision,
        ));
        let result = actor.encode_control_message_for_session(&message);
        let ControlMessage::AuthorizationChallenge(challenge) = message else {
            unreachable!("constructed an authorization challenge")
        };
        open.session_id = challenge.session_id;
        open.service_id = challenge.service_id;
        self.challenge_id = challenge.challenge_id;
        self.nonce = challenge.nonce;
        self.permission_digest = challenge.permission_digest;
        result.map(Some)
    }
}

impl M2Actor {
    pub(super) fn validate_open_context(&self, open: &Open) -> Result<(), ClientError> {
        if open.session_id != self.session.session_id || open.epoch != self.session.epoch {
            return Err(ClientError::Protocol(
                "OPEN context does not match the authenticated session".to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn reserve_pending_open(
        &self,
        open: &Open,
    ) -> Result<PendingOpenReservation, ClientError> {
        let bytes = pending_open_retained_bytes(open).ok_or(ClientError::QueueLimit)?;
        self.pending_open_budget.reserve(bytes)?;
        Ok(PendingOpenReservation {
            budget: Arc::clone(&self.pending_open_budget),
            bytes,
        })
    }

    pub(super) fn prepare_pending_open(
        &self,
        open: Open,
        reservation: PendingOpenReservation,
    ) -> Result<PendingOpen, ClientError> {
        self.validate_open_context(&open)?;
        let started = Instant::now();
        let started_wall = SystemTime::now();
        let operation_deadline = DualDeadline::new(
            started,
            started_wall,
            operation_lifetime(&open.operation, self.config.limits.operation_timeout_ms),
        )
        .ok_or_else(|| ClientError::Protocol("operation deadline overflow".to_owned()))?;
        Ok(PendingOpen {
            open,
            operation_deadline,
            authorization: None,
            http_open: None,
            _reservation: reservation,
        })
    }

    pub(super) fn pending_open_ref(&self, stream_id: u64) -> Option<&PendingOpen> {
        self.pending_open
            .as_ref()
            .filter(|pending| pending.open.stream_id == stream_id)
            .or_else(|| {
                self.pending_open_queue
                    .iter()
                    .find(|pending| pending.open.stream_id == stream_id)
            })
    }

    pub(super) fn send_open_rejected_journaled(
        &mut self,
        open: &Open,
        refusal: OpenRefusal,
    ) -> Result<(), ClientError> {
        // A reserved first flight is a bounded transport resource, not an
        // ordinary retry.  Release it before publishing the refusal and make
        // any held bytes visible as a RESET; dropping them silently would let
        // the owner believe its request was still eligible for admission.
        if self.is_registered_http_open(open) {
            self.note_http_open_rejected(open.stream_id);
        }
        self.clear_http_open_stream(open.stream_id, true)?;
        let response = ControlMessage::Rejected(Rejected::new(
            message_id(),
            open.message_id.clone(),
            self.session.session_id.clone(),
            self.session.epoch,
            open.stream_id,
            open.operation_id.clone(),
            refusal.code(),
            refusal.reason(),
        ));
        let response = self.encode_open_response(&response)?;
        self.check_open_response(&open.message_id, response.len())?;
        self.send_critical_message(Message::Text(response.clone()), None)?;
        self.record_open_refusal_sent(refusal);
        self.complete_open_journal(&open.message_id, response)
    }

    /// Count a refusal once it is queued, and publish it (M7-C167).  Only
    /// the fixed code is kept; see `OpenRefusalCounts`.
    pub(super) fn record_open_refusal_sent(&mut self, refusal: OpenRefusal) {
        self.open_refusals_sent.record(refusal);
        self.publish_status();
    }

    /// Whether this OPEN names a stream ID whose state the session has
    /// already reclaimed and holds nothing for.  The predicate is the
    /// monotonic forgotten-stream watermark, not the retired-stream record:
    /// a stream ID refused before it could be journaled was never forgotten,
    /// and its OPEN stays retryable with its own typed refusal.
    pub(super) fn open_is_past_retry_horizon(&self, open: &Open) -> bool {
        open.stream_id <= self.forgotten_stream_through
            && !self.streams.contains_key(&open.stream_id)
            && self
                .open_journal
                .retained_operation_matches(open.stream_id, &open.operation_id)
                .is_none()
    }

    pub(super) fn active_stream_count(&self) -> usize {
        self.streams
            .values()
            .filter(|stream| !stream.terminal())
            .count()
    }

    pub(super) fn is_registered_http_open(&self, open: &Open) -> bool {
        self.config
            .services
            .get(&open.service_id)
            .is_some_and(|export| {
                export.kind == ExportKind::HttpForward
                    && open.operation == HTTP_FORWARD_OPERATION
                    && self
                        .service_registry
                        .http_export(&open.service_id)
                        .is_some()
            })
    }

    /// Check the immutable, negotiated HTTP policy before a handler or an
    /// OPENED/challenge pair is enqueued.  Standard-sized fallback siblings
    /// remain admissible even when elevated grants occupy the reservation.
    pub(super) fn http_open_within_window_policy(&self, open: &Open) -> bool {
        if !self.http_window.allows_open_with(
            self.http_window_framing,
            open.initial_send_window,
            open.initial_receive_window,
        ) {
            return false;
        }
        if self.http_window.is_standard() {
            return true;
        }
        // The exit must use the same separately negotiated aggregate pool as
        // the relay.  Keeping the legacy 20 MiB budget here when the 32 MiB
        // capability is selected makes later OPENs fail with
        // RESOURCE_EXHAUSTED even though the relay has granted them fairly.
        let mut budget = if self.http_window_large_pool {
            if self.http_open_256_enabled {
                tunnel_http_bridge::stream::ResponseBudget::extended_large_256()
            } else {
                tunnel_http_bridge::stream::ResponseBudget::extended_large()
            }
        } else {
            tunnel_http_bridge::stream::ResponseBudget::extended()
        };
        let mut ending_places = budget.slots() / ENDING_CALLS_PART;
        let mut ending_bytes = budget.pool() / ENDING_CALLS_PART;
        for (stream, window) in self
            .streams
            .values()
            .filter_map(|stream| Some((stream, stream.active_http_receive_window()?)))
        {
            if stream.is_ending_http() && ending_places > 0 && window <= ending_bytes {
                ending_places -= 1;
                ending_bytes -= window;
            } else {
                budget.reserve(window);
            }
        }
        budget.can_reserve(usize::try_from(open.initial_receive_window).unwrap_or(usize::MAX))
    }

    pub(super) fn note_open_retention_exhausted(&mut self) {
        if self.open_retention_exhausted_since.is_none() {
            self.open_retention_exhausted_since = Some(Instant::now());
        }
    }

    /// How long OPEN retention may stay exhausted without a single
    /// reclamation before the session is given up (task row M7-C95).  The
    /// owner withholds `STREAM_FORGET` only while a rotation holds the
    /// roster, which the overlap deadline plus one handshake grace bounds,
    /// so a longer stall is retention the owner will never reclaim.
    pub(super) fn open_retention_exhaustion_grace(&self) -> Duration {
        let config = self.rotation.config();
        Duration::from_millis(
            config
                .overlap_timeout_ms
                .saturating_add(config.handshake_timeout_ms),
        )
        .saturating_add(OPEN_RETENTION_EXHAUSTION_MARGIN)
    }

    /// Pause the M7-C95 give-up clock while the M6-C120 read gate has stopped
    /// control reads, and credit the paused time back when reads resume
    /// (task row M6-C148).  Only the part of a pause that fell inside the
    /// current exhaustion is credited, so the clock counts exactly the
    /// exhausted time during which the session was reading control and could
    /// have received a reclaiming `STREAM_FORGET`.  This bounds the *reading*
    /// time a session may spend exhausted before it gives up, not its total
    /// wall time.  Paused time is bounded elsewhere, per spilled item: each
    /// critical control spilled while reads are stopped carries a
    /// [`M2_CRITICAL_CONTROL_TIMEOUT`] deadline, and one that expires before
    /// the writer takes it ends the session.
    pub(super) fn observe_control_read_gate_at(&mut self, now: Instant) {
        if !self.control_read_ready() {
            if self.open_retention_paused_at.is_none() {
                self.open_retention_paused_at = Some(now);
                #[cfg(test)]
                self.record_read_gate_event(true, now);
            }
            return;
        }
        #[cfg(test)]
        if self.open_retention_paused_at.is_some() {
            self.record_read_gate_event(false, now);
        }
        if let Some(paused_at) = self.open_retention_paused_at.take()
            && let Some(since) = self.open_retention_exhausted_since
        {
            let paused = now.saturating_duration_since(paused_at.max(since));
            self.open_retention_exhausted_since = Some(since.checked_add(paused).unwrap_or(now));
        }
    }

    #[cfg(test)]
    pub(super) fn record_read_gate_event(&self, stopped: bool, now: Instant) {
        if let Some(gate) = self.read_gate_probe.as_ref() {
            let _ = gate.read_gate_events.send((stopped, now));
        }
    }

    /// Give the session up once OPEN retention has been exhausted for longer
    /// than [`Self::open_retention_exhaustion_grace`] with no reclamation
    /// (task row M7-C95).  Before this a connector whose retention was full
    /// stayed `active`, refused every OPEN `RESOURCE_EXHAUSTED` "start a
    /// fresh session", and nothing ever started one.  Ending the session
    /// with the typed, retryable `OpenRetentionFull` lets `connect` replace
    /// it with a fresh session whose journal is empty.
    pub(super) fn check_open_retention_exhaustion(&mut self) -> Result<(), ClientError> {
        self.check_open_retention_exhaustion_at(Instant::now())
    }

    /// [`Self::check_open_retention_exhaustion`] at `now`.  A test passes an
    /// instant *after* the exhaustion began rather than back-dating the start:
    /// `Instant::now() - grace` panics on a platform whose monotonic clock
    /// began recently (Windows counts from boot; hosted run of PR #186).
    pub(super) fn check_open_retention_exhaustion_at(
        &mut self,
        now: Instant,
    ) -> Result<(), ClientError> {
        // A session at its live limit is busy, not wedged: its retention is
        // concurrent work, so the give-up clock restarts.  It restarts rather
        // than disarms (task row M6-C196): retention stays exhausted until a
        // STREAM_FORGET reclaims it, and a disarmed clock was re-armed only
        // by a later refused OPEN, so a session whose live streams drained
        // with no further OPEN never gave up.
        if self.active_stream_count() >= self.stream_limit()
            && self.open_retention_exhausted_since.is_some()
        {
            self.open_retention_exhausted_since = Some(now);
        }
        // While control reads are stopped the clock is paused: the session
        // cannot read the STREAM_FORGETs that would reclaim its retention.
        // Each spilled critical control's own deadline bounds that stall.
        self.observe_control_read_gate_at(now);
        if self.open_retention_paused_at.is_some() {
            return Ok(());
        }
        match self.open_retention_exhausted_since {
            Some(since)
                if now.saturating_duration_since(since)
                    >= self.open_retention_exhaustion_grace() =>
            {
                Err(ClientError::OpenRetentionFull)
            }
            _ => Ok(()),
        }
    }

    pub(super) fn handle_open(&mut self, open: Open) -> Result<(), ClientError> {
        self.validate_open_context(&open)?;
        self.openings.last_opened_stream = self.openings.last_opened_stream.max(open.stream_id);
        // Past the OPEN retry horizon this connector holds no entry for the
        // request, so journaling the refusal would retain a fresh entry for a
        // stream the owner has already forgotten and will never forget again:
        // the owner ignores a REJECTED naming a stream it no longer tracks,
        // so nothing would ever release it.  Refuse without journaling, the
        // same shape as the retention-exhausted refusal below.  The journaled
        // STREAM_EXISTS path in `try_admit_open` stays for a stream ID this
        // session still retains, whose own STREAM_FORGET releases it.
        if self.open_is_past_retry_horizon(&open) {
            return self.send_rejected(&open, open_refusal::STREAM_FORGOTTEN);
        }
        // Count and fingerprint the validated request as it is encoded.
        // The OPEN budget still charges every canonical byte. Keep the
        // original metadata and identifiers for admission.
        let message = ControlMessage::Open(open);
        let canonical = RequestFingerprint::new(&message, self.max_roster_entries)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let ControlMessage::Open(open) = message else {
            unreachable!()
        };
        let observation = match self.open_journal.observe_request(
            &open.message_id,
            canonical,
            open.stream_id,
            &open.operation_id,
        ) {
            Ok(observation) => observation,
            Err(OpenJournalError::ConflictingMessage) => {
                return Err(ClientError::Protocol(
                    "OPEN message ID reused with different contents".to_owned(),
                ));
            }
            Err(OpenJournalError::Capacity | OpenJournalError::TombstoneCapacity) => {
                // This refusal is not journaled, so nothing would answer the
                // owner's later STREAM_FORGET for the stream it allocated.
                // Record the ID as retired: the stream never existed here, so
                // reclaiming it is benign rather than a session-fatal unknown
                // stream.  Admission is untouched, so a retry still receives
                // the same typed refusal while the journal is full.
                self.retired_streams.insert(open.stream_id);
                // Retention is exhausted whether or not the session is at its
                // live limit.  A journal held by the negotiated maximum of
                // live streams is concurrent work, not unreclaimed retention
                // (review of PR #171), so the give-up check restarts the
                // clock for as long as the session stays busy; it is not
                // left unarmed, which let a session exhausted while busy
                // outlive its live streams and never give up (M6-C196).
                self.note_open_retention_exhausted();
                return self.send_rejected(&open, open_refusal::OPEN_IDEMPOTENCY_FULL);
            }
            Err(OpenJournalError::MissingMessage | OpenJournalError::ConflictingResponse) => {
                return Err(ClientError::Protocol(
                    "OPEN journal observation failed".to_owned(),
                ));
            }
        };
        match observation {
            OpenJournalObservation::PendingDuplicate => return Ok(()),
            OpenJournalObservation::CompletedDuplicate(response) => {
                return self.send_critical_message(Message::Text(response), None);
            }
            OpenJournalObservation::Tombstone => {
                return self.send_rejected(&open, open_refusal::OPEN_FORGOTTEN);
            }
            OpenJournalObservation::New => {}
        }

        // Expiry can reject this very stream by releasing held DATA.
        self.expire_http_open_anchors()?;
        if self.http_open_rejected(open.stream_id) {
            return self
                .send_open_rejected_journaled(&open, open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        }

        // Refuse a locally served HTTP OPEN before it enters the pending OPEN
        // queue.  `try_admit_open` repeats the check because a previously
        // queued OPEN can race a change in active elevated reservations.
        if open.operation == HTTP_FORWARD_OPERATION
            && !self.http_open_within_window_policy(&open)
            && self.is_registered_http_open(&open)
        {
            return self.send_open_rejected_journaled(&open, open_refusal::OPEN_ADMISSION_FULL);
        }

        let reserved_http_open = match self.take_http_open_reservation(&open) {
            Ok(reserved) => reserved,
            Err(refusal) => return self.send_open_rejected_journaled(&open, refusal),
        };
        // DATA may have arrived before this control OPEN.  It was admitted
        // only because an issued slot covered the stream, but the actual
        // anchor is known only now.  Bind it to the caller-named anchor and
        // refuse an ordinary OPEN rather than ever dispatching escrow under
        // the wrong reservation.
        if self.openings.escrow.contains_key(&open.stream_id) {
            let Some(reserved) = reserved_http_open.as_ref() else {
                return self.send_open_rejected_journaled(
                    &open,
                    open_refusal::AUTHORIZATION_WINDOW_EXPIRED,
                );
            };
            let now = Instant::now();
            let wall_now = SystemTime::now();
            let bind_ok = self
                .openings
                .escrow
                .get(&open.stream_id)
                .is_some_and(|escrow| {
                    let Some(shape) = tunnel_protocol::http_open::InitialRequest::from_open(
                        &open,
                        self.http_open_profile(),
                    ) else {
                        return false;
                    };
                    let (max_bytes, max_frames) = shape.limits();
                    escrow.key == self.active.key
                        && reserved.auth_deadline.started <= escrow.received
                        && escrow.frames.len() <= max_frames
                        && escrow.bytes <= max_bytes
                        && !escrow.expires.expired_at(now, wall_now)
                        && (escrow.anchor_id.is_none()
                            || escrow.anchor_id.as_deref() == Some(reserved.anchor_id.as_str()))
                });
            if !bind_ok {
                return self.send_open_rejected_journaled(
                    &open,
                    open_refusal::AUTHORIZATION_WINDOW_EXPIRED,
                );
            }
            if let Some(escrow) = self.openings.escrow.get_mut(&open.stream_id) {
                escrow.anchor_id = Some(reserved.anchor_id.clone());
                escrow.expires = escrow.expires.min(reserved.auth_deadline);
            }
        }

        let reservation = match self.reserve_pending_open(&open) {
            Ok(reservation) => reservation,
            Err(ClientError::QueueLimit) => {
                return self.send_open_rejected_journaled(&open, open_refusal::OPEN_RETENTION_FULL);
            }
            Err(error) => return Err(error),
        };
        let mut pending = self.prepare_pending_open(open, reservation)?;
        pending.http_open = reserved_http_open;
        let pending_count =
            self.pending_open_queue.len() + if self.pending_open.is_some() { 1 } else { 0 };
        if pending_count > 0 || !self.pending_critical_controls.is_empty() {
            let active_streams = self.active_stream_count();
            let retained_limit = retained_stream_limit(self.stream_limit());
            if active_streams.saturating_add(pending_count) >= self.stream_limit()
                || self.streams.len().saturating_add(pending_count) >= retained_limit
            {
                return self.send_open_rejected_journaled(
                    &pending.open,
                    open_refusal::OPEN_ADMISSION_FULL,
                );
            }
            self.pending_open_queue.push_back(pending);
            return Ok(());
        }
        match self.try_admit_open(&mut pending) {
            Ok(()) => Ok(()),
            Err(ClientError::QueueLimit) => {
                self.pending_open = Some(pending);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Retry the deferred OPENs after the writer has made room, in receive
    /// order, until one cannot be answered. The operation and first
    /// authorization deadlines are retained in each pending item, so retries
    /// cannot extend either bounded lifetime.
    ///
    /// Every queued OPEN that can be answered now is answered in this one
    /// call (task row M6-C142). One per call drained a burst at one OPEN per
    /// inbound control message or per 100 ms deadline tick, about ten a
    /// second while the read gate held control reads. The drain stops, with
    /// order kept, at the first OPEN whose response pair the control writer
    /// refuses (it stays the head, `pending_open`), and as soon as the
    /// critical spill holds anything: a queued OPEN is answered only behind
    /// every spilled response, and a refusal this drain spills is such a
    /// response. Each admission runs the whole of `try_admit_open`, so the
    /// stream limits and the writer's bound hold for every OPEN, and the
    /// queue itself never holds more than the live stream limit.
    pub(super) fn flush_pending_open(&mut self) -> Result<(), ClientError> {
        loop {
            if self.pending_open.is_none() && self.pending_critical_controls.is_empty() {
                self.pending_open = self.pending_open_queue.pop_front();
            }
            let Some(mut pending) = self.pending_open.take() else {
                return Ok(());
            };
            match self.try_admit_open(&mut pending) {
                Ok(()) => {}
                Err(ClientError::QueueLimit) => {
                    self.pending_open = Some(pending);
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Validate and prepare an OPEN before publishing any state. Both
    /// control responses are reserved atomically; a queue-full result leaves
    /// the actor with neither a visible stream nor a half-written response.
    pub(super) fn try_admit_open(&mut self, pending: &mut PendingOpen) -> Result<(), ClientError> {
        let open = &mut pending.open;
        if !self.admission.accepting() {
            return self.send_open_rejected_journaled(open, open_refusal::CONNECTOR_DRAINING);
        }
        // Expiry can reject this very stream by releasing held DATA.
        self.expire_http_open_anchors()?;
        if self.http_open_rejected(open.stream_id) {
            return self
                .send_open_rejected_journaled(open, open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        }
        if pending
            .http_open
            .as_ref()
            .is_some_and(|http| http.generation != self.active.key.generation)
        {
            return self
                .send_open_rejected_journaled(open, open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        }
        if self.active_stream_count() >= self.stream_limit()
            || self.streams.len() >= retained_stream_limit(self.stream_limit())
        {
            // A table full of *terminal* streams is retention the owner has
            // not reclaimed, not concurrent work (task row M7-C95).  At the
            // live limit the give-up check keeps restarting the clock until
            // the live streams drain (M6-C196).
            if self.streams.len() >= retained_stream_limit(self.stream_limit()) {
                self.note_open_retention_exhausted();
            }
            return self.send_open_rejected_journaled(open, open_refusal::STREAM_LIMIT);
        }
        let Some(export) = self.config.services.get(&open.service_id) else {
            return self.send_open_rejected_journaled(open, open_refusal::EXPORT_NOT_ALLOWLISTED);
        };
        // An HTTP export needs both the local allowlist entry and a
        // registered in-process handler; the OPEN cannot select anything else.
        let http_export = (export.kind == ExportKind::HttpForward
            && open.operation == HTTP_FORWARD_OPERATION)
            .then(|| self.service_registry.http_export(&open.service_id))
            .flatten();
        // A raw bidirectional stream export (such as `fs_9p`) needs both the
        // local allowlist entry and a registered `StreamExporter` for the
        // service and operation; the OPEN cannot select anything else.
        let stream_exporter = (export.kind == ExportKind::Fs)
            .then(|| {
                self.service_registry
                    .stream_exporter(&open.service_id, &open.operation)
            })
            .flatten();
        let echo = export.kind == ExportKind::Echo
            && matches!(open.operation.as_str(), "echo" | "echo_stream");
        if !echo && http_export.is_none() && stream_exporter.is_none() {
            return self.send_open_rejected_journaled(open, open_refusal::OPERATION_NOT_ENABLED);
        }
        // The first received OPEN reserves a stream ID for the session even
        // when it is rejected or later compacted. Compare its receive ordinal,
        // not the journal's lexicographic message-ID order, so a later queued
        // request cannot displace the original pending head.
        if self.streams.contains_key(&open.stream_id)
            || open.stream_id <= self.forgotten_stream_through
            || self
                .open_journal
                .stream_message_is_reserved_by_other(open.stream_id, &open.message_id)
        {
            return self
                .send_open_rejected_journaled(open, open_refusal::STREAM_ACTIVE_OR_FORGOTTEN);
        }
        // Do not create the bridge task, reserve an OPENED/challenge pair, or
        // consume an elevated receive-window share for an HTTP OPEN the
        // negotiated mode cannot safely support.  Keep the refusal scoped to
        // this OPEN through the existing bounded admission category.
        if http_export.is_some() && !self.http_open_within_window_policy(open) {
            return self.send_open_rejected_journaled(open, open_refusal::OPEN_ADMISSION_FULL);
        }
        if pending.operation_deadline.expired() {
            return self
                .send_open_rejected_journaled(open, open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        }
        if pending.authorization.is_none() {
            let started = Instant::now();
            let started_wall = SystemTime::now();
            let permission_digest = open
                .metadata
                .get("permission_digest")
                .cloned()
                .unwrap_or_else(|| "m2-echo".to_owned());
            let grant_revision = open
                .metadata
                .get("grant_revision")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let auth_deadline = if let Some(reserved) = pending.http_open.as_ref() {
                // The first-flight grant clock starts at anchor creation, not
                // when this OPEN reaches the actor.  This keeps control
                // backlog and a suspended desktop from extending the offer.
                reserved.auth_deadline
            } else {
                DualDeadline::new(
                    started,
                    started_wall,
                    Duration::from_millis(self.config.limits.grant_timeout_ms),
                )
                .ok_or_else(|| {
                    ClientError::Protocol("authorization deadline overflow".to_owned())
                })?
            };
            let (challenge_message_id, challenge_id, nonce) = if let Some(reserved) =
                pending.http_open.as_ref()
            {
                (
                    None,
                    open.message_id.clone(),
                    tunnel_protocol::http_open::nonce(open, &self.owner_id, reserved.generation),
                )
            } else {
                (Some(uuid::Uuid::new_v4()), message_id(), message_id())
            };
            pending.authorization = Some(PendingAuthorization {
                opened_message_id: message_id(),
                challenge_message_id,
                blocked_echo: None,
                challenge_id,
                nonce,
                permission_digest,
                grant_revision,
                auth_deadline,
            });
        }
        let authorization = pending
            .authorization
            .as_mut()
            .expect("OPEN authorization was prepared above");
        if authorization.auth_deadline.expired() || pending.operation_deadline.expired() {
            return self
                .send_open_rejected_journaled(open, open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        }
        let auth_deadline = authorization.auth_deadline;
        let mut operation_deadline = pending.operation_deadline;
        // M4-71: an HTTP exchange keeps the single-request timeout only until
        // its response head exists; see `http_exchange_bounds`.
        let http_export = match http_export {
            Some(mut http_export) => {
                let Some((config, backstop)) = m2_http::http_exchange_bounds(
                    http_export.config,
                    operation_deadline,
                    Instant::now(),
                    SystemTime::now(),
                ) else {
                    // The same refusal, for the same condition, as the
                    // `operation_deadline.expired()` check just above: the
                    // single-request deadline passed in the microseconds
                    // between that check and this one.  The only other
                    // `None` is a backstop overflow, which cannot happen
                    // (the bridge deadline is at most 24 h).  OPEN refusals
                    // are a closed protocol table (`open_refusal::ALL`,
                    // M7-C160) whose codes are metric labels, so a new code
                    // for this race is not worth a protocol change.
                    return self.send_open_rejected_journaled(
                        open,
                        open_refusal::AUTHORIZATION_WINDOW_EXPIRED,
                    );
                };
                http_export.config = config;
                operation_deadline = backstop;
                Some(http_export)
            }
            None => None,
        };
        let http_open_offer = self.http_open_enabled
            && self.http_open_eligible(open)
            && self.http_open_anchor_slot_available();
        // Sample this before attempting to enqueue OPENED.  The anchor's
        // lifetime is an offer lifetime, so queue pressure must consume it.
        let http_open_anchor_deadline = if http_open_offer {
            Some(self.new_http_open_deadline().ok_or_else(|| {
                ClientError::Protocol("HTTP opening anchor deadline overflow".to_owned())
            })?)
        } else {
            None
        };
        // Only the immutable echo pair has a stable length across attempts.
        // A refusal above can use a single slot, and the journal may have
        // filled while this OPEN was waiting. Neither check can be skipped.
        if echo
            && let Some(pair) = authorization.blocked_echo
            && pair.still_blocked(&self.control_queue)
        {
            self.check_open_response(&open.message_id, usize::from(pair.opened))?;
            return Err(ClientError::QueueLimit);
        }
        let generation = http_open_offer.then_some(self.active.key.generation);
        let opened_message = authorization.encode_opened(self, open, generation)?;
        let challenge_message = authorization.encode_challenge(self, open)?;
        // The initial challenge is an independent grant-freshness event. Keep
        // only OPENED in the completed OPEN journal so a retry after the
        // stream is confirmed cannot accidentally trigger authorization
        // refresh; the original atomic pair still owns first delivery.
        self.check_open_response(&open.message_id, opened_message.len())?;
        let initial_credit = open.initial_send_window.min(8 * 1024 * 1024);
        let receive_credit = open.initial_receive_window.min(8 * 1024 * 1024);
        // Partition the one session replay/reorder budget across the maximum
        // number of admitted streams. This keeps the aggregate retained
        // history bounded when several streams are active concurrently; a
        // per-stream default must never multiply the configured memory cap.
        let stream_slots = self.stream_limit().max(1);
        // A larger HTTP queue must leave echo and filesystem baselines
        // unchanged. Only the negotiated per-stream floor can raise them.
        let replay_bytes = (self
            .config
            .limits
            .max_queue_bytes
            .min(crate::config::DEFAULT_QUEUE_BYTES)
            / stream_slots)
            .max(1);
        let replay_frames = (self.config.limits.max_queue_frames / stream_slots).max(1);
        // An HTTP response is written independently of the request, so its
        // replay and reorder capacity must cover the whole window (the owner
        // acknowledges on receipt); credit alone then parks a write.
        let window = usize::try_from(initial_credit.max(receive_credit)).unwrap_or(usize::MAX);
        // Policy has already checked an HTTP grant against this session.
        let framed = if http_export.is_some() && self.http_window_framing {
            window.min(self.http_window.ceiling(true))
        } else {
            0
        };
        let (replay_bytes, replay_frames) = if http_export.is_some() || stream_exporter.is_some() {
            (
                replay_bytes.max(window),
                replay_frames.max(window.div_ceil(MAX_PAYLOAD_LEN).saturating_add(2)),
            )
        } else {
            (replay_bytes, replay_frames)
        };
        let mut limits = SequenceLimits::new(
            tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_FRAMES.min(replay_frames),
            tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_BYTES
                .max(framed)
                .min(replay_bytes),
            tunnel_protocol::sequence::DEFAULT_MAX_REORDER_FRAMES.min(replay_frames),
            tunnel_protocol::sequence::DEFAULT_MAX_REORDER_BYTES
                .max(framed)
                .min(replay_bytes),
        );
        if echo {
            // The relay frames a record at MAX_PAYLOAD_LEN, independently
            // of this exit's per-stream replay share. Even contiguous input
            // goes through the sequence receive buffer. Allow one legal
            // frame there, still subject to credit and aggregate admission.
            limits.max_reorder_bytes = limits.max_reorder_bytes.max(MAX_PAYLOAD_LEN);
        }
        if http_export.is_some() && self.http_response_growth {
            // The stream's own response limit still applies until it grows.
            limits.max_replay_frames = tunnel_protocol::sequence::MAX_REPLAY_FRAMES;
            limits.max_replay_bytes = tunnel_protocol::HttpWindow::GROWN_BYTES;
        }
        let sequence = StreamState::with_credits_and_limits(
            open.stream_id,
            initial_credit,
            receive_credit,
            limits,
        )
        .map_err(|error| ClientError::Protocol(error.to_string()))?;
        // A stream exporter can refuse an OPEN, so prepare it before
        // publishing either response. Defer creating the exchange task and
        // its channels until the writer accepts the whole response.
        let prepared = if let Some(exporter) = stream_exporter {
            let Some(prepared) = exporter.prepare(open, authorization.grant_revision) else {
                return self
                    .send_open_rejected_journaled(open, open_refusal::OPERATION_NOT_ENABLED);
            };
            Some(prepared)
        } else {
            None
        };
        if let Some(challenge_message) = challenge_message {
            if echo {
                authorization.blocked_echo =
                    EchoPairBytes::measured(&opened_message, &challenge_message);
            }
            self.control_queue.try_send_pair(
                Message::Text(opened_message.clone()),
                None,
                challenge_message,
                Some(auth_deadline),
            )?;
        } else {
            self.control_queue
                .try_send_with_deadline(Message::Text(opened_message.clone()), None)?;
        }
        self.complete_open_journal(&open.message_id, opened_message)?;
        // There is no retry past this point. The actor installs the
        // stream before it can handle another frame or confirmation.
        let (http, stream_authority) = if let Some(http_export) = http_export {
            (
                Some(self.start_http_exchange(open, http_export, initial_credit, receive_credit)),
                None,
            )
        } else if let Some(prepared) = prepared {
            (
                Some(self.start_stream_exchange(open.stream_id, prepared.run, receive_credit)),
                Some(prepared.authority),
            )
        } else {
            (None, None)
        };
        let authorization = pending.authorization.take().expect("prepared OPEN");
        if let Some(expires) = http_open_anchor_deadline {
            self.offer_http_open_anchor(
                authorization.opened_message_id,
                open.stream_id,
                self.active.key.generation,
                expires,
            );
            if open
                .metadata
                .get(tunnel_protocol::http_open::RENEW_KEY)
                .is_some_and(|value| value == tunnel_protocol::http_open::RENEW)
            {
                self.openings
                    .renewal
                    .asked(Instant::now(), SystemTime::now());
            }
        }
        let open = &mut pending.open;
        let stream = M2Stream {
            device_canary: self.config.services[&open.service_id]
                .device_canary
                .as_deref()
                .map(Box::from),
            operation_id: std::mem::take(&mut open.operation_id),
            service_id: std::mem::take(&mut open.service_id),
            operation: std::mem::take(&mut open.operation),
            auth: AuthContext {
                challenge_id: authorization.challenge_id,
                nonce: authorization.nonce,
                permission_digest: authorization.permission_digest,
                grant_revision: authorization.grant_revision,
                deadline: auth_deadline,
                operation_deadline,
                state: crate::AuthLifecycle::unconfirmed(),
            },
            sequence,
            pending: Default::default(),
            pending_bytes: 0,
            record_buffer: Vec::new(),
            record_expected: None,
            input: InputState::Open,
            output: OutputState::Open,
            http,
            stream_authority,
            peer_close_awaited: false,
            peer_reset_discarded_record: false,
        };
        self.streams.insert(open.stream_id, stream);
        if pending.http_open.is_some() && self.openings.escrow.contains_key(&open.stream_id) {
            self.openings.ready.insert(open.stream_id);
        }
        self.publish_status();
        Ok(())
    }

    pub(super) fn send_rejected(
        &mut self,
        open: &Open,
        refusal: OpenRefusal,
    ) -> Result<(), ClientError> {
        if self.is_registered_http_open(open) {
            self.note_http_open_rejected(open.stream_id);
        }
        self.clear_http_open_stream(open.stream_id, true)?;
        self.send_critical_control(
            ControlMessage::Rejected(Rejected::new(
                message_id(),
                open.message_id.clone(),
                self.session.session_id.clone(),
                self.session.epoch,
                open.stream_id,
                open.operation_id.clone(),
                refusal.code(),
                refusal.reason(),
            )),
            None,
        )?;
        self.record_open_refusal_sent(refusal);
        Ok(())
    }

    pub(super) async fn handle_authorization_confirmed(
        &mut self,
        confirmed: AuthorizationConfirmed,
    ) -> Result<(), ClientError> {
        self.handle_authorization_confirmed_at(confirmed, Instant::now(), SystemTime::now())
            .await
    }

    pub(super) async fn handle_authorization_confirmed_at(
        &mut self,
        confirmed: AuthorizationConfirmed,
        now: Instant,
        wall_now: SystemTime,
    ) -> Result<(), ClientError> {
        if confirmed.session_id != self.session.session_id || confirmed.epoch != self.session.epoch
        {
            return Err(ClientError::Protocol(
                "authorization confirmation context mismatch".to_owned(),
            ));
        }
        let stream_id = confirmed.stream_id;
        if self.openings.rejected_streams.contains(&stream_id)
            && self.streams.contains_key(&stream_id)
        {
            return self.expire_stream(stream_id).await;
        }
        let reserved_reply_to = self.openings.reserved_streams.get(&stream_id).cloned();
        let mut refresh_before_poll = false;
        let accepted = {
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                if let Some(pending) = self.pending_open_ref(stream_id) {
                    if !self.pending_http_confirmation_is_valid(pending, &confirmed, now, wall_now)
                    {
                        return Err(ClientError::Protocol(
                            "pending HTTP authorization confirmation failed validation".to_owned(),
                        ));
                    }
                    return self.hold_pending_http_authorization(
                        stream_id,
                        PendingHttpAuthorization::Confirmed(confirmed),
                    );
                }
                return Ok(());
            };
            // A late answer cannot revive an invalidated stream or race the
            // original RESET while its HTTP status waits for control room.
            // Peer RESET is the terminal fence for a reserved HTTP opening
            // too: the data socket can deliver it before this control answer,
            // and accepting the answer would make the dead stream current
            // again (and eligible for refresh) even though its input and
            // handler have already been aborted.
            if stream.is_http()
                && (stream.input.reset() || stream.output.reset() || stream.output.reset_queued())
            {
                return Ok(());
            }
            if stream.auth.invalidated() || stream.auth.is_current() {
                return Ok(());
            }
            let valid = stream.auth.challenge_id == confirmed.challenge_id
                && stream.auth.nonce == confirmed.nonce
                && stream.auth.permission_digest == confirmed.permission_digest
                && stream.auth.grant_revision == confirmed.grant_revision
                && reserved_reply_to
                    .as_ref()
                    .is_none_or(|anchor_id| confirmed.reply_to == *anchor_id)
                && stream.auth.refresh_in_flight()
                && (1..=5_000).contains(&confirmed.remaining_ms)
                && !stream.auth.deadline.expired_at(now, wall_now)
                && !stream.auth.operation_deadline.expired_at(now, wall_now);
            if !valid {
                false
            } else {
                // The challenge deadline was created before its fresh nonce
                // was sent. Confirmation may shorten that immutable window to
                // the relay's grant, but can never move it forward. The
                // separate operation deadline remains unchanged below.
                match stream.auth.deadline.shorten(Duration::from_millis(
                    confirmed
                        .remaining_ms
                        .min(self.config.limits.grant_timeout_ms),
                )) {
                    // Transit and queue time can consume this shorter
                    // lifetime even while the original challenge is live.
                    // Check both clocks before notifying any adapter or
                    // releasing held input, including a FIN on its own.
                    Some(deadline)
                        if !deadline.expired_at(now, wall_now)
                            && stream.auth.transition(AuthEvent::Confirm).is_ok() =>
                    {
                        // A delayed positive reply can expire before the next
                        // maintenance tick. Only expedite a slow round trip.
                        // A short grant on a fast link must never cause a
                        // tight loop of fresh challenges.
                        refresh_before_poll = stream.operation == HTTP_FORWARD_OPERATION
                            && now.saturating_duration_since(deadline.started)
                                >= M2_AUTH_REFRESH_MARGIN
                            && deadline.remaining(now) <= M2_DEADLINE_POLL;
                        stream.auth.deadline = deadline;
                        // A refresh brings its own allocation. No later
                        // write can reuse the consumed nonce's capacity.
                        stream.auth.nonce = String::new();
                        // Reuse a short pipeline between records. After a
                        // quiet grant window it need not keep the ring.
                        if stream.pending.is_empty() {
                            stream.pending.clear();
                        }
                        // The provider reads this before every host call, so a
                        // renewed confirmation reaches it at the same instant
                        // the actor takes it.
                        if let Some(authority) = stream.stream_authority.as_ref() {
                            authority.confirm(stream.auth.grant_revision);
                        }
                        if let Some(http) = stream.http.as_mut() {
                            http.note_confirmation(deadline.min(stream.auth.operation_deadline));
                            // It can hold input from before the challenge.
                            self.due_readers.push(stream_id);
                        }
                        true
                    }
                    Some(_) | None => false,
                }
            }
        };
        if !accepted {
            return self.expire_stream(stream_id).await;
        }
        // Only the initial confirmation needs the anchor's reply correlation.
        self.release_http_open_reserved_stream(stream_id);
        self.dispatch_buffered_inputs(stream_id, false).await?;
        // DATA received while a challenge was outstanding could not
        // expedite credit at receipt. Check again after confirmation and
        // dispatch. A retained output prefix still gets the first turn.
        if self.active.pending_controls.contains_key(&stream_id) {
            let key = self.active.key.clone();
            self.expedite_echo_credit(&key, stream_id)?;
        }
        if refresh_before_poll && self.pending_authorization_refresh.is_none() {
            // The original challenge may release held input exactly once.
            // Recheck both clocks after that work, before issuing a new nonce.
            self.start_authorization_refresh(stream_id, Instant::now(), SystemTime::now())?;
        }
        Ok(())
    }

    /// At the bulk ceiling, waiting for an ACK cannot create room if
    /// we have not sequenced anything. On an active writer with no
    /// runnable output, use space reserved for the first encoded copy.
    /// A sibling waiting for peer credit cannot generate a freeing ACK.
    /// Never convert missing peer replay or a frozen writer into new debt.
    pub(super) fn can_start_echo_progress(&self) -> bool {
        !self.admission.writes_frozen()
            && self.recovery.is_none()
            && !self.active.writer_failure_announced.load(Ordering::Acquire)
            && !self.active.tx.is_closed()
            && self.streams.totals().replay_bytes == 0
            && self.next_pending_output().is_none()
    }

    /// A one-byte grant can leave part of an earlier canary charged
    /// above the ordinary bulk ceiling even after that byte is ACKed.
    /// Use at most half the remaining space, always leaving room for
    /// feedback and at least one byte in the next encoded DATA frame.
    pub(super) fn echo_progress_room(&self) -> usize {
        let limit = self.config.limits.max_queue_bytes;
        let free = limit.saturating_sub(self.retained_without_writer());
        let growth = free.min(critical_reserved_bytes(limit)) / 2;
        growth.min(free.saturating_sub(tunnel_protocol::HEADER_LEN + M2_FEEDBACK_BYTES + 1))
    }

    /// Transfer just the current input. A full FIFO or a canary that
    /// cannot yet fit leaves both input and reassembly charged in place.
    /// A FIN can still use its reserved slot after all preceding DATA.
    pub(super) async fn dispatch_buffered_inputs(
        &mut self,
        stream_id: u64,
        direct: bool,
    ) -> Result<(), ClientError> {
        while let Some(stream) = self.streams.get(&stream_id)
            && stream.auth.is_current()
            && let Some(item) = stream.pending.front()
        {
            if !direct
                && stream.is_echo()
                && !matches!(item, BufferedInput::Fin)
                && self.pending_outputs.len() >= self.config.limits.max_queue_frames.max(1)
            {
                break;
            }
            let mut take = None;
            if stream.is_echo()
                && stream.canary_len() > 0
                && let BufferedInput::Data(payload) = item
            {
                // Under pressure do not expand an entire batch for a
                // stream with only a tiny credit grant. The smallest
                // indivisible expansion is a single record's canary.
                let progress_limit = self
                    .echo_progress_room()
                    .min(stream.echo_data_room().max(stream.canary_len()));
                let (growth, prefix) = stream.echo_growth(payload, progress_limit);
                if growth > 0
                    && self
                        .ensure_retained_capacity_leaving(growth, self.echo_growth_reserve())
                        .is_err()
                {
                    if self.can_start_echo_progress()
                        && self.data_budget.current() == 0
                        && stream.echo_data_room() > 0
                        && progress_limit >= stream.canary_len()
                    {
                        // Split only between complete records.
                        debug_assert!(growth <= progress_limit || prefix > 0);
                        take = Some(prefix);
                    } else {
                        self.pending_echo_growth = Some(
                            self.pending_echo_growth
                                .map_or(growth, |old| old.min(growth)),
                        );
                        break;
                    }
                }
            }
            let stream = self.streams.get_mut(&stream_id).expect("buffered stream");
            match stream.pending.pop_front().expect("checked buffered input") {
                BufferedInput::Data(mut payload) => {
                    if let Some(prefix) = take
                        && prefix < payload.len()
                    {
                        stream
                            .pending
                            .push_front(BufferedInput::Data(payload.split_off(prefix)));
                    }
                    stream.pending_bytes -= payload.len();
                    self.dispatch_payload(stream_id, payload).await?;
                }
                BufferedInput::EchoSuffix(output) => {
                    if direct {
                        self.send_buffered_echo_prefix(output)?;
                        break;
                    }
                    // An ordinary FIFO slot opened before the next prefix.
                    // Transfer the already prepared tail, retaining its order.
                    let bytes = output.bytes();
                    stream.pending_bytes -= bytes;
                    self.pending_output_bytes += bytes;
                    self.pending_outputs.push_deferred(*output);
                }
                BufferedInput::Fin => self.dispatch_fin(stream_id).await?,
            }
        }
        Ok(())
    }

    /// Wake even when the only queued frame is feedback and output is
    /// frozen. The writer may drain before the actor polls the wait, so
    /// derive the threshold from the bytes that cannot drain on their own.
    pub(super) fn echo_growth_wait(&self) -> WriterWait {
        let Some(growth) = self.pending_echo_growth else {
            return WriterWait::Idle;
        };
        if self.pending_outputs.len() >= self.config.limits.max_queue_frames.max(1) {
            return WriterWait::Idle;
        }
        self.config
            .limits
            .max_queue_bytes
            .checked_sub(self.echo_growth_reserve())
            .and_then(|bulk| bulk.checked_sub(self.retained_without_writer()))
            .and_then(|room| room.checked_sub(growth))
            .map_or_else(
                || {
                    // Even a release between the preflight and this wait must
                    // wake the actor. With no DATA credit, wait for peer input.
                    let room = self.echo_progress_room();
                    if self.can_start_echo_progress()
                        && self.streams.values().any(|stream| {
                            stream.auth.is_current()
                                && stream.is_echo()
                                && matches!(stream.pending.front(), Some(BufferedInput::Data(_)))
                                && stream.echo_data_room() > 0
                                && stream.canary_len() <= room
                        })
                    {
                        WriterWait::Bytes(1)
                    } else {
                        WriterWait::Idle
                    }
                },
                |room| WriterWait::Bytes(room + 1),
            )
    }

    /// Retry on a FIFO slot release or when a writer release, an ACK or
    /// stream cleanup made at least one pending expansion affordable.
    pub(super) async fn retry_buffered_echo_inputs(
        &mut self,
        released_slot: bool,
    ) -> Result<(), ClientError> {
        let limit = self.config.limits.max_queue_frames.max(1);
        let slot_opened = released_slot && self.pending_outputs.len() + 1 == limit;
        let growth_ready = self.pending_echo_growth.is_some_and(|growth| {
            self.ensure_retained_capacity_leaving(growth, self.echo_growth_reserve())
                .is_ok()
                || (self.data_budget.current() == 0 && self.can_start_echo_progress())
        });
        if self.pending_outputs.len() >= limit || (!slot_opened && !growth_ready) {
            return Ok(());
        }
        self.pending_echo_growth = None;
        if self.streams.totals().buffered_inputs == 0 {
            return Ok(());
        }
        let ready = self
            .streams
            .iter()
            .filter(|(_, stream)| {
                !stream.pending.is_empty() && stream.is_echo() && stream.auth.is_current()
            })
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in ready {
            self.dispatch_buffered_inputs(id, false).await?;
            if self.pending_outputs.len() >= limit {
                break;
            }
        }
        Ok(())
    }

    pub(super) async fn handle_authorization_invalidated(
        &mut self,
        invalidated: AuthorizationInvalidated,
    ) -> Result<(), ClientError> {
        if invalidated.session_id != self.session.session_id
            || invalidated.epoch != self.session.epoch
        {
            return Err(ClientError::Protocol(
                "authorization invalidation context mismatch".to_owned(),
            ));
        }
        if !self.streams.contains_key(&invalidated.stream_id) {
            if let Some(pending) = self.pending_open_ref(invalidated.stream_id) {
                if !self.pending_http_invalidation_is_valid(pending, &invalidated) {
                    return Err(ClientError::Protocol(
                        "pending HTTP authorization invalidation failed validation".to_owned(),
                    ));
                }
                return self.hold_pending_http_authorization(
                    invalidated.stream_id,
                    PendingHttpAuthorization::Invalidated(invalidated),
                );
            }
            return Ok(());
        }
        if self
            .streams
            .get(&invalidated.stream_id)
            .is_some_and(|stream| stream.auth.challenge_id == invalidated.challenge_id)
        {
            // Only `stream closed` says the relay's stream had ended and
            // nothing else: every other reason is the relay's verdict on the
            // authorization itself, and is a lapse whatever is already in
            // hand (see `stream_closed_refusal_lost_nothing`).
            let stream_closed = invalidated.reason
                == tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED;
            if stream_closed && self.peer_fin_waits_only_on_refresh(invalidated.stream_id) {
                return self
                    .finish_stream_closed_during_refresh(invalidated.stream_id)
                    .await;
            }
            if self
                .streams
                .get(&invalidated.stream_id)
                .is_some_and(|stream| stream.peer_close_awaited)
            {
                // A repeat of the answer already taken.
                return Ok(());
            }
            // The same close with the two sockets read in the other order:
            // the relay says it ended the stream, and its terminal frame is
            // still on the data carrier.  Wait for it rather than reset.
            if stream_closed
                && let Some(stream) = self.streams.get_mut(&invalidated.stream_id)
                && !stream.is_http()
                && stream.auth.refreshing()
                && !stream.input.fin()
                && !stream.input.reset()
                && !stream.terminal()
                && stream.pending.is_empty()
            {
                // Refreshing accepts an invalidation; see `AuthLifecycle`.
                // The refused challenge's own deadline stays in
                // `auth.deadline` and bounds the wait.
                let _ = stream.auth.transition(AuthEvent::Invalidate);
                stream.peer_close_awaited = true;
                return Ok(());
            }
            if stream_closed && self.stream_closed_refusal_lost_nothing(invalidated.stream_id) {
                return self
                    .end_stream_the_relay_closed(invalidated.stream_id)
                    .await;
            }
            self.invalidate_stream(invalidated.stream_id, M2_RESET_AUTH_EXPIRED)
                .await?;
        }
        Ok(())
    }

    /// Whether a refresh the relay refused as `stream closed` cost this
    /// stream nothing, judged from what is already in hand.
    ///
    /// **When a refused refresh is an authorization lapse** (task row E1-28).
    /// The rule is about what the relay sent and what this connector had
    /// sent, never about which of the two sockets was read first:
    ///
    /// * A refusal for any reason other than `stream closed` is a lapse:
    ///   RESET `AUTHORIZATION_EXPIRED` and one counted lapse, whether or not
    ///   the relay's FIN is already buffered behind the challenge.  Since
    ///   task row E1-27 the relay answers a refresh for a stream it closed
    ///   cleanly on its merits, so such a refusal ("authorization changed",
    ///   "grant unavailable", "authorization expired", ...) can arrive for a
    ///   stream whose FIN is in hand.  The authorization really did end
    ///   while the stream existed; a clean FIN there would report it only
    ///   when the data socket happened to be read first.
    /// * `stream closed` means the relay's stream was already terminal when
    ///   the challenge reached it.  That is **not** a lapse when the refusal
    ///   cost the exchange nothing:
    ///   * a record stream ends by the relay's own terminal frame -- its FIN
    ///     or its RESET -- with no record withheld behind the challenge;
    ///   * an HTTP stream's response was already complete.
    /// * `stream closed` **is** a lapse otherwise: a record was withheld and
    ///   never dispatched, the relay's terminal frame did not arrive by the
    ///   refused challenge's deadline, or an HTTP response was cut short.
    ///
    /// For `stream closed` the relay's FIN is handled before this is asked
    /// (`finish_stream_closed_during_refresh`, in either order).  This holds
    /// the two cases that used to count in one order only: the relay's RESET
    /// read before the refusal, where the other order waits for it uncounted
    /// (`peer_close_awaited`); and a complete HTTP response whose request FIN
    /// is still on the data socket, where the other order finds the exchange
    /// settled and counts nothing.
    pub(super) fn stream_closed_refusal_lost_nothing(&self, stream_id: u64) -> bool {
        let response_fin_retained = self
            .pending_outputs
            .iter()
            .any(|output| output.stream_id == stream_id && output.kind == FrameKind::Fin);
        self.streams.get(&stream_id).is_some_and(|stream| {
            if stream.is_http() {
                // The response half of `http_exchange_settled`: the request
                // half is the relay's own direction, which it says is closed.
                (stream.output.fin() || response_fin_retained) && !stream.output.reset()
            } else {
                stream.auth.refreshing()
                    && stream.input.reset()
                    && !stream.peer_reset_discarded_record
            }
        })
    }

    /// End a stream whose refresh the relay refused as `stream closed` at no
    /// cost to the exchange (`stream_closed_refusal_lost_nothing`): the
    /// authorization is invalidated without counting a lapse, and input still
    /// withheld behind the challenge is dropped, because nothing can ever
    /// dispatch it and the owner's STREAM_FORGET refuses a stream that holds
    /// any.
    ///
    /// A record stream then takes the ordinary invalidation, which finds the
    /// transition already made and so counts nothing; its RESET was queued
    /// when the relay's was taken.  A complete HTTP exchange gets no RESET
    /// and no abort: one after its FIN is a RESET the owner, holding both
    /// terminals, never acknowledges (see `http_exchange_settled`).
    pub(super) async fn end_stream_the_relay_closed(
        &mut self,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        // Refreshing accepts an invalidation; see `AuthLifecycle`.
        let _ = stream.auth.transition(AuthEvent::Invalidate);
        // A filesystem provider reads this before every host call: it must
        // see the authorization end where the runtime ends it.
        if let Some(authority) = stream.stream_authority.as_ref() {
            authority.invalidate();
        }
        if stream.is_http() {
            stream.pending.clear();
            stream.pending_bytes = 0;
            return Ok(());
        }
        self.invalidate_stream(stream_id, M2_RESET_AUTH_EXPIRED)
            .await
    }

    /// The relay's FIN, and nothing else, is buffered behind a refresh
    /// challenge on a record stream whose own direction is still open.
    ///
    /// A long-lived stream re-challenges its authorization every refresh
    /// interval, and input that arrives while a challenge is outstanding is
    /// buffered for the confirmation.  When the consumer closes in that
    /// window the relay's FIN is buffered here.  A relay that still finds
    /// the authorization valid confirms the challenge (task row E1-27) and
    /// the FIN is dispatched as usual.  This predicate serves one other
    /// answer only, the invalidation `stream closed`, which the relay gives
    /// when it does not evaluate the refresh at all because its stream is
    /// terminal (`answer_terminal_stream_challenge` in the relay actor).  An
    /// invalidation for any other reason is the relay's verdict on the
    /// authorization and resets the stream as a lapse, FIN in hand or not;
    /// the caller checks the reason.
    pub(super) fn peer_fin_waits_only_on_refresh(&self, stream_id: u64) -> bool {
        self.streams.get(&stream_id).is_some_and(|stream| {
            !stream.is_http()
                && stream.auth.refreshing()
                && !stream.input.fin()
                && !stream.input.reset()
                && !stream.terminal()
                && stream.pending_bytes == 0
                && matches!(stream.pending.front(), Some(BufferedInput::Fin))
                && stream.pending.len() == 1
        })
    }

    /// End a stream the relay closed cleanly while a refresh challenge was
    /// outstanding, with the FIN a confirmed stream would have answered.
    ///
    /// Before this the refused refresh reset the stream
    /// `AUTHORIZATION_EXPIRED` and counted an authorization lapse: a clean
    /// close was reported as an expiry whenever it landed inside the refresh
    /// round trip, which is every 500 ms of a stream's life under the relay's
    /// default two-second grant (seen as an intermittent missing device FIN
    /// in the E1-13 key-proof test).  No authorization is needed to finish:
    /// every record received was dispatched under a grant confirmed at the
    /// time, no input is withheld, and a FIN carries nothing to dispatch.
    /// The authorization is still invalidated, so nothing further is
    /// dispatched or refreshed and the expiry pass leaves the stream alone;
    /// it is not counted as a lapse because none occurred.
    pub(super) async fn finish_stream_closed_during_refresh(
        &mut self,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        // Refreshing accepts an invalidation; a stream that was waiting for
        // this FIN is invalidated already.  See `AuthLifecycle`.
        let _ = stream.auth.transition(AuthEvent::Invalidate);
        stream.peer_close_awaited = false;
        stream.pending.clear();
        let incomplete_record = stream.is_streaming()
            && (stream.record_expected.is_some() || !stream.record_buffer.is_empty());
        stream.input.transition(InputEvent::Fin);
        // As `dispatch_fin`: a FIN inside a record is a truncated request.
        let (kind, reset_reason) = if incomplete_record {
            (FrameKind::Reset, Some(M2_RESET_RECORD_LIMIT))
        } else {
            (FrameKind::Fin, None)
        };
        self.emit_terminal(PendingOutput {
            stream_id,
            kind,
            payload: Vec::new(),
            reset_reason,
        })
        .await
    }

    /// Stop waiting for the terminal frame of a stream the relay said it had
    /// closed, and reset it as a refused refresh otherwise does: a record
    /// arrived that can never be dispatched, or the refused challenge's
    /// deadline passed with no terminal frame.
    pub(super) async fn reset_stream_awaiting_peer_close(
        &mut self,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        if !std::mem::take(&mut stream.peer_close_awaited) {
            return Ok(());
        }
        // `invalidate_stream` counts a lapse only at the invalidating
        // transition, which this stream already made uncounted.
        self.auth_expired_streams = self.auth_expired_streams.saturating_add(1);
        self.invalidate_stream(stream_id, M2_RESET_AUTH_EXPIRED)
            .await
    }

    /// Remove deferred OPENs for the operation being forgotten before its
    /// journal entries are released at the OPEN retry horizon.  A pending
    /// OPEN has no stream to validate after the carrier barrier, so leaving
    /// it queued would admit a request for a stream the owner has already
    /// forgotten.  Keep all other operations in their original FIFO order
    /// and deadlines.
    pub(super) fn remove_pending_open_for_forget(
        &mut self,
        stream_id: u64,
        operation_id: &str,
    ) -> Result<(), ClientError> {
        let matches = |pending: &PendingOpen| {
            pending.open.stream_id == stream_id && pending.open.operation_id == operation_id
        };
        if self.pending_open.as_ref().is_some_and(matches) {
            self.pending_open = None;
        }
        self.pending_open_queue.retain(|pending| !matches(pending));
        self.clear_http_open_stream(stream_id, true)
    }

    pub(super) fn remove_pending_open_for_cancel(
        &mut self,
        cancel: &Cancel,
    ) -> Result<bool, ClientError> {
        let matches = |pending: &PendingOpen| {
            pending.open.stream_id == cancel.stream_id
                && pending.open.operation_id == cancel.operation_id
        };
        let mut removed_message_ids = Vec::new();
        if self.pending_open.as_ref().is_some_and(matches)
            && let Some(pending) = self.pending_open.take()
        {
            removed_message_ids.push(pending.open.message_id);
        }
        self.pending_open_queue.retain(|pending| {
            if matches(pending) {
                removed_message_ids.push(pending.open.message_id.clone());
                false
            } else {
                true
            }
        });
        let removed = !removed_message_ids.is_empty();
        for message_id in removed_message_ids {
            self.open_journal
                .compact(&message_id)
                .map_err(|error| match error {
                    OpenJournalError::TombstoneCapacity | OpenJournalError::Capacity => {
                        ClientError::QueueLimit
                    }
                    OpenJournalError::ConflictingMessage
                    | OpenJournalError::MissingMessage
                    | OpenJournalError::ConflictingResponse => {
                        ClientError::Protocol("OPEN cancellation journal cleanup failed".to_owned())
                    }
                })?;
        }
        Ok(removed)
    }

    /// The control writer can delay admission while data arrives separately.
    /// A cancellation can only retire the named operation once one is known.
    pub(super) fn cancel_unadmitted_open(&mut self, cancel: &Cancel) -> Result<(), ClientError> {
        let id = cancel.stream_id;
        if let Some(pending) = self.pending_open_ref(id) {
            if pending.open.operation_id != cancel.operation_id {
                return Ok(());
            }
            let http = self.is_registered_http_open(&pending.open);
            if self.remove_pending_open_for_cancel(cancel)? {
                self.retired_streams.insert(id);
                if http {
                    self.note_http_open_rejected(id);
                }
            }
        } else {
            match self
                .open_journal
                .retained_operation_matches(id, &cancel.operation_id)
            {
                Some(true) => {}
                None if self.http_open_enabled && id > self.forgotten_stream_through => {
                    // No OPEN has assigned an operation to these early bytes.
                    // The session never reuses IDs, so fence the allocation
                    // itself. A later FORGET for it remains benign.
                    self.retired_streams.insert(id);
                    self.note_http_open_rejected(id);
                }
                _ => return Ok(()),
            }
        }
        self.clear_http_open_stream(id, true)
    }

    pub(super) async fn handle_cancel(&mut self, cancel: Cancel) -> Result<(), ClientError> {
        if cancel.session_id != self.session.session_id || cancel.epoch != self.session.epoch {
            return Err(ClientError::Protocol("CANCEL context mismatch".to_owned()));
        }
        let Some(stream) = self.streams.get(&cancel.stream_id) else {
            return self.cancel_unadmitted_open(&cancel);
        };
        if stream.operation_id != cancel.operation_id
            || !self.config.services.contains_key(&stream.service_id)
        {
            return Ok(());
        }
        let http_stream = stream.is_http();
        self.clear_http_open_stream(cancel.stream_id, true)?;
        if http_stream {
            // An owner CANCEL for an HTTP stream stops the handler out of
            // band at once.  The bridge then emits the stream's ordered
            // RESET(CANCELLED) with its RESULT_STATUS; only an exchange that
            // already ended needs the RESET here, and a settled exchange
            // (both FINs, the response FIN possibly still deferred) needs
            // none: a RESET after its FIN would trail a stream the owner is
            // already reclaiming, and the owner never acknowledges it.
            let handler_finished = self.http_cancel(cancel.stream_id);
            self.end_authorization_at_own_reset(cancel.stream_id);
            if handler_finished && !self.http_stream_settled(cancel.stream_id) {
                // This RESET ends the stream like any other the connector
                // sends for its own reason; a live exchange task reaches the
                // same handling through `http_reset`.
                self.emit_terminal(PendingOutput {
                    stream_id: cancel.stream_id,
                    kind: FrameKind::Reset,
                    payload: Vec::new(),
                    reset_reason: Some(tunnel_protocol::reset_reason::CANCELLED),
                })
                .await?;
            }
            return Ok(());
        }
        self.http_abort(cancel.stream_id, tunnel_protocol::reset_reason::CANCELLED);
        {
            let stream = self
                .streams
                .get_mut(&cancel.stream_id)
                .expect("operation match checked above");
            stream.input.transition(InputEvent::Reset);
            // An already invalidated authorization stays invalidated.
            let _ = stream.auth.transition(AuthEvent::Invalidate);
            if let Some(authority) = stream.stream_authority.as_ref() {
                authority.invalidate();
            }
            stream.record_buffer = Vec::new();
            stream.record_expected = None;
            stream.pending.clear();
            stream.pending_bytes = 0;
        }
        self.emit_terminal(PendingOutput {
            stream_id: cancel.stream_id,
            kind: FrameKind::Reset,
            payload: Vec::new(),
            reset_reason: Some(M2_RESET_PROTOCOL),
        })
        .await?;
        Ok(())
    }

    pub(super) fn handle_stream_forget(
        &mut self,
        forget: tunnel_protocol::rotation_control::StreamForget,
    ) -> Result<(), ClientError> {
        self.handle_stream_forget_with_ack(forget, None)
    }

    pub(super) fn handle_stream_forget_with_ack(
        &mut self,
        forget: tunnel_protocol::rotation_control::StreamForget,
        terminal_ack: Option<tunnel_protocol::HttpTerminalAck>,
    ) -> Result<(), ClientError> {
        // Authenticate before deciding anything, including benignity: a
        // message from another session or a stale epoch is a protocol error
        // whatever stream ID it names.
        if forget.session_id != self.session.session_id || forget.epoch != self.session.epoch {
            return Err(ClientError::Protocol(
                "STREAM_FORGET context mismatch".to_owned(),
            ));
        }
        if terminal_ack.is_some() && !self.http_terminal_ack_enabled {
            return Err(ClientError::Protocol(
                "HTTP_STREAM_FORGET was not negotiated".to_owned(),
            ));
        }
        // A STREAM_FORGET for a stream this session has already reclaimed, for
        // one refused without journaling because its retention was exhausted,
        // or for any ID at or below the forgotten-stream watermark, is benign
        // and idempotent.  The watermark is kept as its own condition because
        // the owner allocates stream IDs monotonically and can consume one
        // without ever naming it in an OPEN, so an ID below the watermark was
        // allocated by this owner in this session even when the connector
        // never saw it.  An ID above the watermark that this session never
        // retained stays the protocol error it is.
        if (self.retired_streams.contains(forget.stream_id)
            || forget.stream_id <= self.forgotten_stream_through)
            && !self.streams.contains_key(&forget.stream_id)
            && self
                .open_journal
                .retained_operation_matches(forget.stream_id, &forget.operation_id)
                .is_none()
        {
            return Ok(());
        }
        if let Some(pending) = self.pending_forgets.get(&forget.stream_id) {
            if pending.forget == forget && pending.terminal_ack == terminal_ack {
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "STREAM_FORGET changed while carrier barriers were pending".to_owned(),
            ));
        }
        if let Some(ack) = terminal_ack {
            self.validate_http_terminal_ack(&forget, ack)?;
        }
        self.release_input_withheld_from_a_forgotten_stream(&forget);
        if let Some(ack) = terminal_ack {
            self.apply_http_terminal_ack(&forget, ack)?;
        }
        // An ACK or window that this stream still owes keeps its proof open,
        // and ROTATE_QUIESCE waits for every proof with writes frozen. Send it
        // now: nothing else would before the deadline tick.
        let active = self.active.key.clone();
        if self.active.pending_controls.contains_key(&forget.stream_id) {
            self.flush_pending_carrier_controls_matching(&active, Some(forget.stream_id))?;
        }
        // The control and data sockets are independent. An owner can publish
        // a fully authenticated FORGET after it has observed the peer's
        // terminal/ACK while this connector has not yet observed the final ACK
        // carried by the peer's terminal frame.
        // Keep the final validator strict, but retain this exact message for
        // one bounded revalidation window instead of turning that legal
        // cross-channel ordering into PROTOCOL_ERROR.
        let proof = match self.validate_stream_forget(&forget) {
            Ok(()) => ForgetProof::Validated,
            Err(_error) if self.stream_forget_proof_may_still_complete(&forget) => {
                ForgetProof::Awaiting {
                    deadline: Instant::now() + M2_STREAM_FORGET_REVALIDATION_TIMEOUT,
                }
            }
            Err(error) => return Err(error),
        };
        let defer_reclamation = !matches!(
            self.rotation.phase(),
            RotationPhase::Active | RotationPhase::Preparing
        );
        let mut carriers = vec![self.active.key.clone()];
        if let Some(candidate) = self.candidate.as_ref() {
            carriers.push(candidate.key.clone());
        }
        if let Some(retiring) = self.retiring.as_ref() {
            carriers.push(retiring.key.clone());
        }
        carriers.sort();
        carriers.dedup();
        let stream_id = forget.stream_id;
        self.pending_forgets.insert(
            stream_id,
            PendingStreamForget {
                forget,
                terminal_ack,
                carriers,
                barriers: ForgetBarriers::default(),
                proof,
                defer_reclamation,
            },
        );
        // Queue this FORGET's barriers only.  Re-queuing every retained
        // FORGET here re-armed each proof-pending one whose barrier had
        // drained before the owner's final ACK, so under echo load every
        // FORGET cycled through about 25 barrier/reset rounds (measured
        // locally at 32 workers: 222,584 barriers queued and 213,865 reset
        // for 8,719 FORGETs completed in 15 s) and the connector's actor spent
        // itself on barriers.  A reset barrier is re-queued when its proof
        // completes (`refresh_pending_forget_proofs`) or by the deadline tick
        // (task row M6-C159).
        self.refresh_forget_proofs_of(&[])?;
        self.queue_pending_forget_barriers(vec![stream_id])?;
        self.publish_status();
        Ok(())
    }

    /// Drop relay input still buffered behind an authorization challenge on
    /// a stream whose `STREAM_FORGET` already proves both terminals (task
    /// row E1-31).
    ///
    /// Input that arrives while a challenge is outstanding is buffered for
    /// the confirmation.  The owner publishes `STREAM_FORGET` as soon as the
    /// stream's own close makes it provable -- both terminals and the final
    /// ACKs -- and an outstanding challenge is no part of that proof
    /// (docs/protocol.md, "OPEN retry horizon").  So the FORGET can arrive
    /// before the challenge's answer, or with none at all: a challenge that
    /// reaches the owner after it reclaimed the stream is dropped.  Kept,
    /// that input failed the FORGET as "adapter input debt" and one stream's
    /// race ended the whole device session with a protocol error.  The
    /// shape is an HTTP exchange whose response completed while its request
    /// FIN, or unread request bytes and the FIN, waited behind a refresh.
    ///
    /// The buffer is not debt once the proof holds.  The check below is the
    /// FORGET's own sequence validation, with only the owner's final ACK
    /// allowed to be pending: the owner's terminal is received and marked
    /// delivered in order, nothing sits in a reorder or ready set, and this
    /// connector's own terminal is already sequenced.  The stream's outcome
    /// is therefore already on the wire -- the complete response's FIN --
    /// and no dispatch of the withheld input could
    /// change it or reach the owner, which has declared the stream finished.
    /// Nothing is dispatched: unconfirmed input is dropped, never delivered.
    /// A FORGET that does not prove both terminals releases nothing and
    /// stays the protocol error it is.
    ///
    /// The authorization is invalidated as it is when the relay answers
    /// `stream closed` for the same close (`end_stream_the_relay_closed`),
    /// so the two arrival orders leave the stream in the same state: no
    /// lapse is counted, a late confirmation dispatches nothing, the
    /// refresh and expiry passes leave the stream alone, and a handler
    /// still reading the request is refused rather than handed a short
    /// body as complete.  Sequence state is untouched: the frames were
    /// marked delivered and acknowledged when they were buffered.
    ///
    /// Only an exchange that ended with its own FIN reaches this with input
    /// buffered: a stream this connector reset has its authorization ended
    /// and its buffer dropped at that RESET
    /// (`end_authorization_at_own_reset`), as a relay RESET and an
    /// invalidation already did.  A partly reassembled record is not
    /// released here either: every RESET frees it when it is queued
    /// (`emit_or_defer`), and a stream that ended with its own FIN while
    /// holding part of a record would have reported a truncated request as
    /// complete, so that state is left to fail closed.
    pub(super) fn release_input_withheld_from_a_forgotten_stream(
        &mut self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) {
        let Some(stream) = self.streams.get_mut(&forget.stream_id) else {
            return;
        };
        if stream.pending.is_empty()
            || stream.auth.confirmed()
            || stream.operation_id != forget.operation_id
            || Self::validate_owner_stream_forget_state_with(
                &stream.sequence,
                forget.direction,
                &forget.final_state,
                true,
            )
            .is_err()
        {
            return;
        }
        // Unconfirmed and refreshing accept an invalidation; an invalidated
        // stream buffers nothing.  See `AuthLifecycle`.
        let _ = stream.auth.transition(AuthEvent::Invalidate);
        // A filesystem provider reads this before every host call: it must
        // see the authorization end where the runtime ends it.
        if let Some(authority) = stream.stream_authority.as_ref() {
            authority.invalidate();
        }
        stream.peer_close_awaited = false;
        stream.pending.clear();
        stream.pending_bytes = 0;
    }

    /// Return whether a failed STREAM_FORGET proof can still become valid from
    /// already authenticated data/control progress. This is intentionally
    /// narrower than accepting arbitrary proof changes: immutable identity and
    /// both terminal directions must already be valid, while only the final
    /// ACK/replay release or bounded carrier-control debt may be pending.
    pub(super) fn stream_forget_proof_may_converge(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) -> bool {
        self.stream_forget_proof_may_converge_with(forget, false)
    }

    /// Whether a failed `STREAM_FORGET` proof may be retained for the
    /// bounded revalidation window: it may converge from the owner's final
    /// ACK, or only this connector's deferred output for the stream is
    /// behind (task row M6-C121).
    pub(super) fn stream_forget_proof_may_still_complete(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) -> bool {
        self.stream_forget_proof_may_converge(forget)
            || self.stream_forget_connector_sender_lagging(forget)
    }

    /// Whether the proof fails only because this connector still holds
    /// deferred output for the stream (`pending_outputs`) behind an emitted,
    /// not yet acknowledged C2R terminal, while the full validation holds
    /// with that output and the owner's ACK treated as pending (task row
    /// M6-C121).  That is the shape measured under a consumer flood: the
    /// connector's data writer lags.  Once the revalidation window expires
    /// it ends the session as the retryable expiry, never as a terminal
    /// `PROTOCOL_ERROR` that stops `connect`.  A terminal never emitted, or
    /// sequenced frames never written, stays a contradiction.
    pub(super) fn stream_forget_connector_sender_lagging(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) -> bool {
        self.stream_forget_proof_may_converge_with(forget, true)
            && !self.stream_forget_proof_may_converge_with(forget, false)
            && self.validate_stream_forget_mode(forget, true, true).is_ok()
    }

    pub(super) fn stream_forget_proof_may_converge_with(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
        allow_sender_lag: bool,
    ) -> bool {
        let Some(stream) = self.streams.get(&forget.stream_id) else {
            return false;
        };
        if forget.session_id != self.session.session_id
            || forget.epoch != self.session.epoch
            || stream.operation_id != forget.operation_id
            || forget.final_state.stream_id != forget.stream_id
            || forget.direction != Direction::RelayToConnector
            || (forget.final_state.send_terminal.is_none()
                || forget.final_state.peer_acked != forget.final_state.last_emitted
                || forget.final_state.replay_floor.is_some()
                || forget.final_state.recv_contiguous != 0
                || forget.final_state.delivered_contiguous != 0
                || forget.final_state.received_bytes != 0
                || forget.final_state.receive_terminal.is_some())
            || !self.config.services.contains_key(&stream.service_id)
        {
            return false;
        }
        // Adapter input debt is a local reclamation invariant, rather than
        // cross-channel progress. Preserve the immediate fail-closed result
        // for this case; only sequence/control evidence may converge here.
        if !stream.pending.is_empty()
            || stream.pending_bytes != 0
            || !stream.record_buffer.is_empty()
            || stream.record_expected.is_some()
        {
            return false;
        }
        // Deferred output is the connector's own sender debt: it drains as
        // the data writer makes room (M6-C121), so it counts as lag.
        let mut sender_lag = false;
        if has_pending_output_for_stream(&self.pending_outputs, forget.stream_id) {
            if !allow_sender_lag {
                return false;
            }
            sender_lag = true;
        }

        let local = stream.sequence.snapshot();
        let owner_sender = forget.final_state.to_direction_snapshot();
        let local_receiver = local.direction(Direction::RelayToConnector);
        // The owner can only publish this proof after the connector has
        // acknowledged the owner's R2C terminal.  Its receive cursor, byte
        // count, terminal, delivery cursor, and reorder state must therefore
        // already match; deferring missing R2C receipt would accept a proof
        // whose immutable sender evidence is not yet locally represented.
        if owner_sender.last_emitted != local_receiver.recv_contiguous
            || owner_sender.sent_bytes != local_receiver.received_bytes
            || owner_sender.send_terminal != local_receiver.receive_terminal
            || owner_sender.send_terminal_sequence != local_receiver.receive_terminal_sequence
            || owner_sender.receive_credit < local_receiver.send_credit
            || owner_sender.send_credit > local_receiver.receive_credit
            || local_receiver.delivered_contiguous != local_receiver.recv_contiguous
            || local_receiver.reorder_frames != 0
            || local_receiver.reorder_bytes != 0
            || stream
                .sequence
                .direction(Direction::RelayToConnector)
                .ready_len()
                != 0
        {
            return false;
        }

        let local_sender = local.direction(Direction::ConnectorToRelay);
        // The connector must already have emitted its own terminal.  Only the
        // relay's final ACK/replay release and bounded carrier debt may still
        // converge on this side of the independent data/control channels.
        // The owner publishes STREAM_FORGET only after it has received this
        // connector's C2R terminal, so a terminal not yet emitted, or
        // sequenced frames not yet written, contradicts the proof in every
        // mode (review of PR #182).
        if local_sender.send_terminal.is_none()
            || local_sender.send_terminal_sequence != Some(local_sender.last_emitted)
            || local_sender.reorder_frames != 0
            || local_sender.reorder_bytes != 0
            || stream
                .sequence
                .direction(Direction::ConnectorToRelay)
                .ready_len()
                != 0
        {
            return false;
        }
        let sender_ack_pending = local_sender.peer_acked < local_sender.last_emitted
            || local_sender.replay_floor.is_some()
            || local_sender.replay_bytes != 0;
        let carrier_work_pending =
            self.active.pending_controls.contains_key(&forget.stream_id)
                || self.candidate.as_ref().is_some_and(|carrier| {
                    carrier.pending_controls.contains_key(&forget.stream_id)
                })
                || self.retiring.as_ref().is_some_and(|carrier| {
                    carrier.pending_controls.contains_key(&forget.stream_id)
                });

        sender_ack_pending || carrier_work_pending || sender_lag
    }

    pub(super) fn validate_stream_forget(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) -> Result<(), ClientError> {
        self.validate_stream_forget_with(forget, false)
    }

    /// The full `STREAM_FORGET` validation. With `awaiting_owner_ack`, the
    /// one difference is that the connector's own sender may still be
    /// waiting for the owner's final ACK (its ACK cursor and replay floor)
    /// and that ACK's carrier control may still be queued: every other check,
    /// including the pure sequence reconciliation and the owner snapshot's
    /// own invariants, runs exactly as in the final validation. It exists
    /// to classify expired proofs (M6-C105) and check an independent
    /// response ACK (M6-C742). It never authorizes reclamation.
    pub(super) fn validate_stream_forget_with(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
        awaiting_owner_ack: bool,
    ) -> Result<(), ClientError> {
        self.validate_stream_forget_mode(forget, awaiting_owner_ack, false)
    }

    /// `validate_stream_forget_with`, and with `connector_sender_pending`
    /// also treating this connector's deferred output for the stream
    /// (`pending_outputs`) as pending, besides the owner's final ACK (task
    /// row M6-C121).  The connector's C2R terminal must still have been
    /// emitted with nothing sequenced left unwritten, and every other check
    /// -- the owner's evidence, the receive side, the sender's reorder
    /// state, adapter input debt, the pure sequence reconciliation and the
    /// owner snapshot's own invariants -- runs as in the final validation.
    /// It can check the proof before applying an independent terminal ACK,
    /// or classify retention and expiry. It never authorizes reclamation.
    pub(super) fn validate_stream_forget_mode(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
        awaiting_owner_ack: bool,
        connector_sender_pending: bool,
    ) -> Result<(), ClientError> {
        let awaiting_owner_ack = awaiting_owner_ack || connector_sender_pending;
        if forget.session_id != self.session.session_id || forget.epoch != self.session.epoch {
            return Err(ClientError::Protocol(
                "STREAM_FORGET context mismatch".to_owned(),
            ));
        }
        let Some(stream) = self.streams.get(&forget.stream_id) else {
            match self
                .open_journal
                .retained_operation_matches(forget.stream_id, &forget.operation_id)
            {
                Some(true) => {}
                Some(false) => {
                    return Err(ClientError::Protocol(
                        "STREAM_FORGET operation identity mismatch".to_owned(),
                    ));
                }
                None => {
                    return Err(ClientError::Protocol(
                        "STREAM_FORGET unknown stream or OPEN journal entry".to_owned(),
                    ));
                }
            }
            if forget.direction != Direction::RelayToConnector
                || forget.final_state != no_stream_forget_state(forget.stream_id)
            {
                return Err(ClientError::Protocol(
                    "STREAM_FORGET no-stream evidence mismatch".to_owned(),
                ));
            }
            return Ok(());
        };
        if stream.operation_id != forget.operation_id
            || forget.final_state.stream_id != forget.stream_id
            || (forget.final_state.send_terminal.is_none()
                && forget.final_state.receive_terminal.is_none())
            || !self.config.services.contains_key(&stream.service_id)
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET operation or terminal evidence mismatch".to_owned(),
            ));
        }
        Self::validate_owner_stream_forget_state_with(
            &stream.sequence,
            forget.direction,
            &forget.final_state,
            awaiting_owner_ack,
        )?;
        if !stream.pending.is_empty()
            || stream.pending_bytes != 0
            || !stream.record_buffer.is_empty()
            || stream.record_expected.is_some()
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET before local adapter input debt drained".to_owned(),
            ));
        }
        let carrier_control_debt =
            self.active.pending_controls.contains_key(&forget.stream_id)
                || self.candidate.as_ref().is_some_and(|carrier| {
                    carrier.pending_controls.contains_key(&forget.stream_id)
                })
                || self.retiring.as_ref().is_some_and(|carrier| {
                    carrier.pending_controls.contains_key(&forget.stream_id)
                });
        if (has_pending_output_for_stream(&self.pending_outputs, forget.stream_id)
            && !connector_sender_pending)
            || (carrier_control_debt && !awaiting_owner_ack)
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET before deferred output and control debt drained".to_owned(),
            ));
        }
        Ok(())
    }

    /// The final form of `validate_owner_stream_forget_state_with`, for tests.
    #[cfg(test)]
    pub(super) fn validate_owner_stream_forget_state(
        sequence: &StreamState,
        direction: Direction,
        final_state: &ResumeDirectionState,
    ) -> Result<(), ClientError> {
        Self::validate_owner_stream_forget_state_with(sequence, direction, final_state, false)
    }

    /// Validate the owner's sender-direction proof against the connector's local
    /// receiver-direction state.  `ResumeDirectionState` is a snapshot from the
    /// relay's perspective: for `RelayToConnector`, its `last_emitted`, sent
    /// bytes, and send terminal must match the connector's receive cursor,
    /// received bytes, and receive terminal.  Comparing the wire value with the
    /// same local direction would compare sender fields with receiver fields and
    /// reject every real terminal exchange.
    ///
    /// See `validate_stream_forget_with` for `awaiting_owner_ack`.
    pub(super) fn validate_owner_stream_forget_state_with(
        sequence: &StreamState,
        direction: Direction,
        final_state: &ResumeDirectionState,
        awaiting_owner_ack: bool,
    ) -> Result<(), ClientError> {
        if direction != Direction::RelayToConnector {
            return Err(ClientError::Protocol(
                "STREAM_FORGET owner direction mismatch".to_owned(),
            ));
        }
        if final_state.stream_id != sequence.stream_id()
            || final_state.send_terminal.is_none()
            || final_state.peer_acked != final_state.last_emitted
            || final_state.replay_floor.is_some()
            || final_state.recv_contiguous != 0
            || final_state.delivered_contiguous != 0
            || final_state.received_bytes != 0
            || final_state.receive_terminal.is_some()
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET owner sender evidence is incomplete".to_owned(),
            ));
        }

        let local = sequence.snapshot();
        let owner_sender = final_state.to_direction_snapshot();
        let local_receiver = local.direction(Direction::RelayToConnector);
        if owner_sender.last_emitted != local_receiver.recv_contiguous
            || owner_sender.sent_bytes != local_receiver.received_bytes
            || owner_sender.send_terminal != local_receiver.receive_terminal
            || owner_sender.send_terminal_sequence != local_receiver.receive_terminal_sequence
            || local_receiver.delivered_contiguous != local_receiver.recv_contiguous
            || local_receiver.reorder_frames != 0
            || local_receiver.reorder_bytes != 0
            || sequence.direction(Direction::RelayToConnector).ready_len() != 0
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET owner and connector receive evidence mismatch".to_owned(),
            ));
        }

        let local_sender = local.direction(Direction::ConnectorToRelay);
        let sender_acknowledged = local_sender.peer_acked == local_sender.last_emitted
            && local_sender.replay_floor.is_none();
        if local_sender.send_terminal.is_none()
            || (!sender_acknowledged && !awaiting_owner_ack)
            || local_sender.reorder_frames != 0
            || local_sender.reorder_bytes != 0
            || sequence.direction(Direction::ConnectorToRelay).ready_len() != 0
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET connector sender evidence is incomplete".to_owned(),
            ));
        }

        // Reconcile the owner proof through the pure sequence validator as well.
        // The wire message carries only the owner's R2C sender direction. The
        // omitted C2R peer snapshot is synthesized from the connector's own
        // fully acknowledged sender state only to exercise local consistency;
        // it is not remote-direction proof. The relay must independently prove
        // its C2R receive terminal and delivery before emitting STREAM_FORGET.
        let opposite = local_sender;
        let peer_opposite = DirectionSnapshot {
            last_emitted: 0,
            peer_acked: 0,
            recv_contiguous: opposite.last_emitted,
            delivered_contiguous: opposite.last_emitted,
            send_credit: opposite.receive_credit,
            sent_bytes: 0,
            receive_credit: opposite.send_credit,
            received_bytes: opposite.sent_bytes,
            send_terminal: None,
            send_terminal_sequence: None,
            receive_terminal: opposite.send_terminal,
            receive_terminal_sequence: opposite.send_terminal_sequence,
            replay_floor: None,
            replay_bytes: 0,
            reorder_frames: 0,
            reorder_bytes: 0,
        };
        let mut peer = local.clone();
        peer.directions[Direction::RelayToConnector.index()] = owner_sender;
        peer.directions[Direction::ConnectorToRelay.index()] = peer_opposite;
        sequence.reconcile(&peer).map_err(|error| {
            ClientError::Protocol(format!("STREAM_FORGET sequence mismatch: {error}"))
        })?;
        Ok(())
    }

    /// Revalidate deferred proofs independently of rotation reclamation. A
    /// stream may become fully proven while QUIESCING or DRAINING still owns
    /// the immutable roster; in that case clear only the proof lease and keep
    /// the physical barriers/tombstone until the phase permits removal.
    ///
    /// Every proof completed here has its barriers queued here, whichever
    /// caller's evidence completed it (task row M6-C159).  A barrier
    /// that drained before the owner's final ACK was reset; before this only
    /// the frame handler that delivered that ACK re-queued it, so a proof
    /// completed by any other refresh -- another stream's barrier completion,
    /// a control message -- waited for the 100 ms deadline tick with its OPEN
    /// journal entry held, and one device's echo rate stopped near 565/s with
    /// 110 -- 126 of 128 journal entries held by FORGETs with no barrier
    /// queued (measured locally and on hosted Linux).
    pub(super) fn refresh_pending_forget_proofs(&mut self) -> Result<(), ClientError> {
        let stream_ids = self.pending_forgets.keys().copied().collect::<Vec<_>>();
        self.refresh_forget_proofs_of(&stream_ids)
    }

    /// [`Self::refresh_pending_forget_proofs`] for the streams named, and for
    /// those whose own deferred ACK or window has gone out since.
    ///
    /// A data frame changes the proof of its own stream alone. Looking at
    /// every ended call for every frame cost more the busier an exit was. The
    /// tick still looks at all of them, and it alone gives one up.
    pub(super) fn refresh_forget_proofs_of(
        &mut self,
        stream_ids: &[u64],
    ) -> Result<(), ClientError> {
        let mut converged = Vec::new();
        let now = Instant::now();
        let due = std::mem::take(&mut self.due_proofs);
        for stream_id in stream_ids.iter().chain(&due).copied() {
            let Some(pending) = self.pending_forgets.get(&stream_id) else {
                continue;
            };
            let Some(deadline) = pending.proof.deadline() else {
                continue;
            };
            let forget = &pending.forget;
            // Frames for other streams can wake this sweep many times while
            // the last data ACK is in flight. A gap here necessarily fails
            // the strict sender check. Only skip constructing that error
            // when the existing convergence test still allows retention.
            // Contradictions, local debt and expiry take the normal path.
            if now < deadline
                && self.streams.get(&stream_id).is_some_and(|stream| {
                    let sender = stream.sequence.direction(Direction::ConnectorToRelay);
                    sender.peer_acked() < sender.last_emitted()
                })
                && self.stream_forget_proof_may_converge(forget)
            {
                continue;
            }
            // Always validate before classifying expiry. Even a late ACK can
            // complete the proof. The deadline only bounds the time we wait.
            match self.validate_stream_forget(forget) {
                Ok(()) => converged.push(stream_id),
                Err(error) if now >= deadline => {
                    return Err(self.expired_stream_forget_proof_error(forget, error));
                }
                Err(_) if self.stream_forget_proof_may_still_complete(forget) => {}
                Err(error) => return Err(error),
            }
        }
        if !converged.is_empty() {
            // No actor event can interleave with this read-only validation
            // pass. Transition only the proofs that passed in full.
            converged.retain(|id| {
                self.pending_forgets
                    .get_mut(id)
                    .is_some_and(|pending| pending.proof.converged().is_ok())
            });
            self.queue_pending_forget_barriers(converged)?;
        }
        Ok(())
    }

    /// The error for a proof-pending `STREAM_FORGET` that is still not valid
    /// when its absolute deadline has passed (task row M6-C105); `error` is
    /// the final validator's own error. Expiry is terminal for the proof, but
    /// its class depends on what the connector holds now:
    ///
    /// * the proof is retryable only when everything but the owner's final
    ///   ACK already holds: the convergence precondition, and the full
    ///   validation -- the owner's sender evidence, the receive-side match,
    ///   the pure sequence reconciliation and the owner snapshot's own
    ///   invariants -- with only the connector sender's pending-ACK fields
    ///   and that ACK's queued carrier control treated as satisfied. Then only
    ///   evidence is missing. That is what a stall or a loss produces -- a
    ///   process stopped (`Instant` keeps running through SIGSTOP), the
    ///   actor's deadline tick running before the buffered ACK after such a
    ///   pause, or a data path gone, including a host asleep long enough for
    ///   the relay's idle eviction, after which the ACK never comes -- and the
    ///   connector cannot tell it from a relay that never sent the ACK. It is
    ///   a retryable transport failure, so `connect` reconnects on a fresh
    ///   session;
    /// * anything else -- evidence that contradicts the proof, or an owner
    ///   snapshot that is invalid in itself -- is the peer's protocol
    ///   violation and stays the validator's non-retryable error.
    ///
    /// Either way the session ends and nothing it held is carried over: the
    /// relay fails its still-pending exchanges with an explicit unknown
    /// outcome, and the successor session's journal starts empty, so no
    /// request is replayed or reported as succeeded.
    pub(super) fn expired_stream_forget_proof_error(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
        error: ClientError,
    ) -> ClientError {
        if (self.stream_forget_proof_may_converge(forget)
            && self.validate_stream_forget_with(forget, true).is_ok())
            || self.stream_forget_connector_sender_lagging(forget)
        {
            stream_forget_proof_expired()
        } else {
            error
        }
    }

    pub(super) fn retry_pending_forget_barriers(&mut self) -> Result<(), ClientError> {
        self.refresh_pending_forget_proofs()?;
        let stream_ids = self.pending_forgets.keys().copied().collect::<Vec<_>>();
        self.queue_pending_forget_barriers(stream_ids)
    }

    /// Queue the physical drain barriers `stream_ids`' pending FORGETs still
    /// need, on every carrier that has room.  A carrier without room is
    /// skipped and retried from the deadline tick.
    pub(super) fn queue_pending_forget_barriers(
        &mut self,
        stream_ids: Vec<u64>,
    ) -> Result<(), ClientError> {
        if self.retarget_pending_forgets_to_live_carriers() {
            // A close may have satisfied the last barrier a FORGET waited
            // for; no BarrierComplete will say so.
            self.complete_ready_stream_forgets()?;
        }
        for stream_id in stream_ids {
            let carriers = self
                .pending_forgets
                .get(&stream_id)
                .map(|pending| pending.carriers.clone())
                .unwrap_or_default();
            for key in carriers {
                if self
                    .pending_forgets
                    .get(&stream_id)
                    .is_some_and(|pending| pending.barriers.queued(&key))
                {
                    continue;
                }
                // A rotation barrier already queued on the active carrier
                // must complete first.  This keeps BarrierComplete events
                // unambiguous and lets QUIESCE be retried after FORGET has
                // drained every carrier, including a ready candidate.
                if key == self.active.key && self.quiesce.barrier_queued() {
                    continue;
                }
                let Some(carrier) = self.carrier_for_key(&key) else {
                    return Err(ClientError::Transport {
                        scope: "stream forget barrier",
                        detail: "carrier disappeared before barrier completion".to_owned(),
                    });
                };
                let permit = match carrier.reserve_writer() {
                    WriterReservation::Ready(permit) => permit,
                    WriterReservation::Deferred => continue,
                    WriterReservation::Closed => {
                        return Err(ClientError::Transport {
                            scope: "stream forget barrier",
                            detail: "data writer stopped before barrier completion".to_owned(),
                        });
                    }
                };
                permit.send(CarrierCommand::Barrier);
                if let Some(pending) = self.pending_forgets.get_mut(&stream_id) {
                    // Not queued yet: checked at the top of this iteration.
                    let _ = pending.barriers.transition(BarrierEvent::Queue(&key));
                }
            }
        }
        Ok(())
    }

    /// Drop from every pending FORGET the carriers this actor no longer
    /// owns (task row M6-C274), and say whether any FORGET changed.
    ///
    /// A forget barrier exists to prove that a carrier's writer queue holds
    /// nothing more for the stream.  A carrier whose close was joined has no
    /// queue, so the barrier owed on it is satisfied by the close, and no
    /// BarrierComplete will ever arrive for it.  Kept, a barrier already
    /// queued there held the FORGET (and, as a pre-QUIESCE forget, every
    /// later rotation's QUIESCE) for the rest of the session, and one not
    /// yet queued ended the session from the next deadline tick with
    /// "carrier disappeared before barrier completion".
    ///
    /// Carriers are closed in many places: a lost active carrier, recovery,
    /// ROTATE_RETIRE, the forced retirement at the overlap deadline, a lost
    /// candidate, ROTATE_ABORT.  None of them calls this.  It runs instead
    /// where the carrier list is read, in `queue_pending_forget_barriers`
    /// (every deadline tick) and `complete_pending_stream_forgets_matching`
    /// (every barrier completion, and ROTATE_COMPLETE, ROTATE_ABORTED and
    /// recovery activation), so a new close site cannot miss it.
    ///
    /// Reclamation still follows a barrier (protocol.md: "nothing before the
    /// barriers that already authorize compaction"): a FORGET left with no
    /// carrier is owed one on the active carrier.  While that is the
    /// recovery stand-in the FORGET names none and is not reclaimable; once
    /// recovery activates, the successor becomes its carrier.
    pub(super) fn retarget_pending_forgets_to_live_carriers(&mut self) -> bool {
        let active = (!is_recovery_placeholder(&self.active.key)).then(|| self.active.key.clone());
        let live = active
            .iter()
            .chain(self.candidate.as_ref().map(|carrier| &carrier.key))
            .chain(self.retiring.as_ref().map(|carrier| &carrier.key))
            .cloned()
            .collect::<Vec<_>>();
        let mut changed = false;
        for pending in self.pending_forgets.values_mut() {
            let before = pending.carriers.len();
            pending.carriers.retain(|key| live.contains(key));
            if pending.carriers.is_empty()
                && let Some(active) = active.as_ref()
            {
                pending.carriers.push(active.clone());
                changed = true;
            }
            changed |= pending.carriers.len() != before;
        }
        changed
    }

    pub(super) fn complete_pending_stream_forgets(
        &mut self,
        key: &CarrierKey,
    ) -> Result<(), ClientError> {
        self.complete_pending_stream_forgets_matching(Some(key))
    }

    pub(super) fn complete_ready_stream_forgets(&mut self) -> Result<(), ClientError> {
        self.complete_pending_stream_forgets_matching(None)
    }

    pub(super) fn complete_pending_stream_forgets_matching(
        &mut self,
        key: Option<&CarrierKey>,
    ) -> Result<(), ClientError> {
        self.retarget_pending_forgets_to_live_carriers();
        // The proofs of the streams found ready are checked in full below.
        self.refresh_forget_proofs_of(&[])?;
        let phase = self.rotation.phase();
        let ready = self
            .pending_forgets
            .iter()
            .filter_map(|(&stream_id, pending)| {
                // No carrier at all: the active one is the recovery stand-in.
                (!pending.carriers.is_empty()
                    && key.is_none_or(|key| pending.carriers.contains(key))
                    && key.is_none_or(|key| pending.barriers.queued(key))
                    && key.is_none_or(|key| pending.barriers.completed(key))
                    && pending
                        .carriers
                        .iter()
                        .all(|carrier| pending.barriers.completed(carrier))
                    && matches!(phase, RotationPhase::Active | RotationPhase::Preparing)
                    && (!pending.defer_reclamation || phase == RotationPhase::Active))
                    .then_some(stream_id)
            })
            .collect::<Vec<_>>();
        let had_ready = !ready.is_empty();
        for stream_id in ready {
            let Some((forget, proof_pending, proof_deadline)) =
                self.pending_forgets.get(&stream_id).map(|pending| {
                    (
                        pending.forget.clone(),
                        pending.proof.pending(),
                        pending.proof.deadline(),
                    )
                })
            else {
                continue;
            };
            // Only a real admitted HTTP stream transfers a slot. A refused
            // OPEN can still have a journal entry but no live stream.
            let notify_reclaim = self.http_reclaim_enabled
                && self.streams.get(&stream_id).is_some_and(|stream| {
                    stream.operation == HTTP_FORWARD_OPERATION
                        && stream.operation_id == forget.operation_id
                });
            // Check before mutating the journal/stream so an impossible
            // bounded-notice overflow fails closed without a partial
            // reclamation.
            if notify_reclaim && self.pending_http_reclaims.len() >= M2_PENDING_RECLAIM_IDS {
                return Err(ClientError::QueueLimit);
            }
            if let Err(error) = self.validate_stream_forget(&forget) {
                if !proof_pending || !self.stream_forget_proof_may_still_complete(&forget) {
                    return Err(error);
                }
                // Past the window, the failure is classified as a retryable
                // expiry or the validator's protocol error (task row M6-C105).
                if proof_deadline.is_none_or(|deadline| Instant::now() >= deadline) {
                    return Err(self.expired_stream_forget_proof_error(&forget, error));
                }
                // The barrier proved the current carrier ordering, but the
                // independent data event/ACK has not converged yet. Reset the
                // bounded barrier set; the existing deadline tick retries it
                // without an immediate barrier/requeue loop.
                if let Some(pending) = self.pending_forgets.get_mut(&stream_id) {
                    let _ = pending.barriers.transition(BarrierEvent::Retry);
                }
                continue;
            }
            let operation_id = forget.operation_id.clone();
            self.remove_pending_open_for_forget(stream_id, &operation_id)?;
            // The OPEN retry horizon: the owner has asserted this entry is
            // reclaimed and can never retry its message ID, so release the
            // canonical request and its retained reply instead of keeping a
            // tombstone for the session's lifetime.  The retired record below
            // is what refuses a late retry and absorbs a repeated
            // STREAM_FORGET, so the journal stays bounded by the streams the
            // session still holds rather than by the streams it has served.
            self.open_journal.release_matching(stream_id, &operation_id);
            self.collect_completed_fs_report(stream_id);
            self.streams.remove(&stream_id);
            self.release_http_open_reserved_stream(stream_id);
            if notify_reclaim {
                self.pending_http_reclaims.insert(stream_id);
            }
            self.pending_forgets.remove(&stream_id);
            // Reclamation is progress: exhaustion is a latency again.
            self.open_retention_exhausted_since = None;
            self.forgotten_stream_through = self.forgotten_stream_through.max(stream_id);
            self.retired_streams.insert(stream_id);
        }
        if had_ready {
            self.flush_pending_http_reclaims(false)?;
            self.publish_status();
        }
        Ok(())
    }

    pub(super) fn mark_pending_forget_barrier_complete(&mut self, key: &CarrierKey) -> bool {
        let mut matched = false;
        for pending in self.pending_forgets.values_mut() {
            if pending
                .barriers
                .transition(BarrierEvent::Complete(key))
                .is_ok()
            {
                matched = true;
            }
        }
        matched
    }

    pub(super) fn has_pre_quiesce_forgets(&self) -> bool {
        self.pending_forgets
            .values()
            .any(|pending| !pending.defer_reclamation)
    }

    pub(super) fn carrier_has_pending_forget_barrier(&self, key: &CarrierKey) -> bool {
        self.pending_forgets
            .values()
            .any(|pending| pending.carriers.contains(key) && !pending.barriers.completed(key))
    }

    pub(super) async fn expire_stream(&mut self, stream_id: u64) -> Result<(), ClientError> {
        self.invalidate_stream(
            stream_id,
            tunnel_protocol::reset_reason::AUTHORIZATION_STALE,
        )
        .await
    }

    pub(super) async fn invalidate_stream(
        &mut self,
        stream_id: u64,
        reset_reason: u16,
    ) -> Result<(), ClientError> {
        #[cfg(test)]
        {
            self.expire_stream_calls = self.expire_stream_calls.saturating_add(1);
        }
        if self.http_stream_settled(stream_id) {
            // Both terminals are in place; only the owner's STREAM_FORGET
            // remains, and a RESET now would be one it never acknowledges.
            return Ok(());
        }
        let initial_http_lapse = reset_reason == tunnel_protocol::reset_reason::AUTHORIZATION_STALE
            && self
                .streams
                .get(&stream_id)
                .is_some_and(|stream| stream.awaiting_initial_http_grant());
        // A stream may be invalidated while its bounded first-flight frames
        // still await the actor's escrow-drain turn.  The terminal RESET
        // below is the visible refusal; clear private escrow without emitting
        // a duplicate raw reset on the data carrier.
        self.clear_http_open_stream(stream_id, false)?;
        self.http_abort(stream_id, reset_reason);
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            // Counted once per stream. The expired-stream selection skips
            // streams already invalidated (task row M6-C88), and the guard
            // also keeps a cancel-invalidated stream from counting as a lapse.
            if stream.auth.transition(AuthEvent::Invalidate).is_ok() {
                self.auth_expired_streams = self.auth_expired_streams.saturating_add(1);
            }
            // An expired authorization deadline stops filesystem dispatch at
            // the provider too: its next host call closes the session instead.
            if let Some(authority) = stream.stream_authority.as_ref() {
                authority.invalidate();
            }
            stream.pending.clear();
            stream.pending_bytes = 0;
        }
        if initial_http_lapse {
            return self.http_initial_lapse(stream_id).await;
        }
        self.emit_terminal(PendingOutput {
            stream_id,
            kind: FrameKind::Reset,
            payload: Vec::new(),
            reset_reason: Some(reset_reason),
        })
        .await
    }
}
