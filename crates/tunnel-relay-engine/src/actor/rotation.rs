use super::*;

impl RelayActor {
    /// Decide whether a due scheduled rotation may start as far as this
    /// relay's readiness goes, and keep the deferral record (task row E1-34).
    /// `due_at` is when the session became due, `None` if it is not due.
    /// Returns `due_at` for a session that [`Self::start_scheduled_rotations`]
    /// should consider at the end of the tick.
    ///
    /// Held back while this relay's own device data route would refuse the
    /// candidate, but for no longer than one candidate handshake window of
    /// such readings: the reading is this relay's, and the candidate may
    /// land on another relay that would accept it, so past that bound the
    /// rotation is attempted anyway.  Only time held *for readiness* counts
    /// (`rotation_unready_since`); a session that waited for a slot under
    /// the cap has spent none of its readiness ceiling.
    pub(super) fn scheduled_rotation_candidate(
        &mut self,
        key: &SessionKey,
        due_at: Option<Instant>,
    ) -> Option<Instant> {
        let Some(due_at) = due_at else {
            if let Some(session) = self.session_mut(key) {
                session.rotation_deferred_since = None;
                session.rotation_unready_since = None;
            }
            return None;
        };
        let admitted = self.candidate_attach_admitted(key);
        let session = self.session_mut(key)?;
        if admitted {
            session.rotation_unready_since = None;
            return Some(due_at);
        }
        let unready_for = session
            .rotation_unready_since
            .get_or_insert_with(Instant::now)
            .elapsed();
        let ceiling = session
            .rotation
            .as_ref()
            .map(|rotation| Duration::from_millis(rotation.state.config().handshake_timeout_ms));
        if ceiling.is_some_and(|ceiling| unready_for >= ceiling) {
            return Some(due_at);
        }
        self.note_scheduled_rotation_deferred(key);
        None
    }

    /// Seed a newly admitted M2 session just before its normal interval.
    ///
    /// The allocator compares first due times on a bounded ring. A reconnect
    /// releases its predecessor's slot. Only this initial seed
    /// changes. Every completed or aborted attempt continues to reset
    /// `last_rotation` at its existing state-machine boundary.
    pub(super) fn initial_last_rotation(&mut self, key: &SessionKey, interval_ms: u64) -> Instant {
        let now = Instant::now();
        let phase_ms =
            self.rotation_phase_allocator
                .phase_for_interval(&key.scope(), interval_ms, now);
        now.checked_sub(Duration::from_millis(phase_ms))
            .unwrap_or(now)
    }

    /// Record that a due scheduled rotation was held on this tick: one
    /// deferral episode per session, however many ticks it lasts.
    pub(super) fn note_scheduled_rotation_deferred(&mut self, key: &SessionKey) {
        let first = self.session_mut(key).is_some_and(|session| {
            let first = session.rotation_deferred_since.is_none();
            session
                .rotation_deferred_since
                .get_or_insert_with(Instant::now);
            first
        });
        if first {
            self.scheduled_rotations_deferred = self.scheduled_rotations_deferred.saturating_add(1);
        }
    }

    /// How many scheduled rotations may be preparing at once.
    pub(super) fn rotation_slots(&self) -> usize {
        scheduled_rotations_preparing(self.options.limits.max_devices)
    }

    /// Start this tick's due scheduled rotations under the hard cap
    /// [`MAX_SCHEDULED_ROTATIONS_PREPARING`] (task row E1-34), and return the
    /// sessions whose start failed and must be closed.
    ///
    /// The sessions are taken longest-due first, ties broken by session key,
    /// so the order does not depend on the session map's iteration order and
    /// a session cannot be passed over indefinitely by ones that became due
    /// after it.  The sessions in `Preparing` are counted once, here, and
    /// only on a tick that has a rotation to start: one pass over the
    /// sessions and one sort of the due ones, not a pass for each.
    pub(super) fn start_scheduled_rotations(
        &mut self,
        mut due: Vec<(Instant, SessionKey)>,
        tick_keys: &[SessionKey],
    ) -> Vec<(SessionKey, &'static str)> {
        let mut failed = Vec::new();
        if due.is_empty() {
            self.scheduled_rotation_refill
                .begin_tick([], Vec::new(), self.rotation_slots());
            return failed;
        }
        let preparing_keys = self.rotations_preparing(tick_keys);
        self.scheduled_rotation_refill.begin_tick(
            preparing_keys,
            Vec::new(),
            self.rotation_slots(),
        );
        let mut due: Vec<_> = due
            .drain(..)
            .map(|(due_at, key)| fleet_rotation::DeferredRotation { due_at, key })
            .collect();
        fleet_rotation::sort_longest_due_first(&mut due);
        let mut preparing = self.scheduled_rotation_refill.preparing_len();
        let mut deferred = Vec::new();
        for entry in due {
            let key = entry.key.clone();
            // A later check of the same tick may have closed the session.
            if self.session_for(&key).is_none() {
                continue;
            }
            if preparing >= self.rotation_slots() {
                self.note_scheduled_rotation_deferred(&key);
                deferred.push(entry);
                continue;
            }
            if let Some(session) = self.session_mut(&key) {
                session.rotation_deferred_since = None;
                session.rotation_unready_since = None;
            }
            match self.start_rotation(&key, None, "policy_timer", None) {
                // A started rotation occupies a slot for the rest of this
                // tick whether or not it is still `Preparing` at its end.
                RotationStart::Started(_) | RotationStart::Pending => preparing += 1,
                RotationStart::Failed(close_reason) => failed.push((key, close_reason)),
                RotationStart::Rejected => {}
            }
        }
        self.scheduled_rotation_refill
            .replace_backlog(deferred, self.rotation_slots());
        failed
    }

    /// Sessions whose rotation is `Preparing`, scheduled or
    /// connector-requested: PREPARE is out, or its ticket is being issued,
    /// and no candidate has attached. A session that is warming its attached
    /// candidate holds no slot. A session in this phase always fails
    /// only_authority_due and so appears in the tick's working set. Inspect
    /// it after progressing rotations. Refill wakes reuse the bounded set.
    pub(super) fn rotations_preparing(&mut self, tick_keys: &[SessionKey]) -> HashSet<SessionKey> {
        #[cfg(test)]
        {
            self.preparing_scan_sessions += tick_keys.len();
        }
        tick_keys
            .iter()
            .filter(|key| {
                self.session_for(key)
                    .is_some_and(DeviceSession::holds_preparing_slot)
            })
            .cloned()
            .collect()
    }

    /// Reuse a scheduled candidate slot as soon as the previous attempt has
    /// left `Preparing`. The candidate's key is revalidated against the live
    /// session and current due instant before it is started; no full session
    /// scan occurs on this path.
    pub(super) async fn refill_scheduled_rotations(&mut self) {
        self.scheduled_rotation_refill.take_wake();
        let now = Instant::now();
        let mut failed = Vec::new();
        if self.device_watch.is_silent(now) {
            // No ticket could be issued. They stay due.
            self.scheduled_rotation_refill.stop_episode();
        }
        while let Some(entry) = self
            .scheduled_rotation_refill
            .pop_if_slot(self.rotation_slots())
        {
            let Some(session) = self.session_for(&entry.key) else {
                continue;
            };
            let Some(rotation) = session.rotation.as_ref() else {
                continue;
            };
            let interval = Duration::from_millis(rotation.state.config().rotation_interval_ms);
            let Some(current_due_at) = session.last_rotation.checked_add(interval) else {
                continue;
            };
            if session.key != entry.key
                || !session.profile.supports_rotation()
                || session.data_tx().is_none()
                || session
                    .lease_maintenance
                    .identity_recheck_deadline()
                    .is_some()
                || rotation.state.phase() != RotationPhase::Active
                || current_due_at != entry.due_at
                || now < current_due_at
            {
                continue;
            }
            // Readiness can change between the 500 ms tick and this paced
            // wake. Stop this episode rather than repeatedly counting the
            // same unready deferral or spinning every 25 ms.
            if !self.candidate_attach_admitted(&entry.key) {
                self.scheduled_rotation_refill.stop_episode();
                break;
            }
            if let Some(session) = self.session_mut(&entry.key) {
                session.rotation_deferred_since = None;
                session.rotation_unready_since = None;
            }
            match self.start_rotation(&entry.key, None, "policy_timer", None) {
                RotationStart::Started(_) | RotationStart::Pending => {}
                RotationStart::Failed(close_reason) => failed.push((entry.key, close_reason)),
                RotationStart::Rejected => {}
            }
        }
        for (key, close_reason) in failed {
            self.close_session(&key, close_reason).await;
        }
        self.scheduled_rotation_refill.finish(self.rotation_slots());
    }

    /// Whether a rotation candidate dialled now would pass this relay's own
    /// device data route (task row E1-34; [`CandidateAttachReadiness`]).
    pub(super) fn candidate_attach_admitted(&self, key: &SessionKey) -> bool {
        // Cloned out so the reader does not run under the watch's borrow.
        let reader = self.candidate_attach_readiness.borrow().clone();
        let admitted = reader.is_none_or(|ready| ready());
        if !admitted {
            tracing::debug!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                reason = "policy_timer",
                phase = "rotation_deferred_cluster_unready",
            );
        }
        admitted
    }

    pub(super) fn start_rotation(
        &mut self,
        key: &SessionKey,
        reply_to: Option<String>,
        reason: &str,
        request: Option<&ControlMessage>,
    ) -> RotationStart {
        // An idle identity recheck cannot issue an attachment ticket or
        // turn into a rotation attempt while fresh authority is pending.
        if self.session_for(key).is_some_and(|session| {
            session
                .lease_maintenance
                .identity_recheck_deadline()
                .is_some()
        }) {
            return RotationStart::Failed(AUTHORITY_UNAVAILABLE);
        }
        let started = if !self.local_tickets
            && self
                .session_for(key)
                .is_some_and(|session| session.owner_fencing.is_cluster())
        {
            self.start_catalog_rotation(key, reply_to, reason, request.cloned())
        } else {
            self.start_rotation_local(key, reply_to, reason)
        };
        if matches!(started, RotationStart::Started(_) | RotationStart::Pending) {
            if reason == "policy_timer" {
                self.scheduled_rotation_refill
                    .record_scheduled_start(key, self.rotation_slots());
            } else {
                // A connector-requested start is not part of the temporary
                // scheduler snapshot. Invalidate the refill conservatively;
                // the next policy tick will rescan and account for it.
                self.scheduled_rotation_refill.invalidate();
            }
            if let Some(session) = self.session_mut(key) {
                let totals = session
                    .queue_budget
                    .pressure()
                    .byte_totals(monotonic_millis());
                session.warm.start = Some(totals);
            }
            self.arm_handshake_deadline_wake(key);
        }
        started
    }

    /// Have the candidate handshake deadline of `key`'s attempt polled when
    /// it passes (see [`deadline_wake`]).  The pure machine started that
    /// clock at `prepare`, before any ticket or PREPARE, so the deadline is
    /// read from it and not recomputed.  While the candidate is warming its
    /// warm deadline comes first; that wake arms this one again if needed.
    pub(super) fn arm_handshake_deadline_wake(&mut self, key: &SessionKey) {
        let Some(deadline_ms) = self.session_for(key).and_then(|session| {
            session.warm_deadline_ms().or_else(|| {
                session
                    .rotation
                    .as_ref()
                    .and_then(|rotation| rotation.state.handshake_deadline_ms())
            })
        }) else {
            return;
        };
        let remaining = Duration::from_millis(deadline_ms.saturating_sub(monotonic_millis()));
        let at = tokio::time::Instant::now() + remaining + deadline_wake::WAKE_MARGIN;
        self.deadline_wakes.arm(at, key);
    }

    /// Have the window of `key`'s unattached recovery candidate polled when
    /// it ends (E1-33, [`Self::poll_unattached_recovery_candidate`]), so the
    /// next attempt begins then and not up to a maintenance tick later.
    pub(super) fn arm_recovery_candidate_wake(&mut self, key: &SessionKey) {
        let Some(abandon_at_ms) = self
            .session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .and_then(|rotation| {
                let sent_at_ms = rotation.recovery.as_ref()?.prepare_sent_at_ms?;
                sent_at_ms.checked_add(tunnel_protocol::rotation::unattached_recovery_window_ms(
                    rotation.state.config().recovery_timeout_ms,
                ))
            })
        else {
            return;
        };
        let remaining = Duration::from_millis(abandon_at_ms.saturating_sub(monotonic_millis()));
        let at = tokio::time::Instant::now() + remaining + deadline_wake::WAKE_MARGIN;
        self.deadline_wakes.arm(at, key);
    }

    /// Poll the attempt deadline of every session whose wake is due, exactly
    /// as the maintenance tick does: the handshake-deadline ROTATE_ABORT
    /// leaves now, and a session the poll ends is closed with its reason.
    /// `now_ms` is the rotation clock the poll reads; production passes
    /// [`monotonic_millis`].
    ///
    /// A poll can freeze the owner's writer (the abort) or end a session, so
    /// each polled session gets the work the loop does after a command that
    /// names it: its HTTP writer freeze is published, writer-held HTTP
    /// frames are retried and held OPENs are settled, none of which may wait
    /// for the next tick.  `close_session` already answers the held OPENs of
    /// a session it ends; settling them here keeps the wake identical to a
    /// command and is not separately tested.
    pub(super) async fn service_deadline_wakes(&mut self, now: tokio::time::Instant, now_ms: u64) {
        let due = self.deadline_wakes.take_due(now);
        if due.is_empty() {
            return;
        }
        for key in &due {
            let Some(session) = self.session_for(key) else {
                continue;
            };
            let warming = session.warm_deadline_ms().is_some();
            if warming {
                self.quiesce_when_warm(key, now_ms);
            }
            if let Some(reason) = self.poll_recovery_and_rotation_deadline_at(key, now_ms) {
                self.close_session(key, reason).await;
            } else if warming {
                // Still warming: this wake was for something earlier.
                self.arm_handshake_deadline_wake(key);
            }
        }
        for key in &due {
            self.refresh_http_session_state(HttpMaintenanceScope::Session(key.scope()))
                .await;
            self.retry_writer_held_http_for(key);
        }
        self.service_held_opens(now);
    }

    /// Map a refused pure-machine PREPARE to the start outcome.  History
    /// exhaustion has already closed the machine, so it is a typed session
    /// termination; every other refusal leaves the machine `Active`.
    pub(super) fn rotation_prepare_failure(
        error: tunnel_protocol::rotation::RotationError,
    ) -> RotationStart {
        match error {
            tunnel_protocol::rotation::RotationError::ConnectionHistoryExhausted { .. } => {
                RotationStart::Failed(CONNECTION_HISTORY_EXHAUSTED)
            }
            _ => RotationStart::Rejected,
        }
    }

    pub(super) fn start_catalog_rotation(
        &mut self,
        key: &SessionKey,
        reply_to: Option<String>,
        reason: &str,
        request: Option<ControlMessage>,
    ) -> RotationStart {
        let now_ms = monotonic_millis();
        let journal_bytes = self.options.limits.max_queue_bytes.min(4 * 1024 * 1024);
        let prepared = {
            let Some(session) = self.session_mut(key) else {
                return RotationStart::Rejected;
            };
            if !session.profile.supports_rotation()
                || session.data_tx().is_none()
                || session.rotation.as_ref().is_some_and(|rotation| {
                    !matches!(rotation.state.phase(), RotationPhase::Active)
                        || rotation.owes_end_message()
                        || rotation.pending_ticket.is_some()
                })
            {
                return RotationStart::Rejected;
            }
            let Some(rotation) = session.rotation.as_mut() else {
                return RotationStart::Rejected;
            };
            if !Self::rotation_tombstone_capacity_available(rotation, now_ms) {
                return RotationStart::Rejected;
            }
            let overlap_ms = rotation.state.config().overlap_timeout_ms;
            let Some(new_generation) = rotation.state.generation_high_watermark().checked_add(1)
            else {
                return RotationStart::Rejected;
            };
            let attempt = RotationAttemptIdentity::new(
                session.key.session_id.clone(),
                session.key.epoch,
                runtime::owner_id(&session.owner),
                wire::random_token(),
                session.generation,
                new_generation,
                session.connection_id.clone(),
                wire::random_token(),
            );
            if let Err(error) = rotation.state.prepare(attempt.clone(), now_ms) {
                return Self::rotation_prepare_failure(error);
            }
            let journal_deadline = rotation
                .state
                .attempt_status()
                .map(|a| a.deadline_ms)
                .unwrap_or(now_ms);
            let Ok(journal) = ControlJournal::new(
                tunnel_protocol::control_journal::MAX_JOURNAL_ENTRIES,
                journal_bytes,
                now_ms,
                journal_deadline,
            ) else {
                // The pure machine has already consumed this attempt; an
                // unjournaled attempt cannot be left `Preparing`.
                return RotationStart::Failed("ROTATION_PREPARE_INVALID");
            };
            rotation.journal = journal;
            rotation.attempt_deadline_ms = Some(journal_deadline);
            let catalog_purpose = "rotation-candidate".to_owned();
            let binding_digest = runtime::attachment_binding_digest(
                &session.owner,
                attempt.new_generation,
                &attempt.new_connection_id,
                &catalog_purpose,
            );
            rotation.pending_ticket = Some(Box::new(PendingCatalogTicket {
                attempt: attempt.clone(),
                purpose: DataAttachmentPurpose::RotationCandidate,
                catalog_purpose,
                binding_digest,
                reply_to: reply_to.clone().unwrap_or_default(),
                request,
            }));
            rotation.attempt = Some(attempt.clone());
            rotation.completed_rotation_diagnostics = None;
            rotation.snapshot_id.clear();
            rotation.old_connection_id = session.connection_id.clone();
            rotation.prepare_message_id.clear();
            rotation.last_message_id.clear();
            rotation.abort.reset();
            rotation.peer_message_id = reply_to.unwrap_or_default();
            Self::clear_phase_message_ids(rotation);
            rotation.fences.clear();
            (
                attempt,
                session.owner.clone(),
                session.identity.tenant_id,
                session.identity.spki_fingerprint.clone(),
                overlap_ms,
                session.control_tx.clone(),
                session.queue_budget.clone(),
            )
        };
        let (attempt, owner, tenant_id, spki, _overlap_ms, _control_tx, _budget) = prepared;
        let expires_at = Utc::now()
            + ChronoDuration::from_std(wire::TICKET_TTL)
                .unwrap_or_else(|_| ChronoDuration::seconds(10));
        let catalog = self.catalog.clone();
        let command_tx = self.command_tx.clone();
        let key_for_task = key.clone();
        let binding_digest = runtime::attachment_binding_digest(
            &owner,
            attempt.new_generation,
            &attempt.new_connection_id,
            "rotation-candidate",
        );
        let connection_id = attempt.new_connection_id.clone();
        let attempt_for_task = attempt.clone();
        let cancel = self.options.shutdown.clone();
        self.spawn_background(async move {
            let result = catalog
                .issue_attachment_ticket(&AttachmentTicketIssueRequest {
                    tenant_id,
                    device_id: key_for_task.device_id,
                    spki_fingerprint: spki,
                    owner,
                    generation: attempt_for_task.new_generation,
                    connection_id,
                    purpose: "rotation-candidate".to_owned(),
                    binding_digest,
                    expires_at,
                })
                .await;
            send_background_command(
                &cancel,
                &command_tx,
                Command::CatalogTicketResolved {
                    key: key_for_task,
                    attempt: Box::new(attempt_for_task),
                    result: Box::new(result),
                },
            )
            .await;
        });
        tracing::info!(
            device_id = %key.device_id,
            session_id = %key.session_id,
            epoch = key.epoch,
            generation = attempt.new_generation,
            reason = %reason,
            phase = "rotation_ticket_pending",
        );
        RotationStart::Pending
    }

    pub(super) fn start_rotation_local(
        &mut self,
        key: &SessionKey,
        reply_to: Option<String>,
        reason: &str,
    ) -> RotationStart {
        self.start_rotation_local_at(key, reply_to, reason, monotonic_millis())
    }

    /// Explicit-clock body of [`Self::start_rotation_local`].  Deterministic
    /// regressions that drove an earlier deadline with an explicit sample use
    /// this to prove the session rotates again without waiting on the process
    /// monotonic clock; the production caller above always passes the real
    /// sample.
    pub(super) fn start_rotation_local_at(
        &mut self,
        key: &SessionKey,
        reply_to: Option<String>,
        reason: &str,
        now_ms: u64,
    ) -> RotationStart {
        let journal_bytes = self.options.limits.max_queue_bytes.min(4 * 1024 * 1024);
        let (
            attempt,
            ticket,
            prepare_message_id,
            encoded,
            owner,
            spki,
            tenant_id,
            control_tx,
            budget,
        ) = {
            let Some(session) = self.session_mut(key) else {
                return RotationStart::Rejected;
            };
            if !session.profile.supports_rotation()
                || session.data_tx().is_none()
                || session.rotation.as_ref().is_some_and(|rotation| {
                    !matches!(rotation.state.phase(), RotationPhase::Active)
                        || rotation.owes_end_message()
                })
            {
                return RotationStart::Rejected;
            }
            let Some(rotation) = session.rotation.as_mut() else {
                return RotationStart::Rejected;
            };
            if !Self::rotation_tombstone_capacity_available(rotation, now_ms) {
                return RotationStart::Rejected;
            }
            let overlap_ms = rotation.state.config().overlap_timeout_ms;
            let Some(new_generation) = rotation.state.generation_high_watermark().checked_add(1)
            else {
                return RotationStart::Rejected;
            };
            let rotation_id = wire::random_token();
            let new_connection_id = wire::random_token();
            let attempt = RotationAttemptIdentity::new(
                session.key.session_id.clone(),
                session.key.epoch,
                runtime::owner_id(&session.owner),
                rotation_id,
                session.generation,
                new_generation,
                session.connection_id.clone(),
                new_connection_id,
            );
            if let Err(error) = rotation.state.prepare(attempt.clone(), now_ms) {
                return Self::rotation_prepare_failure(error);
            }
            // From here on the pure machine has consumed this attempt.  Any
            // failure before PREPARE is queued must fail closed: returning
            // `Rejected` would strand an attempt-less `Preparing` machine
            // that only ROTATION_DEADLINE_EXPIRED could end.
            //
            // Journal retention belongs to this attempt, not to the session
            // admission instant.  A session may remain active past the
            // previous overlap deadline before its policy timer fires; using
            // that stale journal would silently drop the connector's phase
            // acknowledgements as expired.
            let journal_deadline = rotation
                .state
                .attempt_status()
                .map(|a| a.deadline_ms)
                .unwrap_or(now_ms);
            let Ok(journal) = ControlJournal::new(
                tunnel_protocol::control_journal::MAX_JOURNAL_ENTRIES,
                journal_bytes,
                now_ms,
                journal_deadline,
            ) else {
                return RotationStart::Failed("ROTATION_PREPARE_INVALID");
            };
            rotation.journal = journal;
            rotation.attempt_deadline_ms = Some(journal_deadline);
            let ticket = wire::random_token();
            let prepare = wire::rotate_prepare(
                reply_to.as_deref().unwrap_or(""),
                attempt.clone(),
                tunnel_protocol::rotation_control::DataAttachmentPurpose::RotationCandidate,
                &ticket,
                overlap_ms,
            );
            let Ok(encoded) = Self::encode_rotation_control(rotation, &prepare) else {
                return RotationStart::Failed("ROTATION_PREPARE_INVALID");
            };
            let prepare_message_id = prepare.message_id().to_owned();
            (
                attempt,
                ticket,
                prepare_message_id,
                encoded,
                session.owner.clone(),
                session.identity.spki_fingerprint.clone(),
                session.identity.tenant_id,
                session.control_tx.clone(),
                session.queue_budget.clone(),
            )
        };
        let issued_at_wall = Utc::now();
        let expires_at_wall = issued_at_wall
            + ChronoDuration::from_std(wire::TICKET_TTL)
                .unwrap_or_else(|_| ChronoDuration::seconds(10));
        self.tickets.insert(
            ticket.clone(),
            Ticket {
                value: ticket.clone(),
                tenant_id,
                device_id: key.device_id,
                spki,
                session_id: key.session_id.clone(),
                epoch: key.epoch,
                generation: attempt.new_generation,
                welcome_message_id: prepare_message_id.clone(),
                connection_id: attempt.new_connection_id.clone(),
                issued_at_wall,
                expires_at_wall,
                expires_at: Instant::now() + wire::TICKET_TTL,
                phase: TicketPhase::Issued,
                owner,
                kind: TicketKind::Candidate(DataAttachmentPurpose::RotationCandidate),
                catalog_purpose: String::new(),
                binding_digest: String::new(),
                locator_digest: String::new(),
                authority: TicketAuthority::Relay,
            },
        );
        // The caller may need these same bytes for a connector request.
        // A scheduled start only drops the extra handle.
        let journal_response = axum::extract::ws::Utf8Bytes::from(encoded);
        let Ok(slot) = reserve_control_slot(&control_tx, &budget, journal_response.clone()) else {
            // The connector can never learn about this consumed attempt.
            // Fail closed with the same typed outcome as the catalog-ticket
            // path instead of leaving the machine `Preparing` without an
            // attempt the abort/deadline paths could act on.
            self.tickets.remove(&ticket);
            return RotationStart::Failed("ROTATION_PREPARE_QUEUE");
        };
        slot.send();
        let new_generation = attempt.new_generation;
        if let Some(session) = self.session_mut(key)
            && let Some(rotation) = session.rotation.as_mut()
        {
            rotation.attempt = Some(attempt);
            rotation.completed_rotation_diagnostics = None;
            rotation.snapshot_id.clear();
            rotation.old_connection_id = session.connection_id.clone();
            rotation.prepare_message_id = prepare_message_id.clone();
            rotation.last_message_id = prepare_message_id;
            rotation.abort.reset();
            rotation.peer_message_id = reply_to.unwrap_or_default();
            Self::clear_phase_message_ids(rotation);
            rotation.fences.clear();
        }
        tracing::info!(
            device_id = %key.device_id,
            session_id = %key.session_id,
            epoch = key.epoch,
            generation = new_generation,
            reason = %reason,
            phase = "rotation_prepare",
        );
        RotationStart::Started(journal_response)
    }

    /// Finish one asynchronous catalog ticket issue without holding the actor
    /// across the Redis await.  The prepare message and local expected
    /// binding are published together, so no candidate can be admitted with a
    /// ticket whose authoritative record has not been created.
    /// Redis gave no answer about the ticket of a scheduled rotation, which
    /// the exit has not heard of (M6-C906). The data connection it would have
    /// replaced still works, so only the attempt ends, and the next one starts
    /// after an interval. A ticket that Redis did write is never published.
    pub(super) fn retire_rotation_without_ticket(&mut self, key: &SessionKey) -> bool {
        let mut retired = false;
        let _ = self.with_rotation_mut(key, |session, rotation| {
            retired = Self::retire_unpublished_attempt(session, rotation, monotonic_millis());
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        });
        if retired {
            self.scheduled_rotation_refill
                .reconcile_preparing(key, false, self.rotation_slots());
            tracing::info!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = "rotation_without_ticket_retired",
            );
        }
        retired
    }

    pub(super) async fn finish_catalog_ticket(
        &mut self,
        key: &SessionKey,
        attempt: &RotationAttemptIdentity,
        result: Result<AttachmentTicket, CatalogError>,
    ) {
        let Some(pending) = self
            .session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .and_then(|rotation| rotation.pending_ticket.as_ref())
            .filter(|pending| &pending.attempt == attempt)
            .cloned()
        else {
            // A recovery transition or a completed abort clears the pending
            // catalog operation. A late result belongs to that canceled
            // attempt and must not close or mutate the fresh recovery
            // episode or the session that returned to `Active`.
            tracing::debug!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "rotation_ticket_result_ignored",
                cause = "attempt_ended",
            );
            return;
        };
        // M6-C275: the attempt can be aborted (handshake deadline, connector
        // report) while its ticket is still being issued.  The reservation is
        // then for an attempt that no longer admits a candidate: publishing
        // its PREPARE after the ROTATE_ABORT, or closing the session over a
        // ticket nobody will redeem, would both be wrong.  The issued catalog
        // record is never published and lapses at its own expiry.
        let awaited_phase = match pending.purpose {
            DataAttachmentPurpose::Recovery { .. } => RotationPhase::Recovering,
            _ => RotationPhase::Preparing,
        };
        let awaited = self
            .session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .is_some_and(|rotation| {
                rotation.attempt.as_ref() == Some(attempt)
                    && rotation.state.phase() == awaited_phase
            });
        if !awaited {
            if let Some(rotation) = self
                .session_mut(key)
                .and_then(|session| session.rotation.as_mut())
            {
                rotation.pending_ticket = None;
            }
            tracing::debug!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "rotation_ticket_result_ignored",
                cause = "attempt_not_preparing",
            );
            return;
        }
        let ticket = match result {
            Ok(ticket) => ticket,
            Err(error)
                if (error.is_no_answer()
                    || matches!(error, CatalogError::WriteOutcomeUnknown(_)))
                    && pending.reply_to.is_empty()
                    && self.retire_rotation_without_ticket(key) =>
            {
                return;
            }
            Err(_) => {
                self.close_session(key, "ATTACHMENT_TICKET_UNAVAILABLE")
                    .await;
                return;
            }
        };
        let Some((owner, spki, tenant_id, control_tx, budget, max_roster_entries)) =
            self.session_for(key).map(|session| {
                (
                    session.owner.clone(),
                    session.identity.spki_fingerprint.clone(),
                    session.identity.tenant_id,
                    session.control_tx.clone(),
                    session.queue_budget.clone(),
                    session.max_roster_entries,
                )
            })
        else {
            return;
        };
        let now = Utc::now();
        let remaining_ms = self
            .session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .map(|rotation| {
                rotation
                    .state
                    .overlap_deadline_ms()
                    .unwrap_or(monotonic_millis())
                    .saturating_sub(monotonic_millis())
            })
            .unwrap_or_default();
        if remaining_ms == 0 || ticket.expires_at <= now {
            self.close_session(key, "ATTACHMENT_TICKET_EXPIRED").await;
            return;
        }
        let prepare = wire::rotate_prepare(
            &pending.reply_to,
            attempt.clone(),
            pending.purpose.clone(),
            &ticket.ticket,
            remaining_ms,
        );
        let Ok(encoded) =
            wire::encode_control_message_with_roster_limit(&prepare, max_roster_entries)
        else {
            self.close_session(key, "ROTATION_PREPARE_INVALID").await;
            return;
        };
        let prepare_id = prepare.message_id().to_owned();
        let expires_at = ticket.expires_at;
        let expires_in = (expires_at - now)
            .to_std()
            .unwrap_or(wire::TICKET_TTL)
            .min(wire::TICKET_TTL);
        let expected = Ticket {
            value: ticket.ticket.clone(),
            tenant_id,
            device_id: key.device_id,
            spki,
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            generation: attempt.new_generation,
            welcome_message_id: prepare_id.clone(),
            connection_id: attempt.new_connection_id.clone(),
            issued_at_wall: now,
            expires_at_wall: expires_at,
            expires_at: Instant::now() + expires_in,
            phase: TicketPhase::Issued,
            owner,
            kind: TicketKind::Candidate(pending.purpose.clone()),
            catalog_purpose: pending.catalog_purpose.clone(),
            binding_digest: pending.binding_digest.clone(),
            locator_digest: ticket.locator.digest,
            authority: TicketAuthority::Catalog,
        };
        self.tickets.insert(expected.value.clone(), expected);
        let Ok(mut slot) = reserve_control_slot(&control_tx, &budget, encoded) else {
            self.tickets.remove(&ticket.ticket);
            self.close_session(key, "ROTATION_PREPARE_QUEUE").await;
            return;
        };
        let mut journal_error = None;
        let mut recovery_prepare_sent = false;
        if let Some(session) = self.session_mut(key)
            && let Some(rotation) = session.rotation.as_mut()
        {
            rotation.pending_ticket = None;
            if let Some(recovery) = rotation.recovery.as_mut() {
                recovery.prepare_sent_at_ms = Some(monotonic_millis());
                recovery_prepare_sent = true;
            }
            rotation.prepare_message_id = prepare_id.clone();
            rotation.last_message_id = prepare_id;
            if pending.request.is_none() && slot.journal_reply(rotation, &prepare).is_err() {
                journal_error = Some("ROTATION_JOURNAL_PREPARE");
            }
        }
        if journal_error.is_none()
            && let Some(request) = pending.request
            && let Err(error) =
                self.record_rotation_request_response(key, &request, slot.queued.as_bytes())
        {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "rotation_journal_complete_request",
                error = %error,
            );
            journal_error = Some("ROTATION_JOURNAL_REQUEST");
        }
        if let Some(reason) = journal_error {
            drop(slot);
            self.protocol_failure(key, reason).await;
        } else {
            slot.send();
            if recovery_prepare_sent {
                self.arm_recovery_candidate_wake(key);
            }
        }
    }

    /// Freeze and drain onto the candidate that has just attached: at once,
    /// or after it has been warmed.
    pub(super) fn rotation_candidate_attached(
        &mut self,
        key: &SessionKey,
        path: DataPath,
        registration: &mut DataRegistration,
        now_ms: u64,
    ) {
        self.start_warming(key, path, registration, now_ms);
        self.quiesce_when_warm(key, now_ms);
    }

    /// Decide whether the candidate that has just attached is warmed, and if
    /// so tell the connector.  ROTATE_WARM goes out straight after the
    /// DATA_READY that `attach_data_verified` queued.
    pub(super) fn start_warming(
        &mut self,
        key: &SessionKey,
        path: DataPath,
        registration: &mut DataRegistration,
        now_ms: u64,
    ) {
        let (control, link) = warm::link(&self.warm_fleet.traffic);
        match self.try_start_warming(key, path, control, now_ms) {
            Ok(plan) => {
                self.warm_fleet.count_started();
                tracing::debug!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    outbound_rate = plan.outbound_rate,
                    inbound_rate = plan.inbound_rate,
                    bound_ms = plan.bound_ms,
                    phase = "rotation_warm_started",
                );
                self.scheduled_rotation_refill
                    .remove_preparing(key, self.rotation_slots());
                self.arm_handshake_deadline_wake(key);
                registration.warm = Some(WarmCandidate {
                    bytes_per_second: plan.outbound_rate,
                    link,
                });
            }
            // The connector was not asked for filler, so its socket task
            // treats any as a malformed frame.
            Err(skip) => {
                self.warm_fleet.count_skip(skip);
                tracing::debug!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    reason = skip.as_str(),
                    phase = "rotation_warm_skipped",
                );
            }
        }
    }

    pub(super) fn try_start_warming(
        &mut self,
        key: &SessionKey,
        path: DataPath,
        control: warm::WarmControl,
        now_ms: u64,
    ) -> Result<warm::Plan, warm::Skip> {
        let Some(session) = self
            .sessions
            .get_mut(&key.scope())
            .filter(|session| session.key == *key)
        else {
            return Err(warm::Skip::NotNegotiated);
        };
        let handshake_left_ms = session
            .rotation
            .as_ref()
            .and_then(|rotation| rotation.state.handshake_deadline_ms())
            .map_or(0, |deadline_ms| deadline_ms.saturating_sub(now_ms));
        let plan = warm::plan(warm::PlanView {
            negotiated: session.warm.negotiated,
            path,
            start: session.warm.start.take(),
            now: session.queue_budget.pressure().byte_totals(now_ms),
            handshake_left_ms,
        })?;
        let attempt = session
            .rotation
            .as_ref()
            .and_then(|rotation| rotation.attempt.clone())
            .ok_or(warm::Skip::Time)?;
        let deadline_ms = now_ms.saturating_add(plan.bound_ms);
        if !self.warm_fleet.permits.try_take(key, now_ms, deadline_ms) {
            return Err(warm::Skip::Permits);
        }
        let connection_id = attempt.new_connection_id.clone();
        let queued = wire::encode_control_message(&wire::rotate_warm(attempt, plan.inbound_rate))
            .is_ok_and(|encoded| {
                queue_control(&session.control_tx, &session.queue_budget, encoded).is_ok()
            });
        if !queued {
            self.warm_fleet.permits.release(key);
            return Err(warm::Skip::ControlQueue);
        }
        session.warm.on_event(warm::WarmEvent::Start {
            connection_id,
            deadline_ms,
            control,
        });
        Ok(plan)
    }

    /// The one gate in front of [`Self::begin_rotation_quiesce`]: do nothing
    /// while the candidate is still warming.  Every caller may repeat it.
    pub(super) fn quiesce_when_warm(&mut self, key: &SessionKey, now_ms: u64) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        let end = session.warm.on_event(warm::WarmEvent::Poll { now_ms });
        let ended = end.is_some();
        if let Some(end) = end {
            self.finish_warming(key, end);
        }
        if self
            .session_for(key)
            .is_some_and(|session| session.warm_deadline_ms().is_none())
        {
            self.begin_rotation_quiesce(key);
            if ended {
                // The session's one wake was the warm deadline's. This does
                // nothing once QUIESCE is out.
                self.arm_handshake_deadline_wake(key);
            }
        }
    }

    /// The socket task says both ramps have finished.  A message about any
    /// other candidate than the attached one is stale.
    pub(super) fn warm_ready(&mut self, carrier: &CarrierKey) {
        let attached = self.session_for(&carrier.session).is_some_and(|session| {
            session
                .rotation
                .as_ref()
                .and_then(|rotation| rotation.candidate.as_ref())
                .is_some_and(|candidate| carrier.matches_context(&candidate.context))
        });
        if attached {
            self.quiesce_when_warm(&carrier.session, monotonic_millis());
        }
    }

    /// The candidate is going away: stop its filler, also in mid-write.
    pub(super) fn end_warming(&mut self, key: &SessionKey) {
        if let Some(end) = self
            .session_mut(key)
            .and_then(|session| session.warm.on_event(warm::WarmEvent::End))
        {
            self.finish_warming(key, end);
        }
    }

    pub(super) fn finish_warming(&mut self, key: &SessionKey, end: warm::WarmEnd) {
        self.warm_fleet.permits.release(key);
        self.warm_fleet.count_end(end);
        tracing::debug!(
            device_id = %key.device_id,
            session_id = %key.session_id,
            epoch = key.epoch,
            end = ?end,
            phase = "rotation_warm_ended",
        );
    }

    pub(super) fn begin_rotation_quiesce(&mut self, key: &SessionKey) {
        // FORGET shares the authenticated control FIFO with QUIESCE. If the
        // queue is full, leave the terminal entry in the roster and retry.
        if !self.flush_owner_stream_forgets(key) {
            return;
        }
        let configured_limit = self.options.limits.max_streams_per_device;
        let (quiesce, active_tx, prepared_state, max_roster_entries) = {
            let Some(session) = self.session_for(key) else {
                return;
            };
            let Some(rotation) = session.rotation.as_ref() else {
                return;
            };
            let Some(attempt) = rotation.attempt.clone() else {
                return;
            };
            if !matches!(rotation.state.phase(), RotationPhase::Preparing) {
                return;
            }
            if !rotation.quiesce_message_id.is_empty() || rotation.barrier_rx.is_some() {
                return;
            }
            let mut stream_ids: Vec<u64> = session
                .pending
                .keys()
                .chain(session.streams.keys())
                .copied()
                .collect();
            stream_ids.sort_unstable();
            stream_ids.dedup();
            if stream_ids.len() > configured_limit.min(session.max_roster_entries) {
                return;
            }
            let snapshot_id = wire::random_token();
            let roster = StreamRoster::new(snapshot_id, stream_ids);
            let now_ms = monotonic_millis();
            let mut prepared_state = rotation.state.clone();
            if prepared_state
                .quiesce(&attempt, roster.clone(), now_ms)
                .is_err()
            {
                return;
            }
            let remaining_ms = rotation
                .state
                .overlap_deadline_ms()
                .unwrap_or(now_ms)
                .saturating_sub(now_ms);
            let quiesce =
                wire::rotate_quiesce(&rotation.prepare_message_id, attempt, roster, remaining_ms);
            let Some(active) = session.active_carrier.as_ref() else {
                return;
            };
            (
                quiesce,
                active.tx.clone(),
                prepared_state,
                session.max_roster_entries,
            )
        };
        let Ok(encoded) =
            wire::encode_control_message_with_roster_limit(&quiesce, max_roster_entries)
        else {
            return;
        };
        let Some(session) = self.session_mut(key) else {
            return;
        };
        if session.rotation.is_none() {
            return;
        }
        let budget = session.queue_budget.clone();
        if !budget.reserve_control(encoded.len()) {
            return;
        }
        let control_permit = match session.control_tx.try_reserve() {
            Ok(permit) => permit,
            Err(_) => {
                budget.release(encoded.len());
                return;
            }
        };
        let barrier_permit = match active_tx.try_reserve() {
            Ok(permit) => permit,
            Err(_) => {
                budget.release(encoded.len());
                return;
            }
        };
        let (barrier_tx, barrier_rx) = oneshot::channel();
        control_permit.send(ControlOutbound::Text(QueuedText::new(
            encoded,
            budget.clone(),
        )));
        barrier_permit.send(DataOutbound::Barrier(barrier_tx));
        let Some(rotation) = session.rotation.as_mut() else {
            return;
        };
        session.http_openings.retire(session.next_stream_id);
        rotation.state = prepared_state;
        if let ControlMessage::RotateQuiesce(ref value) = quiesce {
            rotation.snapshot_id = value.roster.snapshot_id.clone();
        }
        rotation.last_message_id = quiesce.message_id().to_owned();
        rotation.quiesce_message_id = quiesce.message_id().to_owned();
        rotation.frozen_message_id.clear();
        rotation.commit_message_id.clear();
        rotation.retire_message_id.clear();
        rotation.barrier_rx = Some(barrier_rx);
        let quiesced = FreezeEvent::Quiesced {
            generation: rotation
                .attempt
                .as_ref()
                .map_or(0, |attempt| attempt.new_generation),
            first_new_stream: session.next_stream_id,
            now_ms: monotonic_millis(),
        };
        // The writer is frozen from here: what each HTTP stream sequenced so
        // far is exactly what lies below its fence.
        Self::capture_http_freeze(session);
        let warm_end = session.warm.on_event(warm::WarmEvent::Quiesced);
        self.advance_freeze_timing(key, quiesced);
        if let Some(end) = warm_end {
            self.finish_warming(key, end);
        }
        self.scheduled_rotation_refill
            .remove_preparing(key, self.rotation_slots());
    }

    /// Apply an event that can end the timing of a freeze, and publish the
    /// result.
    pub(super) fn advance_freeze_timing(&mut self, key: &SessionKey, event: FreezeEvent) {
        let Some(report) = self
            .session_mut(key)
            .and_then(|session| session.freeze_timing.on_event(event))
        else {
            return;
        };
        self.freeze_times.add(&report);
        tracing::debug!(
            device_id = %key.device_id,
            session_id = %key.session_id,
            epoch = key.epoch,
            generation = report.generation(),
            outcome = report.outcome.as_str(),
            own_barrier_ms = report.ms(FreezeStep::OwnBarrier),
            own_frozen_ms = report.ms(FreezeStep::OwnFrozen),
            exit_frozen_ms = report.ms(FreezeStep::ExitFrozen),
            both_proofs_ms = report.ms(FreezeStep::BothProofs),
            commit_ms = report.ms(FreezeStep::CommitSent),
            committed_ms = report.ms(FreezeStep::Switched),
            first_opened_ms = report.ms(FreezeStep::FirstOpened),
            first_request_body_ms = report.ms(FreezeStep::FirstRequestBody),
            first_new_request_body_ms = report.ms(FreezeStep::FirstNewRequestBody),
            first_reply_ms = report.ms(FreezeStep::FirstReply),
            first_new_reply_ms = report.ms(FreezeStep::FirstNewReply),
            complete_ms = report.ms(FreezeStep::CompleteSent),
            first_reclaimed_ms = report.ms(FreezeStep::FirstReclaimed),
            ended_ms = report.ended_ms(),
            queued_bytes_to_first_new_reply =
                report.bytes_after_switch(FreezeStep::FirstNewReply),
            queued_bytes_to_complete = report.bytes_after_switch(FreezeStep::CompleteSent),
            queued_bytes_to_first_reclaimed =
                report.bytes_after_switch(FreezeStep::FirstReclaimed),
            phase = "rotation_freeze_ended",
        );
    }

    /// The first DATA frames on the new connection are steps of its freeze.
    pub(super) fn note_freeze_data(
        &mut self,
        key: &SessionKey,
        way: DataWay,
        generation: u64,
        stream_id: u64,
    ) {
        if let Some(session) = self.session_mut(key)
            && session.freeze_timing.wants_data(way, generation, stream_id)
        {
            let now = session.byte_totals_now();
            session
                .freeze_timing
                .note_data(way, generation, stream_id, now);
        }
    }

    /// Ignore wakes from an earlier physical connection, including a
    /// reconnect with the same generation. Always honor the same absolute
    /// deadline as the maintenance path before inspecting the one-shot.
    pub(super) async fn writer_barrier_wake_at(&mut self, carrier: &CarrierKey, now_ms: u64) {
        let key = &carrier.session;
        if !self.session_for(key).is_some_and(|session| {
            session
                .active_carrier
                .as_ref()
                .is_some_and(|active| carrier.matches_context(&active.context))
                && session
                    .rotation
                    .as_ref()
                    .is_some_and(|rotation| rotation.barrier_rx.is_some())
        }) {
            return;
        }
        if let Some(reason) = self.poll_recovery_and_rotation_deadline_at(key, now_ms) {
            self.close_session(key, reason).await;
            return;
        }
        self.poll_rotation_barrier(key);
    }

    /// Check the attempt's sole writer barrier after a completion hint
    /// or on the maintenance tick if the mailbox was full.
    pub(super) fn poll_rotation_barrier(&mut self, key: &SessionKey) {
        use oneshot::error::TryRecvError;
        let Some(rotation) = self
            .session_mut(key)
            .and_then(|session| session.rotation.as_mut())
        else {
            return;
        };
        let Some(receiver) = rotation.barrier_rx.as_mut() else {
            return;
        };
        // Candidate loss can start an abort while the flush is in flight.
        // Only the coordinated abort can release the old writer now.
        if rotation.state.phase() != RotationPhase::Quiescing {
            rotation.barrier_rx = None;
            return;
        }
        match receiver.try_recv() {
            Ok(()) => rotation.barrier_rx = None,
            Err(TryRecvError::Empty)
                if rotation
                    .state
                    .overlap_deadline_ms()
                    .is_none_or(|deadline| monotonic_millis() < deadline) =>
            {
                return;
            }
            Err(TryRecvError::Empty | TryRecvError::Closed) => {
                rotation.barrier_rx = None;
                let _ = rotation.state.tick(monotonic_millis());
                return;
            }
        }
        let Some((attempt, carrier)) = self.session_for(key).and_then(|session| {
            let attempt = session
                .rotation
                .as_ref()
                .and_then(|rotation| rotation.attempt.clone())?;
            let active = session.active_carrier.as_ref()?;
            Some((
                attempt,
                CarrierKey {
                    session: key.clone(),
                    generation: active.context.generation,
                    connection_id: active.context.connection_id.clone(),
                },
            ))
        }) else {
            return;
        };
        self.finish_rotation_barrier(key, &attempt, &carrier);
    }

    pub(super) fn finish_rotation_barrier(
        &mut self,
        key: &SessionKey,
        attempt: &RotationAttemptIdentity,
        carrier: &CarrierKey,
    ) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        let Some(rotation) = session.rotation.as_ref() else {
            return;
        };
        if rotation.attempt.as_ref() != Some(attempt)
            || !session.active_carrier.as_ref().is_some_and(|active| {
                active.context.generation == carrier.generation
                    && active.context.connection_id == carrier.connection_id
            })
        {
            return;
        }
        let snapshot =
            Self::build_fence_snapshot(session, &rotation.snapshot_id, Direction::RelayToConnector);
        if let Err(error) = self.with_rotation_mut(key, |_session, rotation| {
            let snapshot = Arc::new(snapshot);
            rotation.state.frozen_shared(
                attempt,
                Arc::clone(&snapshot),
                Direction::RelayToConnector,
                monotonic_millis(),
            )?;
            rotation.fences.record_own(snapshot).map_err(|_| {
                tunnel_protocol::rotation::RotationError::ConflictingFrozenFence {
                    direction: Direction::RelayToConnector,
                }
            })?;
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        }) {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = ?self
                    .session_for(key)
                    .and_then(|session| session.rotation.as_ref())
                    .map(|rotation| rotation.state.phase()),
                stage = "relay_frozen",
                error = %error,
            );
            return;
        }
        if let Some(session) = self.session_mut(key) {
            session.mark_freeze(FreezeStep::OwnBarrier);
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
                stage = "drain_progress_after_barrier",
                error = %error,
            );
        }
    }

    /// Re-evaluate the coordinator's drain proof and commit decision after
    /// every fence, barrier, ACK, and data-delivery event.  Control messages
    /// can cross the writer barrier, so a single FROZEN or DRAINED callback
    /// cannot be the only place that attempts the next phase.  The tick calls
    /// it too, so a message that a full control queue refused is sent later.
    pub(super) fn progress_rotation_drain(
        &mut self,
        key: &SessionKey,
    ) -> Result<(), tunnel_protocol::rotation::RotationError> {
        // Every inbound frame asks, and only these phases owe a message here.
        let owes = |rotation: &RotationRuntime| {
            matches!(
                rotation.state.phase(),
                RotationPhase::Draining | RotationPhase::Committing | RotationPhase::Retiring
            )
        };
        if !self
            .session_for(key)
            .and_then(|session| session.rotation.as_deref())
            .is_some_and(owes)
        {
            return Ok(());
        }
        let http_diagnostics = self.http_forward_diagnostics.clone();
        self.with_rotation_mut(key, |session, rotation| {
            if rotation
                .refused_control_bytes
                .is_some_and(|bytes| !Self::control_queue_fits(session, bytes))
            {
                // Refused, counted and reported before.
                return Ok(());
            }
            let phase = rotation.state.phase();
            if phase == RotationPhase::Retiring {
                return Self::queue_owed_rotation_retire(session, rotation);
            }
            if phase == RotationPhase::Draining && rotation.frozen_message_id.is_empty() {
                let source = &rotation.peer_message_id;
                if source.is_empty() {
                    return Err(tunnel_protocol::rotation::RotationError::MissingAttempt);
                }
                let attempt = rotation
                    .attempt
                    .clone()
                    .ok_or(tunnel_protocol::rotation::RotationError::MissingAttempt)?;
                let snapshot = rotation.fences.own().cloned().ok_or(
                    tunnel_protocol::rotation::RotationError::MissingFrozenFence {
                        direction: Direction::RelayToConnector,
                    },
                )?;
                let message = wire::rotate_frozen(source, attempt, snapshot);
                let encoded = Self::encode_control_for_session(session, &message)
                    .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
                let mut slot = Self::rotation_control_slot(session, rotation, encoded)?;
                slot.journal_reply(rotation, &message)
                    .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
                slot.send();
                session.mark_freeze(FreezeStep::OwnFrozen);
                rotation.frozen_message_id = message.message_id().to_owned();
                rotation.last_message_id = message.message_id().to_owned();
            }
            if phase == RotationPhase::Draining
                && !rotation.state.attempt_status().is_some_and(|attempt| {
                    attempt.drain_proofs[Direction::ConnectorToRelay.index()]
                })
            {
                let direction = Direction::ConnectorToRelay;
                let Some(fences) = rotation.fences.remote(direction.index()) else {
                    return Ok::<(), tunnel_protocol::rotation::RotationError>(());
                };
                // Old-carrier frames can arrive one at a time after FROZEN.
                // Until every cursor reaches its fence there is no proof to
                // encode. Keep checking the absolute deadline and let the
                // machine reject any cursor above its fence.
                let acknowledged = |id: u64| {
                    session
                        .streams
                        .get(&id)
                        .map(|stream| {
                            stream
                                .sequence
                                .direction(Direction::ConnectorToRelay)
                                .recv_contiguous()
                        })
                        .or_else(|| {
                            session
                                .pending
                                .get(&id)
                                .map(|pending| pending.response_sequence)
                        })
                        .or_else(|| {
                            // Finished during this freeze (M7-C93).
                            session.unary_tombstones.get(&id).map(|tombstone| {
                                tombstone.fence_sequence(Direction::ConnectorToRelay)
                            })
                        })
                        .unwrap_or_default()
                };
                // Match validate_ack_cursors: the first unequal entry
                // decides whether to wait or report a cursor above its fence.
                let waiting = fences
                    .entries
                    .iter()
                    .find_map(|entry| {
                        let ack = acknowledged(entry.stream_id);
                        (ack != entry.last_emitted).then_some(ack < entry.last_emitted)
                    })
                    .unwrap_or(false);
                if waiting
                    && rotation
                        .state
                        .overlap_deadline_ms()
                        .is_some_and(|deadline| monotonic_millis() < deadline)
                {
                    return Ok(());
                }
                let fence_digest = fences
                    .digest_with_limit(session.max_roster_entries)
                    .map_err(|_| {
                        tunnel_protocol::rotation::RotationError::FenceDigestUnavailable
                    })?;
                let acks = fences
                    .entries
                    .iter()
                    .map(|entry| {
                        tunnel_protocol::rotation_control::StreamAck::new(
                            entry.stream_id,
                            acknowledged(entry.stream_id),
                        )
                    })
                    .collect();
                let proof =
                    DrainProof::new(rotation.snapshot_id.clone(), fence_digest, direction, acks);
                let attempt = rotation
                    .attempt
                    .clone()
                    .ok_or(tunnel_protocol::rotation::RotationError::MissingAttempt)?;
                if waiting {
                    // The budget elapsed with frames still missing. Keep the
                    // state machine's deadline transition on the live state.
                    return rotation.state.drained(&attempt, proof, monotonic_millis());
                }
                // A proof counts only once the DRAINED that carries it is in
                // the control queue. Otherwise COMMIT could go out without
                // it, and nothing would send it later.
                // The connector's DRAINED may arrive before the relay has
                // observed enough ACK progress for its own proof. That
                // inbound message updates `peer_message_id`, but this
                // DRAINED must reply to the connector's immutable FROZEN
                // message. Use the phase-pinned ID so a crossed DRAINED
                // cannot make the next retry fail client correlation.
                let source = rotation
                    .peer_pins
                    .frozen
                    .get()
                    .ok_or(tunnel_protocol::rotation::RotationError::MissingAttempt)?;
                let message = wire::rotate_drained(source, attempt, proof);
                let encoded = Self::encode_control_for_session(session, &message)
                    .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
                // The encoded message now owns the wire representation.
                // Move its cursor list into the staged state exactly once.
                let ControlMessage::RotateDrained(drained) = message else {
                    unreachable!("rotate_drained produces DRAINED");
                };
                let mut proven = rotation.state.clone();
                proven.drained(&drained.attempt, drained.proof, monotonic_millis())?;
                let mut slot = Self::rotation_control_slot(session, rotation, encoded)?;
                slot.journal_reply_ids(rotation, Some(&drained.reply_to), &drained.message_id)
                    .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
                rotation.state = proven;
                slot.send();
                rotation.last_message_id = drained.message_id;
            }

            if rotation.state.phase() == RotationPhase::Committing
                && !rotation
                    .state
                    .attempt_status()
                    .is_some_and(|attempt| attempt.commit_sent)
            {
                session.mark_freeze(FreezeStep::BothProofs);
                let attempt = rotation
                    .attempt
                    .clone()
                    .ok_or(tunnel_protocol::rotation::RotationError::MissingAttempt)?;
                let drain_set = rotation.state.drain_set_ref(&attempt)?;
                drain_set
                    .validate_with_limit(session.max_roster_entries)
                    .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
                // The state says "sent" only for a COMMIT that is in the
                // control queue: from then on its delivery is uncertain and
                // the attempt is never aborted. A refused one changes nothing
                // here, so the next call sends it.
                let mut committed = rotation.state.clone();
                committed.commit(&attempt, monotonic_millis())?;
                let refs = vec![
                    DrainProofRef {
                        snapshot_id: drain_set.relay_to_connector.snapshot_id.clone(),
                        fence_digest: drain_set.relay_to_connector.fence_digest.clone(),
                        direction: Direction::RelayToConnector,
                    },
                    DrainProofRef {
                        snapshot_id: drain_set.connector_to_relay.snapshot_id.clone(),
                        fence_digest: drain_set.connector_to_relay.fence_digest.clone(),
                        direction: Direction::ConnectorToRelay,
                    },
                ];
                let source = &rotation.peer_message_id;
                if source.is_empty() {
                    return Err(tunnel_protocol::rotation::RotationError::MissingAttempt);
                }
                let message = wire::rotate_commit(source, attempt, &rotation.snapshot_id, refs);
                let encoded = Self::encode_control_for_session(session, &message)
                    .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
                let mut slot = Self::rotation_control_slot(session, rotation, encoded)?;
                slot.journal_reply(rotation, &message)
                    .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
                rotation.state = committed;
                slot.send();
                session.mark_freeze(FreezeStep::CommitSent);
                rotation.commit_message_id = message.message_id().to_owned();
                rotation.last_message_id = message.message_id().to_owned();
                let status_after_commit = rotation.state.status();
                rotation.completed_rotation_diagnostics =
                    Self::rotation_diagnostics_for(rotation, &status_after_commit);
                // Both drain proofs are complete and the roster is still
                // frozen, so every HTTP stream captured at QUIESCE is still
                // present: record its position with the attempt's fences and
                // acknowledgement cursors at this commit decision.
                Self::record_http_rotation_observations(
                    session,
                    rotation.completed_rotation_diagnostics.as_ref(),
                    session.rotations_completed.saturating_add(1),
                    &http_diagnostics,
                );
            }
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        })
    }

    /// Reserve the place in the control queue for one encoded rotation
    /// message, before the journal or the state records it as sent.
    pub(super) fn rotation_control_slot<'a>(
        session: &'a DeviceSession,
        rotation: &mut RotationRuntime,
        encoded: String,
    ) -> Result<ControlSlot<'a>, tunnel_protocol::rotation::RotationError> {
        let bytes = encoded.len();
        let slot = reserve_control_slot(&session.control_tx, &session.queue_budget, encoded);
        rotation.refused_control_bytes = slot.is_err().then_some(bytes);
        slot.map_err(|_| tunnel_protocol::rotation::RotationError::Closed)
    }

    /// Whether the control queue has a place and `bytes` free. Only a look,
    /// so it counts no refusal.
    pub(super) fn control_queue_fits(session: &DeviceSession, bytes: usize) -> bool {
        let budget = &session.queue_budget;
        session.control_tx.capacity() > 0 && budget.used().saturating_add(bytes) <= budget.limit()
    }

    /// Queue the RETIRE of an activated candidate unless it is already out.
    /// The switch itself never waits for this message.  Past the overlap
    /// deadline the connector has closed its old socket by itself and would
    /// refuse a RETIRE, so forced retirement ends the attempt instead.
    pub(super) fn queue_owed_rotation_retire(
        session: &DeviceSession,
        rotation: &mut RotationRuntime,
    ) -> Result<(), tunnel_protocol::rotation::RotationError> {
        if !rotation.retire_message_id.is_empty()
            || rotation
                .state
                .overlap_deadline_ms()
                .is_none_or(|deadline_ms| monotonic_millis() >= deadline_ms)
        {
            return Ok(());
        }
        let (Some(attempt), Some(source)) =
            (rotation.attempt.clone(), rotation.peer_pins.committed.get())
        else {
            return Ok(());
        };
        let message = wire::rotate_retire(source, attempt, &rotation.snapshot_id);
        let encoded = Self::encode_rotation_control(rotation, &message)
            .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
        let mut slot = Self::rotation_control_slot(session, rotation, encoded)?;
        slot.journal_reply(rotation, &message)
            .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
        slot.send();
        rotation.retire_message_id = message.message_id().to_owned();
        rotation.last_message_id = message.message_id().to_owned();
        Ok(())
    }

    /// Send the last message of an ended attempt if the control queue
    /// refused it before.
    pub(super) fn retry_owed_rotation_end(&mut self, key: &SessionKey) {
        let Some(rotation) = self
            .session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .filter(|rotation| rotation.owes_end_message())
        else {
            return;
        };
        if rotation.abort.is_sent() {
            if let Err(error) = self.finish_rotation_abort_if_ready(key) {
                self.warn_rotation_step(key, "owner_aborted_tick", &error);
                return;
            }
            // As after an ABORTED that was not refused: the held frames of
            // the old carrier first, then the held OPENs.
            self.flush_frozen_writes(key);
            self.service_held_scope(&key.scope(), tokio::time::Instant::now());
        } else {
            self.finish_rotation_if_ready(key);
        }
    }

    pub(super) fn warn_rotation_step(
        &self,
        key: &SessionKey,
        stage: &'static str,
        error: &tunnel_protocol::rotation::RotationError,
    ) {
        tracing::warn!(
            device_id = %key.device_id,
            session_id = %key.session_id,
            epoch = key.epoch,
            phase = ?self
                .session_for(key)
                .and_then(|session| session.rotation.as_ref())
                .map(|rotation| rotation.state.phase()),
            stage,
            error = %error,
        );
    }

    pub(super) fn build_fence_snapshot(
        session: &DeviceSession,
        snapshot_id: &str,
        direction: Direction,
    ) -> FenceSnapshot {
        let mut entries = Vec::new();
        for (stream_id, pending) in &session.pending {
            if direction == Direction::RelayToConnector {
                // The relay's last emitted sequence for a unary echo: nothing
                // before dispatch, and its FIN once DATA and FIN are queued.
                // `send_sequence` is the DATA sequence only; fencing at it
                // made every dispatched echo's FIN ACK "above fence" and the
                // connector failed the session (task row M7-C93).
                // An abandoned exchange ended before dispatch fences at its
                // RESET (task row M7-C94).
                let last_emitted = pending.relay_last_emitted();
                entries.push(StreamFence::new(*stream_id, direction, last_emitted));
            } else {
                entries.push(StreamFence::new(
                    *stream_id,
                    direction,
                    pending.response_sequence,
                ));
            }
        }
        for (stream_id, stream) in &session.streams {
            let last = stream.sequence.direction(direction).last_emitted();
            entries.push(StreamFence::new(*stream_id, direction, last));
        }
        // A unary echo that finished after QUIESCE is still in this roster.
        for (stream_id, tombstone) in &session.unary_tombstones {
            if tombstone.frozen_snapshot_id.as_deref() == Some(snapshot_id) {
                entries.push(StreamFence::new(
                    *stream_id,
                    direction,
                    tombstone.fence_sequence(direction),
                ));
            }
        }
        entries.sort_by_key(|entry| entry.stream_id);
        entries.dedup_by_key(|entry| entry.stream_id);
        FenceSnapshot::new(snapshot_id, entries)
    }

    pub(super) fn observe_rotation_message(
        &mut self,
        key: &SessionKey,
        message: &ControlMessage,
    ) -> RotationJournalDecision {
        let Some(session) = self.session_mut(key) else {
            return RotationJournalDecision::Error(JournalError::MissingMessage);
        };
        let Some(rotation) = session.rotation.as_mut() else {
            return RotationJournalDecision::Error(JournalError::MissingMessage);
        };
        Self::observe_rotation_journal_with_limit(
            rotation,
            message,
            monotonic_millis(),
            session.max_roster_entries,
        )
    }

    #[cfg(test)]
    pub(super) fn observe_rotation_journal(
        rotation: &mut RotationRuntime,
        message: &ControlMessage,
        now: u64,
    ) -> RotationJournalDecision {
        Self::observe_rotation_journal_with_limit(
            rotation,
            message,
            now,
            tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES,
        )
    }

    pub(super) fn observe_rotation_journal_with_limit(
        rotation: &mut RotationRuntime,
        message: &ControlMessage,
        now: u64,
        max_roster_entries: usize,
    ) -> RotationJournalDecision {
        let Ok(canonical) = CanonicalRequest::new(message, max_roster_entries) else {
            return RotationJournalDecision::Error(JournalError::OversizedMessage);
        };
        Self::prune_rotation_tombstones(rotation, now);
        let journal = if let Some(attempt) = Self::message_attempt(message) {
            if rotation.attempt.as_ref() == Some(attempt) {
                &mut rotation.journal
            } else if let Some(tombstone) = rotation
                .tombstones
                .iter_mut()
                .find(|tombstone| tombstone.attempt == *attempt)
            {
                &mut tombstone.journal
            } else {
                return RotationJournalDecision::Error(JournalError::MissingMessage);
            }
        } else {
            &mut rotation.journal
        };
        match journal.observe_request(canonical, now) {
            Ok(JournalObservation::New) => RotationJournalDecision::New,
            Ok(JournalObservation::PendingDuplicate) => RotationJournalDecision::PendingDuplicate,
            Ok(JournalObservation::CompletedDuplicate) => {
                match journal.response_handles(message.idempotency_key(), now) {
                    Ok(responses) if responses.len() == 0 => {
                        RotationJournalDecision::PendingDuplicate
                    }
                    Ok(responses) => {
                        RotationJournalDecision::CompletedDuplicate(responses.cloned().collect())
                    }
                    Err(error) => RotationJournalDecision::Error(error),
                }
            }
            Err(error) => RotationJournalDecision::Error(error),
        }
    }

    pub(super) fn complete_rotation_entry(
        rotation: &mut RotationRuntime,
        message_id: &str,
        response: &[u8],
    ) -> Result<(), JournalError> {
        match rotation
            .journal
            .complete(message_id, response, monotonic_millis())
        {
            Ok(()) | Err(JournalError::MissingMessage) => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(super) fn record_rotation_request_response(
        &mut self,
        key: &SessionKey,
        request: &ControlMessage,
        response: &[u8],
    ) -> Result<(), JournalError> {
        // The request is retained as the canonical idempotency fingerprint.
        // Use the authenticated session profile here as well as on the
        // outbound response path: a negotiated 256-entry ROTATE_REQUEST (or
        // a future request carrying a roster) must not fall back to the
        // legacy 128-entry codec while being journaled.
        let max_roster_entries = self
            .session_for(key)
            .map(|session| session.max_roster_entries)
            .ok_or(JournalError::MissingMessage)?;
        let canonical = CanonicalRequest::new(request, max_roster_entries)
            .map_err(|_| JournalError::OversizedMessage)?;
        let Some(session) = self.session_mut(key) else {
            return Err(JournalError::MissingMessage);
        };
        let Some(rotation) = session.rotation.as_mut() else {
            return Err(JournalError::MissingMessage);
        };
        let now = monotonic_millis();
        match rotation.journal.observe_request(canonical, now)? {
            JournalObservation::New => {}
            JournalObservation::PendingDuplicate | JournalObservation::CompletedDuplicate => {
                return Err(JournalError::ConflictingMessage);
            }
        }
        rotation
            .journal
            .complete(request.idempotency_key(), response, now)
    }

    /// Whether `message` is the ROTATE_RETIRED this session still waits for.
    /// It is taken after the attempt's journal has expired too: the exit sent
    /// it in time, and the switch is long done. The attempt then ends without
    /// the grace for a missing answer.
    pub(super) fn is_awaited_retired(&self, key: &SessionKey, message: &ControlMessage) -> bool {
        let ControlMessage::RotateRetired(retired) = message else {
            return false;
        };
        self.session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .is_some_and(|rotation| {
                Self::attempt_matches(rotation, &retired.attempt)
                    && !rotation.retire_message_id.is_empty()
                    && retired.reply_to == rotation.retire_message_id
            })
    }

    pub(super) fn attempt_matches(
        rotation: &RotationRuntime,
        attempt: &RotationAttemptIdentity,
    ) -> bool {
        rotation.attempt.as_ref() == Some(attempt)
    }

    pub(super) fn clear_phase_message_ids(rotation: &mut RotationRuntime) {
        rotation.quiesce_message_id.clear();
        rotation.frozen_message_id.clear();
        rotation.commit_message_id.clear();
        rotation.retire_message_id.clear();
        rotation.refused_control_bytes = None;
        // The ABORTED pin is dropped by the `rotation.abort.reset()` every
        // caller pairs with this.
        rotation.peer_pins.clear();
    }

    pub(super) fn placeholder_journal() -> ControlJournal {
        ControlJournal::new(128, 4 * 1024 * 1024, 0, u64::MAX)
            .expect("bounded placeholder journal limits")
    }

    pub(super) fn prune_rotation_tombstones(rotation: &mut RotationRuntime, now_ms: u64) {
        rotation
            .tombstones
            .retain(|tombstone| tombstone.deadline_ms > now_ms);
    }

    pub(super) fn rotation_tombstone_capacity_available(
        rotation: &mut RotationRuntime,
        now_ms: u64,
    ) -> bool {
        Self::prune_rotation_tombstones(rotation, now_ms);
        rotation.tombstones.len() < MAX_ROTATION_TOMBSTONES
    }

    pub(super) fn retain_rotation_tombstone(rotation: &mut RotationRuntime) -> bool {
        let Some(attempt) = rotation.attempt.clone() else {
            return false;
        };
        let Some(deadline_ms) = rotation.attempt_deadline_ms else {
            return false;
        };
        if rotation.tombstones.len() >= MAX_ROTATION_TOMBSTONES {
            // The caller must reject the next attempt before allocating a new
            // generation.  Evicting a live tombstone would make an old
            // message indistinguishable from a fresh attempt and permit
            // duplicate side effects after the retention window is full.
            return false;
        };
        let journal = std::mem::replace(&mut rotation.journal, Self::placeholder_journal());
        rotation.tombstones.push_back(RotationTombstone {
            attempt,
            deadline_ms,
            journal,
        });
        true
    }

    pub(super) fn message_attempt(message: &ControlMessage) -> Option<&RotationAttemptIdentity> {
        match message {
            ControlMessage::RotatePrepare(value) => Some(&value.attempt),
            ControlMessage::RotateQuiesce(value) => Some(&value.attempt),
            ControlMessage::RotateFrozen(value) => Some(&value.attempt),
            ControlMessage::RotateDrained(value) => Some(&value.attempt),
            ControlMessage::RotateCommit(value) => Some(&value.attempt),
            ControlMessage::RotateCommitted(value) => Some(&value.attempt),
            ControlMessage::RotateRetire(value) => Some(&value.attempt),
            ControlMessage::RotateRetired(value) => Some(&value.attempt),
            ControlMessage::RotateComplete(value) => Some(&value.attempt),
            ControlMessage::RotateAbort(value) => Some(&value.attempt),
            ControlMessage::RotateAborted(value) => Some(&value.attempt),
            ControlMessage::RecoveryBegin(value) => Some(&value.attempt),
            ControlMessage::RecoveryClosed(value) => Some(&value.attempt),
            ControlMessage::Resume(value) => Some(&value.attempt),
            ControlMessage::Resumed(value) => Some(&value.attempt),
            _ => None,
        }
    }

    pub(super) fn pending_abort_ack_if_active(
        phase: RotationPhase,
        pending: &Option<tunnel_protocol::rotation_control::RotateAborted>,
    ) -> Option<tunnel_protocol::rotation_control::RotateAborted> {
        (phase == RotationPhase::Active)
            .then(|| pending.clone())
            .flatten()
    }

    /// A stream whose settled receive cursor is above the fence the connector
    /// attests for it.
    pub(super) fn fence_violation_at_frozen(
        &self,
        key: &SessionKey,
        snapshot: &tunnel_protocol::rotation_control::FenceSnapshot,
        direction: Direction,
    ) -> Option<BeyondFenceObservation> {
        let session = self.session_for(key)?;
        snapshot
            .entries
            .iter()
            .filter(|entry| entry.direction == direction)
            .find_map(|entry| {
                let stream = session.streams.get(&entry.stream_id)?;
                let observed = stream.sequence.direction(direction).recv_contiguous();
                (observed > entry.last_emitted).then_some(BeyondFenceObservation {
                    stream_id: entry.stream_id,
                    attested_fence: entry.last_emitted,
                    observed_recv_contiguous: observed,
                })
            })
    }

    pub(super) async fn handle_rotate_frozen(
        &mut self,
        key: &SessionKey,
        frozen: tunnel_protocol::rotation_control::RotateFrozen,
    ) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        let Some(rotation) = session.rotation.as_ref() else {
            return;
        };
        if !Self::attempt_matches(rotation, &frozen.attempt)
            || frozen.attempt.session_id != key.session_id
            || frozen.attempt.epoch != key.epoch
            || frozen.attempt.owner_id != runtime::owner_id(&session.owner)
            || frozen.reply_to != rotation.quiesce_message_id
            || !rotation.peer_pins.frozen.is_acceptable(&frozen.message_id)
        {
            return;
        }
        // The relay receives the connector's fence, so the direction is
        // authenticated by endpoint role rather than inferred from entries.
        // Empty rosters therefore remain unambiguous and every non-empty
        // entry is checked by the pure state machine against this direction.
        let direction = Direction::ConnectorToRelay;
        // M7-C66: the connector's attested fence is the first moment the relay
        // learns what the connector claims it emitted on the old carrier. The
        // forward check in `inbound_data` (M7-C65) can only refuse frames that
        // arrive after FROZEN is processed, so a frame beyond the fence that
        // raced ahead of it was admitted and advanced the receive cursor. That
        // makes the connector's own attestation inconsistent with the relay's
        // state, and the drain proof built from it unprovable.
        //
        // The check is deliberately retroactive rather than a forward bound.
        // Before FROZEN there is no fence to compare against, and a connector
        // legitimately flushes frames queued before its own freeze, so any
        // bound derived from the relay's cursor at quiesce would reject exactly
        // the in-flight frames the drain exists to receive. Comparing the
        // settled receive cursor against the fence once it arrives rejects only
        // the frames the connector says it never sent.
        if let Some(violation) = self.fence_violation_at_frozen(key, &frozen.snapshot, direction) {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stream_id = violation.stream_id,
                attested_fence = violation.attested_fence,
                observed_recv_contiguous = violation.observed_recv_contiguous,
                stage = "connector_frozen_beyond_fence",
            );
            self.protocol_failure(key, "FENCE_VIOLATION").await;
            return;
        }
        let result = self.with_rotation_mut(key, |_session, rotation| {
            let snapshot = Arc::new(frozen.snapshot);
            rotation.state.frozen_shared(
                &frozen.attempt,
                Arc::clone(&snapshot),
                direction,
                monotonic_millis(),
            )?;
            if !rotation.peer_pins.frozen.pin(&frozen.message_id) {
                return Err(tunnel_protocol::rotation::RotationError::AttemptMismatch);
            }
            rotation
                .fences
                .record_remote(direction.index(), snapshot)
                .map_err(
                    |_| tunnel_protocol::rotation::RotationError::ConflictingFrozenFence {
                        direction,
                    },
                )?;
            rotation.peer_message_id = frozen.message_id;
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        });
        if let Err(error) = result {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = ?self
                    .session_for(key)
                    .and_then(|session| session.rotation.as_ref())
                    .map(|rotation| rotation.state.phase()),
                stage = "connector_frozen",
                error = %error,
            );
            return;
        }
        if let Some(session) = self.session_mut(key) {
            session.mark_freeze(FreezeStep::ExitFrozen);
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
                stage = "drain_progress_after_connector_frozen",
                error = %error,
            );
        }
    }

    pub(super) async fn handle_rotate_drained(
        &mut self,
        key: &SessionKey,
        drained: tunnel_protocol::rotation_control::RotateDrained,
    ) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        let Some(rotation) = session.rotation.as_ref() else {
            return;
        };
        if !Self::attempt_matches(rotation, &drained.attempt)
            || drained.reply_to != rotation.frozen_message_id
            || !rotation
                .peer_pins
                .drained
                .is_acceptable(&drained.message_id)
        {
            return;
        }
        let result = self.with_rotation_mut(key, |_session, rotation| {
            rotation
                .state
                .drained(&drained.attempt, drained.proof, monotonic_millis())?;
            if !rotation.peer_pins.drained.pin(&drained.message_id) {
                return Err(tunnel_protocol::rotation::RotationError::AttemptMismatch);
            }
            // The coordinator's COMMIT must reply to the connector's proof
            // when that proof is the event that completes both directions.
            rotation.peer_message_id = drained.message_id;
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        });
        if let Err(error) = result {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = ?self
                    .session_for(key)
                    .and_then(|session| session.rotation.as_ref())
                    .map(|rotation| rotation.state.phase()),
                stage = "connector_drained",
                error = %error,
            );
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
                stage = "drain_progress_after_connector_drained",
                error = %error,
            );
        }
    }

    pub(super) async fn handle_rotate_committed(
        &mut self,
        key: &SessionKey,
        committed: tunnel_protocol::rotation_control::RotateCommitted,
    ) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        let Some(rotation) = session.rotation.as_ref() else {
            return;
        };
        if !Self::attempt_matches(rotation, &committed.attempt)
            || committed.reply_to != rotation.commit_message_id
            || !rotation
                .peer_pins
                .committed
                .is_acceptable(&committed.message_id)
        {
            return;
        }
        let result = self.with_rotation_mut(key, |session, rotation| {
            if !rotation
                .peer_pins
                .committed
                .is_acceptable(&committed.message_id)
            {
                return Err(tunnel_protocol::rotation::RotationError::AttemptMismatch);
            }
            rotation
                .state
                .committed(&committed.attempt, monotonic_millis())?;
            let status_after_commit = rotation.state.status();
            Self::latch_rotation_lifecycle(rotation, &status_after_commit);
            if !rotation.peer_pins.committed.pin(&committed.message_id) {
                return Err(tunnel_protocol::rotation::RotationError::AttemptMismatch);
            }
            let Some(candidate) = rotation.candidate.take() else {
                return Err(tunnel_protocol::rotation::RotationError::CandidateNotReady);
            };
            let old = session.active_carrier.take();
            session.active_carrier = Some(candidate);
            // QUIESCE already ended the warming; keep this socket.
            let _ = session.warm.on_event(warm::WarmEvent::Promoted);
            session.generation = committed.attempt.new_generation;
            session.connection_id = committed.attempt.new_connection_id.clone();
            session.mark_freeze(FreezeStep::Switched);
            Self::prepare_receive_controls_on_commit(session);
            if let Some(old) = old {
                let _ = old.tx.try_send(DataOutbound::Close);
            }
            rotation
                .state
                .retire(&committed.attempt, monotonic_millis())?;
            // The state may go ahead of this message: the switch is decided,
            // and the relay's own closure needs it. The tick sends a RETIRE
            // that is refused here.
            Self::queue_owed_rotation_retire(session, rotation)
        });
        if let Err(error) = result {
            self.warn_rotation_step(key, "connector_committed", &error);
        }
        // ACKs owed on the retired carrier now go out on the activated one
        // (flow control; independent of the held records' order).
        self.retry_owed_acks(key);
        // The candidate is now the active carrier and the relay writer has
        // resumed on the new generation (phase Retiring).  Emit every frame
        // held while the writer was frozen, each with the continuing sequence.
        self.flush_frozen_writes(key);
        // Give held frames their usual priority. A full writer leaves the
        // absolute limit and outstanding read debt for a later command or tick.
        self.redrive_owed_http_credit(key);
        // Then admit the OPENs held across the freeze, in arrival order.
        self.service_held_scope(&key.scope(), tokio::time::Instant::now());
    }

    pub(super) async fn handle_rotate_retired(
        &mut self,
        key: &SessionKey,
        retired: tunnel_protocol::rotation_control::RotateRetired,
    ) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        let Some(rotation) = session.rotation.as_ref() else {
            return;
        };
        if !Self::attempt_matches(rotation, &retired.attempt)
            || retired.reply_to != rotation.retire_message_id
            || !rotation
                .peer_pins
                .retired
                .is_acceptable(&retired.message_id)
        {
            return;
        }
        let _ = self.with_rotation_mut(key, |_session, rotation| {
            if !rotation
                .peer_pins
                .retired
                .is_acceptable(&retired.message_id)
            {
                return Err(tunnel_protocol::rotation::RotationError::AttemptMismatch);
            }
            let status_before_close = rotation.state.status();
            Self::latch_rotation_lifecycle(rotation, &status_before_close);
            rotation.state.retired(
                &retired.attempt,
                tunnel_protocol::rotation::RotationSide::Connector,
                tunnel_protocol::rotation::ClosureEvidence::closed(
                    retired.closed_connection_id.clone(),
                ),
                monotonic_millis(),
            )?;
            let status_after_close = rotation.state.status();
            Self::latch_rotation_lifecycle(rotation, &status_after_close);
            if !rotation.peer_pins.retired.pin(&retired.message_id) {
                return Err(tunnel_protocol::rotation::RotationError::AttemptMismatch);
            }
            // The connector's RETIRED is only one half of physical closure.
            // Keep the attempt and immutable roster until the old relay-side
            // WebSocket reports its own close; `finish_rotation_if_ready`
            // emits COMPLETE exactly once after both proofs are present.
            rotation.peer_message_id = retired.message_id;
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        });
        self.finish_rotation_if_ready(key);
    }

    /// The COMPLETE of the current attempt. `None` without an attempt, or
    /// without a peer message to answer.
    pub(super) fn rotation_complete_message(rotation: &RotationRuntime) -> Option<ControlMessage> {
        let attempt = rotation.attempt.clone()?;
        let status = rotation.state.status();
        let forced = status.deadline_forced_retirement;
        let retirement_missing = forced && status.connector_retirement_missing;
        // COMPLETE correlates to the connector's RETIRED.  When the
        // connector never sent one and the attempt completed on the
        // owner's forced closure after the bounded grace, there is nothing
        // to correlate to: like the owner's unsolicited ABORT, the forced
        // COMPLETE carries an empty reply target and a distinct reason.
        // The last peer phase message in that case is COMMITTED, which
        // must not be presented as retirement evidence.
        let source = if retirement_missing {
            String::new()
        } else if rotation.peer_message_id.is_empty() {
            return None;
        } else {
            rotation.peer_message_id.clone()
        };
        let reason = if retirement_missing {
            Some(
                "overlap deadline forced retirement without connector retirement evidence"
                    .to_owned(),
            )
        } else {
            forced.then(|| "overlap deadline forced retirement".to_owned())
        };
        Some(wire::rotate_complete(
            &source,
            attempt,
            &rotation.snapshot_id,
            forced,
            reason,
        ))
    }

    /// The owner's final ABORTED, once the pure machine has both closures.
    pub(super) fn rotation_aborted_message(rotation: &RotationRuntime) -> Option<ControlMessage> {
        let aborted = Self::pending_abort_ack_if_active(
            rotation.state.phase(),
            &rotation.abort.pending_ack().cloned(),
        )?;
        Some(wire::rotate_aborted(
            &aborted.message_id,
            aborted.attempt.clone(),
            &aborted.reason,
        ))
    }

    /// The message that ends the current attempt, while it is owed.
    pub(super) fn owed_rotation_end(rotation: &RotationRuntime) -> Option<ControlMessage> {
        if !rotation.owes_end_message() {
            None
        } else if rotation.abort.is_sent() {
            Self::rotation_aborted_message(rotation)
        } else {
            Self::rotation_complete_message(rotation)
        }
    }

    pub(super) fn finish_rotation_if_ready(&mut self, key: &SessionKey) {
        let result = self.with_rotation_mut(key, |session, rotation| {
            if rotation.state.phase() != RotationPhase::Active {
                return Ok::<(), tunnel_protocol::rotation::RotationError>(());
            }
            let mut completed_diagnostics = rotation.completed_rotation_diagnostics.clone();
            if let Some(diagnostics) = completed_diagnostics.as_mut() {
                diagnostics.attempt_active = false;
                diagnostics.old_socket_closed = [true, true];
            }
            let Some(message) = Self::rotation_complete_message(rotation) else {
                return Ok::<(), tunnel_protocol::rotation::RotationError>(());
            };
            let encoded = Self::encode_rotation_control(rotation, &message)
                .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
            let mut slot = Self::rotation_control_slot(session, rotation, encoded)?;
            match slot.journal_reply(rotation, &message) {
                Ok(()) => {}
                // A deadline-forced retirement, or a COMPLETE that a full
                // control queue refused for that long, comes after this
                // attempt's immutable journal window has closed.  It is the
                // owner's terminal record for an attempt that is tombstoned
                // immediately below, so an expired retention window must not
                // strand the already-committed candidate.  Every other journal
                // failure stays fail-closed.
                Err(JournalError::Expired) => {}
                Err(_) => return Err(tunnel_protocol::rotation::RotationError::Closed),
            }
            slot.send();
            session.mark_freeze(FreezeStep::CompleteSent);
            rotation.last_message_id = message.message_id().to_owned();
            Self::retain_rotation_tombstone(rotation);
            rotation.attempt = None;
            rotation.attempt_deadline_ms = None;
            rotation.snapshot_id.clear();
            rotation.abort.reset();
            rotation.peer_message_id.clear();
            Self::clear_phase_message_ids(rotation);
            rotation.fences.clear();
            rotation.completed_rotation_diagnostics = completed_diagnostics;
            session.rotations_completed = session.rotations_completed.saturating_add(1);
            session.last_rotation = Instant::now();
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        });
        if let Err(error) = result {
            self.warn_rotation_step(key, "rotation_complete", &error);
        }
    }

    pub(super) fn rotation_deadline_event(
        key: &SessionKey,
        rotation: &RotationRuntime,
        fired_at_ms: u64,
    ) -> Option<RotationDeadlineEvent> {
        let status = rotation.state.status();
        let attempt = status.attempt.as_ref()?;
        let started_at_ms = status.started_at_ms?;
        let deadline_ms = status.deadline_ms?;
        if fired_at_ms < deadline_ms
            || deadline_ms <= started_at_ms
            || attempt.session_id != key.session_id
            || attempt.epoch != key.epoch
            || status.active_generation != attempt.old_generation
            || status.active_connection_id != attempt.old_connection_id
        {
            return None;
        }
        Some(RotationDeadlineEvent {
            tenant_id: key.tenant_id.to_string(),
            device_id: key.device_id.to_string(),
            session_id: attempt.session_id.clone(),
            epoch: attempt.epoch,
            old_generation: attempt.old_generation,
            old_connection_id: attempt.old_connection_id.clone(),
            candidate_generation: attempt.new_generation,
            candidate_connection_id: attempt.new_connection_id.clone(),
            started_at_ms,
            deadline_ms,
            fired_at_ms,
            reason: "deadline",
        })
    }

    pub(super) fn retain_rotation_deadline_event(&mut self, event: RotationDeadlineEvent) {
        let duplicate = self.rotation_deadline_events.iter().any(|existing| {
            existing.device_id == event.device_id
                && existing.session_id == event.session_id
                && existing.epoch == event.epoch
                && existing.old_generation == event.old_generation
                && existing.old_connection_id == event.old_connection_id
                && existing.candidate_generation == event.candidate_generation
                && existing.candidate_connection_id == event.candidate_connection_id
                && existing.started_at_ms == event.started_at_ms
                && existing.deadline_ms == event.deadline_ms
                && existing.reason == event.reason
        });
        if duplicate {
            return;
        }
        if self.rotation_deadline_events.len() >= MAX_ROTATION_DEADLINE_EVENTS {
            self.rotation_deadline_events.pop_front();
        }
        self.rotation_deadline_events.push_back(event);
    }

    pub(super) fn session_terminal_event(
        key: &SessionKey,
        session: &DeviceSession,
        reason: &str,
        closed_at_ms: u64,
    ) -> SessionTerminalEvent {
        let status = session
            .rotation
            .as_ref()
            .map(|rotation| rotation.state.status());
        let active_generation = status
            .as_ref()
            .map_or(session.generation, |status| status.active_generation);
        let active_connection_id = status.as_ref().map_or_else(
            || session.connection_id.clone(),
            |status| status.active_connection_id.clone(),
        );
        let (candidate_generation, candidate_connection_id) = status
            .as_ref()
            .and_then(|status| status.attempt.as_ref())
            .map(|attempt| {
                (
                    Some(attempt.new_generation),
                    Some(attempt.new_connection_id.clone()),
                )
            })
            .unwrap_or((None, None));
        let rotation_id = status
            .as_ref()
            .and_then(|status| status.attempt.as_ref())
            .map(|attempt| attempt.rotation_id.clone());
        SessionTerminalEvent {
            tenant_id: session.identity.tenant_id.to_string(),
            device_id: key.device_id.to_string(),
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            active_generation,
            active_connection_id,
            candidate_generation,
            candidate_connection_id,
            rotation_id,
            rotation_started_at_ms: status.as_ref().and_then(|status| status.started_at_ms),
            rotation_deadline_ms: status.as_ref().and_then(|status| status.deadline_ms),
            closed_at_ms,
            reason: runtime::terminal_close_reason(reason),
        }
    }

    /// Build a bounded, payload-free receipt for a connector FIN/RESET that
    /// was just accepted on `carrier`.  Unlike the first-terminal latch this
    /// may be captured on a later frame, so it records the final connector
    /// receive cursor, terminal sequence and the exact physical carrier that
    /// authenticated the frame.  It returns `None` unless the stream still
    /// matches the operation and the connector direction carries a terminal
    /// sequence, so an absence of receipt can never be synthesized.
    pub(super) fn stream_terminal_receipt_event(
        &self,
        key: &SessionKey,
        carrier: &CarrierKey,
        stream_id: u64,
        operation_id: &str,
    ) -> Option<StreamTerminalReceiptEvent> {
        let session = self.session_for(key)?;
        let stream = session.streams.get(&stream_id)?;
        if stream.operation_id != operation_id {
            return None;
        }
        // Only the authenticated active or candidate carrier reaches stream
        // state in `inbound_data`; record the physical carrier that processed
        // the frame rather than inferring it from mutable rotation state.
        let carrier_is_active = session
            .active_carrier
            .as_ref()
            .is_some_and(|active| active.context == carrier.context());
        let carrier_is_candidate = session
            .rotation
            .as_ref()
            .and_then(|rotation| rotation.candidate.as_ref())
            .is_some_and(|candidate| candidate.context == carrier.context());
        if !carrier_is_active && !carrier_is_candidate {
            return None;
        }
        let snapshot = stream.sequence.snapshot();
        let relay = snapshot.direction(Direction::RelayToConnector);
        let connector = snapshot.direction(Direction::ConnectorToRelay);
        let receive_terminal_sequence = connector.receive_terminal_sequence?;
        Some(StreamTerminalReceiptEvent {
            tenant_id: session.identity.tenant_id.to_string(),
            device_id: key.device_id.to_string(),
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            deployment_incarnation: session.owner.deployment_incarnation.clone(),
            node_id: session.owner.node_id.clone(),
            boot_id: session.owner.boot_id.clone(),
            owner_id: session.owner_id().to_owned(),
            stream_id,
            operation_id: stream.operation_id.clone(),
            request_id: stream.request_id.clone(),
            active_generation: carrier.generation,
            active_connection_id: carrier.connection_id.clone(),
            recv_contiguous_connector_to_relay: connector.recv_contiguous,
            delivered_contiguous_connector_to_relay: connector.delivered_contiguous,
            receive_terminal_sequence,
            last_emitted_relay_to_connector: relay.last_emitted,
            peer_acked_relay_to_connector: relay.peer_acked,
            replay_bytes_relay_to_connector: relay.replay_bytes,
            queue_bytes: stream.budget_bytes,
            observed_at_ms: monotonic_millis(),
        })
    }

    pub(super) fn stream_terminal_event(
        &self,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
        reason: &str,
        cause: Option<StreamTerminalCause>,
    ) -> Option<StreamTerminalEvent> {
        let session = self.session_for(key)?;
        let stream = session.streams.get(&stream_id)?;
        if stream.operation_id != operation_id {
            return None;
        }
        let status = session
            .rotation
            .as_ref()
            .map(|rotation| rotation.state.status());
        let active_generation = status
            .as_ref()
            .map_or(session.generation, |status| status.active_generation);
        let active_connection_id = status.as_ref().map_or_else(
            || session.connection_id.clone(),
            |status| status.active_connection_id.clone(),
        );
        let snapshot = stream.sequence.snapshot();
        let relay = snapshot.direction(Direction::RelayToConnector);
        let connector = snapshot.direction(Direction::ConnectorToRelay);
        Some(StreamTerminalEvent {
            tenant_id: session.identity.tenant_id.to_string(),
            device_id: key.device_id.to_string(),
            session_id: key.session_id.clone(),
            epoch: key.epoch,
            deployment_incarnation: session.owner.deployment_incarnation.clone(),
            node_id: session.owner.node_id.clone(),
            boot_id: session.owner.boot_id.clone(),
            owner_id: session.owner_id().to_owned(),
            stream_id,
            operation_id: stream.operation_id.clone(),
            request_id: stream.request_id.clone(),
            active_generation,
            active_connection_id,
            rotations_completed: session.rotations_completed,
            total_replayed_frames: session.total_replayed_frames,
            last_emitted_relay_to_connector: relay.last_emitted,
            peer_acked_relay_to_connector: relay.peer_acked,
            recv_contiguous_connector_to_relay: connector.recv_contiguous,
            delivered_contiguous_connector_to_relay: connector.delivered_contiguous,
            closed_at_ms: monotonic_millis(),
            authorization_failure_code: stream.authorization_failure_code,
            reason: runtime::terminal_close_reason(reason),
            cause,
        })
    }

    /// Stamp the diagnostic clock for an owner-state removal that is about to
    /// happen, and build its bounded tombstone.
    ///
    /// EC-061 ordering: this MUST be called after every guard that decides the
    /// removal will occur and immediately before the state is actually
    /// removed.  Stamping earlier would tombstone a removal that never
    /// happened; stamping later would weaken the proof, because a fault tuple
    /// with a lower sequence could then have been recorded in the window
    /// between the removal and the stamp.  The stamp itself performs no I/O
    /// and takes no session lock, so it cannot change when the removal lands.
    pub(super) fn owner_unregister_event(
        diagnostics: &PeerFaultDiagnostics,
        tenant_id: Uuid,
        key: &SessionKey,
        kind: OwnerUnregisterKind,
    ) -> OwnerUnregisterEvent {
        let stamp = diagnostics.stamp();
        OwnerUnregisterEvent {
            sequence: stamp.sequence,
            unregistered_at_ms: stamp.at_ms,
            kind,
            tenant_id: tenant_id.to_string(),
            device_id: key.device_id.to_string(),
            session_id: key.session_id.clone(),
            epoch: key.epoch,
        }
    }

    pub(super) fn retain_owner_unregister_event(&mut self, event: OwnerUnregisterEvent) {
        if self.owner_unregister_events.len() >= MAX_OWNER_UNREGISTER_EVENTS {
            self.owner_unregister_events.pop_front();
        }
        self.owner_unregister_events.push_back(event);
    }

    pub(super) fn retain_session_terminal_event(&mut self, event: SessionTerminalEvent) {
        if self.session_terminal_events.len() >= MAX_SESSION_TERMINAL_EVENTS {
            self.session_terminal_events.pop_front();
        }
        self.session_terminal_events.push_back(event);
    }

    pub(super) fn retain_stream_terminal_event(&mut self, event: StreamTerminalEvent) {
        retain_bounded_stream_terminal_event(&mut self.stream_terminal_events, event);
    }

    pub(super) fn retain_stream_terminal_receipt_event(
        &mut self,
        event: StreamTerminalReceiptEvent,
    ) {
        retain_bounded_stream_terminal_receipt_event(
            &mut self.stream_terminal_receipt_events,
            event,
        );
    }

    /// Advance the attempt deadline independently of the writer barrier.  A
    /// candidate dial can fail before it is registered as a data carrier, so
    /// no disconnect event will ever arrive to drive the owner decision.  The
    /// coordinator therefore polls the pure state clock on every maintenance
    /// tick and emits one unsolicited ABORT as soon as the handshake budget
    /// expires.  Once the absolute overlap budget expires, a pre-commit attempt
    /// fails closed rather than leaving an old or candidate carrier allocated
    /// indefinitely; after commit the lingering old transport is force-retired
    /// instead, because the candidate is already serving the retained streams.
    ///
    /// The clock is explicit.  Deterministic regressions drive the absolute
    /// deadline directly instead of waiting on the process monotonic clock;
    /// the production caller, the maintenance tick through
    /// [`Self::poll_recovery_and_rotation_deadline_at`], always passes the
    /// real sample.
    /// Whether `rotation`'s current attempt is one the connector has never
    /// been told about: a scheduled attempt still `Preparing` whose catalog
    /// ticket is being issued, so its `ROTATE_PREPARE` has not been queued.
    /// (A local-profile attempt queues its PREPARE when it starts, and the
    /// catalog result clears the reservation in the turn it queues one.)
    pub(super) fn rotation_attempt_is_unpublished(rotation: &RotationRuntime) -> bool {
        rotation.state.phase() == RotationPhase::Preparing
            && rotation.recovery.is_none()
            && rotation.candidate.is_none()
            && rotation.prepare_message_id.is_empty()
            && rotation.attempt.as_ref().is_some_and(|attempt| {
                rotation
                    .pending_ticket
                    .as_ref()
                    .is_some_and(|pending| &pending.attempt == attempt)
            })
    }

    /// Retire an unpublished attempt locally (M6-C275).
    ///
    /// The connector has never heard of the attempt, so it is not aborted:
    /// no `ROTATE_ABORT` is sent (a connector treats one for an attempt it
    /// was never sent as a protocol error and ends the session) and no
    /// `ROTATE_ABORTED` is awaited.  The reservation and the pending ticket
    /// are released and the session is `Active` again.  The ticket result
    /// that returns later names an attempt that has ended and is ignored by
    /// `finish_catalog_ticket`.  No tombstone is kept: no control message
    /// can name an attempt that was never on the wire.
    ///
    /// The next rotation follows the rule of every ended attempt
    /// (`finish_rotation_abort_if_ready`, COMPLETE): the rotation interval
    /// starts afresh now.
    ///
    /// Returns whether an attempt was retired.  An attempt whose PREPARE was
    /// queued or sent is left alone and keeps the bilateral exchange.
    pub(super) fn retire_unpublished_attempt(
        session: &mut DeviceSession,
        rotation: &mut RotationRuntime,
        now_ms: u64,
    ) -> bool {
        if !Self::rotation_attempt_is_unpublished(rotation) {
            return false;
        }
        let Some(attempt) = rotation.attempt.clone() else {
            return false;
        };
        if rotation.state.retire_unpublished(&attempt, now_ms).is_err() {
            return false;
        }
        rotation.pending_ticket = None;
        rotation.attempt = None;
        rotation.attempt_deadline_ms = None;
        rotation.snapshot_id.clear();
        rotation.prepare_message_id.clear();
        rotation.last_message_id.clear();
        rotation.abort.reset();
        rotation.peer_message_id.clear();
        Self::clear_phase_message_ids(rotation);
        rotation.fences.clear();
        rotation.barrier_rx = None;
        session.last_rotation = Instant::now();
        true
    }

    pub(super) fn poll_rotation_deadline_at(&mut self, key: &SessionKey, now_ms: u64) -> bool {
        let mut send_abort = false;
        let mut expired = false;
        let mut force_retirement = false;
        let mut deadline_event = None;
        let mut retired_unpublished = false;
        let result = self.with_rotation_mut(key, |session, rotation| {
            // M6-C275: an attempt whose ticket is still being issued has
            // never been published.  At its handshake deadline (or any later
            // one) it is retired here, before the deadline rules for an
            // attempt the connector knows about are consulted.
            if rotation
                .state
                .handshake_deadline_ms()
                .is_some_and(|handshake_deadline_ms| now_ms >= handshake_deadline_ms)
                && Self::retire_unpublished_attempt(session, rotation, now_ms)
            {
                retired_unpublished = true;
                return Ok::<(), tunnel_protocol::rotation::RotationError>(());
            }
            let Some(deadline_ms) = rotation.state.attempt_status().map(|a| a.deadline_ms) else {
                // An abort must end before the attempt's deadline. The
                // connector ends its session there without the owner's
                // ABORTED, so an owed one is of no use after it.
                expired = rotation.owes_final_aborted()
                    && rotation
                        .attempt_deadline_ms
                        .is_some_and(|deadline_ms| now_ms >= deadline_ms);
                return Ok::<(), tunnel_protocol::rotation::RotationError>(());
            };
            if now_ms >= deadline_ms {
                // protocol.md, "Abort, deadline and loss during handover":
                // "Absolute overlap deadline: after commit, forcibly close any
                // old transport still lingering."  The recover-or-fail rule in
                // the same bullet is scoped to "an unfinished abort or drain",
                // and the state diagram has no `Retiring --> Recovering` edge,
                // so a committed candidate that is already serving the retained
                // streams is not demoted here.  The lingering old transport is
                // force-retired instead and the forced closure is recorded
                // distinctly; no budget is extended.
                if rotation.state.phase() == RotationPhase::Retiring {
                    force_retirement = true;
                    return Ok::<(), tunnel_protocol::rotation::RotationError>(());
                }
                deadline_event = Self::rotation_deadline_event(key, rotation, now_ms);
                expired = true;
                return Ok::<(), tunnel_protocol::rotation::RotationError>(());
            }
            if !rotation.abort.is_sent() && rotation.state.phase() == RotationPhase::Preparing {
                let _ = rotation.state.tick(now_ms);
            }
            send_abort =
                !rotation.abort.is_sent() && rotation.state.phase() == RotationPhase::Aborting;
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        });
        if result.is_err() {
            let still_preparing = self
                .session_for(key)
                .is_some_and(DeviceSession::holds_preparing_slot);
            self.scheduled_rotation_refill.reconcile_preparing(
                key,
                still_preparing,
                self.rotation_slots(),
            );
            return false;
        }
        let still_preparing = self
            .session_for(key)
            .is_some_and(DeviceSession::holds_preparing_slot);
        self.scheduled_rotation_refill.reconcile_preparing(
            key,
            still_preparing,
            self.rotation_slots(),
        );
        if retired_unpublished {
            tracing::info!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = "rotation_unpublished_attempt_retired",
            );
            return false;
        }
        if force_retirement {
            self.force_rotation_retirement(key, now_ms);
            return false;
        }
        if let Some(event) = deadline_event {
            self.retain_rotation_deadline_event(event);
        }
        if send_abort {
            self.emit_rotation_abort(key, "candidate handshake timeout");
        }
        expired
    }

    /// Force-retire the old transport of a committed handover whose absolute
    /// overlap deadline has expired.
    ///
    /// protocol.md retires the old carrier here rather than demoting the
    /// session: "after commit, forcibly close any old transport still
    /// lingering" and "`ROTATE_COMPLETE` ends the attempt after retirement
    /// evidence; deadline-forced closure is recorded distinctly."  The relay
    /// released its own old carrier at COMMITTED, so the forced step is to stop
    /// waiting on that close handshake and record the owner-side closure.  The
    /// connector's attestation is never fabricated: with its `ROTATE_RETIRED`
    /// already present the attempt completes on the committed candidate, and
    /// without it the session keeps serving the retained streams on the new
    /// generation with the forced closure visible in diagnostics.  Nothing here
    /// extends a budget and no path returns to the old generation.
    ///
    /// M7-C45: a connector that never sends `ROTATE_RETIRED` must not leave the
    /// attempt open forever (an open attempt admits no next candidate, so the
    /// session could never rotate again).  The old transport itself is already
    /// force-closed at the deadline; after one further handshake budget with no
    /// attestation ([`RotationState::missing_retirement_deadline_ms`]) the
    /// forced closure is the only retirement evidence there will be, and the
    /// attempt completes on it with the missing attestation recorded distinctly
    /// (`missing_connector_retirement`).  A later RETIRED for that attempt is
    /// stale.  The grace bounds only the wait for a control message, never the
    /// old transport's lifetime.
    pub(super) fn force_rotation_retirement(&mut self, key: &SessionKey, now_ms: u64) {
        let mut deadline_event = None;
        let mut missing_retirement_event = None;
        let _ = self.with_rotation_mut(key, |_session, rotation| {
            if rotation.state.phase() != RotationPhase::Retiring {
                return Ok::<(), tunnel_protocol::rotation::RotationError>(());
            }
            let Some(attempt) = rotation.attempt.clone() else {
                return Ok::<(), tunnel_protocol::rotation::RotationError>(());
            };
            // Latch the forced flag even when the closure record below is
            // already present, so diagnostics distinguish this attempt from a
            // handover that retired inside its budget.
            let _ = rotation.state.tick(now_ms);
            deadline_event = Self::rotation_deadline_event(key, rotation, now_ms).map(|event| {
                RotationDeadlineEvent {
                    reason: "forced_retirement",
                    ..event
                }
            });
            let status_before_close = rotation.state.status();
            Self::latch_rotation_lifecycle(rotation, &status_before_close);
            if !status_before_close.old_socket_closed[rotation_side_index(RotationSide::Owner)] {
                rotation.state.old_socket_closed(
                    &attempt,
                    RotationSide::Owner,
                    ClosureEvidence::closed(attempt.old_connection_id.clone()),
                    now_ms,
                )?;
                let status_after_close = rotation.state.status();
                Self::latch_rotation_lifecycle(rotation, &status_after_close);
            }
            // Still Retiring here means the connector's attestation is absent
            // (its presence would have completed the bilateral closure above).
            // Complete on the forced closure once the bounded grace elapsed.
            if rotation.state.phase() == RotationPhase::Retiring
                && rotation
                    .state
                    .missing_retirement_deadline_ms()
                    .is_some_and(|grace_deadline_ms| now_ms >= grace_deadline_ms)
            {
                missing_retirement_event = Self::rotation_deadline_event(key, rotation, now_ms)
                    .map(|event| RotationDeadlineEvent {
                        reason: "missing_connector_retirement",
                        ..event
                    });
                rotation
                    .state
                    .force_retire_without_connector_evidence(&attempt, now_ms)?;
                let status_after_forced = rotation.state.status();
                Self::latch_rotation_lifecycle(rotation, &status_after_forced);
            }
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        });
        if let Some(event) = deadline_event {
            self.retain_rotation_deadline_event(event);
        }
        if let Some(event) = missing_retirement_event {
            self.retain_rotation_deadline_event(event);
        }
        // A no-op unless the attempt is now complete: either the connector's
        // RETIRED was already journaled, or the grace elapsed without it.
        // Before that, the forced owner closure alone leaves the attempt open
        // while the session keeps serving on the committed candidate.
        self.finish_rotation_if_ready(key);
    }

    /// A connector says it has closed its rotation candidate (task rows
    /// E1-41, E1-51; see [`candidate_failure`]).
    ///
    /// The report is judged against the session's own rotation and nothing
    /// else: the session is the one the authenticated control socket
    /// belongs to, so a report naming another session's attempt simply does
    /// not match.  An accepted report takes the path a candidate the owner
    /// itself lost takes: the pure machine moves to `Aborting`, and
    /// `emit_rotation_abort` queues the one `ROTATE_ABORT`, withdraws the
    /// unspent candidate ticket and records the owner's side of the closure.
    /// The handshake deadline is untouched, so an abort that cannot be
    /// queued here is sent by the deadline poll as before.
    ///
    /// On a session that did not negotiate the message it is a protocol
    /// violation, like any other control message the owner does not expect
    /// from a connector.
    pub(super) async fn handle_rotate_candidate_failed(
        &mut self,
        key: &SessionKey,
        report: tunnel_protocol::rotation_control::RotateCandidateFailed,
    ) {
        use candidate_failure::{AttemptView, Decision, Ignored};
        let Some(session) = self.session_for(key) else {
            return;
        };
        if !session.candidate_failure_reports {
            self.protocol_failure(key, "UNEXPECTED_ROTATE_CANDIDATE_FAILED")
                .await;
            return;
        }
        let now_ms = monotonic_millis();
        let mut decision = Decision::Ignore(Ignored::NoAttempt);
        let mut candidate = None;
        let _ = self.with_rotation_mut(key, |_session, rotation| {
            decision = candidate_failure::decide(
                AttemptView {
                    attempt: rotation.attempt.as_ref(),
                    phase: rotation.state.phase(),
                    recovering: rotation.recovery.is_some(),
                    candidate_attached: rotation.candidate.is_some(),
                    abort_sent: rotation.abort.is_sent(),
                    prepare_published: !Self::rotation_attempt_is_unpublished(rotation),
                },
                &report.attempt,
            );
            if decision == Decision::DropCandidate {
                candidate = rotation.candidate.as_ref().map(|held| CarrierKey {
                    session: key.clone(),
                    generation: held.context.generation,
                    connection_id: held.context.connection_id.clone(),
                });
            }
            if decision != Decision::Abort {
                return Ok(());
            }
            // The machine is the second fence: it refuses an attempt that is
            // not exactly its own, and one whose deadline has passed.  The
            // error is returned so `with_rotation_mut` records an expired
            // deadline as it does for every other rotation message; the
            // deadline poll then decides the attempt.
            rotation
                .state
                .abort(
                    &report.attempt,
                    now_ms,
                    RecoveryReason::CandidateTransportLost,
                )
                .inspect_err(|_| decision = Decision::Ignore(Ignored::Refused))
        });
        self.candidate_failure_reports.record(decision);
        match decision {
            Decision::Abort => {
                tracing::info!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    reason = %report.reason,
                    phase = "rotation_candidate_failed_reported",
                );
                self.emit_rotation_abort(key, CANDIDATE_FAILED_ABORT_REASON);
            }
            Decision::DropCandidate => {
                tracing::info!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    reason = %report.reason,
                    phase = "rotation_candidate_lost_reported",
                );
                // The same loss that the socket's own close would bring.
                if let Some(candidate) = candidate {
                    self.disconnect_data(candidate).await;
                }
            }
            Decision::Ignore(ignored) => {
                tracing::debug!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    ignored = ignored.as_str(),
                    phase = "rotation_candidate_failed_ignored",
                );
            }
        }
    }

    /// Queue the coordinator's physical-failure decision exactly once.  The
    /// empty reply target is intentional: a timeout is an owner-generated
    /// decision and must not overwrite a cached FROZEN/DRAINED journal reply.
    pub(super) fn emit_rotation_abort(&mut self, key: &SessionKey, reason: &str) {
        self.end_warming(key);
        // The pure state has already moved out of Preparing before this
        // message is emitted. Free the scheduler slot immediately, even if
        // the abort itself has to wait on the bounded control queue.
        self.scheduled_rotation_refill
            .remove_preparing(key, self.rotation_slots());
        let Some((attempt, remaining_ms, control_tx, budget, max_roster_entries)) =
            self.session_for(key).and_then(|session| {
                let rotation = session.rotation.as_ref()?;
                if rotation.abort.is_sent() || rotation.state.phase() != RotationPhase::Aborting {
                    return None;
                }
                let attempt = rotation.attempt.clone()?;
                let remaining_ms = rotation
                    .state
                    .overlap_deadline_ms()
                    .unwrap_or_default()
                    .saturating_sub(monotonic_millis());
                Some((
                    attempt,
                    remaining_ms,
                    session.control_tx.clone(),
                    session.queue_budget.clone(),
                    session.max_roster_entries,
                ))
            })
        else {
            return;
        };
        if remaining_ms == 0 {
            return;
        }
        let message = wire::rotate_abort("", attempt.clone(), reason, remaining_ms);
        let Ok(encoded) =
            wire::encode_control_message_with_roster_limit(&message, max_roster_entries)
        else {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "rotation_abort_encode",
            );
            return;
        };
        if queue_control(&control_tx, &budget, encoded).is_err() {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "rotation_abort_queue",
            );
            return;
        }
        let ticket_matches_attempt = |ticket: &Ticket| {
            ticket.device_id == key.device_id
                && ticket.session_id == key.session_id
                && ticket.epoch == key.epoch
                && ticket.generation == attempt.new_generation
                && ticket.connection_id == attempt.new_connection_id
                && ticket.is_candidate()
        };
        // Reject any still-unconsumed candidate ticket before claiming the
        // relay side has no outstanding attachment.  An accepted candidate
        // is closed only by its physical DisconnectData event below.
        self.tickets
            .retain(|_, ticket| !ticket_matches_attempt(ticket));
        if let Some(session) = self.session_mut(key)
            && let Some(rotation) = session.rotation.as_mut()
            && rotation.attempt.as_ref() == Some(&attempt)
            && rotation.state.phase() == RotationPhase::Aborting
            && !rotation.abort.is_sent()
        {
            if rotation.candidate.is_some() {
                if let Some(candidate) = rotation.candidate.as_ref() {
                    let _ = candidate.tx.try_send(DataOutbound::Close);
                }
            } else if rotation
                .state
                .candidate_closed(
                    &attempt,
                    RotationSide::Owner,
                    ClosureEvidence::closed(attempt.new_connection_id.clone()),
                    monotonic_millis(),
                )
                .is_err()
            {
                tracing::warn!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    stage = "rotation_abort_owner_closure",
                );
                return;
            }
            // Guarded above: no abort was queued for this attempt yet.
            let _ = rotation
                .abort
                .on_event(AbortEvent::Queued(message.message_id().to_owned()));
            rotation.last_message_id = message.message_id().to_owned();
        }
    }

    pub(super) fn finish_rotation_abort_if_ready(
        &mut self,
        key: &SessionKey,
    ) -> Result<(), tunnel_protocol::rotation::RotationError> {
        let mut ended = false;
        let result = self.with_rotation_mut(key, |session, rotation| {
            if rotation.state.phase() != RotationPhase::Active {
                return Ok(());
            }
            let Some(response) = Self::rotation_aborted_message(rotation) else {
                return Ok(());
            };
            let encoded = Self::encode_rotation_control(rotation, &response)
                .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
            let mut slot = Self::rotation_control_slot(session, rotation, encoded)?;
            slot.journal_reply(rotation, &response)
                .map_err(|_| tunnel_protocol::rotation::RotationError::Closed)?;
            slot.send();
            Self::retain_rotation_tombstone(rotation);
            rotation.candidate = None;
            rotation.attempt = None;
            rotation.attempt_deadline_ms = None;
            // A catalog ticket still being issued for the aborted attempt
            // must not outlive it: no rotation starts while one is pending,
            // and its late result is ignored (M6-C275).
            rotation.pending_ticket = None;
            rotation.snapshot_id.clear();
            rotation.prepare_message_id.clear();
            rotation.last_message_id = response.message_id().to_owned();
            rotation.abort.reset();
            rotation.peer_message_id.clear();
            Self::clear_phase_message_ids(rotation);
            rotation.fences.clear();
            rotation.barrier_rx = None;
            session.last_rotation = Instant::now();
            ended = true;
            Ok(())
        });
        if ended {
            self.advance_freeze_timing(
                key,
                FreezeEvent::Ended {
                    outcome: FreezeOutcome::Aborted,
                    now_ms: monotonic_millis(),
                },
            );
        }
        result
    }

    pub(super) async fn handle_rotate_aborted(
        &mut self,
        key: &SessionKey,
        aborted: tunnel_protocol::rotation_control::RotateAborted,
    ) {
        let result = self.with_rotation_mut(key, |_session, rotation| {
            if !Self::attempt_matches(rotation, &aborted.attempt) {
                return Err(tunnel_protocol::rotation::RotationError::MissingAttempt);
            }
            if rotation.abort.message_id() != Some(aborted.reply_to.as_str()) {
                return Err(tunnel_protocol::rotation::RotationError::AttemptMismatch);
            }
            if !rotation
                .abort
                .peer_message_id_is_acceptable(&aborted.message_id)
            {
                return Err(tunnel_protocol::rotation::RotationError::AttemptMismatch);
            }
            rotation.state.aborted(
                &aborted.attempt,
                tunnel_protocol::rotation::RotationSide::Connector,
                tunnel_protocol::rotation::ClosureEvidence::closed(
                    aborted.closed_connection_id.clone(),
                ),
                monotonic_millis(),
            )?;
            // Keep the inbound journal entry pending until the owner's local
            // closure proof is also present.  The final owner response is
            // emitted by the shared helper, either now or after the local
            // DisconnectData event.
            // Pinning the connector's message and holding it pending are one
            // transition; a fresh id for the same abort is refused by it.
            rotation
                .abort
                .on_event(AbortEvent::PeerAborted(Box::new(aborted.clone())))
                .map_err(|_| tunnel_protocol::rotation::RotationError::AttemptMismatch)?;
            Ok::<(), tunnel_protocol::rotation::RotationError>(())
        });
        if let Err(error) = result {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = ?self
                    .session_for(key)
                    .and_then(|session| session.rotation.as_ref())
                    .map(|rotation| rotation.state.phase()),
                stage = "connector_aborted",
                error = %error,
            );
        } else if let Err(error) = self.finish_rotation_abort_if_ready(key) {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "owner_aborted",
                error = %error,
            );
        } else {
            // If the final ABORTED just returned the session to Active, the old
            // carrier resumes: flush frames held while the writer was frozen
            // back onto it with the continuing sequence (no gap).  A no-op
            // while the bilateral abort is still completing.
            self.flush_frozen_writes(key);
            self.service_held_scope(&key.scope(), tokio::time::Instant::now());
        }
    }
}
