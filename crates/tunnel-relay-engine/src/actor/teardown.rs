use super::*;

impl RelayActor {
    pub(super) async fn disconnect_control(&mut self, key: SessionKey) {
        let matches = self
            .sessions
            .get(&key.scope())
            .is_some_and(|session| session.key == key);
        if !matches {
            return;
        }
        self.close_session(&key, CONTROL_CLOSED_REASON).await;
    }

    pub(super) async fn disconnect_data(&mut self, carrier: CarrierKey) {
        self.disconnect_data_at(carrier, monotonic_millis()).await
    }

    /// Explicit-clock body of [`Self::disconnect_data`].  Deterministic
    /// regressions drive a physical close against an absolute overlap
    /// deadline directly; the production caller above always passes the
    /// real monotonic sample.
    pub(super) async fn disconnect_data_at(&mut self, carrier: CarrierKey, now_ms: u64) {
        let key = carrier.session.clone();
        let mut old_closed = false;
        let mut active_lost = false;
        let mut recovery_candidate_lost = false;
        let mut candidate_abort: Option<(RotationAttemptIdentity, String, u64, usize)> = None;
        let mut candidate_failure = false;
        let mut candidate_lost_after_deadline = false;
        let mut candidate_lost = false;
        // EC-061: stamps are allocated inside the session borrow, immediately
        // before the carrier registrations are cleared, and retained once the
        // borrow ends.  The retained order does not matter -- the sequence
        // each stamp carries is what orders it against the fault tuples.
        let fault_clock = self.peer_fault_diagnostics.clone();
        let mut unregisters: Vec<OwnerUnregisterEvent> = Vec::new();
        if let Some(session) = self.sessions.get_mut(&key.scope()) {
            if session.key != key {
                return;
            }
            let tenant_id = session.identity.tenant_id;
            let active = session
                .active_carrier
                .as_ref()
                .is_some_and(|active| active.context == carrier.context());
            let candidate = session
                .rotation
                .as_ref()
                .and_then(|rotation| rotation.candidate.as_ref())
                .is_some_and(|candidate| candidate.context == carrier.context());
            let retiring_old = session.rotation.as_ref().is_some_and(|rotation| {
                rotation.old_connection_id == carrier.connection_id
                    && matches!(rotation.state.phase(), RotationPhase::Retiring)
            });
            if !active && !candidate && !retiring_old {
                return;
            }
            if active {
                // Stamped before the two registrations below are dropped.
                unregisters.push(Self::owner_unregister_event(
                    &fault_clock,
                    tenant_id,
                    &key,
                    OwnerUnregisterKind::DataCarrier,
                ));
                session.active_carrier = None;
                active_lost = true;
            }
            if candidate && let Some(rotation) = session.rotation.as_mut() {
                candidate_lost = true;
                // Every branch below clears `rotation.candidate`; stamp once,
                // here, before any of them runs.
                unregisters.push(Self::owner_unregister_event(
                    &fault_clock,
                    tenant_id,
                    &key,
                    OwnerUnregisterKind::RotationCandidate,
                ));
                if rotation.recovery.is_some() {
                    // Recovery retries carry the immutable episode roster and
                    // close evidence into a fresh attempt.  They never reuse
                    // this candidate's generation or connection identity.
                    rotation.candidate = None;
                    recovery_candidate_lost = true;
                } else {
                    let phase = rotation.state.phase();
                    let known_uncommitted = matches!(
                        phase,
                        RotationPhase::Preparing
                            | RotationPhase::Quiescing
                            | RotationPhase::Draining
                            | RotationPhase::Aborting
                    );
                    if let Some(attempt) = rotation.attempt.clone() {
                        if !known_uncommitted {
                            // Once COMMIT has been sent or accepted, a vanished
                            // candidate is ambiguous.  Do not restore the old
                            // carrier or silently continue with a partial handover.
                            candidate_failure = true;
                            rotation.candidate = None;
                        } else if rotation
                            .state
                            .overlap_deadline_ms()
                            .is_some_and(|deadline_ms| now_ms >= deadline_ms)
                        {
                            // The absolute overlap budget already elapsed
                            // before this physical close was processed: the
                            // maintenance tick that would have latched the
                            // typed deadline event simply has not run yet
                            // (it fires every 500 ms).  Take the tick's path
                            // instead of treating the loss as a fresh
                            // candidate failure -- `abort` would reject the
                            // elapsed clock, and the deadline event would
                            // never be recorded.  The carrier is released
                            // here; the deadline outcome is applied once the
                            // session borrow ends.
                            rotation.candidate = None;
                            candidate_lost_after_deadline = true;
                        } else {
                            if phase != RotationPhase::Aborting
                                && rotation
                                    .state
                                    .abort(&attempt, now_ms, RecoveryReason::CandidateTransportLost)
                                    .is_err()
                            {
                                candidate_failure = true;
                            }
                            if !candidate_failure
                                && rotation
                                    .state
                                    .candidate_closed(
                                        &attempt,
                                        RotationSide::Owner,
                                        ClosureEvidence::closed(carrier.connection_id.clone()),
                                        now_ms,
                                    )
                                    .is_err()
                            {
                                candidate_failure = true;
                            }
                            rotation.candidate = None;
                            if !candidate_failure && phase != RotationPhase::Aborting {
                                let remaining_ms = rotation
                                    .state
                                    .overlap_deadline_ms()
                                    .unwrap_or(now_ms)
                                    .saturating_sub(now_ms);
                                // Physical candidate loss is an unsolicited
                                // owner decision.  It must not reuse a peer
                                // phase id that may already have a cached
                                // DRAINED reply; an empty reply_to keeps the
                                // abort journal-independent.
                                candidate_abort = Some((
                                    attempt,
                                    String::new(),
                                    remaining_ms,
                                    rotation.max_roster_entries,
                                ));
                            }
                        }
                    } else {
                        candidate_failure = true;
                        // There is no authenticated attempt identity to
                        // coordinate a bilateral abort with.
                        rotation.candidate = None;
                    }
                }
            }
            if retiring_old {
                let attempt = session
                    .rotation
                    .as_ref()
                    .and_then(|rotation| rotation.attempt.clone());
                if let Some(attempt) = attempt
                    && let Some(rotation) = session.rotation.as_mut()
                {
                    let status_before_close = rotation.state.status();
                    Self::latch_rotation_lifecycle(rotation, &status_before_close);
                    let close_result = rotation.state.old_socket_closed(
                        &attempt,
                        RotationSide::Owner,
                        ClosureEvidence::closed(carrier.connection_id.clone()),
                        now_ms,
                    );
                    if close_result.is_ok() {
                        let status_after_close = rotation.state.status();
                        Self::latch_rotation_lifecycle(rotation, &status_after_close);
                    }
                    old_closed = close_result.is_ok();
                }
            }
            if active {
                let pending = std::mem::take(&mut session.pending);
                session.queued_bytes = 0;
                for (_, pending) in pending {
                    release_pending_budget(session, &pending);
                    let execution = pending.interrupted_execution();
                    let _ = pending.response.send(EchoOutcome::Failure {
                        code: "REVERSE_CHANNEL_INTERRUPTED",
                        execution,
                    });
                }
            }
        }
        for event in unregisters {
            self.retain_owner_unregister_event(event);
        }
        if candidate_lost {
            self.end_warming(&key);
        }
        if active_lost
            && self.session_for(&key).is_some_and(|session| {
                session
                    .lease_maintenance
                    .identity_recheck_deadline()
                    .is_some()
            })
        {
            // There was no stream to recover. Starting recovery now would
            // attach a new data socket under an unconfirmed identity.
            self.close_idle_identity_recheck(&key, AUTHORITY_UNAVAILABLE)
                .await;
            return;
        }
        if candidate_lost_after_deadline {
            // Mirror the maintenance tick exactly: latch the typed deadline
            // event, then end the attempt with the deadline reason.  The
            // fallback can only fire if the attempt vanished underneath us.
            if self.poll_rotation_deadline_at(&key, now_ms) {
                self.close_session(&key, "ROTATION_DEADLINE_EXPIRED").await;
            } else {
                self.close_session(&key, "ROTATION_CANDIDATE_FAILED").await;
            }
            return;
        }
        if let Some((attempt, reply_to, remaining_ms, max_roster_entries)) = candidate_abort {
            if remaining_ms == 0 {
                candidate_failure = true;
            } else {
                let message = wire::rotate_abort(
                    &reply_to,
                    attempt,
                    "candidate transport lost",
                    remaining_ms,
                );
                match wire::encode_control_message_with_roster_limit(&message, max_roster_entries) {
                    Ok(encoded) => {
                        if let Some(session) = self.session_mut(&key)
                            && let Some(rotation) = session.rotation.as_mut()
                            && let Ok(mut slot) = reserve_control_slot(
                                &session.control_tx,
                                &session.queue_budget,
                                encoded,
                            )
                            && slot.journal_reply(rotation, &message).is_ok()
                        {
                            slot.send();
                            // This loss moved the attempt into Aborting, so
                            // no abort was queued for it before.
                            let _ = rotation
                                .abort
                                .on_event(AbortEvent::Queued(message.message_id().to_owned()));
                            rotation.last_message_id = message.message_id().to_owned();
                        } else {
                            candidate_failure = true;
                        }
                    }
                    Err(_) => {
                        // The message is bounded by the wire encoder; an
                        // encode failure cannot be recovered by retrying this
                        // attempt.
                        candidate_failure = true;
                    }
                }
            }
        }
        if candidate_failure {
            self.close_session(&key, "ROTATION_CANDIDATE_FAILED").await;
            return;
        }
        // A late physical-close event may outlive its session, and M1 has no
        // rotation state. Neither case is a failed rotation abort.
        if self
            .session_for(&key)
            .is_some_and(|session| session.rotation.is_some())
            && let Err(error) = self.finish_rotation_abort_if_ready(&key)
        {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "owner_aborted_after_candidate_close",
                error = %error,
            );
        }
        // A completed owner-side abort resumes the old carrier; flush any
        // frames held while the writer was frozen.  A no-op unless the session
        // is back to Active with a live carrier (e.g. active-loss recovery
        // leaves data_tx cleared and is handled by the recovery path instead).
        self.flush_frozen_writes(&key);
        self.service_held_scope(&key.scope(), tokio::time::Instant::now());
        if old_closed {
            self.finish_rotation_if_ready(&key);
        }
        if active_lost
            && self.session_for(&key).is_some_and(|session| {
                session.idle_park.phase == idle_park::ParkPhase::Parking
                    || session.idle_park.phase == idle_park::ParkPhase::Parked
            })
        {
            self.complete_idle_park(&key);
        } else if active_lost
            && self
                .session_for(&key)
                .is_some_and(|session| session.idle_park.phase == idle_park::ParkPhase::Waking)
        {
            self.fail_park_wake(&key, "DEVICE_OFFLINE");
        } else if active_lost
            && self
                .session_for(&key)
                .is_some_and(|session| session.profile.supports_rotation())
            && !self.begin_recovery_after_loss(&key, &carrier.connection_id)
        {
            // Retained recovery is coordinated over the control socket, so it
            // cannot start once that socket is gone -- and a control sender
            // that is closed means the socket task holding its receiver has
            // finished. The device's transport has then ended on **both**
            // sockets, which is `disconnect_control`'s event reached in the
            // other order: close it as that, so an ingress reports the backend
            // that went away (task row M4-49, a fourth teardown ordering first
            // seen on hosted Linux, where the data socket's loss is processed
            // before the control socket's). Any other refusal to start
            // recovery keeps its own reason.
            let control_gone = self
                .session_for(&key)
                .is_some_and(|session| session.control_tx.is_closed());
            let reason = if control_gone {
                CONTROL_CLOSED_REASON
            } else {
                "RECOVERY_START_FAILED"
            };
            tracing::info!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                control_gone,
                stage = "recovery_start_failed",
            );
            self.close_session(&key, reason).await;
        }
        if recovery_candidate_lost
            && self
                .schedule_recovery_retry(&key, &carrier.connection_id)
                .is_none()
        {
            self.close_session(&key, "RECOVERY_CANDIDATE_FAILED").await;
        }
    }

    pub(super) async fn close_session(&mut self, key: &SessionKey, reason: &str) {
        if !self
            .sessions
            .get(&key.scope())
            .is_some_and(|session| session.key == *key)
        {
            return;
        }
        self.end_warming(key);
        self.advance_freeze_timing(
            key,
            FreezeEvent::Ended {
                outcome: FreezeOutcome::SessionEnded,
                now_ms: monotonic_millis(),
            },
        );
        self.scheduled_rotation_refill
            .remove_preparing(key, self.rotation_slots());
        self.rotation_phase_allocator.release(&key.scope());
        // Capture the terminal path while the authenticated session and its
        // current rotation attempt are still available. This remains purely
        // diagnostic: the event does not retain the session or alter the
        // fail-closed removal below.
        let terminal_event = self.sessions.get(&key.scope()).and_then(|session| {
            (!session.closed)
                .then(|| Self::session_terminal_event(key, session, reason, monotonic_millis()))
        });
        if let Some(event) = terminal_event {
            self.retain_session_terminal_event(event);
        }
        // EC-061 ordering: stamp the shared diagnostic clock after the
        // identity guard above has decided this session will be removed and
        // immediately before the removal itself.  Any peer fault tuple with a
        // lower sequence is therefore provably recorded before this
        // unregister rather than merely coexisting with it.
        let unregister = self.sessions.get(&key.scope()).map(|session| {
            Self::owner_unregister_event(
                &self.peer_fault_diagnostics,
                session.identity.tenant_id,
                key,
                OwnerUnregisterKind::Session,
            )
        });
        let Some(mut session) = self.remove_session(&key.scope()) else {
            return;
        };
        self.refuse_park_holds_on_close(&mut session);
        // Before anything else, the release of the owner above all: no data
        // socket of this session writes another queued frame.
        if self.lets_the_queue_out(reason) {
            session.end.drain();
            self.draining.push(std::mem::take(&mut session.end));
        } else {
            session.end.now();
        }
        self.deadline_wakes.remove(key);
        self.http_maintenance.status_wakes.remove(key);
        self.http_maintenance.writer_held.remove(key);
        self.http_maintenance.warm_exits.forget(key);
        if let Some(event) = unregister {
            self.retain_owner_unregister_event(event);
        }
        // A successor session must never inherit a retryable FORGET identity.
        self.owner_forgets.remove(key);
        // OPENs held across a rotation freeze of this session were never
        // dispatched; answer them now rather than at their deadline.
        self.service_held_scope(&key.scope(), tokio::time::Instant::now());
        if session.closed {
            return;
        }
        session.closed = true;
        // Whether the device's own data carrier had already gone by the time
        // this teardown ran.  A closed sender means the socket task that owned
        // the receiver is finished — the device's transport is not there any
        // more — while a sender still open means the carrier was alive and the
        // teardown had some other cause.  It is the difference between a
        // reason that *names* the reverse channel and a reverse channel that
        // is actually gone, and M4-35 turns on exactly that distinction.
        let data_carrier_closed = session.data_tx().is_some_and(mpsc::Sender::is_closed);
        tracing::info!(
            tenant_id = %session.identity.tenant_id,
            device_id = %key.device_id,
            session_id = %key.session_id,
            epoch = key.epoch,
            reason = %reason,
            phase = "session_closed",
            data_carrier_closed,
        );
        // An exit that still waits for `DATA_READY` hears only the close. Every
        // released exit up to 2026-12-26 takes any other message in that moment
        // for a breach of the protocol, ends for good and never comes back
        // (task row M6-C939).
        if session.told_ready {
            let rejected = wire::rejected(
                &wire::random_token(),
                &session.key.session_id,
                session.key.epoch,
                1,
                "session",
                reason,
                "device session closed",
            );
            if let Ok(text) = wire::encode_control_message(&rejected) {
                let _ = queue_control(&session.control_tx, &session.queue_budget, text);
            }
        }
        let _ = session.control_tx.try_send(ControlOutbound::Close);
        if let Some(data) = session.data_tx() {
            let _ = data.try_send(DataOutbound::Close);
        }
        if let Some(rotation) = session.rotation.as_ref()
            && let Some(candidate) = rotation.candidate.as_ref()
        {
            let _ = candidate.tx.try_send(DataOutbound::Close);
        }
        let queue_budget = session.queue_budget.clone();
        for (_, pending) in session.pending.drain() {
            let bytes = pending
                .body
                .len()
                .saturating_add(pending.response_body.len());
            queue_budget.release(bytes);
            let execution = pending.interrupted_execution();
            let _ = pending.response.send(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_INTERRUPTED",
                execution,
            });
        }
        // Why this session ended, for an ingress that must name a reason to
        // its consumer.  Only a cause an ingress can state *accurately* is
        // published: `close_session` is reached from roughly thirty distinct
        // reasons and almost none of them mean the device went away, so
        // everything else publishes nothing and keeps the close it already
        // had.  See `StreamTeardownCause`.
        //
        // Published **before** `closed.cancel()` below, which is the ordering
        // invariant M4-25 established for the authorization reset: the ingress
        // is woken by that cancellation and reads the slot on its way out.
        //
        // Two teardowns qualify, and the second is narrower than its reason
        // string. A connector that stops closes **both** of its sockets, and
        // which loss the relay notices first is a race: when control loses
        // first this is `CONTROL_CLOSED`; when the data socket loses first a
        // frame bound for the device fails to queue and the session is torn
        // down as `REVERSE_CHANNEL_UNAVAILABLE` instead, so the very same
        // event reached the consumer as a codeless close in 7 of 24
        // measured runs. That was M4-35, and it is attributed rather than
        // guessed:
        // over 24 instrumented runs of gate 9 every failure carried this
        // reason, every pass carried `CONTROL_CLOSED`, and the pump exited
        // through `closed.cancelled()` in all 24.
        //
        // The gate is **not** widened to the reason string, because
        // `REVERSE_CHANNEL_UNAVAILABLE` is also how a queue budget refusal
        // arrives — the relay declining to buffer while the device is healthy,
        // which is precisely the class M4-28's narrowing removed. It is
        // widened to the *fact* the string is ambiguous about: the carrier's
        // sender is closed, so the socket task that held its receiver is
        // finished and the device's transport is provably gone.
        //
        // What that test does and does not guarantee, stated rather than left
        // to be inferred. It reads the **current state** at teardown, not the
        // trigger, and it can only err in the safe direction:
        //
        //  * A budget refusal while the device is up leaves the sender open,
        //    so nothing is published and the consumer keeps the close it had.
        //    That is the case this discrimination exists for.
        //  * A budget refusal followed closely by a genuine socket close
        //    publishes `DeviceGone`, and that is **correct**: a closed sender
        //    means the task owning its receiver has finished, so the device's
        //    transport really is gone at the moment the consumer is told, and
        //    1012 is true of the world then whichever failure tripped the
        //    teardown first.
        //  * `try_send` also fails when the queue is merely **full**, so a
        //    carrier that is lost but whose sender has not yet observed the
        //    closure publishes nothing. That is a *miss*, never a false 1012 —
        //    the consumer keeps its prior close, exactly as before M4-35.
        //
        // The set that publishes is therefore closed and two named reasons
        // wide, never a predicate over reason strings: a reason added upstream
        // later matches neither arm and **defaults to publishing nothing**,
        // which is the safe default and the one M4-28 was re-cut to get.
        //
        // A **third** ordering is possible and is deliberately not covered: if
        // the carrier loss is processed as a `disconnect_data` first, the
        // session's sender is already `None` and the next frame takes the
        // `DEVICE_OFFLINE` teardown above instead. That reason plainly means
        // the device went away, but it appeared in **none** of M4-35's 44
        // instrumented runs, and adding it would be exactly the fix-without-
        // evidence this gate exists to refuse. Recorded on M4-35 rather than
        // silently included or silently ignored.
        let terminal_cause = (reason == CONTROL_CLOSED_REASON
            || (reason == REVERSE_CHANNEL_UNAVAILABLE_REASON && data_carrier_closed))
            .then_some(StreamTeardownCause::DeviceGone);
        for (_, mut stream) in session.streams.drain() {
            if let Some(cause) = terminal_cause
                && let Some(http) = stream.http.as_ref()
            {
                http.publish_terminal_cause(cause);
            }
            stream.publish_if_unsent();
            stream.closed.cancel();
            // An HTTP stream whose record was deferred (a terminal still
            // pending behind a freeze) or never taken is recorded once here,
            // so a session teardown cannot lose it.
            if let Some(record) = Self::http_owner_record(&mut stream) {
                self.http_owner_records.stream(record);
            }
            queue_budget.release(stream.budget_bytes);
            stream.budget_bytes = 0;
            for (_, waiter) in stream.pending_records.drain() {
                let _ = waiter.send(Err(EchoOutcome::Failure {
                    code: "REVERSE_CHANNEL_INTERRUPTED",
                    execution: "unknown",
                }));
            }
            for waiter in stream.response_records.drain() {
                let _ = waiter.send(Err(EchoOutcome::Failure {
                    code: "REVERSE_CHANNEL_INTERRUPTED",
                    execution: "unknown",
                }));
            }
        }
        self.tickets
            .retain(|_, ticket| ticket.session_id != key.session_id || ticket.epoch != key.epoch);
        let owner = session.owner.clone();
        self.enqueue_cleanup(owner).await;
    }

    /// Complete the narrow set of commands whose entire effect is one
    /// *synchronous* terminal transition over state this actor still owns,
    /// while the shutdown drain empties the command queue.
    ///
    /// This is a deliberately closed allowlist, not a reopening of the actor
    /// during teardown.  Every arm must be synchronous, must not await, must
    /// not spawn a background task, must not issue a catalog call, and must
    /// not admit new work: `CloseEchoStream` is the terminal transition that
    /// queues a stream's FIN toward the device before `close_session` queues
    /// the carrier `Close`, and `Shutdown` is answered because the actor is
    /// already shutting down, so its waiter has no reason to observe a
    /// dropped response channel.  Anything else is dropped here exactly as
    /// the previous unconditional drain dropped it: a queued registration or
    /// attach command still loses its response sender (the caller observes
    /// `RelayError::Shutdown`).  Dropping a registration command no longer
    /// drops its owner-claim guard: the command carries only a
    /// [`ClaimHandoff`], the guard stays parked in [`ClaimHandoffs`], and
    /// `close_all`'s parked-guard sweep releases it (task rows M6-C170,
    /// M6-C178 and M6-C179).
    pub(super) fn apply_terminal_command_during_drain(&mut self, command: Command) {
        match command {
            Command::CloseEchoStream {
                key,
                stream_id,
                operation_id,
                cause,
                peer_admission,
                response,
            } => {
                // Reaching this arm *is* the proof of a planned drain: the
                // command queue is already closed and only terminal-shaped
                // commands are completed here. A cause the closing handler
                // proved for itself stays exactly as it was; only an
                // otherwise unclassified close is named a planned drain.
                let _ = response.send(self.close_echo_stream_from(
                    &key,
                    stream_id,
                    &operation_id,
                    cause.or(Some(StreamTerminalCause::PlannedDrain)),
                    peer_admission,
                ));
            }
            Command::Shutdown(response) => {
                let _ = response.send(());
            }
            _ => {}
        }
    }

    /// Give up every device session this relay owns because its membership
    /// no longer entitles it to them (M7-C181, M7-C182, M7-C184).
    ///
    /// Each session is closed with the cause's typed reason
    /// ([`surrender_close_reason`]). `close_session` removes it, so the maintenance tick no longer
    /// renews its owner lease, and queues its exact owner token on the owner
    /// cleanup worker, whose compare-and-release deletes only that token: a
    /// successor can claim at once, and a successor that already holds the
    /// scope is never touched. A token the bounded queue cannot take is kept
    /// on the owner backlog and offered again, exactly as a tick-driven close
    /// is (M6-C186). Admission is not changed here: the relay is already
    /// unready, which refuses new device and consumer work.
    pub(super) async fn surrender_ownership(
        &mut self,
        cause: crate::membership_runtime::OwnershipSurrenderCause,
    ) -> usize {
        let reason = surrender_close_reason(cause);
        let keys: Vec<_> = self
            .sessions
            .values()
            .filter(|session| !session.closed)
            .map(|session| session.key.clone())
            .collect();
        for key in &keys {
            self.close_session(key, reason).await;
        }
        if !keys.is_empty() {
            tracing::warn!(
                sessions = keys.len(),
                reason,
                cause = cause.label(),
                phase = "ownership_surrendered",
                "relay surrendered device ownership: its membership no longer entitles it to serve"
            );
        }
        keys.len()
    }

    pub(super) async fn close_all(&mut self) {
        // A close with no recorded cause was asked for directly.
        self.stop(StopCause::Requested);
        if let Ok(ActorLifecycle::Closing(cause)) = self.lifecycle_event(LifecycleEvent::Close) {
            tracing::debug!(
                cause = cause.label(),
                phase = "closing",
                "relay actor is closing"
            );
        }
        let deadline = tokio::time::Instant::now() + CLEANUP_SHUTDOWN_TIMEOUT;
        // From here on no exit is listened to. Otherwise its last words could
        // cost it what is still queued for it.
        if self.stops_as_planned() {
            for session in self.sessions.values() {
                session.end.drain();
            }
        }
        let refused_count = owner_cleanup_dispatcher(&self.cleanup)
            .map(|dispatcher| dispatcher.refused_count.clone());
        // Stop every background result sender before the actor stops draining
        // commands.  A queued registration command dropped by the drain
        // leaves its owner-claim guard parked in `ClaimHandoffs`; the
        // parked-guard sweep below releases the exact token or claim.
        self.options.shutdown.cancel();
        self.rx.close();
        // The drain used to discard every queued command, so a consumer close
        // that raced relay shutdown never produced its device-facing FIN at
        // all.  Terminal-shaped commands are completed here instead; every
        // other command is still dropped exactly as before.
        while let Some(command) = self.rx.recv().await {
            self.apply_terminal_command_during_drain(command);
        }
        let keys: Vec<_> = self
            .sessions
            .values()
            .map(|session| session.key.clone())
            .collect();
        // Every live session's owner token is queued on the cleanup worker
        // only while its bounded queue has room; the rest are kept, behind
        // any a running `tick` already kept, and released below, after the
        // worker has shut down, within this same deadline (task rows M6-C185
        // and M6-C186).  The supervisor inherits the kept list, so a panic
        // or abort from here on does not drop it (task row M6-C187).
        self.owner_backlog.lift_cap();
        for key in keys {
            self.close_session(&key, leaving::RELAY_STOPS).await;
        }
        // The sockets of these sessions end by themselves behind their
        // queues. One that is stuck by then is broken off like any other, and
        // all of them are at the first fault that shows up until then.
        let draining = std::mem::take(&mut self.draining);
        if !draining.is_empty() {
            let fault = self.fault.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout_at(deadline, fault.cancelled()).await;
                drop(draining);
            });
        }
        self.end_draining_at_fault();
        self.release_held_opens_at_shutdown();
        self.tickets.clear();
        let graceful_deadline = deadline - CLEANUP_OPERATION_TIMEOUT;
        let joined = self
            .shutdown_background_tasks(graceful_deadline, deadline)
            .await;
        if !joined {
            // Keep this an explicitly failed shutdown path.  Dropping the
            // JoinSet aborts its remaining tasks, but does not synchronously
            // join them or prove that an owner guard has already enqueued its
            // cleanup.  The cleanup worker remains live for its own bounded
            // drain and any lease that cannot be released is left fenced.
            let remaining = std::mem::replace(&mut self.background_tasks, JoinSet::new());
            drop(remaining);
        }
        // Hand owner-claim guards still parked (a registration whose result
        // was dropped in the drain above, or whose task was aborted) to the
        // cleanup worker while it is still live (task rows M6-C170 and
        // M6-C178), but only while its bounded queue has room.  Up to
        // `max_devices` guards can be parked and the queue holds
        // `CLEANUP_QUEUE_CAPACITY`; a guard taken out of the registry and
        // refused by a full queue used to be left to lease expiry (task row
        // M6-C179).  Whatever does not fit now stays parked and is released
        // below, after the worker has shut down, within this same deadline.
        // The registry is closed first either way, so a later deposit keeps
        // its guard with its own handoff.
        self.cleanup_state.claims.close();
        // The worker may have drained while background tasks were joined:
        // offer it the kept session owners again first (task row M6-C187).
        self.offer_owner_backlog();
        if let Some(dispatcher) = owner_cleanup_dispatcher(&self.cleanup) {
            let claims = &mut self.cleanup_state.claims;
            while dispatcher.enqueue_if_room(|| claims.take_next_after_end()) {}
        }
        // Shutting the worker down drops its dispatcher, the last one the
        // actor holds, so the worker drains what its queue accepted and ends.
        if let Some(cleanup) = self.cleanup.take()
            && !cleanup.shutdown_until(deadline).await
        {
            self.background_failure.store(true, Ordering::Release);
        }
        self.end_draining_at_fault();
        // Release the guards the worker's queue had no room for, directly
        // against the catalog and fenced exactly as the worker releases them,
        // within what is left of this same deadline (task row M6-C179).  One
        // deadline covers the worker's drain and this release, so an ordinary
        // shutdown with more parked guards than the queue holds stays inside
        // `CLEANUP_SHUTDOWN_TIMEOUT`, and so inside `RunningRelay::shutdown`'s
        // overall bound, instead of adding the supervisor's own fresh
        // deadline after it.  What does not fit is taken out, counted, and
        // left to lease expiry; the supervisor then finds nothing parked.
        //
        // Live-session owner tokens the queue had no room for are released
        // first, the same way and within the same deadline (task row
        // M6-C185), `OWNER_RELEASE_CONCURRENCY` at a time (task row
        // M6-C187), so they take the budget before the parked guards.  The
        // dispatcher is gone, so a late close now finds no worker and
        // releases its token directly, as before.
        let catalog = &self.catalog;
        let cleanup_state = &mut *self.cleanup_state;
        let owners =
            release_backlog_until(catalog, &mut cleanup_state.backlog, deadline, false).await;
        let owners_unsettled = owners.unsettled_count();
        let counters = self.owner_backlog.counters();
        counters
            .shutdown_attempted
            .fetch_add(owners.settled, Ordering::AcqRel);
        counters
            .shutdown_abandoned
            .fetch_add(owners_unsettled, Ordering::AcqRel);
        if owners_unsettled > 0 {
            tracing::error!(
                attempted = owners.settled,
                abandoned = owners_unsettled,
                capacity = CLEANUP_QUEUE_CAPACITY,
                timeout_ms = CLEANUP_SHUTDOWN_TIMEOUT.as_millis(),
                "owner cleanup beyond the cleanup queue failed or exceeded the relay shutdown deadline; lease expiry is the fencing fallback"
            );
        } else if owners.settled > 0 {
            tracing::info!(
                attempted = owners.settled,
                capacity = CLEANUP_QUEUE_CAPACITY,
                "owner cleanup beyond the cleanup queue was attempted at relay shutdown"
            );
        }
        let refused = refused_count.map_or(0, |count| count.load(Ordering::Acquire));
        if refused > 0 {
            tracing::error!(
                refused,
                "owner cleanup was refused past the cleanup queue and its backlog while the relay ran; those owners were left to lease expiry"
            );
        }
        let claims = release_parked_until(&mut cleanup_state.claims, deadline, |item| async move {
            release_cleanup_item(catalog, &item).await
        })
        .await;
        let claims_unsettled = claims.unsettled_count();
        if claims_unsettled > 0 {
            tracing::error!(
                released = claims.settled,
                abandoned = claims_unsettled,
                capacity = CLEANUP_QUEUE_CAPACITY,
                timeout_ms = CLEANUP_SHUTDOWN_TIMEOUT.as_millis(),
                "owner claims beyond the cleanup queue failed or exceeded the relay shutdown deadline; lease expiry is the fencing fallback"
            );
        } else if claims.settled > 0 {
            tracing::info!(
                released = claims.settled,
                capacity = CLEANUP_QUEUE_CAPACITY,
                "owner claims beyond the cleanup queue were released at relay shutdown"
            );
        }
        // E1-33: every session is closed and every release this relay had
        // to run has run.  Only then may it announce its departure.
        if joined
            && !owners.unsettled()
            && !claims.unsettled()
            && refused == 0
            && !self.background_failure.load(Ordering::Acquire)
        {
            self.owner_release_complete.store(true, Ordering::Release);
        }
    }

    pub(super) async fn protocol_failure(&mut self, key: &SessionKey, code: &str) {
        self.close_session(key, code).await;
    }

    pub(super) fn latch_rotation_lifecycle(
        rotation: &mut RotationRuntime,
        status: &RotationStatus,
    ) {
        let Some(diagnostics) = rotation.completed_rotation_diagnostics.as_mut() else {
            return;
        };
        if status.attempt.is_some() {
            diagnostics.attempt_active = true;
            diagnostics.writer_barrier_flushed = status.writers_frozen;
            diagnostics.candidate_ready = status.candidate_ready;
            diagnostics.commit_sent = status.commit_sent;
            diagnostics.commit_accepted = status.commit_accepted;
            diagnostics.old_socket_closed = status.old_socket_closed;
        } else {
            // RotationState clears its pure attempt as soon as the second
            // old-carrier close is accepted. Preserve the final bilateral
            // close proof and the exact COMMIT-era identity already latched.
            diagnostics.attempt_active = false;
            diagnostics.old_socket_closed = [true, true];
        }
    }

    pub(super) fn rotation_diagnostics_for(
        rotation: &RotationRuntime,
        status: &RotationStatus,
    ) -> Option<RelayRotationSnapshot> {
        if rotation.snapshot_id.is_empty() && rotation.attempt.is_none() {
            return None;
        }
        let fence_digest = |fence: Option<&FenceSnapshot>| {
            fence.and_then(|fence| fence.digest_with_limit(rotation.max_roster_entries).ok())
        };
        let fence_sequences = |fence: Option<&FenceSnapshot>| {
            fence
                .map(|fence| {
                    fence
                        .entries
                        .iter()
                        .map(|entry| (entry.stream_id, entry.last_emitted))
                        .collect()
                })
                .unwrap_or_default()
        };
        let drain_set = rotation
            .attempt
            .as_ref()
            .and_then(|attempt| rotation.state.drain_set_ref(attempt).ok());
        let ack_sequences = |proof: Option<&DrainProof>| {
            proof
                .map(|proof| {
                    proof
                        .ack_cursors
                        .iter()
                        .map(|ack| (ack.stream_id, ack.acknowledged))
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(RelayRotationSnapshot {
            snapshot_id: (!rotation.snapshot_id.is_empty()).then(|| rotation.snapshot_id.clone()),
            attempt: rotation.attempt.clone(),
            attempt_active: rotation.attempt.is_some(),
            relay_fence_digest: fence_digest(rotation.fences.own()),
            connector_fence_digest: fence_digest(
                rotation.fences.remote(Direction::ConnectorToRelay.index()),
            ),
            relay_fence_sequences: fence_sequences(rotation.fences.own()),
            connector_fence_sequences: fence_sequences(
                rotation.fences.remote(Direction::ConnectorToRelay.index()),
            ),
            relay_ack_sequences: ack_sequences(
                drain_set.map(|drain_set| &drain_set.relay_to_connector),
            ),
            connector_ack_sequences: ack_sequences(
                drain_set.map(|drain_set| &drain_set.connector_to_relay),
            ),
            writer_barrier_flushed: status.writers_frozen,
            candidate_ready: status.candidate_ready,
            commit_sent: status.commit_sent,
            commit_accepted: status.commit_accepted,
            old_socket_closed: status.old_socket_closed,
        })
    }

    pub(super) fn metrics_snapshot(&self) -> crate::metrics::ActorMetrics {
        let mut sessions = crate::metrics::SessionTotals::default();
        #[cfg(feature = "test-hooks")]
        let mut shard = shard_samples::Sample::for_process(self);
        for session in self.sessions.values() {
            #[cfg(feature = "test-hooks")]
            if let Some(sample) = &mut shard {
                sample.record(session);
            }
            let attached = session.attached_sockets();
            let (phase, slots) = if let Some(rotation) = &session.rotation {
                (
                    runtime::phase_name(rotation.state.phase()),
                    rotation.state.socket_count(),
                )
            } else {
                ("active", attached)
            };
            let replay = session.streams.values().fold(0usize, |sum, stream| {
                sum.saturating_add(
                    stream
                        .sequence
                        .direction(Direction::RelayToConnector)
                        .replay_bytes(),
                )
            });
            sessions.record(
                phase,
                crate::metrics::SessionSockets { attached, slots },
                session.pending.len() + session.streams.len(),
                session.lease_maintenance.is_outcome_unknown(),
                session.queue_budget.used(),
                replay,
            );
        }
        #[cfg(feature = "test-hooks")]
        {
            sessions.shard_ready = shard.map(|sample| sample.usable);
        }
        let faults = self.peer_fault_diagnostics.snapshot();
        crate::metrics::ActorMetrics {
            sessions,
            lifetime_application_dispatches: self.lifetime_application_dispatches,
            control_registration_conflicts: self.control_registration_conflicts,
            consumer_write_timeouts: self.consumer_write_diagnostics.snapshot().timeout_count,
            http_writer_parks: self.http_maintenance.writer_parks_total,
            http_writer_reparks: self.http_maintenance.writer_reparks_total,
            http_cancel_refusals: self.http_maintenance.cancel_refusals,
            http_initial_response_windows: self.http_maintenance.initial_response_windows,
            http_openings: self.http_maintenance.openings,
            http_open_refusals: self.http_maintenance.open_refusals,
            http_reclamation: self.http_maintenance.reclamation,
            http_delayed_credit_bytes: [
                self.http_maintenance.delayed_credit_on_read,
                self.http_maintenance.delayed_credit_on_command,
                self.http_maintenance.delayed_credit_on_sweep,
            ],
            rotation_freeze_hold: self.freeze_hold.snapshot(),
            warm_candidates: self.warm_fleet.counters(),
            rotation_freeze_times: self.freeze_times,
            stage_counts: faults.stage_counts,
            cause_counts: faults.cause_counts,
        }
    }

    pub(super) fn snapshot(&self) -> RelaySnapshot {
        let mut sessions = Vec::with_capacity(self.sessions.len());
        for session in self.sessions.values() {
            let status = session
                .rotation
                .as_ref()
                .map(|rotation| rotation.state.status());
            let phase = status
                .as_ref()
                .map(|status| runtime::phase_name(status.phase).to_owned())
                .unwrap_or_else(|| "active".to_owned());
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
            let drain_fences = status.as_ref().map_or(0, |status| {
                status
                    .writers_frozen
                    .iter()
                    .filter(|frozen| **frozen)
                    .count()
            });
            let drain_proofs = status.as_ref().map_or(0, |status| {
                status.drain_proofs.iter().filter(|proof| **proof).count()
            });
            let attached_sockets = session.attached_sockets();
            let sockets = if session.idle_park.parking_or_parked() {
                attached_sockets
            } else {
                status
                    .as_ref()
                    .map_or(attached_sockets, |status| status.socket_count)
            };
            let rotation_started_at_ms = status.as_ref().and_then(|status| status.started_at_ms);
            let rotation_deadline_ms = status.as_ref().and_then(|status| status.deadline_ms);
            let rotation_recovery_reason = status
                .as_ref()
                .and_then(|status| status.recovery_reason.map(runtime::recovery_reason_name));
            let rotation_deadline_forced_retirement = status
                .as_ref()
                .is_some_and(|status| status.deadline_forced_retirement);
            let rotation_connector_retirement_missing = status
                .as_ref()
                .is_some_and(|status| status.connector_retirement_missing);
            let rotation_diagnostics = session.rotation.as_ref().and_then(|rotation| {
                if rotation.attempt.is_none() {
                    return rotation.completed_rotation_diagnostics.clone();
                }
                let status = status.as_ref()?;
                Self::rotation_diagnostics_for(rotation, status)
            });
            // In-use slots of the bounded outbound channels, taken from the
            // live senders. Sender permits count as in use along with queued
            // items. `queue_messages` below remains the logical admission
            // count and is not channel occupancy.
            let control_queue = control_occupancy(&session.control_tx);
            let data_queue = session.data_tx().map(data_occupancy);
            let mut streams = Vec::with_capacity(session.pending.len() + session.streams.len());
            let mut replay_frames = 0usize;
            let mut replay_bytes = 0usize;
            for (stream_id, pending) in &session.pending {
                streams.push(RelayStreamSnapshot {
                    stream_id: *stream_id,
                    operation_id: pending.operation_id.clone(),
                    last_emitted_relay_to_connector: pending.relay_last_emitted(),
                    peer_acked_relay_to_connector: pending.forget.peer_acked,
                    recv_contiguous_connector_to_relay: pending.response_sequence,
                    // Unary response DATA stays buffered until FIN, so the
                    // consumer has received none of this direction yet.
                    delivered_contiguous_connector_to_relay: 0,
                    replay_frames_relay_to_connector: 0,
                    replay_bytes_relay_to_connector: 0,
                    queue_bytes: pending
                        .body
                        .len()
                        .saturating_add(pending.response_body.len()),
                    terminal: false,
                    admission_claimed: false,
                    authorization_in_flight: pending.exchange.authorization_in_flight(),
                    authorization_started_at_ms: None,
                    authorization_deadline_ms: None,
                    authorization_admission_deadline_ms: None,
                    authorization_failure_code: None,
                    http: None,
                });
            }
            let writer_frozen = Self::rotation_frozen(session);
            for (stream_id, stream) in &session.streams {
                let stream_snapshot = stream.sequence.snapshot();
                let relay = stream_snapshot.direction(Direction::RelayToConnector);
                let connector = stream_snapshot.direction(Direction::ConnectorToRelay);
                let stream_replay_frames = relay
                    .last_emitted
                    .saturating_sub(relay.peer_acked)
                    .try_into()
                    .unwrap_or(usize::MAX);
                let stream_replay_bytes = relay.replay_bytes;
                replay_frames = replay_frames.saturating_add(stream_replay_frames);
                replay_bytes = replay_bytes.saturating_add(stream_replay_bytes);
                streams.push(RelayStreamSnapshot {
                    stream_id: *stream_id,
                    operation_id: stream.operation_id.clone(),
                    last_emitted_relay_to_connector: relay.last_emitted,
                    peer_acked_relay_to_connector: relay.peer_acked,
                    recv_contiguous_connector_to_relay: connector.recv_contiguous,
                    delivered_contiguous_connector_to_relay: connector.delivered_contiguous,
                    replay_frames_relay_to_connector: stream_replay_frames,
                    replay_bytes_relay_to_connector: stream_replay_bytes,
                    queue_bytes: stream.budget_bytes,
                    terminal: stream.terminal,
                    admission_claimed: stream.open_refusal.admission_claimed(),
                    authorization_failure_code: stream.authorization_failure_code,
                    authorization_in_flight: stream.authorization_in_flight,
                    authorization_started_at_ms: stream.authorization_started_at_ms,
                    authorization_deadline_ms: stream.authorization_deadline_ms,
                    authorization_admission_deadline_ms: stream.authorization_admission_deadline_ms,
                    http: Self::http_stream_snapshot(stream, writer_frozen),
                });
            }
            streams.sort_by_key(|stream| stream.stream_id);
            sessions.push(RelaySessionSnapshot {
                tenant_id: session.identity.tenant_id.to_string(),
                device_id: session.identity.device_id.to_string(),
                session_id: session.key.session_id.clone(),
                epoch: session.key.epoch,
                profile: session.profile.as_str(),
                owner_id: session.owner_id().to_owned(),
                owner_lease_deadline_ms: if session.lease_maintenance.is_outcome_unknown() {
                    None
                } else {
                    session
                        .last_lease_renewal
                        .checked_add(self.options.owner_lease)
                        .map(runtime::monotonic_millis_at)
                },
                owner_write_unknown: session
                    .lease_maintenance
                    .unknown()
                    .map(UnknownOwnerWrite::cause_str),
                phase,
                active_generation,
                active_connection_id,
                candidate_generation,
                candidate_connection_id,
                sockets,
                attached_sockets,
                queue_bytes: session.queue_budget.used(),
                queue_messages: session.pending.len() + session.streams.len(),
                queue_bytes_limit: session.queue_budget.limit(),
                queue_bytes_high_water: session
                    .queue_budget
                    .pressure()
                    .bytes_high_water
                    .load(Ordering::Acquire),
                control_reserved_bytes: session.queue_budget.control_reserved(),
                data_bytes_limit: session.queue_budget.data_limit(),
                data_bytes_high_water: session
                    .queue_budget
                    .pressure()
                    .data_bytes_high_water
                    .load(Ordering::Acquire),
                control_queue_depth: control_queue.in_use,
                control_queue_capacity: control_queue.capacity,
                control_queue_depth_high_water: session
                    .queue_budget
                    .pressure()
                    .control_depth_high_water
                    .load(Ordering::Acquire),
                data_queue_depth: data_queue.map(|queue| queue.in_use),
                data_queue_capacity: data_queue.map(|queue| queue.capacity),
                data_queue_depth_high_water: session
                    .queue_budget
                    .pressure()
                    .data_depth_high_water
                    .load(Ordering::Acquire),
                control_queue_refusals: session
                    .queue_budget
                    .pressure()
                    .control_refusals
                    .load(Ordering::Acquire),
                data_queue_refusals: session
                    .queue_budget
                    .pressure()
                    .data_refusals
                    .load(Ordering::Acquire),
                control_queue_enqueued: session
                    .queue_budget
                    .pressure()
                    .control_enqueued
                    .load(Ordering::Acquire),
                data_queue_enqueued: session
                    .queue_budget
                    .pressure()
                    .data_enqueued
                    .load(Ordering::Acquire),
                drain_fences,
                drain_proofs,
                replay_frames,
                replay_bytes,
                rotations_completed: session.rotations_completed,
                total_replayed_frames: session.total_replayed_frames,
                rotation_started_at_ms,
                rotation_deadline_ms,
                rotation_recovery_reason,
                last_activated_recovery_reason: session.last_activated_recovery_reason,
                rotation_deadline_forced_retirement,
                rotation_connector_retirement_missing,
                rotation_diagnostics,
                scheduled_rotation_deferred_ms: session
                    .rotation_deferred_since
                    .map(|since| u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)),
                streams,
            });
        }
        sessions.sort_by(|left, right| left.device_id.cmp(&right.device_id));
        RelaySnapshot {
            monotonic_now_ms: monotonic_millis(),
            lifetime_application_dispatches: self.lifetime_application_dispatches,
            lifetime_consumer_chunk_reads: self.consumer_chunk_reads.load(Ordering::Acquire),
            control_registration_conflicts: self.control_registration_conflicts,
            scheduled_rotations_deferred: self.scheduled_rotations_deferred,
            candidate_failure_reports: self.candidate_failure_reports,
            warm_candidates: self.warm_fleet.counters(),
            rotation_freeze_times: self.freeze_times,
            http_writer_parks: self.http_maintenance.writer_parks_total,
            http_writer_reparks: self.http_maintenance.writer_reparks_total,
            http_cancel_refusals: self.http_maintenance.cancel_refusals,
            http_initial_response_windows: self.http_maintenance.initial_response_windows,
            http_openings: self.http_maintenance.openings,
            http_open_refusals: self.http_maintenance.open_refusals,
            http_reclamation: self.http_maintenance.reclamation,
            http_delayed_credit_bytes: [
                self.http_maintenance.delayed_credit_on_read,
                self.http_maintenance.delayed_credit_on_command,
                self.http_maintenance.delayed_credit_on_sweep,
            ],
            consumer_write_diagnostics: self.consumer_write_diagnostics.snapshot(),
            peer_transport_diagnostics: self.peer_transport_diagnostics.snapshot(),
            peer_consumer_diagnostics: self.peer_consumer_diagnostics.snapshot(),
            peer_fault_diagnostics: self.peer_fault_diagnostics.snapshot(),
            rotation_deadline_events: self.rotation_deadline_events.iter().cloned().collect(),
            owner_unregister_events: self.owner_unregister_events.iter().cloned().collect(),
            session_terminal_events: self.session_terminal_events.iter().cloned().collect(),
            stream_terminal_events: self.stream_terminal_events.iter().cloned().collect(),
            http_forward: self
                .http_forward_diagnostics
                .snapshot(&self.http_owner_records),
            rotation_freeze_hold: self.freeze_hold.snapshot(),
            stream_terminal_receipt_events: self
                .stream_terminal_receipt_events
                .iter()
                .cloned()
                .collect(),
            sessions,
        }
    }

    /// Build the bounded status view for the local operator socket. Stable
    /// selection scans session and retained-stream keys, while storing only
    /// the configured row caps and materializing cursor values for selected
    /// rows. It does not clone the full diagnostic snapshot.
    pub(super) fn relay_status_snapshot(&self) -> RelayStatusSnapshot {
        let sessions_total = self.sessions.len();
        let session_limit = runtime::MAX_RELAY_STATUS_SESSIONS;
        let mut selected_sessions = Vec::with_capacity(sessions_total.min(session_limit));
        for session in self.sessions.values() {
            status::insert_bounded_sorted_by(
                &mut selected_sessions,
                session.as_ref(),
                session_limit,
                |left, right| {
                    left.identity
                        .device_id
                        .cmp(&right.identity.device_id)
                        .then_with(|| left.identity.tenant_id.cmp(&right.identity.tenant_id))
                        .then_with(|| left.key.session_id.cmp(&right.key.session_id))
                        .then_with(|| left.key.epoch.cmp(&right.key.epoch))
                },
            );
        }
        let mut sessions = Vec::with_capacity(selected_sessions.len());
        for session in selected_sessions {
            let rotation = session
                .rotation
                .as_ref()
                .map(|rotation| rotation.state.status());
            let phase = rotation
                .as_ref()
                .map(|status| runtime::phase_name(status.phase))
                .unwrap_or("active");
            let streams_total = session.pending.len().saturating_add(session.streams.len());
            let cursor_limit = runtime::MAX_RELAY_STATUS_STREAM_CURSORS_PER_SESSION;
            let mut selected_cursor_keys = Vec::with_capacity(streams_total.min(cursor_limit));
            for stream_id in session.pending.keys().copied() {
                status::insert_bounded_sorted_by(
                    &mut selected_cursor_keys,
                    (stream_id, true),
                    cursor_limit,
                    status::cursor_selection_order,
                );
            }
            for stream_id in session.streams.keys().copied() {
                status::insert_bounded_sorted_by(
                    &mut selected_cursor_keys,
                    (stream_id, false),
                    cursor_limit,
                    status::cursor_selection_order,
                );
            }
            let mut stream_cursors = Vec::with_capacity(selected_cursor_keys.len());
            for (stream_id, is_pending_echo) in selected_cursor_keys {
                if is_pending_echo {
                    let pending = &session.pending[&stream_id];
                    stream_cursors.push(status::pending_echo_cursor(
                        stream_id,
                        pending.relay_last_emitted(),
                        pending.forget.peer_acked,
                        pending.response_sequence,
                    ));
                } else {
                    let stream = &session.streams[&stream_id];
                    let sequence = stream.sequence.snapshot();
                    let relay = sequence.direction(Direction::RelayToConnector);
                    let connector = sequence.direction(Direction::ConnectorToRelay);
                    stream_cursors.push(RelayStatusStreamCursorSnapshot {
                        stream_id,
                        relay_to_connector_emitted: relay.last_emitted,
                        relay_to_connector_acked: relay.peer_acked,
                        connector_to_relay_received: connector.recv_contiguous,
                        connector_to_relay_delivered: connector.delivered_contiguous,
                    });
                }
            }
            let control_queue = control_occupancy(&session.control_tx);
            let active_data_queue = status::data_channel_usage(session.data_tx());
            let candidate_data_queue = status::data_channel_usage(
                session
                    .rotation
                    .as_ref()
                    .and_then(|rotation| rotation.candidate.as_ref())
                    .map(|candidate| &candidate.tx),
            );
            sessions.push(RelayStatusSessionSnapshot {
                tenant_id: session.identity.tenant_id.to_string(),
                device_id: session.identity.device_id.to_string(),
                session_id: session.key.session_id.clone(),
                epoch: session.key.epoch,
                phase,
                owner_lease_deadline_ms: if session.lease_maintenance.is_outcome_unknown() {
                    None
                } else {
                    session
                        .last_lease_renewal
                        .checked_add(self.options.owner_lease)
                        .map(runtime::monotonic_millis_at)
                },
                owner_write_unknown: session
                    .lease_maintenance
                    .unknown()
                    .map(UnknownOwnerWrite::cause_str),
                session_budget_bytes_in_use: session.queue_budget.used(),
                retained_streams: streams_total,
                session_budget_bytes_limit: session.queue_budget.limit(),
                control_queue_in_use: control_queue.in_use,
                control_queue_capacity: control_queue.capacity,
                active_data_queue_in_use: active_data_queue.map(|queue| queue.in_use),
                active_data_queue_capacity: active_data_queue.map(|queue| queue.capacity),
                candidate_data_queue_in_use: candidate_data_queue.map(|queue| queue.in_use),
                candidate_data_queue_capacity: candidate_data_queue.map(|queue| queue.capacity),
                streams_total,
                stream_cursors,
            });
        }
        RelayStatusSnapshot {
            monotonic_now_ms: monotonic_millis(),
            sessions_total,
            sessions,
        }
    }

    /// Another connection for a device whose session still stands. Ask that
    /// session whether anyone is still there.
    pub(super) fn refuse_live_device(&mut self, scope: &DeviceScope, spki: &str) {
        self.record_control_registration_conflict();
        if !self.options.device_follow_network {
            return;
        }
        // One lookup, because a whole fleet can come back at once. Match the
        // key too: the refused connection proved this one.
        if let Some(session) = self.sessions.get(scope)
            && session.identity.spki_fingerprint == spki
        {
            session.silence_check.ask();
        }
    }

    pub(super) fn record_control_registration_conflict(&mut self) {
        self.control_registration_conflicts = self.control_registration_conflicts.saturating_add(1);
    }

    pub(super) fn record_application_dispatch(&mut self) {
        self.lifetime_application_dispatches =
            self.lifetime_application_dispatches.saturating_add(1);
    }

    pub(super) fn session_for(&self, key: &SessionKey) -> Option<&DeviceSession> {
        self.sessions
            .get(&key.scope())
            .map(Box::as_ref)
            .filter(|session| session.key == *key)
    }

    pub(super) fn ticket_matches(&self, ticket: &Ticket) -> bool {
        self.tickets.get(&ticket.value).is_some_and(|pending| {
            pending.value == ticket.value
                && pending.session_id == ticket.session_id
                && pending.epoch == ticket.epoch
                && pending.generation == ticket.generation
                && pending.connection_id == ticket.connection_id
                && pending.kind == ticket.kind
                && pending.is_consuming()
                && pending.expires_at == ticket.expires_at
                && pending.expires_at_wall == ticket.expires_at_wall
        })
    }

    pub(super) fn remove_ticket_if_matches(&mut self, ticket: &Ticket) {
        if self.ticket_matches(ticket) {
            self.tickets.remove(&ticket.value);
        }
    }

    pub(super) fn session_mut(&mut self, key: &SessionKey) -> Option<&mut DeviceSession> {
        self.sessions
            .get_mut(&key.scope())
            .map(Box::as_mut)
            .filter(|session| session.key == *key)
    }

    /// How long an abandoned unary echo may wait for its terminal proofs
    /// before the session is closed rather than retaining it indefinitely
    /// (task row M7-C94).  The connector ends an admitted stream by its own
    /// operation deadline, which can run for the whole operation timeout from
    /// its start, and a rotation can hold the writer for up to its overlap
    /// deadline plus one handshake budget; the bound is their sum plus a
    /// margin, so only a peer that has stopped making progress reaches it.
    /// (A fixed 60 s closed healthy sessions whose operation timeout was
    /// longer, up to the configured 300 s: review of PR #171.)
    pub(super) fn unary_abandon_bound(&self, session: &DeviceSession) -> Duration {
        let rotation = session
            .rotation
            .as_ref()
            .map_or(Duration::ZERO, |rotation| {
                let config = rotation.state.config();
                Duration::from_millis(
                    config
                        .overlap_timeout_ms
                        .saturating_add(config.handshake_timeout_ms),
                )
            });
        self.options
            .limits
            .operation_timeout
            .saturating_add(rotation)
            .saturating_add(UNARY_ABANDON_MARGIN)
    }

    /// The maintenance tick's expiry of unary echoes: one whose consumer has
    /// gone away (its HTTP request closed) or that has outlived the operation
    /// timeout is answered `REVERSE_CHANNEL_INTERRUPTED`, `not_dispatched`
    /// if its DATA and FIN were never queued and `unknown` otherwise (task row
    /// M6-C205).  An already abandoned exchange is not expired again (task row
    /// M7-C94).
    pub(super) fn expire_pending_echoes(&mut self, key: &SessionKey) {
        let expired: Vec<_> = self
            .session_for(key)
            .map(|session| {
                session
                    .pending
                    .iter()
                    .filter(|(_, pending)| {
                        !pending.exchange.abandoned()
                            && (pending.response.is_closed()
                                || pending.created_at.elapsed()
                                    > self.options.limits.operation_timeout)
                    })
                    .map(|(stream_id, pending)| (*stream_id, pending.interrupted_execution()))
                    .collect()
            })
            .unwrap_or_default();
        for (stream_id, execution) in expired {
            self.fail_pending(key, stream_id, "REVERSE_CHANNEL_INTERRUPTED", execution);
        }
    }

    /// Answer a unary echo's consumer with a failure.  On an M1 session the
    /// entry is removed as before: the M1 connector keeps no journal and
    /// never takes a `STREAM_FORGET`.  On an M2 session the entry is
    /// abandoned instead and driven to its terminal proofs (task row
    /// M7-C94), because the connector may already hold its OPEN journal
    /// entry and an admitted stream.
    pub(super) fn fail_pending(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        code: &'static str,
        execution: &'static str,
    ) {
        let forgets_unary = self
            .session_for(key)
            .is_some_and(|session| session.profile.supports_rotation());
        if forgets_unary {
            self.abandon_pending(key, stream_id, code, execution);
            return;
        }
        if let Some(session) = self.session_mut(key)
            && let Some(pending) = session.pending.remove(&stream_id)
        {
            release_pending_budget(session, &pending);
            let _ = pending
                .response
                .send(EchoOutcome::Failure { code, execution });
        }
    }

    /// Answer the consumer of a unary echo on an M2 session and keep the
    /// entry, so that its connector state can still be proved and forgotten
    /// (task row M7-C94).  Idempotent: an abandoned entry is not answered
    /// twice.
    pub(super) fn abandon_pending(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        code: &'static str,
        execution: &'static str,
    ) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        let Some(pending) = session.pending.get_mut(&stream_id) else {
            return;
        };
        if pending.exchange.abandoned() {
            return;
        }
        let (dummy, _) = oneshot::channel();
        let response = std::mem::replace(&mut pending.response, dummy);
        let _ = response.send(EchoOutcome::Failure { code, execution });
        // Legal from every state that is not already abandoned (checked
        // above); it ends any authorization in flight and drops a held result.
        let _ = pending
            .exchange
            .apply(UnaryEvent::Abandoned { at: Instant::now() });
        // Nothing is delivered any more: return the undispatched body and
        // any partial response to the session budget now.
        let released = pending
            .body
            .len()
            .saturating_add(pending.response_body.len());
        pending.body = Vec::new();
        pending.response_body = Vec::new();
        session.queued_bytes = session.queued_bytes.saturating_sub(released);
        session.queue_budget.release(released);
        self.advance_abandoned_unary(key, stream_id);
    }

    /// Move one abandoned unary echo towards its tombstone (task row M7-C94):
    /// end the relay's own direction with RESET once the connector is known
    /// to hold a stream and the writer is not frozen, and retire the entry
    /// into a [`UnaryTombstone`] once both directions have ended.  Returns
    /// false only when the relay's RESET could not be published, in which
    /// case the session has been told to close.
    pub(super) fn advance_abandoned_unary(&mut self, key: &SessionKey, stream_id: u64) -> bool {
        let mut publish_failed = None;
        {
            let Some(session) = self.session_mut(key) else {
                return true;
            };
            let frozen = Self::rotation_frozen(session);
            let Some(pending) = session.pending.get(&stream_id) else {
                return true;
            };
            if !pending.exchange.abandoned() {
                return true;
            }
            let owes_reset = !pending.exchange.dispatched()
                && !pending.exchange.relay_reset()
                && pending.connector.admitted();
            // No writable carrier means the session is ending or recovering;
            // recovery resumes the writer and flushes this again.
            if owes_reset
                && !frozen
                && let Some(data_tx) = session.data_tx().cloned()
            {
                let frame = Frame::reset(
                    session.key.epoch,
                    session.generation,
                    stream_id,
                    UNARY_ECHO_RESET_SEQUENCE,
                    pending.response_sequence,
                    tunnel_protocol::reset_reason::CANCELLED,
                );
                // The RESET is cancellation, which docs/protocol.md gives
                // reserved capacity (M4-37).  Backpressure from a live carrier
                // leaves it owed: the tick's `flush_frozen_writes` retries it,
                // bounded by `unary_abandon_bound` (task row M4-47).  Only a
                // closed carrier or an unencodable frame fails closed.
                let queued = frame
                    .encode()
                    .map_err(|_| QueueRefusal::Closed)
                    .and_then(|encoded| {
                        queue_flow_control(&data_tx, &session.queue_budget, encoded)
                    });
                match queued {
                    Ok(()) => {
                        if let Some(pending) = session.pending.get_mut(&stream_id) {
                            // Legal: abandoned, undispatched and not yet
                            // reset is exactly `owes_reset` above.
                            let _ = pending.exchange.apply(UnaryEvent::RelayReset);
                        }
                    }
                    Err(QueueRefusal::Budget | QueueRefusal::Full) => {}
                    Err(QueueRefusal::Closed) => {
                        publish_failed = Some((data_tx, session.control_tx.clone()));
                    }
                }
            }
        }
        if let Some((data_tx, control_tx)) = publish_failed {
            // The same fail-closed answer as a failed DATA/FIN dispatch.
            let _ = data_tx.try_send(DataOutbound::Close);
            let _ = control_tx.try_send(ControlOutbound::Close);
            let _ = self
                .command_tx
                .try_send(Command::DisconnectControl(key.clone()));
            return false;
        }
        let Some(session) = self.session_mut(key) else {
            return true;
        };
        let Some(pending) = session.pending.get(&stream_id) else {
            return true;
        };
        let relay_ended = pending.exchange.dispatched() || pending.exchange.relay_reset();
        if !(relay_ended && pending.connector.terminal()) {
            return true;
        }
        let frozen_snapshot_id = Self::frozen_snapshot_id(session);
        let Some(pending) = session.pending.remove(&stream_id) else {
            return true;
        };
        release_pending_budget(session, &pending);
        let mut identity = pending.forget.clone();
        identity.response_sequence = pending.response_sequence;
        let evidence = if pending.exchange.dispatched() {
            UnaryTombstoneEvidence::Completed(identity)
        } else {
            UnaryTombstoneEvidence::RelayReset(identity)
        };
        session.unary_tombstones.insert(
            stream_id,
            UnaryTombstone {
                operation_id: pending.operation_id.clone(),
                evidence,
                frozen_snapshot_id,
            },
        );
        let _ = self.flush_owner_stream_forgets(key);
        true
    }

    pub(super) fn invalidate_pending(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        challenge: &DeviceChallenge,
        reason: &str,
    ) {
        self.invalidate_pending_with(key, stream_id, challenge, reason, "AUTHORIZATION_REVOKED");
    }

    /// [`Self::invalidate_pending`] answering the consumer `code`.
    pub(super) fn invalidate_pending_with(
        &mut self,
        key: &SessionKey,
        stream_id: u64,
        challenge: &DeviceChallenge,
        reason: &str,
        code: &'static str,
    ) {
        let _ = self.send_control(
            key,
            wire::authorization_invalidated(
                &key.session_id,
                key.epoch,
                stream_id,
                &challenge.challenge_id,
                challenge.grant_revision,
                reason,
            ),
        );
        self.fail_pending(key, stream_id, code, "not_dispatched");
    }

    pub(super) fn send_control(
        &self,
        key: &SessionKey,
        message: ControlMessage,
    ) -> Result<(), RelayError> {
        let text = wire::encode_control_message(&message)
            .map_err(|error| RelayError::Protocol(error.to_string()))?;
        let session = self.session_for(key).ok_or(RelayError::NotFound)?;
        queue_control(&session.control_tx, &session.queue_budget, text)
            .map_err(|_| RelayError::Overloaded("control queue is full"))
    }

    /// Apply the connector's OWNER_FENCED to the session's handshake (see
    /// [`OwnerFencing::on_owner_fenced`]); a refused acknowledgement closes
    /// the session with its typed reason.
    pub(super) async fn handle_owner_fenced(&mut self, key: &SessionKey, fenced: OwnerFenced) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        if let Err(refusal) = session.owner_fencing.on_owner_fenced(fenced, Instant::now) {
            self.protocol_failure(key, refusal.code()).await;
        }
    }
}

pub(super) fn allocate_stream_id(next: &mut u64) -> Option<u64> {
    if *next == 0 {
        return None;
    }
    let following = next.checked_add(1)?;
    let allocated = *next;
    *next = following;
    Some(allocated)
}

/// Index of one endpoint in the pure machine's per-side closure arrays.  It
/// mirrors the ordering of `RotationStatus::old_socket_closed`.
pub(super) fn rotation_side_index(side: RotationSide) -> usize {
    match side {
        RotationSide::Owner => 0,
        RotationSide::Connector => 1,
    }
}

/// The `ROTATE_ABORT` reason for an attempt ended by the connector's
/// `ROTATE_CANDIDATE_FAILED`.  It must not contain "deadline": the connector
/// reads that word as the deadline outcome.
pub(super) const CANDIDATE_FAILED_ABORT_REASON: &str = "candidate failed at connector";

pub(super) fn is_rotation_message(message: &ControlMessage) -> bool {
    matches!(
        message,
        ControlMessage::RotateRequest(_)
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
            | ControlMessage::RecoveryBegin(_)
            | ControlMessage::RecoveryClosed(_)
            | ControlMessage::Resume(_)
            | ControlMessage::Resumed(_)
            | ControlMessage::StreamForget(_)
    )
}

pub(super) fn monotonic_millis() -> u64 {
    runtime::monotonic_millis()
}

pub(super) fn retain_bounded_stream_terminal_event(
    events: &mut VecDeque<StreamTerminalEvent>,
    event: StreamTerminalEvent,
) {
    // A logical stream has one terminal latch.  Do not admit a second record
    // whose later cause could make a diagnostic reader reverse-search past the
    // first, authoritative transition.
    let duplicate = events.iter().any(|existing| {
        // The numbers first: they tell nearly all apart, without a text.
        existing.stream_id == event.stream_id
            && existing.epoch == event.epoch
            && existing.tenant_id == event.tenant_id
            && existing.device_id == event.device_id
            && existing.session_id == event.session_id
            && existing.operation_id == event.operation_id
    });
    if duplicate {
        return;
    }
    if events.len() >= MAX_STREAM_TERMINAL_EVENTS {
        events.pop_front();
    }
    events.push_back(event);
}

pub(super) fn retain_bounded_stream_terminal_receipt_event(
    events: &mut VecDeque<StreamTerminalReceiptEvent>,
    event: StreamTerminalReceiptEvent,
) {
    // A connector terminal frame is idempotent on the retained stream. Dedup
    // on the complete owner/carrier/stream/request identity so a repeated late
    // FIN/RESET cannot grow the bounded ring, while a genuinely distinct
    // carrier or request still records its own receipt.
    let duplicate = events.iter().any(|existing| {
        // The numbers first: they tell nearly all apart, without a text.
        existing.stream_id == event.stream_id
            && existing.epoch == event.epoch
            && existing.tenant_id == event.tenant_id
            && existing.device_id == event.device_id
            && existing.session_id == event.session_id
            && existing.deployment_incarnation == event.deployment_incarnation
            && existing.node_id == event.node_id
            && existing.boot_id == event.boot_id
            && existing.owner_id == event.owner_id
            && existing.operation_id == event.operation_id
            && existing.request_id == event.request_id
            && existing.active_generation == event.active_generation
            && existing.active_connection_id == event.active_connection_id
    });
    if duplicate {
        return;
    }
    if events.len() >= MAX_STREAM_TERMINAL_RECEIPT_EVENTS {
        events.pop_front();
    }
    events.push_back(event);
}

pub(super) fn release_pending_budget(session: &mut DeviceSession, pending: &PendingEcho) {
    let bytes = pending
        .body
        .len()
        .saturating_add(pending.response_body.len());
    session.queued_bytes = session.queued_bytes.saturating_sub(bytes);
    session.queue_budget.release(bytes);
}

pub(super) fn reserve_m2_bytes(budget: &QueueBudget, stream: &mut M2Stream, bytes: usize) -> bool {
    if bytes == 0 {
        return true;
    }
    if !budget.reserve_data(bytes) {
        return false;
    }
    stream.budget_bytes = stream.budget_bytes.saturating_add(bytes);
    true
}

/// Charge a frame the connector sent on an M2 stream as it is received.
///
/// DATA is application data and is charged to the data lane, which the
/// relay's own buffering can saturate.  A FIN or RESET is not: it ends the
/// stream, its payload is at most a two-byte reason, and at most one arrives
/// per stream direction.  docs/protocol.md gives cancellation reserved
/// capacity, so a terminal is charged as the relay's own flow-control frames
/// are (M4-37), up to the full budget.  Before task row M4-47 a terminal
/// refused by a saturated data lane set `invalid`, and the session closed
/// `INVALID_SEQUENCE` -- a peer protocol violation -- for the relay's own
/// backpressure.
pub(super) fn reserve_m2_inbound_bytes(
    budget: &QueueBudget,
    stream: &mut M2Stream,
    kind: FrameKind,
    bytes: usize,
) -> bool {
    if kind == FrameKind::Data {
        return reserve_m2_bytes(budget, stream, bytes);
    }
    if bytes == 0 {
        return true;
    }
    if !budget.reserve_control(bytes) {
        return false;
    }
    stream.budget_bytes = stream.budget_bytes.saturating_add(bytes);
    true
}

pub(super) fn release_m2_bytes(budget: &QueueBudget, stream: &mut M2Stream, bytes: usize) {
    if bytes == 0 {
        return;
    }
    let released = bytes.min(stream.budget_bytes);
    stream.budget_bytes = stream.budget_bytes.saturating_sub(released);
    budget.release(released);
}

/// Let go of the retained request bytes that `ack` covers, as an ACK frame of
/// its own before this frame would have. Says whether that freed any. An ACK
/// beyond what was sent changes nothing here; the frame it came in is refused.
pub(super) fn release_acknowledged(budget: &QueueBudget, stream: &mut M2Stream, ack: u64) -> bool {
    let retained = |stream: &M2Stream| {
        stream
            .sequence
            .direction(Direction::RelayToConnector)
            .replay_bytes()
    };
    let before = retained(stream);
    if stream
        .sequence
        .apply_ack(Direction::RelayToConnector, ack)
        .is_err()
    {
        return false;
    }
    let freed = before.saturating_sub(retained(stream));
    release_m2_bytes(budget, stream, freed);
    freed > 0
}

/// Send a registration result and return the admitted value when its caller
/// disappeared between actor admission and the oneshot send.  Keeping this
/// boundary explicit makes every registration path reclaimable without
/// treating a dropped error response as an admitted resource.
pub(super) fn send_registration<T>(
    response: oneshot::Sender<Result<T, RelayError>>,
    result: Result<T, RelayError>,
) -> Option<T> {
    match response.send(result) {
        Ok(()) | Err(Err(_)) => None,
        Err(Ok(value)) => Some(value),
    }
}

pub(super) fn queue_control(
    sender: &mpsc::Sender<ControlOutbound>,
    budget: &QueueBudget,
    text: String,
) -> Result<(), QueueRefusal> {
    reserve_control_slot(sender, budget, text).map(ControlSlot::send)
}

/// One encoded control message with its budget and queue place reserved.
/// Sending it cannot fail, so a caller can record the message as sent first.
/// Dropping it gives both back.
pub(super) struct ControlSlot<'a> {
    pub(super) sender: &'a mpsc::Sender<ControlOutbound>,
    pub(super) permit: mpsc::Permit<'a, ControlOutbound>,
    pub(super) budget: &'a QueueBudget,
    pub(super) queued: QueuedText,
}

impl ControlSlot<'_> {
    /// The queue reservation exists before the first reply becomes
    /// replayable. Even an expired, forced COMPLETE keeps its original text.
    pub(super) fn journal_reply(
        &mut self,
        rotation: &mut RotationRuntime,
        response: &ControlMessage,
    ) -> Result<(), JournalError> {
        self.journal_reply_ids(rotation, response.reply_to(), response.message_id())
    }

    pub(super) fn journal_reply_ids(
        &mut self,
        rotation: &mut RotationRuntime,
        reply_to: Option<&str>,
        message_id: &str,
    ) -> Result<(), JournalError> {
        let Some(request) = reply_to.filter(|value| !value.is_empty()) else {
            return Ok(());
        };
        let text = &mut self.queued.0.content;
        let mut encoded = bytes::Bytes::from(std::mem::take(text));
        let result = rotation.journal.append_shared_response(
            request,
            message_id,
            &mut encoded,
            monotonic_millis(),
        );
        *text = encoded.try_into().expect("journal preserves UTF-8");
        // A reply to an owner-generated message has no inbound entry.
        match result {
            Err(JournalError::MissingMessage) => Ok(()),
            other => other,
        }
    }

    pub(super) fn send(self) {
        self.permit.send(ControlOutbound::Text(self.queued));
        let pressure = self.budget.pressure();
        pressure.record_control_enqueue();
        pressure.latch_control_depth(control_occupancy(self.sender).in_use);
    }
}

pub(super) fn reserve_control_slot<'a>(
    sender: &'a mpsc::Sender<ControlOutbound>,
    budget: &'a QueueBudget,
    text: impl std::ops::Deref<Target = str> + Into<axum::extract::ws::Utf8Bytes>,
) -> Result<ControlSlot<'a>, QueueRefusal> {
    if !budget.reserve_control(text.len()) {
        budget.pressure().record_control_refusal();
        return Err(QueueRefusal::Budget);
    }
    let queued = QueuedText::new(text, budget.clone());
    match sender.try_reserve() {
        Ok(permit) => Ok(ControlSlot {
            sender,
            permit,
            budget,
            queued,
        }),
        Err(error) => {
            budget.pressure().record_control_refusal();
            Err(match error {
                mpsc::error::TrySendError::Full(()) => QueueRefusal::Full,
                mpsc::error::TrySendError::Closed(()) => QueueRefusal::Closed,
            })
        }
    }
}

/// Reserve places for both messages of a pair, or for neither.
pub(super) fn reserve_control_pair<'a>(
    sender: &'a mpsc::Sender<ControlOutbound>,
    budget: &'a QueueBudget,
    [first, second]: [String; 2],
) -> Result<[ControlSlot<'a>; 2], QueueRefusal> {
    let first = reserve_control_slot(sender, budget, first)?;
    let second = reserve_control_slot(sender, budget, second)?;
    Ok([first, second])
}

/// Why a frame could not be put on a carrier's bounded queue.
///
/// Three different events, and only one of them is the device going away
/// (task row M4-37).  Before this they were one bare `Err(())`, and every
/// flow-control call site tore the whole device session down as
/// `REVERSE_CHANNEL_UNAVAILABLE` for all three -- so the relay fenced a
/// healthy device for backpressure it had applied itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum QueueRefusal {
    /// The session's byte budget refused the charge: the **relay** declining
    /// to buffer more.  The carrier may be perfectly healthy.
    Budget,
    /// The carrier's bounded channel had no free slot: its writer is behind.
    /// Also backpressure; the carrier may be perfectly healthy.
    Full,
    /// The carrier's receiver is gone: the socket task that owned it has
    /// finished, so this transport is gone.
    Closed,
}

impl QueueRefusal {
    /// The session close reason a flow-control frame refused this way earns.
    ///
    /// `REVERSE_CHANNEL_UNAVAILABLE` is kept for exactly the event its name
    /// states.  Backpressure that even the reserved capacity cannot absorb is
    /// fenced under its own typed reason, following `CANCEL_UNDELIVERABLE`'s
    /// precedent in docs/protocol.md: a refusal that cannot be dropped safely
    /// is surfaced, never discarded, and never dressed as a dead device.
    pub(super) const fn flow_control_close_reason(self) -> &'static str {
        match self {
            Self::Closed => REVERSE_CHANNEL_UNAVAILABLE_REASON,
            Self::Budget | Self::Full => FLOW_CONTROL_UNDELIVERABLE,
        }
    }
}

/// Atomically admit a single terminal or WINDOW_UPDATE without cloning the
/// active stream's replay, reorder, ready and duplicate maps. Refusals leave
/// the sequence and its credit untouched. The reserved slot cannot refuse
/// after the sequence commits. The caller tracks a successful RESET's
/// retained reason in the stream. DATA has separate replay accounting.
pub(super) fn queue_sequence_update(
    sender: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    sequence: &mut StreamState,
    frame: Frame,
    use_control_reserve: bool,
) -> bool {
    try_queue_sequence_update(sender, budget, sequence, frame, use_control_reserve).is_ok()
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum SequenceUpdateError {
    Invalid,
    Refused(QueueRefusal),
}

/// The inline RESET reply must distinguish an invalid sequence, a blocked
/// writer (retry) and an unannounced disconnect (fence).
pub(super) fn try_queue_sequence_update(
    sender: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    sequence: &mut StreamState,
    frame: Frame,
    use_control_reserve: bool,
) -> Result<(), SequenceUpdateError> {
    use SequenceUpdateError::{Invalid, Refused};
    debug_assert!(matches!(
        frame.kind,
        FrameKind::Fin | FrameKind::Reset | FrameKind::WindowUpdate
    ));
    let encoded = frame.encode().map_err(|_| Invalid)?;
    let bytes = encoded.len();
    let retained = if frame.kind == FrameKind::Reset {
        frame.payload.len()
    } else {
        0
    };
    // A peer RESET reply has two charges in the same lane. An ordinary
    // RESET must reserve its data-lane writer bytes first: charging the
    // reason first would turn the last 66 or 67 bytes into a refusal.
    let reserved = if use_control_reserve {
        budget.reserve_control(bytes + retained)
    } else {
        budget.reserve_data(bytes)
    };
    if !reserved {
        budget.pressure().record_data_refusal();
        return Err(Refused(QueueRefusal::Budget));
    }
    let queued = QueuedBytes::new(encoded, budget.clone());
    if !use_control_reserve && retained > 0 && !budget.reserve_control(retained) {
        budget.pressure().record_data_refusal();
        return Err(Refused(QueueRefusal::Budget));
    }
    let permit = sender.try_reserve().map_err(|error| {
        budget.pressure().record_data_refusal();
        if retained > 0 {
            budget.release(retained);
        }
        Refused(match error {
            mpsc::error::TrySendError::Full(_) => QueueRefusal::Full,
            mpsc::error::TrySendError::Closed(_) => QueueRefusal::Closed,
        })
    })?;
    sequence
        .send_owned_frame(Direction::RelayToConnector, frame)
        .map_err(|_| {
            if retained > 0 {
                budget.release(retained);
            }
            Invalid
        })?;
    permit.send(DataOutbound::Binary(queued));
    budget.pressure().record_data_enqueue(bytes);
    budget
        .pressure()
        .latch_data_depth(data_occupancy(sender).in_use);
    Ok(())
}

pub(super) fn queue_data(
    sender: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    bytes: Vec<u8>,
) -> Result<(), QueueRefusal> {
    if !budget.reserve_data(bytes.len()) {
        budget.pressure().record_data_refusal();
        return Err(QueueRefusal::Budget);
    }
    enqueue_data(sender, budget, bytes)
}

/// Replay is a prerequisite for READY. Frozen uploads may hold every data
/// byte until activation, so ordinary writer backpressure can never clear
/// on its own. Allow one replay copy at a time to share the reserve, leaving
/// room for a maximum control message and the candidate's feedback slots.
/// Only the actor queues frames. Writer tasks can only lower these charges.
pub(super) fn queue_replay(
    sender: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    bytes: Vec<u8>,
) -> Result<(), QueueRefusal> {
    if bytes.len() <= budget.data_limit().saturating_sub(budget.used()) {
        return queue_data(sender, budget, bytes);
    }
    pub(super) const FEEDBACK: usize =
        CARRIER_FEEDBACK_SLOTS * (tunnel_protocol::HEADER_LEN + size_of::<u16>());
    pub(super) const PROTECTED: usize = tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES + FEEDBACK;
    const _: () = assert!(PROTECTED + tunnel_protocol::MAX_FRAME_LEN <= RESERVED_CONTROL_BYTES);
    // The *whole* copy must fit above the data lane even if the peer
    // immediately fills every remaining DATA byte. Existing control
    // charges also count toward the same hard session limit.
    let len = bytes.len();
    if len <= tunnel_protocol::MAX_FRAME_LEN
        && len + PROTECTED <= budget.control_reserved()
        && budget.usage.writer_bytes.load(Ordering::Acquire) == 0
        && let Some(total) = budget.used().checked_add(len)
        && total <= budget.limit() - PROTECTED
        && budget
            .usage
            .borrowed_replay
            .compare_exchange(0, len, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        budget.pressure().latch_bytes(total);
        let mut queued = QueuedBytes::new(bytes, budget.clone());
        queued.0.charge.kind = ChargeKind::BorrowedReplay;
        return enqueue_charged_data(sender, budget, queued);
    }
    budget.pressure().record_data_refusal();
    Err(QueueRefusal::Budget)
}

/// Why [`queue_data_pair`] refused, and whether its first frame had already
/// been queued when it did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PairRefusal {
    pub(super) refusal: QueueRefusal,
    pub(super) first_queued: bool,
}

/// Queue two data frames that must reach the carrier together -- a unary
/// request's DATA and FIN (task row M4-47) -- checking the carrier, its free
/// slots and the data-lane charge for both before either is queued.  Only
/// the actor queues on a session's carrier, so free slots cannot be taken
/// between the check and the sends; a refusal after the first frame is
/// still reported, with `first_queued` set.
pub(super) fn queue_data_pair(
    sender: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    first: Vec<u8>,
    second: Vec<u8>,
) -> Result<(), PairRefusal> {
    let refused = |refusal| {
        budget.pressure().record_data_refusal();
        Err(PairRefusal {
            refusal,
            first_queued: false,
        })
    };
    if sender.is_closed() {
        return refused(QueueRefusal::Closed);
    }
    if sender.capacity() < 2 {
        return refused(QueueRefusal::Full);
    }
    let second_len = second.len();
    if !budget.reserve_data(first.len().saturating_add(second_len)) {
        return refused(QueueRefusal::Budget);
    }
    if let Err(refusal) = enqueue_data(sender, budget, first) {
        budget.release(second_len);
        return Err(PairRefusal {
            refusal,
            first_queued: false,
        });
    }
    enqueue_data(sender, budget, second).map_err(|refusal| PairRefusal {
        refusal,
        first_queued: true,
    })
}

/// Queue a relay **flow-control** frame -- an `ACK`, a `WINDOW_UPDATE`, or the
/// `RESET` that answers a connector's `RESET` -- on a data carrier.
///
/// docs/protocol.md, "Flow control and fairness": "Pausing data admission
/// during drain must not pause reserved bounded capacity for ACKs,
/// cancellation and rotation control."  These frames are charged as control
/// is, up to the full `max_queue_bytes`, rather than to the data lane, which
/// the relay's own buffering can saturate while the device is healthy.  They
/// are what *releases* that pressure: refusing an ACK because the data lane
/// is full turned backpressure into a fence (task row M4-37).
///
/// The cost to the control reservation is bounded and small: at most one
/// data channel's worth of slots, each holding one fixed-size 64-byte
/// header-only frame (8 KiB at the default 128 slots), released as the socket
/// task takes it. See `RESERVED_CONTROL_SLOTS`.
pub(super) fn queue_flow_control(
    sender: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    bytes: Vec<u8>,
) -> Result<(), QueueRefusal> {
    if !budget.reserve_control(bytes.len()) {
        budget.pressure().record_data_refusal();
        return Err(QueueRefusal::Budget);
    }
    enqueue_data(sender, budget, bytes)
}

/// Put already-charged bytes on a data carrier's bounded channel, saying
/// which refusal it was when it is refused.  A refused item's charge is
/// returned by the `QueuedBytes` the channel hands back and drops.
pub(super) fn enqueue_data(
    sender: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    bytes: Vec<u8>,
) -> Result<(), QueueRefusal> {
    enqueue_charged_data(sender, budget, QueuedBytes::new(bytes, budget.clone()))
}

pub(super) fn enqueue_charged_data(
    sender: &mpsc::Sender<DataOutbound>,
    budget: &QueueBudget,
    queued: QueuedBytes,
) -> Result<(), QueueRefusal> {
    let length = queued.as_slice().len();
    if let Err(error) = sender.try_send(DataOutbound::Binary(queued)) {
        budget.pressure().record_data_refusal();
        return Err(match error {
            mpsc::error::TrySendError::Full(_) => QueueRefusal::Full,
            mpsc::error::TrySendError::Closed(_) => QueueRefusal::Closed,
        });
    }
    let pressure = budget.pressure();
    pressure.record_data_enqueue(length);
    pressure.latch_data_depth(data_occupancy(sender).in_use);
    Ok(())
}

pub(super) fn validate_hello(message: &Hello, device_id: Uuid) -> Result<(), RelayError> {
    if message.protocol_major != u16::from(crate::PROTOCOL_MAJOR) {
        return Err(RelayError::UnsupportedProtocolMajor);
    }
    if message.connector_id.parse::<Uuid>().ok() != Some(device_id) {
        return Err(RelayError::Unauthorized);
    }
    let supports_echo = message.features.iter().any(|value| value == "echo")
        || message
            .services
            .iter()
            .any(|service| service.service_type == crate::ECHO_SERVICE_TYPE);
    if !supports_echo {
        return Err(RelayError::Protocol(
            "device did not advertise fixed echo export".into(),
        ));
    }
    Ok(())
}
