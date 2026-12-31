use super::*;

impl RelayActor {
    /// Freeze immediately on carrier loss. A control OPEN can still be in
    /// flight and even have early DATA on the lost carrier. Do not turn a
    /// refusal crossing this boundary into an unknown stream at the exit.
    pub(super) fn begin_recovery_after_loss(
        &mut self,
        key: &SessionKey,
        old_connection_id: &str,
    ) -> bool {
        let now_ms = monotonic_millis();
        let journal_bytes = self.options.limits.max_queue_bytes.min(4 * 1024 * 1024);
        let canceled_attempt = {
            let Some(session) = self.session_mut(key) else {
                return false;
            };
            if !session.profile.supports_rotation() || session.data_tx().is_some() {
                return false;
            }
            session.http_openings.retire(session.next_stream_id);
            let Some(rotation) = session.rotation.as_mut() else {
                return false;
            };
            if !Self::rotation_tombstone_capacity_available(rotation, now_ms) {
                return false;
            }
            // A PREPARING attempt can be coalesced into recovery after the
            // old carrier disappears: if PREPARE was already queued, its
            // candidate identity is carried in the closure roster below so
            // the connector cannot leave a phantom candidate behind.
            let pending_rotation_attempt = if rotation.state.phase() == RotationPhase::Preparing
                && rotation.candidate.is_none()
            {
                rotation.attempt.clone()
            } else {
                None
            };
            let canceled_prepare_was_queued =
                pending_rotation_attempt.is_some() && !rotation.prepare_message_id.is_empty();
            // protocol.md, "Abort, deadline and loss during handover": "Old
            // transport fails before drain completes: do not declare a
            // successful drain or discard an unacknowledged prefix. Close
            // failed/candidate transports as needed to preserve the socket
            // bound and enter retained-state recovery with a fresh greater
            // generation. The original overlap deadline still retires the
            // abandoned attempt."  The attached candidate of an uncommitted
            // attempt is therefore released here rather than failing the
            // session closed, which also retires the abandoned attempt
            // immediately, well inside its original overlap deadline.  The
            // commit-uncertain rule is unchanged: COMMITTING has not accepted a
            // commit, so the episode anchors on the retained old generation and
            // allocates a fresh greater one instead of resuming either carrier.
            // ABORTING is covered by the same rule: protocol.md permits an
            // abort only for a "Known uncommitted attempt, old healthy", and
            // the state diagram's `Aborting --> Recovering: deadline or
            // decision uncertain` edge is exactly this loss.  The final owner
            // ABORTED would have resumed old writes on a carrier that no
            // longer exists, so the in-flight abort is fenced rather than
            // overtaken: its message id and any pending connector
            // acknowledgement are discarded below, the candidate is closed,
            // both abandoned identifiers enter the closure delta, and a late
            // ROTATE_ABORTED for the abandoned attempt is rejected at the
            // session boundary because it names an attempt this session no
            // longer owns.
            // PREPARING with its candidate attached is also covered: warming
            // can hold that state for seconds before QUIESCE.
            let abandoned_rotation_attempt = if matches!(
                rotation.state.phase(),
                RotationPhase::Quiescing
                    | RotationPhase::Draining
                    | RotationPhase::Committing
                    | RotationPhase::Aborting
            ) || (rotation.state.phase()
                == RotationPhase::Preparing
                && rotation.candidate.is_some())
            {
                rotation.attempt.clone()
            } else {
                None
            };
            let released_attempt = pending_rotation_attempt
                .as_ref()
                .or(abandoned_rotation_attempt.as_ref());
            let canceled_candidate_connection_id = released_attempt
                .filter(|_| canceled_prepare_was_queued || abandoned_rotation_attempt.is_some())
                .map(|attempt| attempt.new_connection_id.clone());
            let active_rotation = rotation.state.phase() == RotationPhase::Active;
            if !active_rotation && released_attempt.is_none() {
                return false;
            }
            if rotation.state.active_connection_id() != old_connection_id {
                return false;
            }
            let Some(new_generation) = rotation.state.generation_high_watermark().checked_add(1)
            else {
                return false;
            };
            let old_generation =
                released_attempt.map_or(session.generation, |attempt| attempt.old_generation);
            let attempt = RotationAttemptIdentity::new(
                session.key.session_id.clone(),
                session.key.epoch,
                runtime::owner_id(&session.owner),
                wire::random_token(),
                old_generation,
                new_generation,
                old_connection_id.to_owned(),
                wire::random_token(),
            );
            let Some(episode_deadline_ms) =
                now_ms.checked_add(rotation.state.config().recovery_timeout_ms)
            else {
                return false;
            };
            let transport_attempt = released_attempt.unwrap_or(&attempt);
            // Built while the phase still says how the attempt ended.
            let owed_end = Self::owed_rotation_end(rotation).map(Box::new);
            // Release the abandoned attempt's candidate transport before the
            // episode starts so the session is back inside the documented
            // one-control/one-candidate shape.  A failure below closes the
            // session, which releases the carrier anyway.
            if abandoned_rotation_attempt.is_some()
                && let Some(candidate) = rotation.candidate.take()
            {
                let _ = candidate.tx.try_send(DataOutbound::Close);
            }
            if rotation
                .state
                .transport_lost(transport_attempt, now_ms, RecoveryReason::OldTransportLost)
                .is_err()
                || rotation
                    .state
                    .close_for_recovery(
                        old_connection_id,
                        ClosureEvidence::closed(old_connection_id),
                        now_ms,
                    )
                    .is_err()
                || released_attempt.is_some_and(|released| {
                    rotation
                        .state
                        .close_for_recovery(
                            &released.new_connection_id,
                            ClosureEvidence::closed(released.new_connection_id.clone()),
                            now_ms,
                        )
                        .is_err()
                })
            {
                return false;
            }
            // The loss request itself can arrive first. Observe it in the
            // new journal even if we have to wait for OPEN acknowledgements.
            let Ok(journal) = ControlJournal::new(
                tunnel_protocol::control_journal::MAX_JOURNAL_ENTRIES,
                journal_bytes,
                now_ms,
                episode_deadline_ms,
            ) else {
                return false;
            };
            rotation.journal = journal;
            rotation.attempt_deadline_ms = Some(episode_deadline_ms);
            rotation.attempt = None;
            rotation.completed_rotation_diagnostics = None;
            rotation.snapshot_id.clear();
            rotation.prepare_message_id.clear();
            rotation.last_message_id.clear();
            rotation.abort.reset();
            rotation.peer_message_id.clear();
            Self::clear_phase_message_ids(rotation);
            rotation.fences.clear();
            rotation.barrier_rx = None;
            rotation.candidate = None;
            rotation.pending_ticket = None;
            rotation.pending_recovery = Some(Box::new(PendingRecovery {
                attempt,
                episode_deadline_ms,
                canceled_candidate_connection_id,
                owed_end,
            }));
            pending_rotation_attempt.or(abandoned_rotation_attempt)
        };
        self.end_warming(key);
        self.advance_freeze_timing(
            key,
            FreezeEvent::Ended {
                outcome: FreezeOutcome::Recovery,
                now_ms: monotonic_millis(),
            },
        );
        // A data loss can coalesce a Preparing rotation into retained
        // recovery. That transition releases the scheduled PREPARING slot.
        self.scheduled_rotation_refill
            .remove_preparing(key, self.rotation_slots());
        if let Some(canceled_attempt) = canceled_attempt {
            self.tickets.retain(|_, ticket| {
                !(ticket.tenant_id == key.tenant_id
                    && ticket.device_id == key.device_id
                    && ticket.session_id == key.session_id
                    && ticket.epoch == key.epoch
                    && ticket.generation == canceled_attempt.new_generation
                    && ticket.connection_id == canceled_attempt.new_connection_id
                    && ticket.is_candidate())
            });
        }
        // An exact rejection may already be staged behind a full queue or
        // the abandoned handover. Leave it charged until FORGET is queued.
        let _ = self.flush_owner_stream_forgets(key);
        self.publish_recovery_when_ready(key, now_ms)
    }

    /// Before the first RECOVERY_BEGIN only, wait for admissions to settle
    /// and space for both controls, and for the owed end of the attempt
    /// before them. Every later retry uses the fixed roster.
    /// False means the surviving session must close.
    pub(super) fn publish_recovery_when_ready(&mut self, key: &SessionKey, now_ms: u64) -> bool {
        let configured_limit = self.options.limits.max_streams_per_device;
        let Some(session) = self.session_mut(key) else {
            return false;
        };
        let Some(rotation) = session.rotation.as_mut() else {
            return false;
        };
        let Some(pending) = rotation.pending_recovery.as_ref() else {
            return true;
        };
        let episode_deadline_ms = pending.episode_deadline_ms;
        if now_ms >= episode_deadline_ms || session.control_tx.is_closed() {
            return false;
        }
        // A refused OPEN remains pending until its exact no-stream FORGET
        // is queued. Never infer zero sequence state from an absent ACK.
        if session
            .streams
            .values()
            .any(|stream| stream.admission.open_pending())
        {
            return true;
        }
        // Reserve every slot before fixing the roster. A smaller queue can
        // never carry these messages atomically, even when empty.
        let places = 2 + usize::from(pending.owed_end.is_some());
        if session.control_tx.max_capacity() < places {
            return false;
        }
        let permits = match session.control_tx.try_reserve_many(places) {
            Ok(permits) => permits,
            Err(mpsc::error::TrySendError::Full(_)) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        };
        let attempt = pending.attempt.clone();
        let mut stream_ids: Vec<u64> = session.streams.keys().copied().collect();
        stream_ids.sort_unstable();
        if stream_ids.len() > configured_limit.min(session.max_roster_entries) {
            return false;
        }
        let snapshot_id = wire::random_token();
        let roster = StreamRoster::new(snapshot_id.clone(), stream_ids);
        let begin = wire::recovery_begin(
            "",
            attempt.clone(),
            &snapshot_id,
            1,
            roster.clone(),
            episode_deadline_ms.saturating_sub(now_ms),
        );
        let begin_id = begin.message_id().to_owned();
        let mut closed_connection_ids = vec![attempt.old_connection_id.clone()];
        if let Some(connection_id) = pending.canceled_candidate_connection_id.clone() {
            closed_connection_ids.push(connection_id);
        }
        closed_connection_ids.sort_unstable();
        let mut local_closed = RecoveryClosed {
            message_id: wire::random_token(),
            reply_to: begin_id.clone(),
            attempt: attempt.clone(),
            episode_id: snapshot_id.clone(),
            attempt_no: 1,
            closed_connection_ids,
            closure_digest: String::new(),
        };
        let Ok(local_digest) = local_closed.closure_digest_for(RecoverySide::Relay) else {
            return false;
        };
        local_closed.closure_digest = local_digest;
        let closed = wire::recovery_closed(
            &begin_id,
            attempt.clone(),
            &snapshot_id,
            1,
            local_closed.closed_connection_ids.clone(),
            &local_closed.closure_digest,
        );
        let Ok(begin) = Self::encode_rotation_control(rotation, &begin) else {
            return false;
        };
        let Ok(closed) = Self::encode_rotation_control(rotation, &closed) else {
            return false;
        };
        let owed_end = match pending.owed_end.as_deref() {
            Some(message) => match Self::encode_rotation_control(rotation, message) {
                Ok(text) => Some(text),
                Err(_) => return false,
            },
            None => None,
        };
        let completes_rotation = matches!(
            pending.owed_end.as_deref(),
            Some(ControlMessage::RotateComplete(_))
        );
        let texts: Vec<String> = owed_end.into_iter().chain([begin, closed]).collect();
        let budget = &session.queue_budget;
        let bytes = texts.iter().map(String::len).sum::<usize>();
        if !budget.reserve_control(bytes) {
            budget.pressure().record_control_refusal();
            return bytes <= budget.limit;
        }
        let items: Vec<QueuedText> = texts
            .into_iter()
            .map(|text| QueuedText::new(text, budget.clone()))
            .collect();
        if rotation
            .state
            .begin_recovery(
                attempt.clone(),
                roster.clone(),
                now_ms,
                RecoveryReason::OldTransportLost,
                episode_deadline_ms,
            )
            .is_err()
        {
            return false;
        }
        rotation.pending_recovery = None;
        rotation.attempt = Some(attempt);
        rotation.snapshot_id = snapshot_id;
        rotation.prepare_message_id = begin_id.clone();
        rotation.last_message_id = begin_id;
        rotation.recovery = Some(Box::new(RecoveryRuntime {
            episode_id: local_closed.episode_id.clone(),
            attempt_no: 1,
            episode_deadline_ms,
            prepare_sent_at_ms: None,
            roster,
            expected_closed_connection_ids: local_closed.closed_connection_ids.clone(),
            local_closed: Some(local_closed.clone()),
            unanswered_closure: None,
            progress: RecoveryProgress::local_closed(),
            resume_message_ids: [None, None],
            snapshot_reply_ids: [None, None],
            local_snapshots: [Vec::new(), Vec::new()],
            ready_snapshots: [Vec::new(), Vec::new()],
            ready_message_ids: [None, None],
            remote_snapshots: [HashMap::new(), HashMap::new()],
            ready_remote_snapshots: [HashMap::new(), HashMap::new()],
            replay: None,
            deferred_frames: VecDeque::new(),
            deferred_bytes: 0,
            unclassified_frames: VecDeque::new(),
        }));
        for (permit, item) in permits.zip(items) {
            permit.send(ControlOutbound::Text(item));
            budget.pressure().record_control_enqueue();
        }
        budget
            .pressure()
            .latch_control_depth(control_occupancy(&session.control_tx).in_use);
        if completes_rotation {
            session.rotations_completed = session.rotations_completed.saturating_add(1);
        }
        true
    }

    pub(super) fn recovery_remaining_ms(rotation: &RotationRuntime, now_ms: u64) -> u64 {
        rotation
            .state
            .status()
            .deadline_ms
            .unwrap_or(now_ms)
            .saturating_sub(now_ms)
    }

    pub(super) fn recovery_local_entries(
        session: &DeviceSession,
        roster: &StreamRoster,
        direction: Direction,
    ) -> Result<Vec<ResumeDirectionState>, RelayError> {
        let mut entries = Vec::with_capacity(roster.stream_ids.len());
        for stream_id in &roster.stream_ids {
            let Some(stream) = session.streams.get(stream_id) else {
                return Err(RelayError::Conflict(
                    "recovery roster stream is unavailable",
                ));
            };
            let snapshot = stream.sequence.snapshot();
            let entry = ResumeDirectionState::from_sequence_snapshot(
                *stream_id,
                snapshot.direction(direction),
            )
            .map_err(|error| RelayError::Protocol(error.to_string()))?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Arm the coordinator-owned delay after a recovery candidate disappears.
    /// The initial RECOVERY_BEGIN path remains immediate; only a failed
    /// candidate attempt is paced. The failed identity is retained until the
    /// delayed retry proves it is still the same authenticated episode.
    pub(super) fn schedule_recovery_retry(
        &mut self,
        key: &SessionKey,
        failed_connection_id: &str,
    ) -> Option<u64> {
        let now_ms = monotonic_millis();
        let delay_ms = {
            let session = self.session_mut(key)?;
            let rotation = session.rotation.as_mut()?;
            if rotation.state.phase() != RotationPhase::Recovering {
                return None;
            }
            let attempt = rotation.attempt.as_ref()?;
            if attempt.new_connection_id != failed_connection_id {
                return None;
            }
            let recovery = rotation.recovery.as_mut()?;
            if !recovery.progress.candidate_attached() || recovery.progress.retry().is_some() {
                return None;
            }
            let delay_ms = recovery_retry_delay_ms(recovery.attempt_no)?;
            let not_before_ms = now_ms.checked_add(delay_ms)?;
            recovery
                .progress
                .on_event(RecoveryEvent::RetryScheduled(RecoveryRetry {
                    not_before_ms,
                    failed_connection_id: failed_connection_id.to_owned(),
                }))
                .ok()?;
            delay_ms
        };
        self.spawn_recovery_retry_timer(key.clone(), delay_ms);
        Some(delay_ms)
    }

    /// Keep the short retry timer owned by the actor's JoinSet. A timer that
    /// fires after session cleanup only sends an ignored command; it never
    /// retains a session or allocates a replacement carrier by itself.
    pub(super) fn spawn_recovery_retry_timer(&mut self, key: SessionKey, delay_ms: u64) {
        let command_tx = self.command_tx.clone();
        let shutdown = self.options.shutdown.clone();
        self.spawn_background(async move {
            tokio::select! {
                _ = shutdown.cancelled() => {}
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {
                    tokio::select! {
                        _ = shutdown.cancelled() => {}
                        _ = command_tx.send(Command::RetryRecovery { key }) => {}
                    }
                }
            }
        });
    }

    pub(super) fn dispatch_recovery_retry(&mut self, key: &SessionKey) -> RecoveryRetryDispatch {
        let Some((not_before_ms, failed_connection_id, episode_deadline_ms)) = self
            .session_for(key)
            .and_then(|session| session.rotation.as_ref())
            .and_then(|rotation| rotation.recovery.as_ref())
            .and_then(|recovery| {
                let retry = recovery.progress.retry()?;
                Some((
                    retry.not_before_ms,
                    retry.failed_connection_id.clone(),
                    recovery.episode_deadline_ms,
                ))
            })
        else {
            return RecoveryRetryDispatch::NotPending;
        };
        let now_ms = monotonic_millis();
        if now_ms < not_before_ms {
            self.spawn_recovery_retry_timer(key.clone(), not_before_ms - now_ms);
            return RecoveryRetryDispatch::Rescheduled;
        }
        if now_ms >= episode_deadline_ms {
            return RecoveryRetryDispatch::DeadlineExpired;
        }
        let dispatched = self
            .session_mut(key)
            .and_then(|session| session.rotation.as_mut())
            .and_then(|rotation| rotation.recovery.as_mut())
            .is_some_and(|recovery| {
                recovery
                    .progress
                    .on_event(RecoveryEvent::RetryDispatched)
                    .is_ok()
            });
        if !dispatched {
            return RecoveryRetryDispatch::NotPending;
        }
        if self.retry_recovery_after_candidate_loss(
            key,
            &failed_connection_id,
            CandidateLoss::Attached,
        ) {
            RecoveryRetryDispatch::Started
        } else {
            RecoveryRetryDispatch::Failed
        }
    }

    pub(super) async fn handle_recovery_retry(&mut self, key: SessionKey) {
        match self.dispatch_recovery_retry(&key) {
            RecoveryRetryDispatch::Started
            | RecoveryRetryDispatch::Rescheduled
            | RecoveryRetryDispatch::NotPending => {}
            RecoveryRetryDispatch::DeadlineExpired => {
                self.close_session(&key, "ROTATION_DEADLINE_EXPIRED").await;
            }
            RecoveryRetryDispatch::Failed => {
                self.close_session(&key, "RECOVERY_CANDIDATE_FAILED").await;
            }
        }
    }

    /// Consume one physical recovery candidate and start the next attempt
    /// under the same absolute episode deadline.  The old logical carrier ID
    /// remains the recovery anchor while every candidate gets a fresh ID and
    /// generation. Each retry attests only the newly released candidate;
    /// earlier IDs remain fenced in the pure state and are already covered by
    /// the preceding authenticated closure pair.
    ///
    /// A candidate that never attached ([`CandidateLoss::NeverAttached`]) is
    /// replaced the same way.  The connector reserved that candidate's
    /// identity when it took the attempt's `ROTATE_PREPARE`, so its next
    /// `RECOVERY_CLOSED` attests exactly that identity, as it does for an
    /// attached candidate; the owner reserved nothing and releases nothing.
    pub(super) fn retry_recovery_after_candidate_loss(
        &mut self,
        key: &SessionKey,
        failed_connection_id: &str,
        loss: CandidateLoss,
    ) -> bool {
        let now_ms = monotonic_millis();
        let journal_bytes = self.options.limits.max_queue_bytes.min(4 * 1024 * 1024);
        let prepared = {
            let Some(session) = self.session_mut(key) else {
                return false;
            };
            let Some(rotation) = session.rotation.as_mut() else {
                return false;
            };
            if !Self::rotation_tombstone_capacity_available(rotation, now_ms) {
                return false;
            }
            let Some(previous_attempt) = rotation.attempt.clone() else {
                return false;
            };
            let Some(previous_recovery) = rotation.recovery.as_ref() else {
                return false;
            };
            let loss_matches_progress = match loss {
                CandidateLoss::Attached => previous_recovery.progress.candidate_attached(),
                CandidateLoss::NeverAttached => {
                    previous_recovery.progress.peer_closure_accepted()
                        && !previous_recovery.progress.candidate_attached()
                        && rotation.pending_ticket.is_none()
                        && rotation.candidate.is_none()
                }
            };
            if rotation.state.phase() != RotationPhase::Recovering
                || !loss_matches_progress
                || previous_attempt.new_connection_id != failed_connection_id
            {
                return false;
            }
            let previous_episode_id = previous_recovery.episode_id.clone();
            let previous_attempt_no = previous_recovery.attempt_no;
            let previous_deadline = previous_recovery.episode_deadline_ms;
            let roster = previous_recovery.roster.clone();
            // RECOVERY_CLOSED attests the carriers that became unallocated
            // since the preceding authenticated closure record. Historical
            // IDs remain fenced in RotationState's bounded connection
            // history, but repeating them would exceed the wire's two-entry
            // physical closure bound before attempt three.
            let expected = vec![failed_connection_id.to_owned()];
            if loss == CandidateLoss::Attached
                && rotation
                    .state
                    .close_for_recovery(
                        failed_connection_id,
                        ClosureEvidence::closed(failed_connection_id),
                        now_ms,
                    )
                    .is_err()
            {
                return false;
            }
            let Some(new_generation) = rotation.state.generation_high_watermark().checked_add(1)
            else {
                return false;
            };
            let Some(attempt_no) = previous_attempt_no.checked_add(1) else {
                return false;
            };
            if attempt_no > 3 {
                return false;
            }
            let attempt = RotationAttemptIdentity::new(
                session.key.session_id.clone(),
                session.key.epoch,
                runtime::owner_id(&session.owner),
                wire::random_token(),
                previous_attempt.old_generation,
                new_generation,
                previous_attempt.old_connection_id.clone(),
                wire::random_token(),
            );
            if rotation
                .state
                .begin_recovery(
                    attempt.clone(),
                    roster.clone(),
                    now_ms,
                    RecoveryReason::CandidateTransportLost,
                    previous_deadline,
                )
                .is_err()
            {
                return false;
            }
            let begin = wire::recovery_begin(
                "",
                attempt.clone(),
                &previous_episode_id,
                attempt_no,
                roster.clone(),
                previous_deadline.saturating_sub(now_ms),
            );
            let begin_id = begin.message_id().to_owned();
            let mut local_closed = RecoveryClosed {
                message_id: wire::random_token(),
                reply_to: begin_id.clone(),
                attempt: attempt.clone(),
                episode_id: previous_episode_id.clone(),
                attempt_no,
                closed_connection_ids: expected.clone(),
                closure_digest: String::new(),
            };
            let Ok(digest) = local_closed.closure_digest_for(RecoverySide::Relay) else {
                return false;
            };
            local_closed.closure_digest = digest;
            let closed = wire::recovery_closed(
                &begin_id,
                attempt.clone(),
                &previous_episode_id,
                attempt_no,
                expected.clone(),
                &local_closed.closure_digest,
            );
            let Ok(begin) = Self::encode_rotation_control(rotation, &begin) else {
                return false;
            };
            let Ok(closed) = Self::encode_rotation_control(rotation, &closed) else {
                return false;
            };
            // A failed candidate may have left recovery DATA held while its
            // snapshot was outstanding. The next attempt owns a fresh
            // runtime, so return every old hold before replacing it; otherwise
            // the per-stream and session queue budgets remain charged until a
            // later close (or forever if the retry succeeds). This is only a
            // budget cleanup: receive cursors and rotation fences belong to
            // the episode and are intentionally untouched.
            let stale_holds = {
                let Some(recovery) = rotation.recovery.as_mut() else {
                    return false;
                };
                recovery.deferred_bytes = 0;
                let mut stale_holds = std::mem::take(&mut recovery.deferred_frames);
                stale_holds.extend(std::mem::take(&mut recovery.unclassified_frames));
                stale_holds
            };
            for (_, held, charged) in stale_holds {
                if let Some(stream) = session.streams.get_mut(&held.frame().stream_id) {
                    release_m2_bytes(&session.queue_budget, stream, charged);
                }
            }
            rotation.attempt = Some(attempt);
            rotation.completed_rotation_diagnostics = None;
            rotation.candidate = None;
            rotation.prepare_message_id = begin_id.clone();
            rotation.last_message_id = begin_id;
            rotation.abort.reset();
            rotation.peer_message_id.clear();
            Self::clear_phase_message_ids(rotation);
            rotation.snapshot_id = roster.snapshot_id.clone();
            rotation.recovery = Some(Box::new(RecoveryRuntime {
                episode_id: previous_episode_id,
                attempt_no,
                episode_deadline_ms: previous_deadline,
                prepare_sent_at_ms: None,
                roster,
                expected_closed_connection_ids: expected,
                local_closed: Some(local_closed),
                unanswered_closure: None,
                progress: RecoveryProgress::local_closed(),
                resume_message_ids: [None, None],
                snapshot_reply_ids: [None, None],
                local_snapshots: [Vec::new(), Vec::new()],
                ready_snapshots: [Vec::new(), Vec::new()],
                ready_message_ids: [None, None],
                remote_snapshots: [HashMap::new(), HashMap::new()],
                ready_remote_snapshots: [HashMap::new(), HashMap::new()],
                replay: None,
                deferred_frames: VecDeque::new(),
                deferred_bytes: 0,
                unclassified_frames: VecDeque::new(),
            }));
            if let Ok(journal) = ControlJournal::new(
                tunnel_protocol::control_journal::MAX_JOURNAL_ENTRIES,
                journal_bytes,
                now_ms,
                previous_deadline,
            ) {
                rotation.journal = journal;
                rotation.attempt_deadline_ms = Some(previous_deadline);
            }
            Some((
                session.control_tx.clone(),
                session.queue_budget.clone(),
                begin,
                closed,
            ))
        };
        let Some((control_tx, budget, begin, closed)) = prepared else {
            return false;
        };
        if loss == CandidateLoss::NeverAttached {
            // The abandoned candidate's ticket was never redeemed here.
            // Withdrawing it is what makes that credential dead: a later
            // presentation finds no ticket and is refused before any
            // redemption starts.
            self.tickets.retain(|_, ticket| {
                !(ticket.tenant_id == key.tenant_id
                    && ticket.device_id == key.device_id
                    && ticket.session_id == key.session_id
                    && ticket.epoch == key.epoch
                    && ticket.connection_id == failed_connection_id
                    && ticket.is_candidate())
            });
        }
        queue_control(&control_tx, &budget, begin).is_ok()
            && queue_control(&control_tx, &budget, closed).is_ok()
    }

    /// The maintenance tick's question about a recovery candidate that has
    /// not attached (E1-33); see [`unattached_candidate`].  Returns the
    /// decision and, for `Abandon`, the candidate's connection ID.
    ///
    /// Before this existed the attempt deadline was the only clock on such a
    /// candidate, and it ended the whole episode: with a device attached
    /// through a non-owner ingress and the owner's peer path cut, the
    /// connector's recovery dial is refused by the ingress in milliseconds,
    /// nothing ever reaches this owner, and the session closed
    /// `ROTATION_DEADLINE_EXPIRED` at the first attempt's deadline with the
    /// rest of the episode budget unused.
    pub(super) fn poll_unattached_recovery_candidate(
        &self,
        key: &SessionKey,
        now_ms: u64,
    ) -> (UnattachedCandidate, Option<String>) {
        let not_applicable = (UnattachedCandidate::NotApplicable, None);
        let Some(rotation) = self
            .session_for(key)
            .and_then(|session| session.rotation.as_ref())
        else {
            return not_applicable;
        };
        if rotation.state.phase() != RotationPhase::Recovering {
            return not_applicable;
        }
        let (Some(recovery), Some(attempt)) =
            (rotation.recovery.as_ref(), rotation.attempt.as_ref())
        else {
            return not_applicable;
        };
        // Not sent yet, a ticket still being issued, or a candidate this
        // owner already holds: not this decision's case.
        let Some(prepare_sent_at_ms) = recovery
            .prepare_sent_at_ms
            .filter(|_| rotation.pending_ticket.is_none() && rotation.candidate.is_none())
        else {
            return not_applicable;
        };
        // A ticket this owner is redeeming right now belongs to a candidate
        // that has reached it; its checks end by themselves, attaching the
        // candidate or rolling the ticket back.
        let ticket_consuming = self.tickets.values().any(|ticket| {
            ticket.is_candidate()
                && ticket.is_consuming()
                && ticket.tenant_id == key.tenant_id
                && ticket.device_id == key.device_id
                && ticket.session_id == key.session_id
                && ticket.epoch == key.epoch
                && ticket.connection_id == attempt.new_connection_id
        });
        let decision = unattached_candidate(
            &recovery.progress,
            ticket_consuming,
            UnattachedCandidateClock {
                attempt_no: recovery.attempt_no,
                maximum_attempts: u64::from(tunnel_protocol::rotation::MAX_RECOVERY_ATTEMPTS),
                prepare_sent_at_ms,
                episode_deadline_ms: recovery.episode_deadline_ms,
                window_ms: tunnel_protocol::rotation::unattached_recovery_window_ms(
                    rotation.state.config().recovery_timeout_ms,
                ),
                now_ms,
            },
        );
        let candidate =
            (decision == UnattachedCandidate::Abandon).then(|| attempt.new_connection_id.clone());
        (decision, candidate)
    }

    /// One maintenance tick's deadline decision for a session's rotation or
    /// recovery attempt: `Some(reason)` when the session has to close.
    ///
    /// A recovery candidate that has not attached is decided first (E1-33).
    /// While another attempt still fits in the episode, the attempt deadline
    /// does not end the episode (`Waiting`); the wait ends at the attempt's
    /// window, which is before the episode deadline, and the decision is
    /// taken again on every tick.  When the window has run out the next
    /// attempt begins, and only a refusal to begin it closes the session.
    /// Every other situation is the ordinary attempt/episode deadline.
    pub(super) fn poll_recovery_and_rotation_deadline_at(
        &mut self,
        key: &SessionKey,
        now_ms: u64,
    ) -> Option<&'static str> {
        if self
            .session_for(key)
            .is_some_and(DeviceSession::settling_opens)
        {
            // No candidate has been announced yet. The old attempt's
            // handshake wake cannot restart or shorten this episode.
            return (!self.publish_recovery_when_ready(key, now_ms))
                .then_some("RECOVERY_START_FAILED");
        }
        match self.poll_unattached_recovery_candidate(key, now_ms) {
            (UnattachedCandidate::NotApplicable, _) => self
                .poll_rotation_deadline_at(key, now_ms)
                .then_some("ROTATION_DEADLINE_EXPIRED"),
            (UnattachedCandidate::Waiting, _) => None,
            (UnattachedCandidate::Abandon, candidate) => {
                let started = candidate.is_some_and(|connection_id| {
                    self.retry_recovery_after_candidate_loss(
                        key,
                        &connection_id,
                        CandidateLoss::NeverAttached,
                    )
                });
                tracing::info!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    started,
                    stage = "recovery_unattached_candidate_abandoned",
                );
                (!started).then_some("RECOVERY_CANDIDATE_FAILED")
            }
        }
    }

    /// Complete the coordinator side of the recovery closure handshake.  A
    /// recovery ticket is minted only after the connector's role-bound record
    /// matches the exact physical IDs captured before teardown and combines
    /// with the relay record under the immutable attempt context.
    pub(super) async fn handle_recovery_closed(
        &mut self,
        key: &SessionKey,
        closed: RecoveryClosed,
    ) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        let Some(rotation) = session.rotation.as_ref() else {
            return;
        };
        let Some(attempt) = rotation.attempt.as_ref().cloned() else {
            return;
        };
        let Some(recovery) = rotation.recovery.as_ref() else {
            return;
        };
        if rotation.state.phase() != RotationPhase::Recovering
            || closed.attempt != attempt
            || closed.episode_id != recovery.episode_id
            || closed.attempt_no != recovery.attempt_no
            || closed.reply_to != rotation.last_message_id
            || closed.closed_connection_ids != recovery.expected_closed_connection_ids
            || closed
                .verify_closure_digest(RecoverySide::Connector)
                .is_err()
            || recovery.progress.peer_closure_accepted()
        {
            return;
        }
        let Some(local_closed) = recovery.local_closed.as_ref() else {
            return;
        };
        let episode_id = recovery.episode_id.clone();
        let attempt_no = recovery.attempt_no;
        let Ok(combined_digest) = tunnel_protocol::combined_closure_digest(local_closed, &closed)
        else {
            return;
        };
        let remaining_ms = Self::recovery_remaining_ms(rotation, monotonic_millis());
        if remaining_ms == 0 {
            return;
        }
        if !self.local_tickets && session.owner_fencing.is_cluster() {
            let purpose = DataAttachmentPurpose::Recovery {
                episode_id: episode_id.clone(),
                attempt_no,
                closure_digest: combined_digest.clone(),
            };
            let catalog_purpose = "recovery".to_owned();
            let binding_digest = runtime::attachment_binding_digest(
                &session.owner,
                attempt.new_generation,
                &attempt.new_connection_id,
                &catalog_purpose,
            );
            let owner = session.owner.clone();
            let tenant_id = session.identity.tenant_id;
            let spki = session.identity.spki_fingerprint.clone();
            let command_tx = self.command_tx.clone();
            let catalog = self.catalog.clone();
            let key_for_task = key.clone();
            let attempt_for_task = attempt.clone();
            if let Some(session) = self.session_mut(key)
                && let Some(rotation) = session.rotation.as_mut()
                && let Some(recovery) = rotation.recovery.as_mut()
                && recovery
                    .progress
                    .on_event(RecoveryEvent::PeerClosureAccepted {
                        digest: combined_digest.clone(),
                    })
                    .is_ok()
            {
                rotation.pending_ticket = Some(Box::new(PendingCatalogTicket {
                    attempt: attempt.clone(),
                    purpose,
                    catalog_purpose,
                    binding_digest: binding_digest.clone(),
                    reply_to: closed.message_id.clone(),
                    request: None,
                }));
            } else {
                return;
            }
            let expires_at = Utc::now()
                + ChronoDuration::from_std(wire::TICKET_TTL)
                    .unwrap_or_else(|_| ChronoDuration::seconds(10));
            let cancel = self.options.shutdown.clone();
            self.spawn_background(async move {
                let result = catalog
                    .issue_attachment_ticket(&AttachmentTicketIssueRequest {
                        tenant_id,
                        device_id: key_for_task.device_id,
                        spki_fingerprint: spki,
                        owner,
                        generation: attempt_for_task.new_generation,
                        connection_id: attempt_for_task.new_connection_id.clone(),
                        purpose: "recovery".to_owned(),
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
            return;
        }
        let ticket = wire::random_token();
        let prepare = wire::rotate_prepare(
            &closed.message_id,
            attempt.clone(),
            DataAttachmentPurpose::Recovery {
                episode_id: episode_id.clone(),
                attempt_no,
                closure_digest: combined_digest.clone(),
            },
            &ticket,
            remaining_ms,
        );
        let Ok(encoded) = Self::encode_rotation_control(rotation, &prepare) else {
            return;
        };
        let prepare_message_id = prepare.message_id().to_owned();
        let (owner, spki, tenant_id, control_tx, budget) = (
            session.owner.clone(),
            session.identity.spki_fingerprint.clone(),
            session.identity.tenant_id,
            session.control_tx.clone(),
            session.queue_budget.clone(),
        );
        // The place comes first: a journaled PREPARE that is not in the queue
        // would never be sent.
        let Ok(slot) = reserve_control_slot(&control_tx, &budget, encoded) else {
            if let Some(session) = self.session_mut(key)
                && let Some(rotation) = session.rotation.as_mut()
                && let Some(recovery) = rotation.recovery.as_mut()
            {
                recovery.unanswered_closure = Some(Box::new(closed));
            }
            return;
        };
        if let Some(session) = self.session_mut(key)
            && let Some(rotation) = session.rotation.as_mut()
            && Self::complete_rotation_reply(rotation, &prepare, slot.text()).is_err()
        {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "recovery_journal_complete_prepare",
            );
            return;
        }
        let issued_at_wall = Utc::now();
        let expires_at_wall = issued_at_wall
            + ChronoDuration::from_std(wire::TICKET_TTL)
                .unwrap_or_else(|_| ChronoDuration::seconds(10));
        slot.send();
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
                kind: TicketKind::Candidate(DataAttachmentPurpose::Recovery {
                    episode_id: episode_id.clone(),
                    attempt_no,
                    closure_digest: combined_digest.clone(),
                }),
                catalog_purpose: String::new(),
                binding_digest: String::new(),
                locator_digest: String::new(),
                authority: TicketAuthority::Relay,
            },
        );
        if let Some(session) = self.session_mut(key)
            && let Some(rotation) = session.rotation.as_mut()
            && let Some(recovery) = rotation.recovery.as_mut()
            && recovery
                .progress
                .on_event(RecoveryEvent::PeerClosureAccepted {
                    digest: combined_digest,
                })
                .is_ok()
        {
            recovery.prepare_sent_at_ms = Some(monotonic_millis());
            rotation.prepare_message_id = prepare_message_id.clone();
            rotation.last_message_id = prepare_message_id;
            rotation.abort.reset();
            Self::clear_phase_message_ids(rotation);
        }
        self.arm_recovery_candidate_wake(key);
    }

    /// Send both immutable relay snapshots after the recovery candidate is
    /// authenticated.  Snapshot construction is bounded by the roster and
    /// happens before any candidate payload can be admitted.
    /// Send the SNAPSHOT pair for an attached candidate.  Nothing of it goes
    /// out while the control queue has no room for both; the maintenance tick
    /// then tries again.
    pub(super) fn start_recovery_snapshots(&mut self, key: &SessionKey) {
        let prepared = {
            let Some(session) = self.session_for(key) else {
                return;
            };
            let Some(rotation) = session.rotation.as_ref() else {
                return;
            };
            let Some(attempt) = rotation.attempt.clone() else {
                return;
            };
            let Some(recovery) = rotation.recovery.as_ref() else {
                return;
            };
            if rotation.state.phase() != RotationPhase::Recovering
                || !recovery.progress.candidate_attached()
                || rotation.candidate.is_none()
            {
                return;
            }
            let roster = recovery.roster.clone();
            let relay_entries = match [
                Self::recovery_local_entries(session, &roster, Direction::RelayToConnector),
                Self::recovery_local_entries(session, &roster, Direction::ConnectorToRelay),
            ] {
                [Ok(relay), Ok(connector)] => [relay, connector],
                _ => return,
            };
            let remaining_ms = Self::recovery_remaining_ms(rotation, monotonic_millis());
            if remaining_ms == 0 {
                return;
            }
            let encode = |direction: Direction| {
                let message = wire::resume(
                    &rotation.prepare_message_id,
                    attempt.clone(),
                    &roster.snapshot_id,
                    ResumeStage::Snapshot,
                    direction,
                    relay_entries[direction.index()].clone(),
                    remaining_ms,
                );
                let encoded = Self::encode_rotation_control(rotation, &message).ok()?;
                Some((message.message_id().to_owned(), encoded))
            };
            let (Some(relay), Some(connector)) = (
                encode(Direction::RelayToConnector),
                encode(Direction::ConnectorToRelay),
            ) else {
                return;
            };
            let messages = [relay, connector];
            Some((
                attempt,
                roster,
                relay_entries,
                messages,
                session.control_tx.clone(),
                session.queue_budget.clone(),
            ))
        };
        let Some((attempt, roster, relay_entries, messages, control_tx, budget)) = prepared else {
            return;
        };
        let [(relay_id, relay_text), (connector_id, connector_text)] = messages;
        let Ok(slots) = reserve_control_pair(&control_tx, &budget, [relay_text, connector_text])
        else {
            return;
        };
        for slot in slots {
            slot.send();
        }
        if let Some(session) = self.session_mut(key)
            && let Some(rotation) = session.rotation.as_mut()
            && rotation.attempt.as_ref() == Some(&attempt)
            && let Some(recovery) = rotation.recovery.as_mut()
        {
            recovery.local_snapshots = relay_entries;
            recovery.resume_message_ids = [Some(relay_id), Some(connector_id.clone())];
            recovery.snapshot_reply_ids = [None, None];
            recovery.ready_snapshots = [Vec::new(), Vec::new()];
            recovery.ready_message_ids = [None, None];
            recovery.remote_snapshots = [HashMap::new(), HashMap::new()];
            recovery.ready_remote_snapshots = [HashMap::new(), HashMap::new()];
            recovery.replay = None;
            // Restart the READY exchange.  The guard above required an
            // attached candidate, and an activated attempt has given its
            // candidate up, so this is never refused.
            let _ = recovery.progress.on_event(RecoveryEvent::SnapshotsSent);
            // Frames held for an earlier attempt's snapshot arrived on a
            // candidate that attempt has released; return their charge.
            for (_, frame, charged) in std::mem::take(&mut recovery.unclassified_frames) {
                if let Some(stream) = session.streams.get_mut(&frame.frame().stream_id) {
                    release_m2_bytes(&session.queue_budget, stream, charged);
                }
            }
            rotation.last_message_id = connector_id;
            rotation.snapshot_id = roster.snapshot_id;
        }
    }

    /// Convert a connector RESUMED snapshot into a bounded map and ensure it
    /// is exactly the immutable stream roster.  This rejects omission,
    /// duplication and cross-stream injection before sequence reconciliation.
    pub(super) fn recovery_entries_map(
        entries: &[ResumeDirectionState],
        roster: &StreamRoster,
    ) -> Option<HashMap<u64, ResumeDirectionState>> {
        if entries.len() != roster.stream_ids.len() {
            return None;
        }
        let mut result = HashMap::with_capacity(entries.len());
        let mut previous = 0;
        for entry in entries {
            if entry.stream_id <= previous
                || roster.stream_ids.binary_search(&entry.stream_id).is_err()
                || result.insert(entry.stream_id, entry.clone()).is_some()
            {
                return None;
            }
            previous = entry.stream_id;
        }
        Some(result)
    }

    /// Reconcile again immediately before READY.  The initial SNAPSHOT pair
    /// is only a fence for retained replay; ACKs, windows, and peer-prefix
    /// replay may advance the local sequence state before the coordinator can
    /// commit candidate reception.  READY therefore carries a fresh cursor
    /// pair and is withheld while either direction still needs peer data.
    pub(super) fn send_recovery_ready(
        &mut self,
        key: &SessionKey,
    ) -> Result<RecoveryReadyProgress, RelayError> {
        let session = self.session_mut(key).ok_or(RelayError::NotFound)?;
        if !Self::drive_recovery_replay(session)? {
            return Ok(RecoveryReadyProgress::Pending);
        }
        let prepared = {
            let Some(session) = self.session_for(key) else {
                return Err(RelayError::NotFound);
            };
            let Some(rotation) = session.rotation.as_ref() else {
                return Err(RelayError::Conflict("recovery state is unavailable"));
            };
            let Some(recovery) = rotation.recovery.as_ref() else {
                return Err(RelayError::Conflict("recovery state is unavailable"));
            };
            if rotation.state.phase() != RotationPhase::Recovering
                || recovery.snapshot_reply_ids.iter().any(Option::is_none)
                || !recovery.progress.is_resuming()
                // Do not build the pair for each inbound frame while it cannot
                // go out.  The maintenance tick looks again.
                || (session.control_tx.capacity() < 2 && !session.control_tx.is_closed())
            {
                return Ok(RecoveryReadyProgress::Pending);
            }
            let Some(attempt) = rotation.attempt.clone() else {
                return Err(RelayError::Conflict("recovery attempt is unavailable"));
            };
            let roster = recovery.roster.clone();
            let remote_snapshots = recovery.remote_snapshots.clone();
            let sources = recovery
                .snapshot_reply_ids
                .clone()
                .map(|value| value.unwrap_or_else(|| rotation.prepare_message_id.clone()));
            let mut entries = [
                Vec::with_capacity(roster.stream_ids.len()),
                Vec::with_capacity(roster.stream_ids.len()),
            ];
            for stream_id in &roster.stream_ids {
                let Some(stream) = session.streams.get(stream_id) else {
                    return Err(RelayError::Conflict(
                        "recovery roster stream is unavailable",
                    ));
                };
                let Some(relay_entry) = remote_snapshots[0].get(stream_id) else {
                    return Ok(RecoveryReadyProgress::Pending);
                };
                let Some(connector_entry) = remote_snapshots[1].get(stream_id) else {
                    return Ok(RecoveryReadyProgress::Pending);
                };
                let snapshot = stream.sequence.snapshot();
                // These are the immutable obligations established by the
                // initial pair.  Do not feed stale peer snapshots back into
                // `reconcile`: ACKs received after SNAPSHOT are legitimate
                // progress, not an ACK regression.
                for (direction, remote) in [
                    (Direction::RelayToConnector, relay_entry),
                    (Direction::ConnectorToRelay, connector_entry),
                ] {
                    let local = snapshot.direction(direction);
                    if local.recv_contiguous < remote.last_emitted
                        || local.peer_acked < local.last_emitted
                    {
                        // The peer prefix or our sender ACK obligation is not
                        // complete yet.  Housekeeping and retained replay are
                        // handled by the normal candidate path; retry here
                        // after each accepted frame.
                        return Ok(RecoveryReadyProgress::Pending);
                    }
                }
                entries[0].push(
                    tunnel_protocol::rotation_control::ResumeDirectionState::from_sequence_snapshot(
                        *stream_id,
                        snapshot.direction(Direction::RelayToConnector),
                    )
                    .map_err(|error| RelayError::Protocol(error.to_string()))?,
                );
                entries[1].push(
                    tunnel_protocol::rotation_control::ResumeDirectionState::from_sequence_snapshot(
                        *stream_id,
                        snapshot.direction(Direction::ConnectorToRelay),
                    )
                    .map_err(|error| RelayError::Protocol(error.to_string()))?,
                );
            }
            let remaining_ms = Self::recovery_remaining_ms(rotation, monotonic_millis());
            if remaining_ms == 0 {
                return Err(RelayError::Conflict("recovery deadline elapsed"));
            }
            let ready = |direction: Direction| {
                let index = direction.index();
                wire::resume(
                    &sources[index],
                    attempt.clone(),
                    &roster.snapshot_id,
                    ResumeStage::Ready,
                    direction,
                    entries[index].clone(),
                    remaining_ms,
                )
            };
            let messages = [
                ready(Direction::RelayToConnector),
                ready(Direction::ConnectorToRelay),
            ];
            let encode = |message| {
                Self::encode_rotation_control(rotation, message)
                    .map_err(|error| RelayError::Protocol(error.to_string()))
            };
            let texts = [encode(&messages[0])?, encode(&messages[1])?];
            Some((attempt, entries, messages, texts))
        };
        let Some((attempt, entries, messages, texts)) = prepared else {
            return Ok(RecoveryReadyProgress::Pending);
        };
        let Some(session) = self.session_mut(key) else {
            return Err(RelayError::NotFound);
        };
        let Some(rotation) = session.rotation.as_mut() else {
            return Err(RelayError::Conflict("recovery state is unavailable"));
        };
        if rotation.attempt.as_ref() != Some(&attempt) {
            return Ok(RecoveryReadyProgress::Pending);
        }
        if rotation.recovery.is_none() {
            return Err(RelayError::Conflict("recovery state is unavailable"));
        }
        // Both places come first: a journaled READY that is not in the queue
        // would never be sent.
        let slots = match reserve_control_pair(&session.control_tx, &session.queue_budget, texts) {
            Ok(slots) => slots,
            Err(QueueRefusal::Closed) => {
                return Err(RelayError::Overloaded("control queue is closed"));
            }
            Err(QueueRefusal::Full | QueueRefusal::Budget) => {
                return Ok(RecoveryReadyProgress::Pending);
            }
        };
        for (message, slot) in messages.iter().zip(&slots) {
            Self::complete_rotation_reply(rotation, message, slot.text())
                .map_err(|error| RelayError::Protocol(error.to_string()))?;
        }
        for slot in slots {
            slot.send();
        }
        let recovery = rotation.recovery.as_mut().expect("recovery checked above");
        recovery.ready_snapshots = entries;
        recovery.ready_message_ids = [
            Some(messages[0].message_id().to_owned()),
            Some(messages[1].message_id().to_owned()),
        ];
        recovery
            .progress
            .on_event(RecoveryEvent::ReadySent)
            .map_err(|_| RelayError::Conflict("recovery state is unavailable"))?;
        rotation.last_message_id = messages[1].message_id().to_owned();
        Ok(RecoveryReadyProgress::Sent)
    }

    pub(super) async fn handle_recovery_resumed(
        &mut self,
        key: &SessionKey,
        resumed: tunnel_protocol::rotation_control::Resumed,
    ) {
        let Some(session) = self.session_for(key) else {
            return;
        };
        let Some(rotation) = session.rotation.as_ref() else {
            return;
        };
        let Some(attempt) = rotation.attempt.as_ref() else {
            return;
        };
        let Some(recovery) = rotation.recovery.as_ref() else {
            return;
        };
        let index = resumed.direction.index();
        let expected_reply_to = match resumed.stage {
            ResumeStage::Snapshot => recovery.resume_message_ids[index].as_deref(),
            ResumeStage::Ready => recovery.ready_message_ids[index].as_deref(),
        }
        .unwrap_or_default();
        if rotation.state.phase() != RotationPhase::Recovering
            || resumed.attempt != *attempt
            || resumed.snapshot_id != recovery.roster.snapshot_id
            || resumed.reply_to != expected_reply_to
        {
            return;
        }
        let Some(entries) = Self::recovery_entries_map(&resumed.entries, &recovery.roster) else {
            return;
        };
        match resumed.stage {
            ResumeStage::Snapshot => {
                // The empty roster is valid. Key duplicate detection by the
                // retained reply id, otherwise the first empty RESUMED is
                // mistaken for a duplicate and READY is never sent.
                if recovery.snapshot_reply_ids[index].is_some() {
                    if recovery.remote_snapshots[index] != entries {
                        return;
                    }
                    return;
                }
                if !recovery.remote_snapshots[index].is_empty() {
                    return;
                }
                let reply_id = resumed.message_id.clone();
                if let Some(session) = self.session_mut(key)
                    && let Some(rotation) = session.rotation.as_mut()
                    && let Some(recovery) = rotation.recovery.as_mut()
                {
                    recovery.remote_snapshots[index] = entries;
                    recovery.snapshot_reply_ids[index] = Some(reply_id);
                }
                if resumed.direction == Direction::ConnectorToRelay {
                    self.classify_unclassified_recovery_frames(key).await;
                }
                let snapshot_ready = self.session_for(key).is_some_and(|session| {
                    session
                        .rotation
                        .as_ref()
                        .and_then(|rotation| rotation.recovery.as_ref())
                        .is_some_and(|recovery| {
                            recovery.snapshot_reply_ids.iter().all(Option::is_some)
                        })
                });
                if snapshot_ready {
                    self.prepare_recovery_plans(key).await;
                }
            }
            ResumeStage::Ready => {
                if !recovery.progress.awaits_remote_ready(index) {
                    return;
                }
                if let Some(session) = self.session_mut(key)
                    && let Some(rotation) = session.rotation.as_mut()
                    && let Some(recovery) = rotation.recovery.as_mut()
                    && recovery
                        .progress
                        .on_event(RecoveryEvent::RemoteReady(index))
                        .is_ok()
                {
                    recovery.ready_remote_snapshots[index] = entries;
                }
                let ready_pair = self.session_for(key).is_some_and(|session| {
                    session
                        .rotation
                        .as_ref()
                        .and_then(|rotation| rotation.recovery.as_ref())
                        .is_some_and(|recovery| recovery.progress.remote_ready_pair())
                });
                if !ready_pair {
                    return;
                }
                let verdicts = {
                    let Some(session) = self.session_for(key) else {
                        return;
                    };
                    let Some(rotation) = session.rotation.as_ref() else {
                        return;
                    };
                    let Some(recovery) = rotation.recovery.as_ref() else {
                        return;
                    };
                    let mut verdicts = Vec::with_capacity(recovery.roster.stream_ids.len());
                    let mut failed = false;
                    for stream_id in &recovery.roster.stream_ids {
                        let Some(stream) = session.streams.get(stream_id) else {
                            failed = true;
                            break;
                        };
                        let Some(relay_entry) = recovery.ready_remote_snapshots[0].get(stream_id)
                        else {
                            failed = true;
                            break;
                        };
                        let Some(connector_entry) =
                            recovery.ready_remote_snapshots[1].get(stream_id)
                        else {
                            failed = true;
                            break;
                        };
                        let peer = StreamSnapshot {
                            stream_id: *stream_id,
                            directions: [
                                relay_entry.to_direction_snapshot(),
                                connector_entry.to_direction_snapshot(),
                            ],
                        };
                        let Ok(plan) = stream.sequence.reconcile_ranges(&peer) else {
                            failed = true;
                            break;
                        };
                        if [Direction::RelayToConnector, Direction::ConnectorToRelay]
                            .into_iter()
                            .any(|direction| plan.peer_missing(direction).is_some())
                        {
                            failed = true;
                            break;
                        }
                        let Ok(verdict) = ValidatedRecovery::from_sequence_ranges(&plan) else {
                            failed = true;
                            break;
                        };
                        verdicts.push(verdict);
                    }
                    (!failed).then_some(verdicts)
                };
                let Some(verdicts) = verdicts else {
                    self.close_session(key, "RECOVERY_READY_CONFLICT").await;
                    return;
                };
                self.activate_recovery(key, verdicts).await;
            }
        }
    }

    /// Validate the whole pair before moving any cursor. An ACK may arrive
    /// while the candidate writer is full, so never reconcile the original
    /// snapshots a second time to rediscover the unsent suffix.
    pub(super) fn begin_recovery_replay(session: &mut DeviceSession) -> Result<(), RelayError> {
        let Some(rotation) = session.rotation.as_mut() else {
            return Ok(());
        };
        let Some(recovery) = rotation.recovery.as_mut() else {
            return Ok(());
        };
        if recovery.replay.is_some()
            || !recovery.progress.is_resuming()
            || recovery.snapshot_reply_ids.iter().any(Option::is_none)
            || rotation.candidate.is_none()
        {
            return Ok(());
        }
        let mut plans = BTreeMap::new();
        for id in &recovery.roster.stream_ids {
            let (Some(stream), Some(relay), Some(exit)) = (
                session.streams.get(id),
                recovery.remote_snapshots[0].get(id),
                recovery.remote_snapshots[1].get(id),
            ) else {
                return Err(RelayError::Conflict("recovery snapshot omitted stream"));
            };
            let peer = StreamSnapshot {
                stream_id: *id,
                directions: [relay.to_direction_snapshot(), exit.to_direction_snapshot()],
            };
            let ranges = stream
                .sequence
                .reconcile_ranges(&peer)
                .map_err(|error| RelayError::Protocol(error.to_string()))?;
            let verdict = ValidatedRecovery::from_sequence_ranges(&ranges)
                .map_err(|error| RelayError::Protocol(error.to_string()))?;
            plans.insert(*id, verdict);
        }
        let cursor = ReplayCursor::new_with_limit(
            &plans,
            Direction::RelayToConnector,
            session.max_roster_entries,
        )
        .map_err(|error| RelayError::Protocol(error.to_string()))?;
        // A final ACK may have died on the lost socket (M6-C163).
        // The authenticated receive cursors above cover exactly that prefix.
        for id in &recovery.roster.stream_ids {
            let stream = session.streams.get_mut(id).expect("validated roster");
            let before = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .replay_bytes();
            for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                let entry = &recovery.remote_snapshots[direction.index()][id];
                stream
                    .sequence
                    .apply_ack(direction, entry.recv_contiguous)
                    .map_err(|error| RelayError::Protocol(error.to_string()))?;
            }
            let after = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .replay_bytes();
            if before > after {
                release_m2_bytes(&session.queue_budget, stream, before - after);
            }
        }
        recovery.replay = Some(cursor);
        Ok(())
    }

    /// Return true only after every retained frame has been accepted by
    /// this candidate or covered by a cumulative ACK. No waits in the actor.
    pub(super) fn drive_recovery_replay(session: &mut DeviceSession) -> Result<bool, RelayError> {
        let Some(rotation) = session.rotation.as_mut() else {
            return Ok(false);
        };
        let now = monotonic_millis();
        if rotation.state.phase() != RotationPhase::Recovering
            || Self::recovery_remaining_ms(rotation, now) == 0
        {
            return Ok(false);
        }
        let (Some(recovery), Some(candidate), Some(attempt)) = (
            rotation.recovery.as_mut(),
            rotation.candidate.as_ref(),
            rotation.attempt.as_ref(),
        ) else {
            return Ok(false);
        };
        if !recovery.progress.is_resuming()
            || now >= recovery.episode_deadline_ms
            || candidate.context.generation != attempt.new_generation
            || candidate.context.connection_id != attempt.new_connection_id
        {
            return Ok(false);
        }
        let Some(cursor) = recovery.replay.as_mut() else {
            return Ok(false);
        };
        // Peers may replay in both directions at once. Keep room for feedback
        // without preventing the smallest writer from sending one frame.
        let reserve = CARRIER_FEEDBACK_SLOTS.min(candidate.tx.max_capacity().saturating_sub(1));
        for _ in 0..REPLAY_BATCH {
            let Some((id, sequence)) = cursor.pending() else {
                break;
            };
            let stream = session
                .streams
                .get(&id)
                .ok_or(RelayError::Conflict("retained replay stream disappeared"))?;
            let frame = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .retained_frame(sequence)
                .map_err(|error| RelayError::Protocol(error.to_string()))?;
            if let Some(frame) = frame {
                if candidate.tx.capacity() <= reserve {
                    break;
                }
                let encoded = frame
                    .encode_for_carrier(session.key.epoch, attempt.new_generation)
                    .map_err(|error| RelayError::Protocol(error.to_string()))?;
                if queue_replay(&candidate.tx, &session.queue_budget, encoded).is_err() {
                    break;
                }
                rotation.replayed_frames = rotation.replayed_frames.saturating_add(1);
                session.total_replayed_frames = session.total_replayed_frames.saturating_add(1);
            }
            cursor.advance();
        }
        Ok(cursor.pending().is_none())
    }

    /// Take the recovery step that a full control queue or candidate held
    /// back.  Either may drain without new inbound traffic.
    pub(super) async fn retry_recovery_step(&mut self, key: &SessionKey) {
        let Some(recovery) = self
            .session_mut(key)
            .and_then(|session| session.rotation.as_mut())
            .and_then(|rotation| rotation.recovery.as_mut())
        else {
            return;
        };
        if let Some(closed) = recovery.unanswered_closure.take() {
            self.handle_recovery_closed(key, *closed).await;
        } else if !recovery.progress.is_resuming() {
            // The READY pair is out, or no candidate is attached yet.
        } else if recovery.resume_message_ids.iter().all(Option::is_none) {
            self.start_recovery_snapshots(key);
        } else if recovery.replay.is_some() {
            self.prepare_recovery_plans(key).await;
        }
    }

    pub(super) async fn prepare_recovery_plans(&mut self, key: &SessionKey) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        if Self::begin_recovery_replay(session).is_err() {
            self.close_session(key, "RECOVERY_STATE_LOST").await;
            return;
        }
        if let Err(error) = self.send_recovery_ready(key) {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stage = "recovery_ready",
                error = %error,
            );
            self.close_session(key, "RECOVERY_READY_FAILED").await;
        }
    }

    /// Activate a recovered candidate only after both READY acknowledgements.
    /// Deferred candidate frames are released into sequence state afterwards,
    /// preserving the immutable snapshot verdicts used by the rotation model.
    pub(super) async fn activate_recovery(
        &mut self,
        key: &SessionKey,
        verdicts: Vec<ValidatedRecovery>,
    ) {
        let Some((attempt, peer_snapshots)) = self.session_for(key).and_then(|session| {
            let rotation = session.rotation.as_ref()?;
            let recovery = rotation.recovery.as_ref()?;
            Some((
                rotation.attempt.clone()?,
                recovery.ready_remote_snapshots.clone(),
            ))
        }) else {
            return;
        };
        let mut deferred = VecDeque::new();
        let mut sequence_state_lost = false;
        if let Some(session) = self.session_mut(key)
            && let Some(rotation) = session.rotation.as_mut()
            && let Some(recovery) = rotation.recovery.as_mut()
        {
            // Activation happens once, and only from the acknowledged READY
            // pair that `handle_recovery_resumed` checked before calling.
            if recovery
                .progress
                .on_event(RecoveryEvent::Activated)
                .is_err()
            {
                return;
            }
            // Latched before `reconcile_validated` below, which closes the
            // episode and clears the machine's own live reason.
            session.last_activated_recovery_reason = rotation
                .state
                .status()
                .recovery_reason
                .map(runtime::recovery_reason_name);
            deferred = std::mem::take(&mut recovery.deferred_frames);
            recovery.deferred_bytes = 0;
            for (stream_id, stream) in &mut session.streams {
                let Some(relay_entry) = peer_snapshots[0].get(stream_id) else {
                    continue;
                };
                let Some(connector_entry) = peer_snapshots[1].get(stream_id) else {
                    continue;
                };
                let peer = StreamSnapshot {
                    stream_id: *stream_id,
                    directions: [
                        relay_entry.to_direction_snapshot(),
                        connector_entry.to_direction_snapshot(),
                    ],
                };
                if stream.sequence.reconcile_ranges_and_apply(&peer).is_err() {
                    sequence_state_lost = true;
                    break;
                }
            }
        }
        if sequence_state_lost {
            self.close_session(key, "RECOVERY_STATE_LOST").await;
            return;
        }
        let recovery_ok = self.with_rotation_mut(key, |_session, rotation| {
            rotation
                .state
                .reconcile_validated(&attempt, verdicts, monotonic_millis())
                .map(|_| ())
                .map_err(|_| tunnel_protocol::rotation::RotationError::RecoveryReplayPending)
        });
        if recovery_ok.is_err() {
            self.close_session(key, "RECOVERY_STATE_LOST").await;
            return;
        }
        if let Some(session) = self.session_mut(key)
            && let Some(rotation) = session.rotation.as_mut()
            && let Some(candidate_carrier) = rotation.candidate.take()
        {
            session.active_carrier = Some(candidate_carrier);
            session.generation = attempt.new_generation;
            session.connection_id = attempt.new_connection_id.clone();
            {
                let generation = session.generation;
                session
                    .owed_acks
                    .retain(|_, owed| owed.generation == generation);
                if session.owed_acks.is_empty() {
                    session.flow_control_owed_deadline.clear();
                }
            }
            Self::retain_rotation_tombstone(rotation);
            rotation.recovery = None;
            rotation.attempt = None;
            rotation.attempt_deadline_ms = None;
            rotation.snapshot_id.clear();
            rotation.prepare_message_id.clear();
            rotation.last_message_id.clear();
            rotation.abort.reset();
            rotation.peer_message_id.clear();
            Self::clear_phase_message_ids(rotation);
            rotation.fences.clear();
            session.last_rotation = Instant::now();
        }
        for (carrier, frame, charged) in deferred {
            if let Some(session) = self.session_mut(key)
                && let Some(stream) = session.streams.get_mut(&frame.frame().stream_id)
            {
                release_m2_bytes(&session.queue_budget, stream, charged);
            }
            self.inbound_m2_held_frame(&carrier, frame, false).await;
        }
        // Use the same charged FIFO as a planned rotation. Only pop an
        // authorized head, transfer its charge once and keep FIN behind it.
        self.flush_frozen_writes(key);
        // A consumer read taken while no carrier was active could not
        // advertise the credit it released (M4-29), and an update queued on
        // the carrier that died was lost with it (M4-52): reissue each live
        // stream's whole credit, owed debt included, on the successor, or the
        // connector's next write waits for it forever.
        self.reissue_receive_credit_after_recovery(key);
        self.answer_late_resets(key);
    }

    /// Re-run every candidate frame held for the connector's
    /// connector-to-relay snapshot through the ordinary receive path, in
    /// arrival order, now that the snapshot can classify it (M4-48).  Each
    /// frame's hold charge is returned first, because the receive path
    /// charges it again.
    pub(super) async fn classify_unclassified_recovery_frames(&mut self, key: &SessionKey) {
        let held = {
            let Some(session) = self.session_mut(key) else {
                return;
            };
            let Some(recovery) = session
                .rotation
                .as_mut()
                .and_then(|rotation| rotation.recovery.as_mut())
            else {
                return;
            };
            let held = std::mem::take(&mut recovery.unclassified_frames);
            for (_, frame, charged) in &held {
                if let Some(stream) = session.streams.get_mut(&frame.frame().stream_id) {
                    release_m2_bytes(&session.queue_budget, stream, *charged);
                }
            }
            held
        };
        for (carrier, frame, _) in held {
            // Held frames arrived on a recovery candidate. Re-drive them as
            // candidate frames only while that carrier still is the
            // candidate; a frame from a candidate since released is stale and
            // is dropped, as a late frame from a closed carrier would be.
            let still_candidate = self.session_for(key).is_some_and(|session| {
                session
                    .rotation
                    .as_ref()
                    .and_then(|rotation| rotation.candidate.as_ref())
                    .is_some_and(|candidate| candidate.context == carrier.context())
            });
            if still_candidate {
                self.inbound_m2_held_frame(&carrier, frame, true).await;
            }
        }
    }

    pub(super) async fn handle_resumed(
        &mut self,
        key: &SessionKey,
        resumed: tunnel_protocol::rotation_control::Resumed,
    ) {
        self.handle_recovery_resumed(key, resumed).await;
    }

    pub(super) fn with_rotation_mut<T>(
        &mut self,
        key: &SessionKey,
        function: impl FnOnce(
            &mut DeviceSession,
            &mut RotationRuntime,
        ) -> Result<T, tunnel_protocol::rotation::RotationError>,
    ) -> Result<T, tunnel_protocol::rotation::RotationError> {
        let session = self
            .sessions
            .get_mut(&key.scope())
            .filter(|session| session.key == *key)
            .ok_or(tunnel_protocol::rotation::RotationError::Closed)?;
        let rotation = session
            .rotation
            .take()
            .ok_or(tunnel_protocol::rotation::RotationError::Closed)?;
        let (result, deadline_event) = {
            let mut rotation = rotation;
            let result = function(session, rotation.as_mut());
            let deadline_event = match &result {
                Err(tunnel_protocol::rotation::RotationError::DeadlineExpired {
                    now,
                    deadline,
                }) => RelayActor::rotation_deadline_event(key, &rotation, *now)
                    .filter(|event| event.deadline_ms == *deadline),
                _ => None,
            };
            session.rotation = Some(rotation);
            (result, deadline_event)
        };
        if let Some(event) = deadline_event {
            self.retain_rotation_deadline_event(event);
        }
        result
    }
}
