use super::*;

impl RecoveryRuntime {
    pub(super) fn peer_input(&self, stream_id: u64) -> Option<&ResumeDirectionState> {
        let position = self
            .begin
            .roster
            .stream_ids
            .binary_search(&stream_id)
            .ok()?;
        self.remote_snapshots[Direction::RelayToConnector.index()]
            .get(position)
            .filter(|entry| entry.stream_id == stream_id)
    }

    /// Replay and reconciliation have ended. Exact duplicate requests
    /// bind to the retained roster, progress IDs and the response journal.
    fn release_replay_state(&mut self) {
        self.local_snapshots = Default::default();
        self.remote_snapshots = Default::default();
        self.remote_ready_snapshots = Default::default();
        self.readiness = None;
        self.replay = None;
    }
}

impl M2Actor {
    pub(super) fn carrier_role(&self, key: &CarrierKey) -> CarrierRole {
        if self.active.key == *key {
            return CarrierRole::Active;
        }
        if self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            return CarrierRole::Candidate;
        }
        if self
            .retiring
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            return CarrierRole::Retiring;
        }
        if self.pending_candidate.as_ref().is_some_and(|pending| {
            pending.attempt.new_generation == key.generation
                && pending.attempt.new_connection_id == key.connection_id
        }) {
            return CarrierRole::PendingCandidate;
        }
        if self
            .pending_candidate_close
            .as_ref()
            .is_some_and(|(attempt, _)| {
                attempt.new_generation == key.generation
                    && attempt.new_connection_id == key.connection_id
            })
        {
            return CarrierRole::PendingCandidateClose;
        }
        if self.closed_for_recovery.contains_key(&key.connection_id) {
            return CarrierRole::RecoveryClosed;
        }
        CarrierRole::Unknown
    }

    /// Record only the first active-carrier terminal event while the session
    /// is still healthy.  Candidate/retiring events belong to a rotation
    /// attempt and must never be reported as the cause of a later recovery.
    pub(super) fn remember_recovery_trigger(
        &mut self,
        class: RecoveryTriggerClass,
        key: &CarrierKey,
    ) {
        if self.first_recovery_trigger.is_some()
            || self.recovery_requested
            || self.recovery.is_some()
            || self.rotation.phase() != RotationPhase::Active
        {
            return;
        }
        let role = self.carrier_role(key);
        if role != CarrierRole::Active {
            return;
        }
        self.first_recovery_trigger = Some(RecoveryTrigger {
            class,
            role,
            generation: key.generation,
        });
    }

    /// A recovery episode is beginning on the owner's word.  If this
    /// connector saw no terminal event on its active carrier first, the
    /// owner's announcement is what the episode's diagnostics name: an
    /// episode with no recorded cause loses the context of every later
    /// failure in it (measured on a hosted Linux run of the E1-33 held-cut
    /// gate, where the exit read only "bounded rotation state failure").
    pub(super) fn remember_owner_began_recovery(&mut self, generation: u64) {
        if self.first_recovery_trigger.is_none() {
            self.first_recovery_trigger = Some(RecoveryTrigger {
                class: RecoveryTriggerClass::OwnerBegan,
                role: CarrierRole::Active,
                generation,
            });
        }
    }

    pub(super) fn retained_recovery_detail(&self, detail: &str) -> String {
        self.first_recovery_trigger
            .map_or_else(|| detail.to_owned(), |trigger| trigger.append_to(detail))
    }

    pub(super) async fn handle_recovery_begin(
        &mut self,
        begin: RecoveryBegin,
    ) -> Result<(), ClientError> {
        if begin.attempt.session_id != self.session.session_id
            || begin.attempt.epoch != self.session.epoch
            || begin.attempt.owner_id.as_str() != self.owner_id.as_ref()
        {
            return Err(ClientError::Protocol(
                "RECOVERY_BEGIN session identity mismatch".to_owned(),
            ));
        }
        let now = self.now_ms();
        if begin.remaining_ms == 0
            || begin.remaining_ms > self.rotation.config().recovery_timeout_ms
        {
            return Err(ClientError::Protocol(
                "RECOVERY_BEGIN exceeds the local recovery budget".to_owned(),
            ));
        }
        // A completed episode is retained as a bounded tombstone.  An exact
        // retransmission gets the cached closure record; a mutation of that
        // episode/attempt is stale and cannot start another teardown.  A
        // different episode may begin only after that episode's successor
        // was activated, which is when its record moved here; it may begin
        // inside an ordinary rotation the successor has since started, and
        // then supersedes that attempt below (task row M6-C274: requiring
        // `Active` here ended the session on a second carrier loss that fell
        // inside a rotation).
        if let Some(completed) = self.completed_recovery.as_ref() {
            if begin.episode_id == completed.begin.episode_id {
                if begin == completed.begin {
                    if now >= completed.deadline_ms {
                        return Err(ClientError::Protocol(
                            "RECOVERY_BEGIN arrived after the retained episode deadline".to_owned(),
                        ));
                    }
                    self.resend_recovery_reply(&ControlMessage::RecoveryBegin(begin))?;
                    return Ok(());
                }
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed a completed recovery episode".to_owned(),
                ));
            }
            if self.rotation.phase() == RotationPhase::Recovering {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed while a recovery episode is active".to_owned(),
                ));
            }
            self.completed_recovery = None;
            self.control_journal = None;
        }
        if let Some(existing) = self.recovery.as_ref() {
            if begin.episode_id != existing.begin.episode_id
                || begin.roster != existing.begin.roster
            {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed the immutable episode roster".to_owned(),
                ));
            }
            if begin.attempt_no < existing.begin.attempt_no
                || (begin.attempt_no == existing.begin.attempt_no && begin != existing.begin)
                || begin.attempt_no > existing.begin.attempt_no.saturating_add(1)
            {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN attempt is not the current retry".to_owned(),
                ));
            }
            if begin.attempt_no > existing.begin.attempt_no
                && (begin.attempt.old_generation != existing.begin.attempt.old_generation
                    || begin.attempt.old_connection_id != existing.begin.attempt.old_connection_id)
            {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed the retained transport anchor".to_owned(),
                ));
            }
        }
        let previous_deadline = self.recovery.as_ref().map(|recovery| recovery.deadline_ms);
        let episode_deadline_ms = match previous_deadline {
            Some(deadline) => {
                if now >= deadline {
                    return Err(ClientError::Protocol(
                        "RECOVERY_BEGIN arrived after the retained episode deadline".to_owned(),
                    ));
                }
                // The retained absolute episode deadline is authoritative and
                // is returned unchanged, so a retry's remaining-duration
                // sample can never extend this endpoint's budget; it is
                // clamped here instead of failing the session.  The two
                // endpoints keep independent monotonic clocks, and each
                // attempt's RECOVERY_BEGIN is processed with its own latency
                // -- attempt one is the slowest, because this actor is still
                // releasing the lost carrier's reader/writer tasks while it
                // arrives.  Comparing a later sample against the remaining
                // budget therefore measures latency skew, not a coordinator
                // trying to win more time.  `remaining_ms` is still required
                // to be nonzero and within the protocol recovery bound above,
                // and an already-expired episode still fails closed.
                deadline
            }
            None => now
                .checked_add(begin.remaining_ms)
                .ok_or_else(|| ClientError::Protocol("recovery deadline overflow".to_owned()))?,
        };
        let observed = self.observe_recovery_message(
            &ControlMessage::RecoveryBegin(begin.clone()),
            episode_deadline_ms,
        )?;
        if !matches!(observed, JournalObservation::New) {
            if self
                .recovery
                .as_ref()
                .is_some_and(|recovery| recovery.begin == begin)
            {
                self.resend_recovery_reply(&ControlMessage::RecoveryBegin(begin))?;
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "RECOVERY_BEGIN duplicate has no matching retained state".to_owned(),
            ));
        }
        let previous_authenticated_closed_ids = if let Some(existing) = self.recovery.as_ref() {
            if self.rotation.phase() != RotationPhase::Recovering {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed an active recovery episode".to_owned(),
                ));
            }
            existing.authenticated_closed_connection_ids.clone()
        } else {
            BTreeSet::new()
        };
        let released_before_begin = self.released_recovery_connections.clone();

        // A recovery begin is the authenticated handoff point.  The state
        // machine must first enter Recovering, then every old carrier and
        // reserved candidate must be joined and released before the new
        // attempt is allocated.
        if self.rotation.phase() == RotationPhase::Active {
            self.rotation
                .transport_lost(&begin.attempt, now, RecoveryReason::OldTransportLost)
                .map_err(|error| {
                    ClientError::Protocol(format!("recovery transport loss rejected: {error}"))
                })?;
        } else if self.rotation.phase() != RotationPhase::Recovering {
            let current = self
                .rotation
                .attempt_status()
                .map(|a| a.identity.clone())
                .ok_or_else(|| {
                    ClientError::Protocol("recovery begin without a rotation anchor".to_owned())
                })?;
            self.rotation
                .transport_lost(&current, now, RecoveryReason::OldTransportLost)
                .map_err(|error| {
                    ClientError::Protocol(format!("recovery transport loss rejected: {error}"))
                })?;
        }

        self.discard_superseded_rotation_steps();
        let closed = self
            .close_all_carriers_for_recovery(self.actor_deadline(episode_deadline_ms))
            .await?;
        for (connection_id, evidence) in &closed {
            if released_before_begin.contains(connection_id) {
                continue;
            }
            self.rotation
                .close_for_recovery(connection_id.clone(), evidence.clone(), self.now_ms())
                .map_err(|error| {
                    ClientError::Protocol(format!("recovery closure rejected: {error}"))
                })?;
            self.released_recovery_connections
                .insert(connection_id.clone());
        }
        let mut closed_connection_ids = closed
            .keys()
            .filter(|connection_id| {
                !previous_authenticated_closed_ids.contains(connection_id.as_str())
            })
            .cloned()
            .collect::<Vec<_>>();
        if closed_connection_ids.len() > 2 {
            return Err(ClientError::Protocol(
                "recovery closure set exceeds the current physical bound".to_owned(),
            ));
        }
        closed_connection_ids.sort();
        // A new episode invalidates the previous reset marker.  The status
        // stream must describe the current attempt until a new fenced
        // successor crosses the activation boundary.
        self.last_recovery_reset_reason = None;
        self.last_recovery_successor = None;
        self.last_recovery_attempt = None;
        self.last_recovery_attempt_started_at_ms = None;
        self.last_recovery_attempt_deadline_ms = None;
        self.recovery = None;
        self.rotation
            .begin_recovery(
                begin.attempt.clone(),
                begin.roster.clone(),
                self.now_ms(),
                RecoveryReason::OldTransportLost,
                episode_deadline_ms,
            )
            .map_err(|error| ClientError::Protocol(format!("recovery begin rejected: {error}")))?;

        let local_snapshots = self.local_resume_snapshots(&begin.roster)?;
        let mut local_closed = RecoveryClosed {
            message_id: message_id(),
            reply_to: begin.message_id.clone(),
            attempt: begin.attempt.clone(),
            episode_id: begin.episode_id.clone(),
            attempt_no: begin.attempt_no,
            closed_connection_ids,
            closure_digest: String::new(),
        };
        local_closed.closure_digest = local_closed
            .closure_digest_for(RecoverySide::Connector)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let recovery = RecoveryRuntime {
            begin: begin.clone(),
            local_closed: local_closed.clone(),
            progress: RecoveryProgress::begun(),
            deadline_ms: episode_deadline_ms,
            authenticated_closed_connection_ids: previous_authenticated_closed_ids,
            local_snapshots,
            remote_snapshots: Default::default(),
            remote_ready_snapshots: Default::default(),
            readiness: None,
            replay: None,
            attempt_deadline_ms: None,
        };
        self.closed_for_recovery = closed;
        if self.recovery.is_none() {
            self.remember_owner_began_recovery(begin.attempt.old_generation);
        }
        self.recovery = Some(Box::new(recovery));
        self.recovery_requested = false;
        self.apply_admission(AdmissionEvent::Freeze);
        self.queue_recovery_response(&ControlMessage::RecoveryClosed(local_closed))?;
        self.publish_status();
        Ok(())
    }

    /// Recovery supersedes the ordinary rotation it interrupts: that attempt
    /// never reaches COMMIT, COMPLETE or ABORT, the three places its
    /// per-attempt runtime state is otherwise released, so it is released
    /// here (task row M6-C274).  Each item is one the next ordinary rotation
    /// or the deadline tick would otherwise read as its own:
    ///
    /// * a held QUIESCE.  The next rotation's QUIESCE is refused as a
    ///   "semantic duplicate" of it, or installing that rotation's candidate
    ///   re-applies it against the wrong attempt.  While it records a fence
    ///   barrier queued on the carrier that was lost, forget barriers skip
    ///   the active carrier and STREAM_FORGET never reclaims its stream;
    /// * a deferred ROTATE_RETIRE.  Recovery closes the old carrier itself
    ///   and attests it in RECOVERY_CLOSED; the next deadline tick would
    ///   retry the RETIRE against the recovery attempt and end the session;
    /// * the attempt's control journal and cached replies.  They are bound
    ///   to the superseded attempt, so the next rotation's ROTATE_PREPARE is
    ///   refused with "rotation journal attempt changed".  No tombstone is
    ///   kept: the owner sends nothing more for an attempt it has replaced
    ///   with RECOVERY_BEGIN on the same ordered control socket, and a
    ///   retained tombstone would refuse the next PREPARE until it expired.
    ///
    /// A retried RECOVERY_BEGIN passes through here again and finds nothing:
    /// no ordinary rotation can start inside an episode.
    pub(super) fn discard_superseded_rotation_steps(&mut self) {
        self.clear_quiesce_step();
        self.pending_retire = None;
        self.rotation_journal = None;
        self.rotation_journal_attempt = None;
        self.rotation_journal_deadline_ms = None;
    }

    pub(super) fn handle_recovery_closed(
        &mut self,
        closed: RecoveryClosed,
    ) -> Result<(), ClientError> {
        if self.recovery.is_none() {
            let Some(completed) = self.completed_recovery.as_ref() else {
                return Err(ClientError::Protocol(
                    "RECOVERY_CLOSED without RECOVERY_BEGIN".to_owned(),
                ));
            };
            if self.now_ms() >= completed.deadline_ms
                || closed.reply_to != completed.begin.message_id
                || closed.attempt != completed.begin.attempt
                || closed.episode_id != completed.begin.episode_id
                || closed.attempt_no != completed.begin.attempt_no
                || closed.closed_connection_ids != completed.local_closed.closed_connection_ids
            {
                return Err(ClientError::Protocol(
                    "RECOVERY_CLOSED changed the completed recovery episode".to_owned(),
                ));
            }
            closed
                .verify_closure_digest(RecoverySide::Relay)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            let deadline_ms = completed.deadline_ms;
            let observed = self
                .observe_recovery_message(&ControlMessage::RecoveryClosed(closed), deadline_ms)?;
            if !matches!(observed, JournalObservation::New) {
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "completed RECOVERY_CLOSED was not retained in the journal".to_owned(),
            ));
        }
        let Some(recovery) = self.recovery.as_ref() else {
            return Err(ClientError::Protocol(
                "RECOVERY_CLOSED without RECOVERY_BEGIN".to_owned(),
            ));
        };
        if closed.reply_to != recovery.begin.message_id
            || closed.attempt != recovery.begin.attempt
            || closed.episode_id != recovery.begin.episode_id
            || closed.attempt_no != recovery.begin.attempt_no
        {
            return Err(ClientError::Protocol(
                "RECOVERY_CLOSED context mismatch".to_owned(),
            ));
        }
        // The digest authenticates the peer's record, while the actor-owned
        // closure map proves which physical IDs this endpoint actually
        // allocated before teardown.  Require the peer to attest that exact
        // sorted set; accepting a digest for an extra, omitted, or duplicated
        // ID would let a failed candidate be silently dropped from the
        // bilateral closure proof.
        let mut expected_ids = recovery.local_closed.closed_connection_ids.clone();
        expected_ids.sort();
        let mut peer_ids = closed.closed_connection_ids.clone();
        peer_ids.sort();
        if peer_ids != expected_ids
            || expected_ids
                .iter()
                .any(|connection_id| !self.closed_for_recovery.contains_key(connection_id))
        {
            return Err(ClientError::Protocol(
                "RECOVERY_CLOSED physical connection set mismatch".to_owned(),
            ));
        }
        closed
            .verify_closure_digest(RecoverySide::Relay)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let observed = self.observe_recovery_message(
            &ControlMessage::RecoveryClosed(closed.clone()),
            recovery.deadline_ms,
        )?;
        if !matches!(observed, JournalObservation::New) {
            return Ok(());
        }
        let closed_message_id = {
            let recovery = self
                .recovery
                .as_mut()
                .expect("recovery context was checked above");
            if recovery.progress.peer_closed().is_some() {
                return Err(ClientError::Protocol(
                    "RECOVERY_CLOSED changed after acknowledgement".to_owned(),
                ));
            }
            let digest = combined_closure_digest(&closed, &recovery.local_closed)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            let message_id = closed.message_id.clone();
            recovery
                .authenticated_closed_connection_ids
                .extend(closed.closed_connection_ids.iter().cloned());
            recovery
                .progress
                .transition(RecoveryEvent::PeerClosed {
                    peer_closed: closed,
                    combined_digest: digest,
                })
                .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
            message_id
        };
        self.complete_recovery_message(&closed_message_id, &[])?;
        self.publish_status();
        Ok(())
    }

    pub(super) fn local_resume_snapshots(
        &self,
        roster: &tunnel_protocol::rotation_control::StreamRoster,
    ) -> Result<[Vec<ResumeDirectionState>; 2], ClientError> {
        let mut snapshots = std::array::from_fn(|_| Vec::with_capacity(roster.stream_ids.len()));
        for stream_id in &roster.stream_ids {
            let stream = self.streams.get(stream_id).ok_or_else(|| {
                ClientError::Protocol(format!(
                    "recovery roster contains unknown stream {stream_id}"
                ))
            })?;
            let snapshot = stream.sequence.snapshot();
            for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                let state = ResumeDirectionState::from_sequence_snapshot(
                    *stream_id,
                    snapshot.direction(direction),
                )
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
                snapshots[direction.index()].push(state);
            }
        }
        Ok(snapshots)
    }

    pub(super) fn handle_rotate_drained(
        &mut self,
        drained: RotateDrained,
    ) -> Result<(), ClientError> {
        let Some(current) = self.rotation.attempt_status() else {
            return Err(ClientError::Protocol(
                "ROTATE_DRAINED without an attempt".to_owned(),
            ));
        };
        if current.identity != &drained.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_DRAINED attempt mismatch".to_owned(),
            ));
        }
        if self.phase_ids.local_frozen.as_deref() != Some(drained.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_DRAINED reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.phase_ids.peer_drained.as_ref()
            && existing != &drained.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_DRAINED semantic duplicate changed message ID".to_owned(),
            ));
        }
        if self.rotation.phase() == RotationPhase::Committing {
            return Ok(());
        }
        self.rotation
            .drained(&drained.attempt, drained.proof, self.now_ms())
            .map_err(|error| ClientError::Protocol(format!("remote drain rejected: {error}")))?;
        self.phase_ids.peer_drained = Some(drained.message_id);
        self.publish_status();
        // The relay owns the session and is the sole commit coordinator.  A
        // connector records the second proof and waits for the owner's
        // ROTATE_COMMIT; emitting a commit here would be an unsolicited
        // control request (the relay has no connector-initiated commit arm)
        // and could race the owner's decision.
        Ok(())
    }

    pub(super) async fn handle_rotate_commit(
        &mut self,
        commit: RotateCommit,
    ) -> Result<(), ClientError> {
        let Some(current) = self.rotation.attempt_status() else {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT without an attempt".to_owned(),
            ));
        };
        if current.identity != &commit.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT attempt mismatch".to_owned(),
            ));
        }
        if self.phase_ids.local_drained.as_deref() != Some(commit.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.phase_ids.peer_committed.as_ref()
            && existing != &commit.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT semantic duplicate changed message ID".to_owned(),
            ));
        }
        if commit.snapshot_id
            != self
                .local_fence
                .as_ref()
                .map(|fence| fence.snapshot_id.as_str())
                .unwrap_or_default()
        {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT snapshot mismatch".to_owned(),
            ));
        }
        let candidate_matches = self.candidate.as_ref().is_some_and(|candidate| {
            candidate.key.matches(
                commit.attempt.new_generation,
                &commit.attempt.new_connection_id,
            )
        });
        if !candidate_matches {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT without matching candidate carrier".to_owned(),
            ));
        }
        // Flush any cumulative ACK/window debt while the old carrier is
        // still active.  If its bounded writer queue is temporarily full,
        // the debt remains attached to the carrier and the timer can finish
        // it after the carrier becomes retiring; it must never migrate to
        // the new generation.  A writer that has already closed is the
        // explicit handoff case: the candidate is still authoritative after
        // commit, and `reissue_active_receive_controls` below sends the
        // cumulative state there.  Other transport failures remain fatal.
        let active_key = self.active.key.clone();
        if let Err(error) = self.flush_pending_carrier_controls_for_key(&active_key)
            && !is_closed_data_writer(&error)
        {
            return Err(error);
        }
        self.rotation
            .commit(&commit.attempt, self.now_ms())
            .map_err(|error| ClientError::Protocol(format!("commit decision rejected: {error}")))?;
        self.rotation
            .committed(&commit.attempt, self.now_ms())
            .map_err(|error| {
                ClientError::Protocol(format!("candidate activation rejected: {error}"))
            })?;
        let candidate = self.candidate.take().ok_or_else(|| {
            ClientError::Protocol("ROTATE_COMMIT without candidate carrier".to_owned())
        })?;
        let old = std::mem::replace(&mut self.active, candidate);
        self.retiring = Some(old);
        // Reissue absolute receive state on the activated carrier.  The old
        // writer may have accepted a control frame into its bounded queue and
        // then failed before the peer observed it; retiring that carrier
        // without this replay would silently lose credit/ACK progress.
        self.reissue_active_receive_controls()?;
        self.clear_quiesce_step();
        self.pending_retire = None;
        // OPEN admission resumes at COMMIT, on the activated carrier, which is
        // when the owner resumes it too: the owner's admission freeze ends at
        // COMMITTED (`rotation_frozen` on the relay excludes `Retiring`, task
        // row M7-C37), and `RotationState::old_socket_closed` records that
        // "payload admission already resumed on the new generation at
        // COMMIT".  `committed()` has just moved the phase to `Retiring`, so
        // gating admission on `Active` (as `can_resume` does) kept it closed
        // until ROTATE_COMPLETE, and an OPEN the owner admitted inside that
        // window was refused `GOAWAY` "connector is draining" -- a
        // `503 DEVICE_REJECTED` for a consumer of a healthy session (task row
        // M7-C97).
        let resumed = matches!(
            self.rotation.phase(),
            RotationPhase::Active | RotationPhase::Retiring
        );
        self.rotation
            .retire(&commit.attempt, self.now_ms())
            .map_err(|error| {
                ClientError::Protocol(format!("retire transition rejected: {error}"))
            })?;
        self.phase_ids.peer_committed = Some(commit.message_id.clone());
        let response = ControlMessage::RotateCommitted(RotateCommitted {
            message_id: message_id(),
            reply_to: commit.message_id.clone(),
            attempt: commit.attempt,
            snapshot_id: commit.snapshot_id,
        });
        self.phase_ids.local_committed = Some(response.message_id().to_owned());
        self.send_rotation_reply(&commit.message_id, response)?;
        // docs/protocol.md "Scheduled handover" step 5: the connector sends
        // ROTATE_COMMITTED, *then* resumes its writer on the activated
        // carrier (task row M7-C98).  The owner enabled reception on that
        // carrier before it sent COMMIT, so a sequenced frame that overtakes
        // COMMITTED on the independent data socket is still received in
        // order.  The old carrier is retiring and is never written again.
        // Holding the writer until ROTATE_COMPLETE instead held every reply
        // of an OPEN admitted in `Retiring` for as long as the retirement
        // took -- up to the overlap deadline plus a handshake grace when the
        // connector's RETIRED is lost.
        // Admission and the writer resume together, here: nothing between the
        // phase check above and this point reads either.
        self.apply_admission(if resumed {
            AdmissionEvent::Resume
        } else {
            AdmissionEvent::Freeze
        });
        if resumed {
            self.resume_pending_outputs().await?;
        }
        self.publish_status();
        Ok(())
    }

    pub(super) fn handle_rotate_committed(
        &mut self,
        _committed: RotateCommitted,
    ) -> Result<(), ClientError> {
        Err(ClientError::Protocol(
            "connector received unexpected ROTATE_COMMITTED".to_owned(),
        ))
    }

    pub(super) async fn handle_rotate_prepare(
        &mut self,
        prepare: RotatePrepare,
    ) -> Result<(), ClientError> {
        if prepare.attempt.session_id != self.session.session_id
            || prepare.attempt.epoch != self.session.epoch
            || prepare.attempt.owner_id.as_str() != self.owner_id.as_ref()
            || prepare.attempt.old_generation != self.rotation.active_generation()
            || prepare.attempt.old_connection_id != self.rotation.active_connection_id()
        {
            return Err(ClientError::Protocol(
                "ROTATE_PREPARE identity mismatch".to_owned(),
            ));
        }
        if let Some(pending) = self.pending_candidate.as_ref() {
            if pending.attempt == prepare.attempt {
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "ROTATE_PREPARE changed while a candidate is pending".to_owned(),
            ));
        }
        // Scheduling the dial task and loading credentials consume the
        // PREPARE budget just like the network handshake and retry waits.
        let dial_started = tokio::time::Instant::now();
        let now = self.now_ms();
        let (recovery, candidate_deadline_ms) = match &prepare.attachment_purpose {
            DataAttachmentPurpose::RotationCandidate => {
                if self.recovery.is_some() || self.rotation.phase() != RotationPhase::Active {
                    return Err(ClientError::Protocol(
                        "ordinary ROTATE_PREPARE during retained recovery".to_owned(),
                    ));
                }
                let deadline_cap = self
                    .rotation_deadline_cap(now, prepare.remaining_ms)
                    .ok_or_else(|| {
                        ClientError::Protocol("rotation prepare deadline overflow".to_owned())
                    })?;
                let prepare_result = self
                    .rotation
                    .prepare_with_deadline_cap(prepare.attempt.clone(), now, deadline_cap)
                    .map_err(|error| {
                        ClientError::Protocol(format!("rotation prepare rejected: {error}"))
                    })?;
                if matches!(
                    prepare_result,
                    tunnel_protocol::rotation::PrepareResult::Coalesced
                ) {
                    return Ok(());
                }
                (false, deadline_cap)
            }
            DataAttachmentPurpose::Recovery {
                episode_id,
                attempt_no,
                closure_digest,
            } => {
                let Some(recovery) = self.recovery.as_ref() else {
                    return Err(ClientError::Protocol(
                        "recovery attachment without RECOVERY_BEGIN".to_owned(),
                    ));
                };
                let candidate_deadline =
                    bounded_candidate_deadline(now, prepare.remaining_ms, recovery.deadline_ms)?;
                if recovery.begin.attempt != prepare.attempt
                    || recovery.begin.episode_id != *episode_id
                    || recovery.begin.attempt_no != *attempt_no
                    || recovery.progress.combined_digest() != Some(closure_digest.as_str())
                    || prepare.reply_to != recovery.local_closed.message_id
                    || now >= candidate_deadline
                {
                    return Err(ClientError::Protocol(
                        "recovery attachment binding mismatch".to_owned(),
                    ));
                }
                self.rotation
                    .reserve_recovery_socket(now)
                    .map_err(|error| {
                        ClientError::Protocol(format!(
                            "recovery candidate reservation rejected: {error}"
                        ))
                    })?;
                if let Some(recovery) = self.recovery.as_mut() {
                    recovery
                        .progress
                        .transition(RecoveryEvent::Prepared {
                            prepare_message_id: prepare.message_id.clone(),
                        })
                        .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
                    recovery.attempt_deadline_ms = Some(candidate_deadline);
                }
                (true, candidate_deadline)
            }
        };
        let pending_attempt = prepare.attempt.clone();
        if !recovery && self.warms_candidates {
            self.candidate_warm = Some(CandidateWarm::new(prepare.attempt.clone()));
        }
        let pending_prepare_message_id = prepare.message_id.clone();
        self.rotation_prepare_message_id = Some(prepare.message_id.clone());
        self.phase_ids.clear();
        self.peer_fence = None;
        self.peer_fence_message_id = None;
        self.local_fence = None;
        self.sent_drain_proof = false;
        let config = self.config.clone();
        let transport = self.transport.clone();
        let attempt = Box::new(prepare.attempt);
        let ticket = prepare.attachment_ticket;
        let event_tx = self.events.clone();
        let cancellation = self.cancellation.clone();
        // A rotation candidate is dialled and redialled no later than this
        // connector's own candidate handshake deadline.  The PREPARE's
        // `remaining_ms` is the overlap budget, which is longer: past the
        // handshake deadline both endpoints have moved the attempt to
        // `Aborting`, so a dial still running then could only open a socket
        // nothing will use (task row E1-34; measured in
        // `verify-m7-trust-expiry`, where a redial was still pending 150 ms
        // after the connector's handshake deadline had frozen admission).
        // A recovery candidate has no handshake phase and keeps its own
        // deadline.
        let dial_deadline_ms = if recovery {
            candidate_deadline_ms
        } else {
            self.rotation
                .handshake_deadline_ms()
                .map_or(candidate_deadline_ms, |handshake| {
                    handshake.min(candidate_deadline_ms)
                })
        };
        let dial_timeout = Duration::from_millis(dial_deadline_ms.saturating_sub(now).max(1));
        #[cfg(test)]
        tests::c240_actor_loop::dial_budget(dial_timeout);
        let (deliver, opened) = oneshot::channel();
        let dial = tokio::spawn(async move {
            // M6-06: `candidate-dial` withholds the candidate in a
            // `test-hooks` build, pinning `preparing` until the owner aborts.
            if crate::rotation_hooks::holds("candidate-dial") {
                cancellation.cancelled().await;
                return;
            }
            let Some(tls) = transport else {
                let _ = send_carrier_event(
                    &event_tx,
                    ActorEvent::Data(CarrierEvent::CandidateFailed {
                        attempt,
                        refused_before_upgrade: false,
                    }),
                    &cancellation,
                )
                .await;
                return;
            };
            let control_url = match Url::parse(&config.relay_url) {
                Ok(url) => url,
                Err(_) => {
                    let _ = send_carrier_event(
                        &event_tx,
                        ActorEvent::Data(CarrierEvent::CandidateFailed {
                            attempt,
                            refused_before_upgrade: false,
                        }),
                        &cancellation,
                    )
                    .await;
                    return;
                }
            };
            let data_url = data_url_for(&control_url);
            // E1-34: a `429` or `503` answer to the upgrade itself is not
            // the loss of a candidate.  It is redialled with the same ticket
            // inside the sooner of this attempt's deadline and the ticket's
            // lifetime; see `candidate_redial`.  Every path that supersedes
            // the attempt aborts and joins this task first.
            // M7-C260: a recovery candidate that did not reach a relay is
            // redialled too.  A scheduled one is not: its old carrier still
            // works, and the owner is told at once (E1-41).
            let mut reach_within = candidate_redial::REACH;
            let (data_url, tls, ticket, stop) = (&data_url, &tls, &ticket, &cancellation);
            let socket = candidate_redial::dial_outcome(
                dial_started,
                || {
                    let mut dial = crate::reach::Dial {
                        reach_within: recovery.then_some(reach_within),
                        not_opened: None,
                    };
                    reach_within = reach_within.saturating_mul(2);
                    async move {
                        open_socket_noting_refusal(
                            data_url,
                            tls.clone(),
                            Some(ticket),
                            crate::DATA_SUBPROTOCOL,
                            MAX_FRAME_LEN,
                            stop,
                            &mut dial,
                        )
                        .await
                        .map_err(|_| {
                            dial.not_opened.filter(|reason| {
                                recovery || *reason != candidate_redial::NotOpened::Unreached
                            })
                        })
                    }
                },
                dial_timeout,
                &cancellation,
                crate::jitter_random,
            )
            .await;
            let event = match socket {
                Ok(socket) => {
                    if deliver.send(Box::new(socket)).is_err() {
                        return;
                    }
                    CarrierEvent::CandidateOpened { attempt }
                }
                Err(failure) => CarrierEvent::CandidateFailed {
                    attempt,
                    refused_before_upgrade: failure
                        == candidate_redial::DialFailure::RefusedBeforeUpgrade,
                },
            };
            let _ = send_carrier_event(&event_tx, ActorEvent::Data(event), &cancellation).await;
        });
        // Nothing above awaits, so the dial task cannot have delivered its
        // event before the candidate that owns it exists.
        self.pending_candidate = Some(PendingCandidate {
            attempt: pending_attempt,
            prepare_message_id: pending_prepare_message_id,
            recovery,
            deadline_ms: candidate_deadline_ms,
            local_addr: None,
            dial,
            opened,
            state: CandidateState::dialing(),
        });
        self.publish_status();
        Ok(())
    }

    pub(super) async fn handle_candidate_ready(
        &mut self,
        ready: DataReady,
    ) -> Result<(), ClientError> {
        let now = self.now_ms();
        if self.candidate_deadline_elapsed(now) {
            return self.expire_pending_candidate().await;
        }
        if self.is_park_wake_ready(&ready) {
            return self.finish_park_wake(ready).await;
        }
        let Some(pending) = self.pending_candidate.as_mut() else {
            // A recovery candidate can attach at the relay and then be lost
            // before its handshake response reaches this connector.  The
            // relay's DATA_READY for that exact released candidate is then
            // late, not foreign: it names a carrier this episode already
            // closed, so it is ignored and the retry proceeds.  Any other
            // readiness without a pending candidate remains a protocol
            // violation; the initial DATA_READY is consumed before the actor
            // starts and a stale readiness must not attach an untracked
            // socket.
            if self.is_released_recovery_candidate_ready(&ready) {
                return Ok(());
            }
            if self.is_closed_rotation_candidate_ready(&ready) {
                // Counted, so that a relay which attached a candidate this
                // connector had already given up is visible in the status
                // without a payload or a log line (task row E1-63, item 5).
                self.late_candidate_readiness_ignored =
                    self.late_candidate_readiness_ignored.saturating_add(1);
                self.publish_status();
                return Ok(());
            }
            return Err(ClientError::Protocol("unexpected DATA_READY".to_owned()));
        };
        ready
            .validate_context(
                &self.session.session_id,
                self.session.epoch,
                pending.attempt.new_generation,
                &pending.attempt.new_connection_id,
            )
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        if ready.reply_to != pending.prepare_message_id {
            return Err(ClientError::Protocol(
                "candidate DATA_READY reply_to mismatch".to_owned(),
            ));
        }
        // A repeated DATA_READY for the same candidate changes nothing.
        let _ = pending.state.transition(CandidateEvent::ReadyAcked);
        self.maybe_install_candidate(now).await
    }

    pub(super) async fn maybe_install_candidate(&mut self, now: u64) -> Result<(), ClientError> {
        let Some(pending) = self.pending_candidate.as_mut() else {
            return Ok(());
        };
        // Install precondition: the socket opened, the relay acknowledged it
        // with DATA_READY, and no candidate carrier is installed already.
        if !pending.state.is_installable() || self.candidate.is_some() {
            return Ok(());
        }
        // Either readiness event can sit behind actor work past the
        // handshake deadline, before the deadline tick. Use the same clock
        // sample for the check and the state transition. The old carrier
        // remains authoritative until the owner decides the abort.
        if !pending.recovery
            && (self.rotation.phase() == RotationPhase::Aborting
                || self
                    .rotation
                    .handshake_deadline_ms()
                    .is_some_and(|deadline| now >= deadline))
        {
            return self.expire_pending_candidate().await;
        }
        let attempt = pending.attempt.clone();
        let recovery = pending.recovery;
        let socket = pending
            .state
            .transition(CandidateEvent::Install)
            .ok()
            .flatten()
            .ok_or_else(|| ClientError::Protocol("candidate socket disappeared".to_owned()))?;
        let local_addr = socket_local_addr(&socket);
        if !recovery {
            self.rotation
                .candidate_ready(&attempt, now)
                .map_err(|error| {
                    ClientError::Protocol(format!("candidate readiness rejected: {error}"))
                })?;
        } else if self.rotation.phase() != RotationPhase::Recovering {
            return Err(ClientError::Protocol(
                "recovery candidate installed outside recovery phase".to_owned(),
            ));
        }
        let (sink, stream) = split_device_socket(*socket);
        let warm = self
            .candidate_warm
            .as_ref()
            .filter(|warm| !recovery && warm.attempt() == &attempt)
            .map(|warm| warm.halves(&self.warm_totals));
        let carrier = spawn_carrier(
            CarrierKey::new(attempt.new_generation, attempt.new_connection_id.clone()),
            sink,
            stream,
            self.events.clone(),
            self.cancellation.clone(),
            local_addr,
            warm,
        );
        self.candidate = Some(carrier);
        if recovery {
            // The candidate carrier is now installed.  Re-drive any recovery
            // snapshot work that deferred while control RESUME was ahead of
            // this data socket, then flush the snapshot replies it was
            // waiting to back with a real carrier.
            self.maybe_prepare_recovery_plans(true).await?;
        } else {
            self.apply_pending_quiesce()?;
        }
        self.publish_status();
        Ok(())
    }

    pub(super) fn handle_rotate_quiesce(
        &mut self,
        quiesce: RotateQuiesce,
    ) -> Result<(), ClientError> {
        if self.rotation_prepare_message_id.as_deref() != Some(quiesce.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_QUIESCE reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.quiesce.pending() {
            if existing.message_id != quiesce.message_id {
                return Err(ClientError::Protocol(
                    "ROTATE_QUIESCE semantic duplicate changed message ID".to_owned(),
                ));
            }
            if existing.attempt != quiesce.attempt {
                return Err(ClientError::Protocol(
                    "ROTATE_QUIESCE attempt changed while a barrier is pending".to_owned(),
                ));
            }
            return Ok(());
        }
        let pending_attempt_matches = self
            .pending_candidate
            .as_ref()
            .is_some_and(|pending| pending.attempt == quiesce.attempt);
        let candidate_attempt_matches = self.candidate.as_ref().is_some_and(|candidate| {
            candidate.key.matches(
                quiesce.attempt.new_generation,
                &quiesce.attempt.new_connection_id,
            )
        });
        if !pending_attempt_matches
            && !candidate_attempt_matches
            && (self.rotation.phase() == RotationPhase::Preparing
                || (self.rotation.phase() == RotationPhase::Aborting
                    && self.phase_ids.peer_abort.is_none()))
            && self
                .pending_candidate_close
                .as_ref()
                .is_some_and(|(closed, _)| closed == &quiesce.attempt)
        {
            // Task row M2-07: the candidate of this very attempt closed while
            // the owner's QUIESCE was already on the wire.  The owner has not
            // observed the close yet; it will, and its ROTATE_ABORT decides
            // the attempt.  Admission and old writes are already frozen by
            // `defer_candidate_abort`, and there is no candidate to barrier,
            // so the crossed QUIESCE is not applied and no actor state keeps
            // it.  The rotation journal already holds it as a pending entry
            // (observed before this handler runs), so a retransmission is a
            // pending duplicate; the owner's ABORT, or else the overlap
            // deadline, settles the attempt.
            // Failing the session here would turn a candidate loss the
            // protocol recovers from into a terminal protocol error.
            // A candidate that never completed an upgrade left admission
            // open (`defer_candidate_abort`); no QUIESCE can name it, since
            // the owner never saw its DATA_READY.  Should one arrive anyway,
            // restore the frozen state this branch relies on.
            self.apply_admission(AdmissionEvent::Freeze);
            return Ok(());
        }
        if self.rotation.phase() != RotationPhase::Preparing {
            return Err(ClientError::Protocol(
                "ROTATE_QUIESCE in the wrong phase".to_owned(),
            ));
        }
        if !pending_attempt_matches && !candidate_attempt_matches {
            return Err(ClientError::Protocol(
                "ROTATE_QUIESCE candidate identity mismatch".to_owned(),
            ));
        }
        self.apply_admission(AdmissionEvent::Freeze);
        self.quiesce_step(QuiesceEvent::Received(quiesce.clone()))?;
        self.apply_pending_quiesce()?;
        self.publish_status();
        Ok(())
    }

    /// Drive the QUIESCE sub-step; a transition it does not have is a
    /// protocol error rather than a silently torn step.
    pub(super) fn quiesce_step(
        &mut self,
        event: QuiesceEvent<RotateQuiesce>,
    ) -> Result<Option<RotateQuiesce>, ClientError> {
        self.quiesce.transition(event).map_err(|illegal| {
            ClientError::Protocol(format!(
                "rotation quiesce step rejected {} while {}",
                illegal.event, illegal.from
            ))
        })
    }

    /// COMMIT, COMPLETE, ABORT and RECOVERY_BEGIN end the QUIESCE sub-step
    /// from any state.
    pub(super) fn clear_quiesce_step(&mut self) {
        // `Clear` is legal from every state.
        let _ = self.quiesce.transition(QuiesceEvent::Clear);
    }

    /// Apply a queued QUIESCE only after the candidate has completed its
    /// authenticated DATA_READY exchange.  Control delivery can beat the
    /// socket reader event, so the immutable barrier is deliberately deferred
    /// until both pieces of readiness are owned by this actor.
    pub(super) fn apply_pending_quiesce(&mut self) -> Result<(), ClientError> {
        if !matches!(
            self.rotation.phase(),
            RotationPhase::Preparing | RotationPhase::Quiescing
        ) || self.candidate.is_none()
            || self.quiesce.pending().is_none()
            || self.has_pre_quiesce_forgets()
        {
            return Ok(());
        }
        let quiesce = self
            .quiesce
            .pending()
            .expect("pending quiesce checked")
            .clone();
        if self.rotation.phase() == RotationPhase::Preparing {
            self.rotation
                .quiesce(&quiesce.attempt, quiesce.roster, self.now_ms())
                .map_err(|error| {
                    ClientError::Protocol(format!("rotation quiesce rejected: {error}"))
                })?;
        }
        // A tick can follow the joined writer loss before RECOVERY_BEGIN.
        // The stand-in has no queue to fence. Leave the proof pending for
        // the owner to supersede, with the existing attempt deadline.
        if self.quiesce.barrier_queued() || is_recovery_placeholder(&self.active.key) {
            return Ok(());
        }
        let permit = match self.active.reserve_writer() {
            WriterReservation::Ready(permit) => permit,
            WriterReservation::Deferred => return Ok(()),
            WriterReservation::Closed => {
                return Err(ClientError::Transport {
                    scope: "active data writer",
                    detail: "unable to schedule immutable fence barrier: writer stopped".to_owned(),
                });
            }
        };
        // Barrier carries no payload and intentionally bypasses the byte
        // budget; its bounded queue permit still preserves frame ordering.
        permit.send(CarrierCommand::Barrier);
        self.quiesce_step(QuiesceEvent::BarrierQueued)?;
        Ok(())
    }

    pub(super) fn handle_barrier_complete(&mut self, key: &CarrierKey) -> Result<(), ClientError> {
        let forget_barrier = self.mark_pending_forget_barrier_complete(key);
        if self.active.key != *key {
            self.complete_pending_stream_forgets(key)?;
            if !self.has_pre_quiesce_forgets() {
                self.apply_pending_quiesce()?;
            }
            return Ok(());
        }

        // An active barrier is a rotation fence only while `barrier_queued` is
        // set.  Forget barriers are queued after that fence has drained, and
        // must never consume a pending QUIESCE as if they were the immutable
        // rotation fence.
        if !self.quiesce.barrier_queued() {
            if forget_barrier {
                self.complete_pending_stream_forgets(key)?;
                if !self.has_pre_quiesce_forgets() {
                    self.apply_pending_quiesce()?;
                }
            }
            return Ok(());
        }

        self.quiesce_step(QuiesceEvent::BarrierDrained)?;
        if self.has_pre_quiesce_forgets() {
            // STREAM_FORGET may arrive after the rotation barrier was queued.
            // The physical barrier has drained, but the stream must be removed
            // before taking the immutable roster snapshot.  Keep QUIESCE
            // pending and retry the forget barriers first.
            self.retry_pending_forget_barriers()?;
            return Ok(());
        }

        let Some(quiesce) = self.quiesce_step(QuiesceEvent::Applied)? else {
            return Ok(());
        };
        let now = self.now_ms();
        let entries = quiesce
            .roster
            .stream_ids
            .iter()
            .map(|stream_id| {
                let last = self
                    .streams
                    .get(stream_id)
                    .map(|stream| {
                        stream
                            .sequence
                            .direction(Direction::ConnectorToRelay)
                            .last_emitted()
                    })
                    .unwrap_or(0);
                StreamFence::new(*stream_id, Direction::ConnectorToRelay, last)
            })
            .collect::<Vec<_>>();
        let snapshot = FenceSnapshot::new(quiesce.roster.snapshot_id.clone(), entries);
        let fence = Arc::new(snapshot.clone());
        self.rotation
            .frozen_shared(
                &quiesce.attempt,
                Arc::clone(&fence),
                Direction::ConnectorToRelay,
                now,
            )
            .map_err(|error| ClientError::Protocol(format!("local freeze rejected: {error}")))?;
        self.local_fence = Some(fence);
        let response = ControlMessage::RotateFrozen(RotateFrozen {
            message_id: message_id(),
            reply_to: quiesce.message_id.clone(),
            attempt: quiesce.attempt,
            snapshot,
        });
        self.phase_ids.local_frozen = Some(response.message_id().to_owned());
        self.send_rotation_reply(&quiesce.message_id, response)?;
        self.maybe_send_drain_proof()?;
        self.publish_status();
        Ok(())
    }

    pub(super) fn handle_rotate_frozen(&mut self, frozen: RotateFrozen) -> Result<(), ClientError> {
        if self.phase_ids.local_frozen.as_deref() != Some(frozen.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_FROZEN reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.peer_fence_message_id.as_ref()
            && existing != &frozen.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_FROZEN semantic duplicate changed message ID".to_owned(),
            ));
        }
        let now = self.now_ms();
        let fence = Arc::new(frozen.snapshot);
        self.rotation
            .frozen_shared(
                &frozen.attempt,
                Arc::clone(&fence),
                Direction::RelayToConnector,
                now,
            )
            .map_err(|error| ClientError::Protocol(format!("peer freeze rejected: {error}")))?;
        self.peer_fence = Some(fence);
        self.peer_fence_message_id = Some(frozen.message_id);
        self.maybe_send_drain_proof()?;
        self.publish_status();
        Ok(())
    }

    pub(super) fn maybe_send_drain_proof(&mut self) -> Result<(), ClientError> {
        if self.sent_drain_proof || self.rotation.phase() != RotationPhase::Draining {
            return Ok(());
        }
        let Some(fence) = self.peer_fence.as_ref() else {
            return Ok(());
        };
        // A fresh carrier frame can retry this proof while another stream
        // is still behind its fence. Keep a blocked retry allocation-free.
        let received = |stream_id| {
            self.streams.get(&stream_id).map(|stream| {
                stream
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .recv_contiguous()
            })
        };
        for entry in &fence.entries {
            let ack = match received(entry.stream_id) {
                Some(cursor) => cursor,
                // Task row M6-C195: the owner fenced a stream this connector
                // holds no state for, at zero.  Two cases reach here: an OPEN
                // in the QUIESCE roster that this connector refused (its
                // REJECTED, `GOAWAY` once admission stopped, crossed the
                // owner's FROZEN), and an OPEN still waiting in the bounded
                // deferred-admission queue (`pending_open_queue`), which is
                // refused or admitted only after the freeze.  Either way the
                // owner emitted nothing on it below the fence, so there is
                // nothing to drain and the proof is `0` through `0`.  Waiting for a stream that will never
                // exist here withheld this proof until the overlap deadline:
                // the rotation froze admission for the whole budget and every
                // unary echo in the roster ended `unknown`.
                None if entry.last_emitted == 0 => 0,
                // A stream fenced above zero was dispatched, so this
                // connector admitted it; not holding it any more is not a
                // state this proof may paper over.  Keep waiting, bounded by
                // the overlap deadline.
                None => return Ok(()),
            };
            if ack < entry.last_emitted {
                return Ok(());
            }
        }
        // No yield or mutation separates validation and publication.
        let acks = fence
            .entries
            .iter()
            .map(|entry| {
                StreamAck::new(
                    entry.stream_id,
                    received(entry.stream_id).unwrap_or_default(),
                )
            })
            .collect();
        let digest = fence
            .digest_with_limit(self.max_roster_entries)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let proof = tunnel_protocol::rotation_control::DrainProof::new(
            fence.snapshot_id.clone(),
            digest,
            Direction::RelayToConnector,
            acks,
        );
        let attempt = self
            .rotation
            .attempt_status()
            .map(|a| a.identity.clone())
            .ok_or_else(|| ClientError::Protocol("missing rotation attempt".to_owned()))?;
        let reply_to = self
            .peer_fence_message_id
            .clone()
            .ok_or_else(|| ClientError::Protocol("missing peer freeze message".to_owned()))?;
        self.rotation
            .drained(&attempt, proof.clone(), self.now_ms())
            .map_err(|error| ClientError::Protocol(format!("local drain rejected: {error}")))?;
        self.sent_drain_proof = true;
        let request_id = reply_to.clone();
        let response = ControlMessage::RotateDrained(RotateDrained {
            message_id: message_id(),
            reply_to,
            attempt,
            proof,
        });
        self.phase_ids.local_drained = Some(response.message_id().to_owned());
        self.send_rotation_reply(&request_id, response)
    }

    pub(super) async fn handle_rotate_retire(
        &mut self,
        retire: RotateRetire,
    ) -> Result<(), ClientError> {
        let Some(current) = self.rotation.attempt_status() else {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE without an attempt".to_owned(),
            ));
        };
        if current.identity != &retire.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE attempt mismatch".to_owned(),
            ));
        }
        if self.phase_ids.local_committed.as_deref() != Some(retire.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.phase_ids.peer_retire.as_ref()
            && existing != &retire.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE semantic duplicate changed message ID".to_owned(),
            ));
        }
        if self.rotation.phase() != RotationPhase::Retiring {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE in the wrong phase".to_owned(),
            ));
        }
        if retire.snapshot_id
            != self
                .local_fence
                .as_ref()
                .map(|fence| fence.snapshot_id.as_str())
                .unwrap_or_default()
        {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE snapshot mismatch".to_owned(),
            ));
        }
        if self.rotation_journal_expired() {
            self.phase_ids.peer_retire = Some(retire.message_id);
            return self.force_retire_at_overlap_deadline().await;
        }
        self.flush_pending_carrier_controls()?;
        self.retry_pending_forget_barriers()?;
        if self.retiring.as_ref().is_some_and(|carrier| {
            !carrier.pending_controls.is_empty()
                || self.carrier_has_pending_forget_barrier(&carrier.key)
        }) {
            self.pending_retire = Some(retire);
            return Ok(());
        }
        let old = self
            .retiring
            .take()
            .ok_or_else(|| ClientError::Protocol("ROTATE_RETIRE without old carrier".to_owned()))?;
        let old_id = old.key.connection_id.clone();
        let evidence = close_carrier_by(old, self.rotation_close_deadline()).await;
        if !evidence.is_complete() {
            return Err(ClientError::Transport {
                scope: "retired data carrier",
                detail: "old data carrier closure was not confirmed".to_owned(),
            });
        }
        self.rotation
            .retired(
                &retire.attempt,
                RotationSide::Connector,
                evidence,
                self.now_ms(),
            )
            .map_err(|error| {
                ClientError::Protocol(format!("retirement evidence rejected: {error}"))
            })?;
        self.phase_ids.peer_retire = Some(retire.message_id.clone());
        if self.rotation_journal_expired() {
            // The close took until after the deadline: see
            // `force_retire_at_overlap_deadline`.
            self.publish_status();
            return Ok(());
        }
        let response = ControlMessage::RotateRetired(RotateRetired {
            message_id: message_id(),
            reply_to: retire.message_id.clone(),
            attempt: retire.attempt,
            snapshot_id: retire.snapshot_id,
            closed_connection_id: old_id,
        });
        self.phase_ids.local_retired = Some(response.message_id().to_owned());
        self.send_rotation_reply(&retire.message_id, response)?;
        self.publish_status();
        Ok(())
    }

    /// Force-close the lingering old carrier and submit this connector's own
    /// retirement evidence for `attempt`.
    ///
    /// This is the connector half of the absolute overlap deadline: unlike
    /// [`Self::handle_rotate_retire`] it never waits for pending carrier
    /// controls or forget barriers, because protocol.md is explicit that "no
    /// slow stream, retransmission, close handshake or duplicate message
    /// extends the budget".  It is a no-op when the carrier is already gone,
    /// so the deadline timer and a forced COMPLETE can both call it.
    pub(super) async fn force_close_retiring_carrier(
        &mut self,
        attempt: &RotationAttemptIdentity,
    ) -> Result<(), ClientError> {
        let Some(old) = self.retiring.take() else {
            return Ok(());
        };
        // A deferred RETIRE can no longer be answered on the ordinary path;
        // the forced closure replaces it.
        self.pending_retire = None;
        let evidence = close_carrier_by(old, tokio::time::Instant::now()).await;
        if !evidence.is_complete() {
            return Err(ClientError::Transport {
                scope: "forced retired data carrier",
                detail: "forced old data carrier closure was not confirmed".to_owned(),
            });
        }
        self.rotation
            .retired(attempt, RotationSide::Connector, evidence, self.now_ms())
            .map_err(|error| {
                ClientError::Protocol(format!("forced retirement evidence rejected: {error}"))
            })
    }

    /// The connector's own arm of the absolute overlap deadline.  The pure
    /// rotation machine latches `deadline_forced_retirement` in `Retiring` and
    /// leaves the phase alone so this runtime can release the old carrier.
    /// It sends no `ROTATE_RETIRED`, also for a RETIRE that had to wait: that
    /// reply would come after the deadline, where an owner from before
    /// M6-C860 ends the session.  The owner completes the attempt without it.
    pub(super) async fn force_retire_at_overlap_deadline(&mut self) -> Result<(), ClientError> {
        let Some(attempt) = self.rotation.attempt_status().map(|a| a.identity.clone()) else {
            return Ok(());
        };
        self.force_close_retiring_carrier(&attempt).await?;
        self.publish_status();
        Ok(())
    }

    pub(super) async fn retry_pending_retire(&mut self) -> Result<(), ClientError> {
        let Some(retire) = self.pending_retire.take() else {
            return Ok(());
        };
        self.flush_pending_carrier_controls()?;
        self.retry_pending_forget_barriers()?;
        if self.retiring.as_ref().is_some_and(|carrier| {
            !carrier.pending_controls.is_empty()
                || self.carrier_has_pending_forget_barrier(&carrier.key)
        }) {
            self.pending_retire = Some(retire);
            return Ok(());
        }
        self.handle_rotate_retire(retire).await
    }

    pub(super) fn handle_rotate_retired(
        &mut self,
        _retired: RotateRetired,
    ) -> Result<(), ClientError> {
        Err(ClientError::Protocol(
            "connector received unexpected ROTATE_RETIRED".to_owned(),
        ))
    }

    pub(super) async fn handle_rotate_complete(
        &mut self,
        complete: RotateComplete,
    ) -> Result<(), ClientError> {
        let Some(current) = self.rotation.attempt_status() else {
            return Err(ClientError::Protocol(
                "ROTATE_COMPLETE without an attempt".to_owned(),
            ));
        };
        if current.identity != &complete.attempt
            || complete.snapshot_id
                != self
                    .local_fence
                    .as_ref()
                    .map(|fence| fence.snapshot_id.as_str())
                    .unwrap_or_default()
        {
            return Err(ClientError::Protocol(
                "ROTATE_COMPLETE identity mismatch".to_owned(),
            ));
        }
        // protocol.md, reply-target table: "Owner COMPLETE | Connector
        // RETIRED; empty only for a forced completion whose connector RETIRED
        // never arrived".  The strict equality below is this endpoint's
        // anti-spoofing guard, so it is relaxed only for the forced shape the
        // wire permits, and only to the empty target or to the very message
        // this connector sent if its RETIRED crossed the owner's grace.  A
        // forced COMPLETE naming any other target is still refused.  The
        // attempt identity and snapshot checks above run first either way, so
        // a forced COMPLETE must still name the exact in-flight attempt
        // (session, epoch, owner, rotation, both generations and both
        // connection identifiers) and this connector's own fence snapshot.
        if complete.forced {
            if !complete.reply_to.is_empty()
                && self.phase_ids.local_retired.as_deref() != Some(complete.reply_to.as_str())
            {
                return Err(ClientError::Protocol(
                    "ROTATE_COMPLETE forced reply correlation mismatch".to_owned(),
                ));
            }
        } else if self.phase_ids.local_retired.as_deref() != Some(complete.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_COMPLETE reply correlation mismatch".to_owned(),
            ));
        }
        // protocol.md, Retire: "after a forced completion the owner's old
        // transport resources are already released, and a connector that still
        // holds its half is required by its own deadline to force-close it
        // before the next attempt".  Release it here so the attempt reaches
        // Active from this connector's own closure evidence rather than from
        // the owner's message alone.
        if complete.forced && self.rotation.phase() == RotationPhase::Retiring {
            self.force_close_retiring_carrier(&complete.attempt).await?;
        }
        if self.rotation.phase() == RotationPhase::Retiring {
            self.rotation
                .retired(
                    &complete.attempt,
                    RotationSide::Owner,
                    ClosureEvidence::closed(complete.attempt.old_connection_id.clone()),
                    self.now_ms(),
                )
                .map_err(|error| {
                    ClientError::Protocol(format!("complete retirement rejected: {error}"))
                })?;
        }
        if self.rotation.phase() != RotationPhase::Active {
            return Err(ClientError::Protocol(
                "ROTATE_COMPLETE did not activate carrier".to_owned(),
            ));
        }
        self.pending_candidate = None;
        self.peer_fence = None;
        self.peer_fence_message_id = None;
        self.local_fence = None;
        self.sent_drain_proof = false;
        self.clear_quiesce_step();
        self.pending_retire = None;
        self.phase_ids.clear();
        self.apply_admission(AdmissionEvent::Resume);
        self.rotations_completed = self.rotations_completed.saturating_add(1);
        self.complete_ready_stream_forgets()?;
        self.resume_pending_outputs().await?;
        self.report_active_loss()?;
        self.publish_status();
        Ok(())
    }

    pub(super) async fn handle_rotate_abort(
        &mut self,
        abort: RotateAbort,
    ) -> Result<(), ClientError> {
        if !abort.reply_to.is_empty() {
            return Err(ClientError::Protocol(
                "ROTATE_ABORT reply correlation mismatch".to_owned(),
            ));
        }
        let Some(current) = self.rotation.attempt_status() else {
            return Err(ClientError::Protocol(
                "ROTATE_ABORT without an attempt".to_owned(),
            ));
        };
        if current.identity != &abort.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_ABORT attempt mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.phase_ids.peer_abort.as_ref()
            && existing != &abort.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_ABORT semantic duplicate changed message ID".to_owned(),
            ));
        }
        let reason = if abort.reason.to_ascii_lowercase().contains("deadline") {
            RecoveryReason::Deadline
        } else {
            RecoveryReason::CandidateTransportLost
        };
        if self.rotation.phase() != RotationPhase::Aborting {
            self.rotation
                .receive_owner_abort(&abort.attempt, self.now_ms(), reason)
                .map_err(|error| ClientError::Protocol(format!("abort rejected: {error}")))?;
        }
        self.phase_ids.peer_abort = Some(abort.message_id.clone());
        self.apply_admission(AdmissionEvent::Freeze);
        let closure = if let Some((closed_attempt, evidence)) = self.pending_candidate_close.take()
        {
            if closed_attempt != abort.attempt {
                return Err(ClientError::Protocol(
                    "ROTATE_ABORT candidate closure attempt mismatch".to_owned(),
                ));
            }
            evidence
        } else {
            self.close_candidate_resources(self.rotation_close_deadline())
                .await
                .ok_or_else(|| ClientError::Transport {
                    scope: "candidate data carrier",
                    detail: "candidate closure was not evidenced".to_owned(),
                })?
        };
        if !closure.local_closed {
            return Err(ClientError::Transport {
                scope: "candidate data carrier",
                detail: "candidate local closure was not confirmed".to_owned(),
            });
        }
        self.rotation
            .aborted(
                &abort.attempt,
                RotationSide::Connector,
                closure.clone(),
                self.now_ms(),
            )
            .map_err(|error| {
                ClientError::Protocol(format!("candidate closure rejected: {error}"))
            })?;
        self.clear_quiesce_step();
        self.pending_retire = None;
        self.peer_fence_message_id = None;
        self.pending_candidate = None;
        // Keep the evidence until the owner's final ABORTED. If the owner
        // loses the old connection first, it sends RECOVERY_BEGIN instead,
        // and both sides then have to name this candidate as closed.
        self.pending_candidate_close = Some((abort.attempt.clone(), closure));
        let response = ControlMessage::RotateAborted(RotateAborted {
            message_id: message_id(),
            reply_to: abort.message_id.clone(),
            closed_connection_id: abort.attempt.new_connection_id.clone(),
            attempt: abort.attempt,
            reason: abort.reason,
        });
        let response_message_id = response.message_id().to_owned();
        self.phase_ids.pending_abort_reply = Some(response_message_id);
        self.send_rotation_reply(&abort.message_id, response)?;
        // The owner sends a final ROTATE_ABORTED after it records this
        // connector acknowledgement and its own candidate closure.  Keep
        // admission and old writes frozen until that owner-side evidence is
        // received and RotationState reaches Active.
        self.apply_admission(AdmissionEvent::Freeze);
        self.publish_status();
        Ok(())
    }

    pub(super) async fn handle_rotate_aborted(
        &mut self,
        aborted: RotateAborted,
    ) -> Result<(), ClientError> {
        let Some(current) = self.rotation.attempt_status() else {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED without an active abort attempt".to_owned(),
            ));
        };
        if current.identity != &aborted.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED attempt mismatch".to_owned(),
            ));
        }
        if self.rotation.phase() != RotationPhase::Aborting {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED outside the abort phase".to_owned(),
            ));
        }
        if self.phase_ids.pending_abort_reply.as_deref() != Some(aborted.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED reply correlation mismatch".to_owned(),
            ));
        }
        self.rotation
            .aborted(
                &aborted.attempt,
                RotationSide::Owner,
                ClosureEvidence::closed(aborted.closed_connection_id),
                self.now_ms(),
            )
            .map_err(|error| ClientError::Protocol(format!("ROTATE_ABORTED rejected: {error}")))?;
        if self.rotation.phase() != RotationPhase::Active {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED did not complete bilateral closure".to_owned(),
            ));
        }
        self.phase_ids.pending_abort_reply = None;
        self.pending_candidate_close = None;
        self.apply_admission(AdmissionEvent::Resume);
        self.complete_ready_stream_forgets()?;
        self.resume_pending_outputs().await?;
        self.report_active_loss()?;
        self.publish_status();
        Ok(())
    }

    pub(super) async fn handle_resume(&mut self, resume: Resume) -> Result<(), ClientError> {
        let index = resume.direction.index();
        let now = self.now_ms();
        let matches_roster = |ids: &[u64]| {
            resume
                .entries
                .iter()
                .map(|entry| entry.stream_id)
                .eq(ids.iter().copied())
        };
        if self.recovery.is_none() {
            let Some(completed) = self.completed_recovery.as_ref() else {
                return Err(ClientError::Protocol(
                    "RESUME without RECOVERY_BEGIN".to_owned(),
                ));
            };
            if now >= completed.deadline_ms
                || resume.attempt != completed.begin.attempt
                || resume.snapshot_id != completed.begin.roster.snapshot_id
                || resume.remaining_ms == 0
                || resume.remaining_ms > MAX_ROTATION_RECOVERY_TIMEOUT_MS
                || !matches_roster(&completed.begin.roster.stream_ids)
            {
                return Err(ClientError::Protocol(
                    "RESUME does not bind the completed recovery episode".to_owned(),
                ));
            }
            let known_message_id = match resume.stage {
                ResumeStage::Snapshot => {
                    completed.progress.snapshot_request_id(index)
                        == Some(resume.message_id.as_str())
                }
                ResumeStage::Ready => {
                    completed.progress.ready_request_id(index) == Some(resume.message_id.as_str())
                }
            };
            if !known_message_id {
                return Err(ClientError::Protocol(
                    "RESUME changed a completed recovery request".to_owned(),
                ));
            }
            let deadline_ms = completed.deadline_ms;
            let request = ControlMessage::Resume(resume);
            let observed = self.observe_recovery_message(&request, deadline_ms)?;
            if !matches!(observed, JournalObservation::New) {
                self.resend_recovery_reply(&request)?;
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "completed recovery request was not retained in the journal".to_owned(),
            ));
        }
        let (expected_stream_ids, valid_reply) = {
            let Some(recovery) = self.recovery.as_ref() else {
                return Err(ClientError::Protocol(
                    "RESUME without RECOVERY_BEGIN".to_owned(),
                ));
            };
            if let Some(mismatch) = resume_context_mismatch(&resume, recovery, now) {
                return Err(ClientError::Protocol(
                    self.retained_recovery_detail(mismatch.detail()),
                ));
            }
            let valid_reply = if resume.stage == ResumeStage::Snapshot {
                recovery
                    .progress
                    .prepare_message_id()
                    .is_some_and(|message_id| resume.reply_to == message_id)
            } else {
                recovery
                    .progress
                    .snapshot_reply_id(index)
                    .is_some_and(|message_id| message_id == resume.reply_to)
            };
            (&recovery.begin.roster.stream_ids, valid_reply)
        };
        if !valid_reply {
            return Err(ClientError::Protocol(
                "RESUME reply_to does not bind the recovery stage".to_owned(),
            ));
        }
        if !matches_roster(expected_stream_ids) {
            return Err(ClientError::Protocol(
                "RESUME entries do not match the immutable roster".to_owned(),
            ));
        }
        // Control input can win the select before the maintenance tick. An
        // expired candidate must not journal a new snapshot or emit replay.
        if self.recovery.as_ref().is_some_and(|recovery| {
            recovery
                .attempt_deadline_ms
                .is_some_and(|deadline| now >= deadline)
        }) {
            if self.pending_candidate.is_some() {
                return self.expire_pending_candidate().await;
            }
            return Err(ClientError::Transport {
                scope: "retained recovery",
                detail: self.retained_recovery_detail("recovery candidate phase deadline expired"),
            });
        }
        let deadline_ms = self
            .recovery
            .as_ref()
            .expect("recovery context was checked above")
            .deadline_ms;
        let request = ControlMessage::Resume(resume);
        if self.observe_recovery_message(&request, deadline_ms)? != JournalObservation::New {
            return self.resend_recovery_reply(&request);
        }
        let ControlMessage::Resume(resume) = request else {
            unreachable!("journaled a RESUME request")
        };
        let recovery = self
            .recovery
            .as_mut()
            .expect("recovery context checked above");
        let (request_id, entries) = match resume.stage {
            ResumeStage::Snapshot => (
                recovery.progress.snapshot_request_id(index),
                &mut recovery.remote_snapshots[index],
            ),
            ResumeStage::Ready => (
                recovery.progress.ready_request_id(index),
                &mut recovery.remote_ready_snapshots[index],
            ),
        };
        if let Some(existing) = request_id {
            if existing != resume.message_id || entries != &resume.entries {
                let detail = match resume.stage {
                    ResumeStage::Snapshot => "duplicate RESUME snapshot changed its message",
                    ResumeStage::Ready => "duplicate RESUME ready changed its message",
                };
                return Err(ClientError::Protocol(detail.to_owned()));
            }
            return self.resend_recovery_reply(&ControlMessage::Resume(resume));
        }
        let event = match resume.stage {
            ResumeStage::Snapshot => RecoveryEvent::SnapshotRequested {
                index,
                request_id: resume.message_id,
            },
            ResumeStage::Ready => RecoveryEvent::ReadyRequested {
                index,
                request_id: resume.message_id,
            },
        };
        recovery
            .progress
            .transition(event)
            .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
        *entries = resume.entries;
        match resume.stage {
            ResumeStage::Snapshot => self.maybe_prepare_recovery_plans(true).await,
            ResumeStage::Ready => self.maybe_finish_recovery().await,
        }
    }

    pub(super) fn handle_resumed(&mut self, _resumed: Resumed) -> Result<(), ClientError> {
        // RESUMED is connector-originated in the M2 recovery handshake.  A
        // peer-originated copy cannot advance any local state; accepting it
        // would make the two endpoints disagree about which side supplied a
        // snapshot or readiness proof.
        if self.recovery.is_some() {
            return Err(ClientError::Protocol(
                "connector received peer-originated RESUMED".to_owned(),
            ));
        }
        Err(ClientError::Protocol(
            "RESUMED without retained recovery".to_owned(),
        ))
    }

    pub(super) async fn maybe_prepare_recovery_plans(
        &mut self,
        queue_replay: bool,
    ) -> Result<(), ClientError> {
        let Some(recovery) = self.recovery.as_ref() else {
            return Ok(());
        };
        // A zero-entry roster still needs both authenticated SNAPSHOT
        // requests. Control can also overtake installation of this candidate.
        if queue_replay {
            let attempt = &recovery.begin.attempt;
            if !self.candidate.as_ref().is_some_and(|carrier| {
                carrier
                    .key
                    .matches(attempt.new_generation, &attempt.new_connection_id)
            }) || (0..2).any(|i| recovery.progress.snapshot_request_id(i).is_none())
            {
                return Ok(());
            }
            if recovery.replay.is_some() {
                return self.drive_recovery_replay();
            }
        }
        enum Preparation<'a> {
            Snapshot(ReplayBuilder<'a>),
            Ready(RecoveryReadiness),
        }
        let roster = &recovery.begin.roster;
        let (peer, mut preparation) = if queue_replay {
            let builder = ReplayBuilder::new(
                &roster.stream_ids,
                Direction::ConnectorToRelay,
                self.max_roster_entries,
            )
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
            (&recovery.remote_snapshots, Preparation::Snapshot(builder))
        } else {
            if !recovery.progress.both_ready_received() {
                return Err(ClientError::Protocol(
                    "recovery READY pair missing".to_owned(),
                ));
            }
            let check = self
                .rotation
                .recovery_readiness(&recovery.begin.attempt, roster)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            (&recovery.remote_ready_snapshots, Preparation::Ready(check))
        };
        let mut announcements: [Vec<tunnel_protocol::rotation_control::ReplayRange>; 2] =
            Default::default();
        for (position, &stream_id) in recovery.begin.roster.stream_ids.iter().enumerate() {
            let snapshot = |direction: Direction| {
                peer[direction.index()]
                    .get(position)
                    .filter(|entry| entry.stream_id == stream_id)
                    .map(ResumeDirectionState::to_direction_snapshot)
                    .ok_or_else(|| {
                        ClientError::Protocol(format!(
                            "recovery peer snapshot omitted stream {stream_id}"
                        ))
                    })
            };
            let peer_snapshot = StreamSnapshot {
                stream_id,
                directions: [
                    snapshot(Direction::RelayToConnector)?,
                    snapshot(Direction::ConnectorToRelay)?,
                ],
            };
            let stream = self.streams.get(&stream_id).ok_or_else(|| {
                ClientError::Protocol(format!(
                    "recovery roster contains unknown stream {stream_id}"
                ))
            })?;
            let ranges = stream
                .sequence
                .reconcile_ranges(&peer_snapshot)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            match &mut preparation {
                Preparation::Snapshot(builder) => {
                    let checked = builder
                        .push(&ranges)
                        .map_err(|error| ClientError::Protocol(error.to_string()))?;
                    for range in checked.into_iter().flatten() {
                        let entries = &mut announcements[range.direction.index()];
                        if entries.is_empty() {
                            entries.reserve_exact(roster.stream_ids.len() - position);
                        }
                        entries.push(tunnel_protocol::rotation_control::ReplayRange {
                            stream_id: range.stream_id,
                            direction: range.direction,
                            from: range.first_sequence,
                            through: range.last_sequence,
                        });
                    }
                }
                Preparation::Ready(check) => check
                    .push(&ranges)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?,
            }
        }
        let (cursor, readiness) = match preparation {
            Preparation::Snapshot(builder) => {
                for entries in &mut announcements {
                    if entries.capacity() > 2 * entries.len() {
                        entries.shrink_to_fit();
                    }
                }
                (
                    Some(
                        builder
                            .finish()
                            .map_err(|error| ClientError::Protocol(error.to_string()))?,
                    ),
                    None,
                )
            }
            Preparation::Ready(check) => (None, Some(check)),
        };
        // Every entry and replay range is valid. A rejected later stream
        // must never prune an earlier stream's retained prefix.
        for (position, &stream_id) in recovery.begin.roster.stream_ids.iter().enumerate() {
            let stream = self.streams.get_mut(&stream_id).expect("validated roster");
            for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                stream
                    .sequence
                    .apply_ack(direction, peer[direction.index()][position].recv_contiguous)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
            }
        }
        let recovery = self.recovery.as_mut().expect("recovery checked above");
        recovery.readiness = readiness;
        if let Some(cursor) = cursor {
            recovery.replay = Some(RecoveryReplay {
                cursor,
                announcements,
            });
            // Reserve the validated missing DATA only after applying the
            // peer's cumulative ACKs. A write parked before the snapshot
            // must not displace it, or be interrupted if it still fits.
            self.make_room_for_peer_replay().await?;
            self.drive_recovery_replay()?;
        }
        Ok(())
    }

    /// A refused reservation leaves the logical replay untouched. New
    /// candidate traffic and the deadline tick resume at the next sequence.
    pub(super) fn drive_recovery_replay(&mut self) -> Result<(), ClientError> {
        let (Some(recovery), Some(candidate)) = (&self.recovery, &self.candidate) else {
            return Ok(());
        };
        let attempt = &recovery.begin.attempt;
        let now = self.now_ms();
        if !candidate
            .key
            .matches(attempt.new_generation, &attempt.new_connection_id)
            || now >= recovery.deadline_ms
            || recovery
                .attempt_deadline_ms
                .is_some_and(|deadline| now >= deadline)
        {
            return Ok(());
        }
        if recovery.replay.is_none() {
            return Ok(());
        }
        // This turn may come from a timer or a candidate socket. Reserve
        // the same two-message headroom as the inbound control read gate.
        // Announce the immutable ranges before releasing any replay prefix.
        if (0..2).any(|i| !recovery.progress.snapshot_replied(i)) {
            if !self.control_read_ready() {
                return Ok(());
            }
            self.send_recovery_snapshot_replies()?;
        }
        let candidate = self.candidate.as_ref().expect("candidate checked above");
        for _ in 0..REPLAY_BATCH {
            let Some((id, sequence)) = self
                .recovery
                .as_ref()
                .and_then(|r| r.replay.as_ref())
                .and_then(|replay| replay.cursor.pending())
            else {
                break;
            };
            let stream = self.streams.get(&id).ok_or_else(|| {
                ClientError::Protocol("retained replay stream disappeared".to_owned())
            })?;
            let frame = stream
                .sequence
                .direction(Direction::ConnectorToRelay)
                .retained_frame(sequence)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            if let Some(frame) = frame {
                // Frozen output cannot drain until recovery finishes. As
                // on first transmission, FIN and RESET may use the existing
                // terminal reserve even when that output fills the bulk
                // budget. DATA must still leave both forms of headroom.
                let bulk = frame.kind == FrameKind::Data;
                let reserve = if bulk { M2_CARRIER_RESERVED_FRAMES } else { 0 };
                if candidate.tx.capacity() <= reserve {
                    break;
                }
                let room = if bulk {
                    self.ensure_retained_data_copy(frame.encoded_len(), None)
                } else {
                    self.ensure_retained_capacity_with_reserve(frame.encoded_len(), false)
                };
                if room.is_err() {
                    break;
                }
                let encoded = frame
                    .encode_for_carrier(self.session.epoch, candidate.key.generation)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                match self.send_reserved_carrier_bytes(&candidate.key, encoded, bulk) {
                    Ok(()) => {}
                    Err(ClientError::QueueLimit) => break,
                    Err(error) => return Err(error),
                }
            }
            self.recovery
                .as_mut()
                .and_then(|r| r.replay.as_mut())
                .expect("cursor supplied this sequence")
                .cursor
                .advance();
        }
        Ok(())
    }

    /// Journal the same encoding the writer will use. A refused journal
    /// entry must not publish a new attestation. Only advance the phase
    /// when the control queue or its bounded spill has accepted the reply.
    fn queue_recovery_response(&mut self, message: &ControlMessage) -> Result<(), ClientError> {
        let request_id = message
            .reply_to()
            .ok_or_else(|| ClientError::Protocol("missing recovery request id".to_owned()))?;
        let now = self.now_ms();
        let encoded = Self::journal_reply(
            self.control_journal.as_mut(),
            request_id,
            message,
            self.max_roster_entries,
            now,
        )?;
        self.send_critical_message(encoded, None)?;
        let ControlMessage::Resumed(reply) = message else {
            // RECOVERY_CLOSED has no direction or snapshot phase.
            return Ok(());
        };
        let index = reply.direction.index();
        let event = match reply.stage {
            ResumeStage::Snapshot => RecoveryEvent::SnapshotReplied {
                index,
                reply_id: reply.message_id.clone(),
                reply: (),
            },
            ResumeStage::Ready => RecoveryEvent::ReadyReplied { index, reply: () },
        };
        self.recovery
            .as_mut()
            .expect("active recovery")
            .progress
            .transition(event)
            .map_err(|illegal| ClientError::Protocol(illegal.detail()))
    }

    pub(super) fn send_recovery_snapshot_replies(&mut self) -> Result<(), ClientError> {
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let index = direction.index();
            let recovery = self.recovery.as_mut().expect("replay prepared");
            if recovery.progress.snapshot_replied(index) {
                continue;
            }
            let reply_to = recovery
                .progress
                .snapshot_request_id(index)
                .ok_or_else(|| ClientError::Protocol("recovery SNAPSHOT missing".to_owned()))?;
            let replay = std::mem::take(
                &mut recovery
                    .replay
                    .as_mut()
                    .expect("prepared snapshot")
                    .announcements[index],
            );
            let message = ControlMessage::Resumed(Resumed {
                message_id: message_id(),
                reply_to: reply_to.to_owned(),
                attempt: recovery.begin.attempt.clone(),
                snapshot_id: recovery.begin.roster.snapshot_id.clone(),
                stage: ResumeStage::Snapshot,
                direction,
                entries: std::mem::take(&mut recovery.local_snapshots[index]),
                replay,
            });
            // Lend the frozen roster to the synchronous encoder. Restore it
            // before propagating any refusal. The activation checks still
            // need those exact fences even if a later send must be retried.
            let queued = self.queue_recovery_response(&message);
            let ControlMessage::Resumed(reply) = message else {
                unreachable!()
            };
            let recovery = self.recovery.as_mut().expect("replay prepared");
            recovery.local_snapshots[index] = reply.entries;
            if let Err(error) = queued {
                recovery
                    .replay
                    .as_mut()
                    .expect("prepared snapshot")
                    .announcements[index] = reply.replay;
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn recovery_obligations_satisfied(&self) -> bool {
        let Some(recovery) = self.recovery.as_ref() else {
            return false;
        };
        for (position, stream_id) in recovery.begin.roster.stream_ids.iter().enumerate() {
            let Some(stream) = self.streams.get(stream_id) else {
                return false;
            };
            for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                let index = direction.index();
                let Some(peer_snapshot) = recovery.remote_snapshots[index]
                    .get(position)
                    .filter(|entry| entry.stream_id == *stream_id)
                else {
                    return false;
                };
                let Some(local_snapshot) = recovery.local_snapshots[index]
                    .get(position)
                    .filter(|entry| entry.stream_id == *stream_id)
                else {
                    return false;
                };
                let state = stream.sequence.direction(direction);
                if state.recv_contiguous() < peer_snapshot.last_emitted
                    || state.peer_acked() < local_snapshot.last_emitted
                {
                    return false;
                }
            }
        }
        true
    }

    pub(super) async fn maybe_finish_recovery(&mut self) -> Result<(), ClientError> {
        if self.recovery.as_ref().is_some_and(|recovery| {
            recovery
                .attempt_deadline_ms
                .is_some_and(|deadline| self.now_ms() >= deadline)
        }) {
            if self.pending_candidate.is_some() {
                return self.expire_pending_candidate().await;
            }
            return Err(ClientError::Transport {
                scope: "retained recovery",
                detail: self.retained_recovery_detail("recovery candidate phase deadline expired"),
            });
        }
        self.drive_recovery_replay()?;
        let ready_to_finish = self.recovery.as_ref().is_some_and(|recovery| {
            recovery.progress.both_ready_received()
                && recovery
                    .replay
                    .as_ref()
                    .is_some_and(|replay| replay.cursor.pending().is_none())
        });
        if !ready_to_finish || self.candidate.is_none() {
            return Ok(());
        }
        // Final ACKs can arrive while the control read gate is closed.
        // Keep the same candidate, proofs and deadline until both READY
        // replies can fit. Installation below consumes the candidate.
        if !self.recovery_obligations_satisfied() || !self.control_read_ready() {
            return Ok(());
        }
        let needs_fresh_reconcile = self
            .recovery
            .as_ref()
            .is_some_and(|recovery| !recovery.progress.fresh_reconciled());
        if needs_fresh_reconcile {
            // The initial snapshots are immutable obligations. Reconcile only
            // once against the fresh READY pair after replay and ACK progress;
            // feeding the stale initial pair back into StreamState would look
            // like an ACK regression.
            self.maybe_prepare_recovery_plans(false).await?;
            if let Some(recovery) = self.recovery.as_mut() {
                recovery
                    .progress
                    .transition(RecoveryEvent::FreshReconciled)
                    .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
            }
        }
        let recovery = self
            .recovery
            .as_ref()
            .ok_or_else(|| ClientError::Protocol("recovery state disappeared".to_owned()))?;
        let readiness = recovery
            .readiness
            .as_ref()
            .ok_or_else(|| ClientError::Protocol("recovery READY check missing".to_owned()))?;
        if !readiness.is_ready() {
            return Ok(());
        }
        let attempt = recovery.begin.attempt.clone();
        let recovery_attempt = Some(recovery.begin.attempt_no);
        let status = self.rotation.attempt_status();
        let recovery_attempt_started_at_ms = status.map(|a| a.started_at_ms);
        let recovery_attempt_deadline_ms = status.map(|a| a.deadline_ms);
        let candidate = self
            .candidate
            .take()
            .ok_or_else(|| ClientError::Protocol("recovery candidate disappeared".to_owned()))?;
        if !candidate
            .key
            .matches(attempt.new_generation, &attempt.new_connection_id)
        {
            return Err(ClientError::Protocol(
                "recovery candidate identity mismatch".to_owned(),
            ));
        }
        let old = self.install_recovery_successor(candidate);
        if old.reader.is_some() || old.writer.is_some() {
            let evidence = close_carrier(old).await;
            if !evidence.is_complete() {
                return Err(ClientError::Transport {
                    scope: "recovery old carrier",
                    detail: "old carrier remained live during recovery activation".to_owned(),
                });
            }
        }
        // Reissued **before** the READY snapshot is taken, and the order is
        // load-bearing (M4-50): the relay validates READY against the credit
        // it has already applied, and the update below travels on the data
        // socket while READY travels on control, so either may arrive first.
        // Taken after, a READY carrying less credit than an update the relay
        // had already applied was refused as `RECOVERY_READY_CONFLICT`
        // (measured on hosted Linux).  Taken after the reissue, READY carries
        // at least what any update does.
        self.reissue_active_receive_controls()?;
        let recovery = self
            .recovery
            .as_ref()
            .ok_or_else(|| ClientError::Protocol("recovery state disappeared".to_owned()))?;
        let mut frozen_snapshots = self.local_resume_snapshots(&recovery.begin.roster)?;
        self.rotation
            .reconcile_ready(
                &attempt,
                recovery.readiness.as_ref().expect("checked readiness"),
                self.now_ms(),
            )
            .map_err(|error| {
                ClientError::Protocol(format!("recovery activation rejected: {error}"))
            })?;
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let index = direction.index();
            let recovery = self.recovery.as_ref().expect("active recovery");
            if recovery.progress.ready_replied(index) {
                continue;
            }
            let Some(reply_to) = recovery.progress.ready_request_id(index) else {
                continue;
            };
            self.queue_recovery_response(&ControlMessage::Resumed(Resumed {
                message_id: message_id(),
                reply_to: reply_to.to_owned(),
                attempt: attempt.clone(),
                snapshot_id: recovery.begin.roster.snapshot_id.clone(),
                stage: ResumeStage::Ready,
                direction,
                entries: std::mem::take(&mut frozen_snapshots[index]),
                replay: Vec::new(),
            }))?;
        }
        if let Some(mut completed) = self.recovery.take() {
            completed.release_replay_state();
            self.completed_recovery = Some(completed);
        }
        // The completed journal retains its immutable attestation and digest,
        // while closure evidence belongs only to the episode that just ended.
        // Clear it at the verified activation boundary so a later recovery
        // cannot submit historical connection IDs to RotationState.
        self.closed_for_recovery.clear();
        self.released_recovery_connections.clear();
        self.first_recovery_trigger = None;
        self.pending_candidate = None;
        self.recovery_requested = false;
        self.apply_admission(AdmissionEvent::Resume);
        // Publish both counters together. Flushing output below can itself
        // publish a snapshot before the episode's reset marker is installed.
        self.rotations_completed = self.rotations_completed.saturating_add(1);
        self.recoveries_completed = self.recoveries_completed.saturating_add(1);
        self.complete_ready_stream_forgets()?;
        self.resume_pending_outputs().await?;
        // Only this path has completed sequence reconciliation, candidate
        // identity validation, old-carrier closure, and both READY replies.
        // Record the reset after the final flush so a failed activation cannot
        // look like a successful recovery in the CLI status stream.
        self.last_recovery_reset_reason = Some(M2_RECOVERY_RESET_FENCED_SUCCESSOR);
        self.last_recovery_successor = Some(attempt);
        self.last_recovery_attempt = recovery_attempt;
        self.last_recovery_attempt_started_at_ms = recovery_attempt_started_at_ms;
        self.last_recovery_attempt_deadline_ms = recovery_attempt_deadline_ms;
        self.publish_status();
        Ok(())
    }

    pub(super) async fn expire_pending_candidate(&mut self) -> Result<(), ClientError> {
        let Some(pending) = self.pending_candidate.as_ref() else {
            return Ok(());
        };
        let attempt = pending.attempt.clone();
        let recovery = pending.recovery;
        let evidence = self
            .close_candidate_resources(tokio::time::Instant::now())
            .await
            .ok_or_else(|| ClientError::Transport {
                scope: "candidate data carrier",
                detail: "candidate deadline elapsed without closure evidence".to_owned(),
            })?;
        if recovery {
            self.finish_recovery_candidate_loss(attempt, evidence).await
        } else {
            self.defer_candidate_abort(attempt, evidence, CandidateLoss::Deadline)
        }
    }

    /// Whether the rotation candidate's opened socket has closed while its
    /// `DATA_READY` is still awaited (task row E1-41).
    ///
    /// Nothing reads a candidate before it is installed, so an ingress that
    /// upgraded and then could not route, and closed the socket without a
    /// frame, was noticed only at the candidate deadline.  The socket is
    /// polled here without waiting, on the deadline poll.  A relay sends
    /// nothing on a candidate before the connector has handled `DATA_READY`
    /// (its filler answers the connector's), so any
    /// frame other than a WebSocket ping or pong is treated as the loss of
    /// the candidate, not delivered.
    ///
    /// Only on a session that can report the loss (see
    /// `reports_candidate_failure`), only for a rotation candidate, and
    /// only in `Preparing`.
    pub(super) fn poll_unattached_candidate(&mut self) -> bool {
        if !self.reports_candidate_failure || self.rotation.phase() != RotationPhase::Preparing {
            return false;
        }
        let Some(pending) = self.pending_candidate.as_mut() else {
            return false;
        };
        if pending.recovery {
            return false;
        }
        let Some(socket) = pending.state.awaiting_ready_socket() else {
            return false;
        };
        // A bounded number of keepalive frames may be skipped in one poll.
        for _ in 0..4 {
            match futures_util::FutureExt::now_or_never(socket.next()) {
                None => return false,
                Some(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
                Some(_) => return true,
            }
        }
        false
    }

    /// Close a rotation candidate whose socket closed before `DATA_READY`
    /// and hand its closure to `defer_candidate_abort`.
    pub(super) async fn lose_unattached_candidate(&mut self) -> Result<(), ClientError> {
        let Some(pending) = self.pending_candidate.take() else {
            return Ok(());
        };
        let (attempt, dial, socket) = pending.into_resources();
        // The dial task delivered this socket and has nothing left to do.
        let _ = tokio::time::timeout(M2_CLOSE_TIMEOUT, dial).await;
        let connection_id = attempt.new_connection_id.clone();
        let evidence = match socket {
            Some(socket) => close_unattached_socket(*socket, connection_id).await,
            None => ClosureEvidence {
                connection_id,
                local_closed: true,
                peer_closed: false,
            },
        };
        self.defer_candidate_abort(attempt, evidence, CandidateLoss::Closed)
    }

    /// Tell the owner that this attempt's candidate is closed and will not
    /// attach, so it decides `ROTATE_ABORT` now and not at its candidate
    /// handshake deadline (task rows E1-41, E1-51).
    ///
    /// Sent at most once an attempt, only where the owner's WELCOME listed
    /// the feature, and only while the attempt can still be aborted, which is
    /// until this connector handles COMMIT.  After QUIESCE the owner holds
    /// the candidate too, but on a stalled path its close can be stuck
    /// behind filler that was never read.  The caller has already closed the candidate locally, so
    /// the report is true when it is sent.  It is advisory: a full control
    /// queue drops it and the attempt is left to the owner's deadline, as it
    /// was before the message existed.
    pub(super) fn report_candidate_failure(
        &mut self,
        attempt: &RotationAttemptIdentity,
        loss: CandidateLoss,
    ) -> Result<(), ClientError> {
        let Some(reason) = loss.report_reason() else {
            return Ok(());
        };
        if !self.reports_candidate_failure
            || !matches!(
                self.rotation.phase(),
                RotationPhase::Preparing | RotationPhase::Quiescing | RotationPhase::Draining
            )
            || self.candidate_failure_reported.as_ref() == Some(attempt)
        {
            return Ok(());
        }
        let report = ControlMessage::RotateCandidateFailed(RotateCandidateFailed {
            message_id: message_id(),
            attempt: attempt.clone(),
            reason: reason.to_owned(),
        });
        match self.send_control(report, None) {
            Ok(()) => {
                self.candidate_failure_reported = Some(attempt.clone());
                Ok(())
            }
            Err(ClientError::QueueLimit) => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn close_candidate_resources(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Option<ClosureEvidence> {
        let mut evidence = None;
        if let Some(candidate) = self.candidate.take() {
            evidence = Some(close_carrier_by(candidate, deadline).await);
        }
        if let Some(pending) = self.pending_candidate.take() {
            let (attempt, dial, socket) = pending.into_resources();
            dial.abort();
            let _joined = dial.await;
            #[cfg(test)]
            tests::c240_actor_loop::dial_joined(match &_joined {
                Ok(()) => true,
                Err(error) => error.is_cancelled(),
            });
            if let Some(socket) = socket {
                evidence = Some(
                    close_unattached_socket_by(*socket, attempt.new_connection_id, deadline).await,
                );
            } else if evidence.is_none() {
                // Joining the dial task proves that any socket owned inside
                // the handshake future has been dropped.  It cannot prove a
                // peer close, so retain that distinction in diagnostics.
                evidence = Some(ClosureEvidence {
                    connection_id: attempt.new_connection_id,
                    local_closed: true,
                    peer_closed: false,
                });
            }
        }
        evidence
    }

    pub(super) async fn close_all_carriers_for_recovery(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<BTreeMap<String, ClosureEvidence>, ClientError> {
        let mut evidence = std::mem::take(&mut self.closed_for_recovery);
        if let Some((_, closed)) = self.pending_candidate_close.take() {
            evidence.insert(closed.connection_id.clone(), closed);
        }
        if let Some(candidate) = self.candidate.take() {
            let closed = close_carrier_by(candidate, deadline).await;
            if !closed.is_complete() {
                return Err(ClientError::Transport {
                    scope: "recovery candidate",
                    detail: "candidate local close could not be joined".to_owned(),
                });
            }
            evidence.insert(closed.connection_id.clone(), closed);
        }
        if let Some(retiring) = self.retiring.take() {
            let closed = close_carrier_by(retiring, deadline).await;
            if !closed.is_complete() {
                return Err(ClientError::Transport {
                    scope: "recovery retiring carrier",
                    detail: "retiring local close could not be joined".to_owned(),
                });
            }
            evidence.insert(closed.connection_id.clone(), closed);
        }
        let carried_controls = std::mem::take(&mut self.active.pending_controls);
        let active = std::mem::replace(&mut self.active, recovery_placeholder(carried_controls));
        if active.reader.is_some() || active.writer.is_some() {
            let closed = close_carrier_by(active, deadline).await;
            if !closed.is_complete() {
                return Err(ClientError::Transport {
                    scope: "recovery active carrier",
                    detail: "active local close could not be joined".to_owned(),
                });
            }
            evidence.insert(closed.connection_id.clone(), closed);
        }
        if let Some(pending) = self.pending_candidate.take() {
            let (attempt, dial, socket) = pending.into_resources();
            dial.abort();
            let _ = dial.await;
            // A cancelled and joined dial owns no socket.  It still has
            // a reserved physical identity in RotationState and must be
            // included in the bilateral closure attestation.
            evidence
                .entry(attempt.new_connection_id.clone())
                .or_insert(ClosureEvidence {
                    connection_id: attempt.new_connection_id.clone(),
                    local_closed: true,
                    peer_closed: false,
                });
            if let Some(socket) = socket {
                let closed =
                    close_unattached_socket_by(*socket, attempt.new_connection_id, deadline).await;
                if !closed.is_complete() {
                    return Err(ClientError::Transport {
                        scope: "recovery pending carrier",
                        detail: "pending local close could not be joined".to_owned(),
                    });
                }
                evidence.insert(closed.connection_id.clone(), closed);
            }
        }
        Ok(evidence)
    }

    /// Record this connector's side of a candidate's closure and await the
    /// owner's ROTATE_ABORT.
    ///
    /// `never_upgraded` is true only when no dial of this candidate ever
    /// completed the upgrade: every one was answered `429` or `503` before
    /// it (task row E1-34, `candidate_redial`).  Each request carried the
    /// ticket, but a relay gives those answers before it reads or redeems
    /// one (`candidate_redial::DialFailure::RefusedBeforeUpgrade`), so no
    /// relay attached a candidate for this attempt, the owner received no
    /// candidate DATA_READY, and it can send neither ROTATE_QUIESCE nor
    /// ROTATE_COMMIT: both follow DATA_READY.  No fence exists and none can
    /// be in flight, and the old carrier is the only data socket.  That is
    /// the state the attempt was in while the dials were still being
    /// refused, in which admission stays open, so it stays open here too,
    /// in `Preparing` only.  The redials end before this connector's
    /// candidate handshake deadline, so freezing here instead refused every
    /// OPEN the owner forwarded from the give-up until the owner's
    /// ROTATE_ABORT at that deadline.
    ///
    /// What still freezes, by design: the owner's ROTATE_ABORT, until its
    /// final ROTATE_ABORTED (`handle_rotate_abort`); this connector's own
    /// handshake deadline, on entering `Aborting`
    /// (`handle_rotation_deadline`), if the owner's ROTATE_ABORT has not
    /// arrived by then; the candidate's deadline expiring with the dial
    /// task still running (`expire_pending_candidate`); and every candidate
    /// failure that is not a refusal throughout, including a last dial cut
    /// at its bound, because a relay may have redeemed the ticket and the
    /// QUIESCE may be on the wire.
    pub(super) fn defer_candidate_abort(
        &mut self,
        attempt: RotationAttemptIdentity,
        evidence: ClosureEvidence,
        loss: CandidateLoss,
    ) -> Result<(), ClientError> {
        if !evidence.local_closed {
            return Err(ClientError::Transport {
                scope: "candidate data carrier",
                detail: "candidate local closure was not confirmed".to_owned(),
            });
        }
        if self
            .rotation
            .attempt_status()
            .is_none_or(|current| current.identity != &attempt)
        {
            return Err(ClientError::Protocol(
                "candidate closure attempt no longer matches rotation".to_owned(),
            ));
        }
        if !matches!(
            self.rotation.phase(),
            RotationPhase::Preparing
                | RotationPhase::Quiescing
                | RotationPhase::Draining
                | RotationPhase::Aborting
        ) {
            return Err(ClientError::Transport {
                scope: "candidate data carrier",
                detail: "candidate closed after activation decision".to_owned(),
            });
        }
        if let Some((existing, _)) = self.pending_candidate_close.as_ref()
            && existing != &attempt
        {
            return Err(ClientError::Protocol(
                "multiple candidate closures share one rotation attempt".to_owned(),
            ));
        }
        // The candidate is closed on this side; say so before anything
        // else, so the owner's decision is not waiting on this handler.
        self.report_candidate_failure(&attempt, loss)?;
        self.pending_candidate_close = Some((attempt, evidence));
        self.pending_candidate = None;
        if loss == CandidateLoss::RefusedBeforeUpgrade
            && self.rotation.phase() == RotationPhase::Preparing
        {
            // Nothing was lost: see above.
            self.publish_status();
            return Ok(());
        }
        // The old carrier remains authoritative, but no new sequenced frame
        // may pass while the owner decides ABORT.  Bounded adapter output is
        // retained in the existing queue and control/auth traffic continues.
        self.apply_admission(AdmissionEvent::Freeze);
        self.publish_status();
        Ok(())
    }

    pub(super) async fn finish_recovery_candidate_loss(
        &mut self,
        attempt: RotationAttemptIdentity,
        evidence: ClosureEvidence,
    ) -> Result<(), ClientError> {
        if self.recovery.is_none() || self.rotation.phase() != RotationPhase::Recovering {
            return Err(ClientError::Transport {
                scope: "recovery candidate",
                detail: "candidate carrier closed outside recovery".to_owned(),
            });
        }
        if !evidence.is_complete() {
            return Err(ClientError::Transport {
                scope: "recovery candidate",
                detail: "candidate local close could not be joined".to_owned(),
            });
        }
        self.rotation
            .candidate_closed(
                &attempt,
                RotationSide::Connector,
                evidence.clone(),
                self.now_ms(),
            )
            .map_err(|error| {
                ClientError::Protocol(format!("recovery candidate closure rejected: {error}"))
            })?;
        self.closed_for_recovery
            .insert(evidence.connection_id.clone(), evidence);
        // The phase deadline belonged to the candidate that is now closed.
        // Left armed, it ended the whole episode at the next maintenance
        // tick although the candidate it bounded was already released and
        // the episode still had budget (E1-33): a candidate the coordinator
        // never saw attach is retried by the coordinator, and the connector
        // has to be there for that RECOVERY_BEGIN.  The wait is bounded by
        // the episode deadline, which `handle_rotation_deadline` enforces.
        if let Some(recovery) = self.recovery.as_mut() {
            recovery.attempt_deadline_ms = None;
        }
        // `candidate_closed` records only this connector's side of the
        // bilateral closure.  RotationState still owns the physical
        // allocation until the next RECOVERY_BEGIN consumes this evidence via
        // `close_for_recovery`; do not mark it released before that handoff.
        if let Some(pending) = self.pending_candidate.take() {
            let (attempt, dial, socket) = pending.into_resources();
            dial.abort();
            let _ = dial.await;
            if let Some(socket) = socket {
                let _ = close_unattached_socket(*socket, attempt.new_connection_id).await;
            }
        }
        self.apply_admission(AdmissionEvent::Freeze);
        self.publish_status();
        Ok(())
    }

    pub(super) async fn mark_carrier_closed(
        &mut self,
        key: &CarrierKey,
        _local_closed: bool,
        _peer_closed: bool,
    ) -> Result<(), ClientError> {
        if self
            .retiring
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            return Ok(());
        }
        if self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            let candidate = self.candidate.take().expect("candidate checked above");
            let attempt = self
                .pending_candidate
                .as_ref()
                .map(|pending| pending.attempt.clone())
                .or_else(|| self.rotation.attempt_status().map(|a| a.identity.clone()))
                .ok_or_else(|| {
                    ClientError::Protocol("candidate closed without an attempt".to_owned())
                })?;
            let mut evidence = close_carrier(candidate).await;
            evidence.peer_closed |= _peer_closed;
            if self.recovery.is_some() {
                return self.finish_recovery_candidate_loss(attempt, evidence).await;
            }
            return self.defer_candidate_abort(attempt, evidence, CandidateLoss::Closed);
        }
        if self.active.key == *key {
            if self.pending_wake.is_some() {
                // A late DATA_READY could still be in flight on control.
                // Rejoin before accepting another wake or any OPEN.
                return Err(ClientError::Transport {
                    scope: "park wake",
                    detail: "data socket closed before DATA_READY".to_owned(),
                });
            }
            if self.data_parked {
                let carried_controls = std::mem::take(&mut self.active.pending_controls);
                let active =
                    std::mem::replace(&mut self.active, recovery_placeholder(carried_controls));
                let _ = close_carrier(active).await;
                self.data_parked = true;
                self.publish_status();
                return Ok(());
            }
            let carried_controls = std::mem::take(&mut self.active.pending_controls);
            let active =
                std::mem::replace(&mut self.active, recovery_placeholder(carried_controls));
            let evidence = close_carrier(active).await;
            if !evidence.is_complete() {
                return Err(ClientError::Transport {
                    scope: "active data carrier",
                    detail: "active carrier close could not be joined".to_owned(),
                });
            }
            self.closed_for_recovery
                .insert(evidence.connection_id.clone(), evidence);
            // Nothing can serve a new stream once the active carrier is gone:
            // it has been replaced by a placeholder until recovery.  Refuse
            // admission in every phase, not only `Active` -- since M7-C97 the
            // `Retiring` phase admits too, and a candidate that died after
            // COMMIT would otherwise keep admitting until RECOVERY_BEGIN.
            // Likewise nothing can carry a sequenced write: since M7-C98 the
            // writer runs in `Retiring` too, so freeze it in every phase
            // rather than let an output reach the placeholder.
            self.apply_admission(AdmissionEvent::Freeze);
            self.report_active_loss()?;
            self.publish_status();
            return Ok(());
        }
        Ok(())
    }

    /// Tell the owner, once, that the active connection is lost. The owner
    /// may still hold its end and then has no other reason to recover.
    ///
    /// `Preparing` is included because it can last for seconds while the
    /// candidate warms up. After it the report waits for the end of the
    /// handover: an owner that reads it in `Retiring` ends the session.
    pub(super) fn report_active_loss(&mut self) -> Result<(), ClientError> {
        if self.recovery_requested
            || self.recovery.is_some()
            || !is_recovery_placeholder(&self.active.key)
            || !matches!(
                self.rotation.phase(),
                RotationPhase::Active | RotationPhase::Preparing
            )
        {
            return Ok(());
        }
        self.recovery_requested = true;
        let request = ControlMessage::RotateRequest(RotateRequest {
            message_id: message_id(),
            reply_to: String::new(),
            session_id: self.session.session_id.clone(),
            epoch: self.session.epoch,
            owner_id: self.owner_id.to_string(),
            generation: self.rotation.active_generation(),
            connection_id: self.rotation.active_connection_id().to_owned(),
            desired_interval_ms: None,
            reason: Some("data_loss".to_owned()),
        });
        self.send_critical_control(request, None)
    }

    /// Abort the task of every HTTP and filesystem exchange.
    pub(super) fn give_up_exchanges(&self) {
        let exchanges = self.streams.values().filter_map(|s| s.http.as_deref());
        exchanges.for_each(DeviceHttpState::abort_task);
    }

    pub(super) async fn close_all_carriers(&mut self) {
        if let Some(candidate) = self.candidate.take() {
            let _ = close_carrier(candidate).await;
        }
        if let Some(retiring) = self.retiring.take() {
            let _ = close_carrier(retiring).await;
        }
        let active = std::mem::replace(
            &mut self.active,
            Carrier {
                writer_failure_announced: Default::default(),
                key: CarrierKey::new(0, "shutdown"),
                local_addr: None,
                tx: mpsc::channel(1).0,
                pending_controls: BTreeMap::new(),
                reader_cancel: CancellationToken::new(),
                reader: None,
                writer: None,
            },
        );
        let _ = close_carrier(active).await;
        if let Some(pending) = self.pending_candidate.take() {
            let (attempt, dial, socket) = pending.into_resources();
            dial.abort();
            let _joined = dial.await;
            #[cfg(test)]
            tests::c240_actor_loop::dial_joined(match &_joined {
                Ok(()) => true,
                Err(error) => error.is_cancelled(),
            });
            if let Some(socket) = socket {
                let _ = close_unattached_socket(*socket, attempt.new_connection_id).await;
            }
        }
    }
}
