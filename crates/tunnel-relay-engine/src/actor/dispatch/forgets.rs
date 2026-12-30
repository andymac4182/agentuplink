use super::super::*;

impl RelayActor {
    /// Start one absolute fail-closed window for a terminal FIN publication
    /// failure. This debt is deliberately separate from owner FORGET queue
    /// debt: an unrelated FORGET may complete and clear its own deadline
    /// while the failed-FIN tombstone remains impossible to compact.
    /// Record the exact stream together with its deadline. A carrier can
    /// disappear between the last DATA and the close command, before the
    /// session knows it needs recovery. Retries keep the first timestamp.
    pub(in crate::actor) fn mark_terminal_fin_failure(&mut self, key: &SessionKey, stream_id: u64) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        let Some(stream) = session.streams.get_mut(&stream_id) else {
            return;
        };
        stream.terminal_fin_failure = true;
        let first = *session
            .terminal_fin_failed_at
            .entry(stream_id)
            .or_insert_with(Instant::now);
        session
            .terminal_fin_failure_deadline
            .arm_once(|| first + OWNER_FORGET_FAILURE_TIMEOUT);
    }

    /// A successful terminal or a FORGET ends only that stream's wait.
    /// Keep every remaining deadline anchored to its own first refusal.
    pub(in crate::actor) fn retire_terminal_fin_failure(
        session: &mut DeviceSession,
        stream_id: u64,
    ) {
        if session.terminal_fin_failed_at.remove(&stream_id).is_some() {
            let next = session
                .terminal_fin_failed_at
                .values()
                .min()
                .map(|first| *first + OWNER_FORGET_FAILURE_TIMEOUT);
            session.terminal_fin_failure_deadline.set(next);
        }
    }

    /// The socket reader and the actor use a FIFO. A final inbound frame
    /// can be ahead of its DisconnectData even though the writer has already
    /// stopped. Only a retained stream on this precise active writer can
    /// defer its receive controls to recovery. Neither a vanished receiver
    /// nor an old or candidate registration is evidence of that handoff.
    pub(in crate::actor) fn disconnect_pending(
        &self,
        key: &SessionKey,
        stream_id: u64,
        tx: &mpsc::Sender<DataOutbound>,
    ) -> bool {
        self.session_for(key).is_some_and(|session| {
            session.active_disconnect_pending()
                && session.streams.contains_key(&stream_id)
                && session
                    .data_tx()
                    .is_some_and(|active| active.same_channel(tx))
        })
    }

    /// Queue a relay ACK on the carrier the acknowledged frame arrived on, or
    /// owe it when that live carrier refuses it for backpressure (task row
    /// M6-C160).
    ///
    /// Before this, an ACK refused because the carrier's bounded channel was
    /// momentarily full ended the whole device session as
    /// `FLOW_CONTROL_UNDELIVERABLE` (M4-37), so consumer load alone -- MCP
    /// `tools/call` at 32 closed-loop workers on hosted Linux -- took every
    /// user of the device offline.  An ACK is cumulative, so owing it is
    /// latency, not loss: it is retried before the next ACK and on every
    /// tick, and the session is fenced only if the carrier takes none of the
    /// owed ACKs for `OWNER_FORGET_FAILURE_TIMEOUT`. A disconnecting M2
    /// writer can no longer deliver the ACK. Recovery uses the retained
    /// receive cursor. An unexplained writer loss still fences the session.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::actor) fn queue_ack_or_owe(
        &mut self,
        key: &SessionKey,
        data_tx: &mpsc::Sender<DataOutbound>,
        budget: &QueueBudget,
        bytes: Vec<u8>,
        generation: u64,
        stream_id: u64,
        sequence: u64,
    ) -> Result<(), &'static str> {
        // Only this actor changes the debt, and the enqueue below never
        // yields. With no backlog there is nothing to retry or supersede.
        // An armed deadline alone still needs clearing before a new refusal.
        let has_debt = self.session_for(key).is_some_and(|session| {
            !session.late_resets.is_empty()
                || !session.owed_acks.is_empty()
                || session.flow_control_owed_deadline.is_armed()
        });
        if has_debt {
            self.retry_owed_acks(key);
        }
        match queue_flow_control(data_tx, budget, bytes) {
            Ok(()) => {
                // A later cumulative ACK for the stream supersedes the owed
                // one, whichever carrier took it (review of #199).
                if has_debt
                    && let Some(session) = self.session_mut(key)
                    && session
                        .owed_acks
                        .get(&stream_id)
                        .is_some_and(|owed| owed.sequence <= sequence)
                {
                    session.owed_acks.remove(&stream_id);
                    if session.owed_acks.is_empty() {
                        session.flow_control_owed_deadline.clear();
                    }
                }
                Ok(())
            }
            Err(QueueRefusal::Closed) if !self.disconnect_pending(key, stream_id, data_tx) => {
                Err(QueueRefusal::Closed.flow_control_close_reason())
            }
            Err(QueueRefusal::Budget | QueueRefusal::Full | QueueRefusal::Closed) => {
                let limit = self.owed_ack_limit(key);
                let Some(session) = self.session_mut(key) else {
                    return Ok(());
                };
                if !session.owed_acks.contains_key(&stream_id) && session.owed_acks.len() >= limit {
                    return Err(FLOW_CONTROL_OWED_LIMIT);
                }
                let owed = session.owed_acks.entry(stream_id).or_insert(OwedAck {
                    tx: data_tx.clone(),
                    generation,
                    sequence,
                });
                if owed.tx.same_channel(data_tx) {
                    owed.sequence = owed.sequence.max(sequence);
                } else {
                    *owed = OwedAck {
                        tx: data_tx.clone(),
                        generation,
                        sequence,
                    };
                }
                session
                    .flow_control_owed_deadline
                    .arm_once(|| Instant::now() + OWNER_FORGET_FAILURE_TIMEOUT);
                Ok(())
            }
        }
    }

    /// Hard bound on the ACKs one session may owe at once (review of #199).
    ///
    /// Every owed entry names a stream the session retains (`prune_owed_acks`
    /// keeps nothing else, and a stream with an owed ACK is not forgotten),
    /// so the table cannot exceed what one session can retain:
    ///
    /// * `streams`: `open_echo_stream_inner` refuses an OPEN once
    ///   `streams.len() >= max_streams_per_device × RETAINED_ECHO_STREAM_FACTOR`,
    ///   and that is the only insertion outside tests;
    /// * `pending` plus `unary_tombstones`: a unary echo is refused once
    ///   `pending.len() + unary_tombstones.len() >=
    ///   max(max_streams_per_device, 1) × RETAINED_ECHO_STREAM_FACTOR`, and a
    ///   tombstone is only ever made from a removed `pending` entry, so the
    ///   sum never grows past the admission bound (`max_pending_operations`
    ///   bounds `pending` alone and is already inside it).
    ///
    /// The limit is the sum of the two bounds, 256 at the defaults, so a
    /// healthy session can never reach it; reaching it means the invariant
    /// broke, and the session is fenced `FLOW_CONTROL_OWED_LIMIT` instead of
    /// growing the table.
    pub(in crate::actor) fn owed_ack_limit(&self, key: &SessionKey) -> usize {
        let configured = self.options.limits.max_streams_per_device;
        let stream_limit = self.session_for(key).map_or(configured.min(64), |session| {
            Self::stream_limit_for_session(configured, session, true)
        });
        stream_limit
            .max(1)
            .saturating_mul(RETAINED_ECHO_STREAM_FACTOR)
            .saturating_mul(2)
    }

    /// Drop owed ACKs whose stream the session no longer retains: the
    /// connector ignores a late ACK for a stream it has forgotten, so owing
    /// one is pointless and would keep the table and its deadline alive.
    pub(in crate::actor) fn prune_owed_acks(session: &mut DeviceSession) {
        // Membership only: `forgotten_stream_through` is a high-water mark
        // and echoes finish out of order, so a stream below it may still be
        // retained and still need its ACK (second review of #199).

        let DeviceSession {
            owed_acks,
            streams,
            pending,
            unary_tombstones,
            ..
        } = session;
        owed_acks.retain(|stream_id, _| {
            streams.contains_key(stream_id)
                || pending.contains_key(stream_id)
                || unary_tombstones.contains_key(stream_id)
        });
        if session.owed_acks.is_empty() {
            session.flow_control_owed_deadline.clear();
        }
    }

    /// A drain proves receipt of sequenced frames. The old writer can still
    /// lose ACKs and WINDOW_UPDATEs queued after its barrier. Repeat both on
    /// the new carrier so a sender can free replay space and reuse credit
    /// without waiting for another request (M6-C443, M6-C445).
    pub(in crate::actor) fn prepare_receive_controls_on_commit(session: &mut DeviceSession) {
        let Some(tx) = session.data_tx().cloned() else {
            return;
        };
        Self::prune_owed_acks(session);
        let generation = session.generation;
        for owed in session.owed_acks.values_mut() {
            owed.tx = tx.clone();
            owed.generation = generation;
        }

        // At most one entry per retained stream, within owed_ack_limit().
        // Use the live contiguous cursor. A frame on the new generation
        // may already have overtaken COMMITTED on the control socket.
        let mut reissue = |stream_id, sequence| {
            if sequence == 0 {
                return;
            }
            session
                .owed_acks
                .entry(stream_id)
                .and_modify(|owed| owed.sequence = owed.sequence.max(sequence))
                .or_insert_with(|| OwedAck {
                    tx: tx.clone(),
                    generation,
                    sequence,
                });
        };
        for (&id, stream) in &mut session.streams {
            let incoming = stream.sequence.direction(Direction::ConnectorToRelay);
            reissue(id, incoming.recv_contiguous());
            if !stream.terminal && incoming.received_bytes() > 0 {
                stream.credit_reissue_pending = true;
            }
        }
        for (&id, pending) in &session.pending {
            reissue(id, pending.response_sequence);
        }
        for (&id, tombstone) in &session.unary_tombstones {
            reissue(id, tombstone.fence_sequence(Direction::ConnectorToRelay));
        }
        if !session.owed_acks.is_empty() {
            session
                .flow_control_owed_deadline
                .arm_once(|| Instant::now() + OWNER_FORGET_FAILURE_TIMEOUT);
        }
    }

    /// Acknowledge the RESETs of forgotten streams that `late_resets` was
    /// waiting for.  What the active carrier refuses stays owed: the next
    /// ACK, a new carrier or the tick tries again until it expires.  Unlike
    /// `owed_acks` it never ends the session, which is the device's to do.
    pub(in crate::actor) fn answer_late_resets(&mut self, key: &SessionKey) {
        let Some(session) = self.session_mut(key) else {
            return;
        };
        session.late_resets.expire(Instant::now());
        let mut answered = 0u64;
        while let Some((stream_id, sequence)) = session.late_resets.owed() {
            let queued = session.data_tx().is_some_and(|tx| {
                Frame::ack(key.epoch, session.generation, stream_id, sequence)
                    .encode()
                    .is_ok_and(|bytes| queue_flow_control(tx, &session.queue_budget, bytes).is_ok())
            });
            if !queued {
                break;
            }
            session.late_resets.acknowledged(stream_id);
            answered += 1;
            tracing::debug!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                stream_id,
                stage = "m2_late_reset",
            );
        }
        if answered > 0 {
            // A later ACK can now skip expire() on an empty queue.
            if session.late_resets.is_empty() {
                session.late_resets = Default::default();
            }
            self.http_forward_diagnostics.record_late_resets(answered);
        }
    }

    /// Put the ACKs this session owes back on their carriers, in stream
    /// order (task row M6-C160).  A carrier that is full is skipped for the
    /// rest of this pass, so one full carrier never holds back another's
    /// ACKs; a spent session budget stops the pass.  An ACK whose carrier is
    /// gone is dropped: carrier loss is detected and recovered on its own
    /// path, and unacknowledged frames replay.  Progress moves the
    /// fail-closed deadline forward; nothing owed clears it.
    pub(in crate::actor) fn retry_owed_acks(&mut self, key: &SessionKey) {
        self.answer_late_resets(key);
        let Some(session) = self.session_mut(key) else {
            return;
        };
        if session.owed_acks.is_empty() {
            session.flow_control_owed_deadline.clear();
            return;
        }
        let epoch = session.key.epoch;
        let budget = session.queue_budget.clone();
        let mut progressed = false;
        let mut full: Vec<mpsc::Sender<DataOutbound>> = Vec::new();
        let stream_ids = session.owed_acks.keys().copied().collect::<Vec<_>>();
        for stream_id in stream_ids {
            let Some(owed) = session.owed_acks.get(&stream_id).cloned() else {
                continue;
            };
            if full.iter().any(|tx| tx.same_channel(&owed.tx)) {
                continue;
            }
            let Ok(bytes) = Frame::ack(epoch, owed.generation, stream_id, owed.sequence).encode()
            else {
                session.owed_acks.remove(&stream_id);
                continue;
            };
            match queue_flow_control(&owed.tx, &budget, bytes) {
                Ok(()) => {
                    session.owed_acks.remove(&stream_id);
                    progressed = true;
                }
                Err(QueueRefusal::Closed) => {
                    session.owed_acks.remove(&stream_id);
                }
                Err(QueueRefusal::Full) => full.push(owed.tx.clone()),
                Err(QueueRefusal::Budget) => break,
            }
        }
        if session.owed_acks.is_empty() {
            session.flow_control_owed_deadline.clear();
        } else if progressed {
            session
                .flow_control_owed_deadline
                .set(Some(Instant::now() + OWNER_FORGET_FAILURE_TIMEOUT));
        }
    }

    /// Publish staged owner FORGETs and newly eligible terminal tombstones.
    /// Queueing and state removal are one actor-thread transaction: a full or
    /// closed control queue leaves both the stable pending identity and the
    /// stream budget/tombstone intact for the next tick. The same FIFO is used
    /// by QUIESCE, so successful FORGETs precede the next immutable roster.
    pub(in crate::actor) fn flush_owner_stream_forgets(&mut self, key: &SessionKey) -> bool {
        let Some(session) = self.session_for(key) else {
            self.owner_forgets.remove(key);
            return true;
        };

        // FORGET is serialized with QUIESCE: an entry leaves a snapshot only
        // when its FORGET precedes QUIESCE (docs/protocol.md RESET/terminal
        // paragraph).  While the immutable roster is frozen
        // (QUIESCE..COMMITTED/ABORTED, and recovery), publishing a FORGET would
        // remove a roster entry mid-attempt and fail the pure machine's
        // roster-equality check; keep every staged FORGET pending — including a
        // REJECTED-open reclamation — until the attempt releases the roster.
        // `begin_rotation_quiesce` flushes while still `Preparing`, before this
        // guard engages, preserving the pre-QUIESCE serialization.
        // Data loss freezes writes immediately, before the first recovery
        // roster exists. Only an exact OPEN refusal can leave in that gap.
        // Its no-stream FORGET must precede RECOVERY_BEGIN even if the
        // owner already emitted optimistic HTTP frames on the lost carrier.
        let settling_opens = session.settling_opens();
        if !settling_opens && Self::rotation_frozen(session) {
            return true;
        }

        let candidates = if settling_opens {
            Vec::new()
        } else {
            debug_assert!(
                session
                    .streams
                    .iter()
                    .all(|(id, stream)| !stream.terminal || session.ended.contains(id)),
                "an ended stream is not listed"
            );
            session
                .ended
                .iter()
                .filter_map(|id| session.streams.get_key_value(id))
                .filter(|(stream_id, _)| {
                    !self
                        .owner_forgets
                        .get(key)
                        .is_some_and(|pending| pending.contains_key(stream_id))
                })
                .filter_map(|(stream_id, stream)| {
                    Self::owner_stream_forget_state(session, stream)
                        .map(|final_state| (*stream_id, stream.operation_id.clone(), final_state))
                })
                // Finished unary echoes (M7-C92), each once its own
                // terminal proof is complete.  The rotation freeze guard
                // above already covers them.
                .chain(
                    session
                        .unary_tombstones
                        .iter()
                        .filter(|(stream_id, _)| {
                            !self
                                .owner_forgets
                                .get(key)
                                .is_some_and(|pending| pending.contains_key(stream_id))
                        })
                        .filter_map(|(stream_id, tombstone)| {
                            Self::unary_forget_state(session, *stream_id, tombstone).map(
                                |final_state| {
                                    (*stream_id, tombstone.operation_id.clone(), final_state)
                                },
                            )
                        }),
                )
                // The connector's FORGET proof needs this relay's final
                // ACK; a stream whose ACK is still owed is not yet
                // forgettable, so an owed ACK is never dropped by its own
                // FORGET (review of #199).
                .filter(|(stream_id, _, _)| !session.owed_acks.contains_key(stream_id))
                .collect::<Vec<_>>()
        };
        for (stream_id, operation_id, final_state) in candidates {
            let staged = self.stage_owner_stream_forget(
                key,
                stream_id,
                &operation_id,
                Direction::RelayToConnector,
                final_state,
            );
            if !staged {
                self.arm_owner_forget_deadline(key);
            }
        }

        let stream_ids = self
            .owner_forgets
            .get(key)
            .map(|pending| pending.keys().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        for stream_id in stream_ids {
            // A terminal stream may receive a final ACK/window update while
            // its control queue entry waits for capacity. Refresh the cursor
            // evidence under the same stable message ID; never publish a
            // stale final state. Rejected OPEN tombstones intentionally have
            // no live sequence terminal and keep their no-stream evidence.
            let mut terminal_ack = None;
            let is_rejected_open = self
                .session_for(key)
                .and_then(|session| session.streams.get(&stream_id))
                .is_some_and(|stream| {
                    stream.admission.open_pending()
                        && (!settling_opens || stream.open_refusal.get().is_some())
                });
            if settling_opens && !is_rejected_open {
                continue;
            }
            let unary_state = self.session_for(key).and_then(|session| {
                session
                    .unary_tombstones
                    .get(&stream_id)
                    .map(|tombstone| Self::unary_forget_state(session, stream_id, tombstone))
            });
            if let Some(unary_state) = unary_state {
                // Refreshed under the stream rule: the ACK cursor only grows,
                // and a rotation phase that forbids reclamation withholds the
                // proof exactly as it does for a stream.
                let Some(current_state) = unary_state else {
                    self.arm_owner_forget_deadline(key);
                    return false;
                };
                if let Some(pending) = self
                    .owner_forgets
                    .get_mut(key)
                    .and_then(|pending| pending.get_mut(&stream_id))
                {
                    pending.final_state = current_state;
                }
            } else if !is_rejected_open {
                let Some((current_state, current_terminal_ack)) =
                    self.session_for(key).and_then(|session| {
                        session.streams.get(&stream_id).and_then(|stream| {
                            Self::owner_forget_state_and_http_terminal_ack(session, stream)
                        })
                    })
                else {
                    self.arm_owner_forget_deadline(key);
                    return false;
                };
                terminal_ack = current_terminal_ack;
                if let Some(pending) = self
                    .owner_forgets
                    .get_mut(key)
                    .and_then(|pending| pending.get_mut(&stream_id))
                {
                    pending.final_state = current_state;
                }
            }
            let Some(pending) = self
                .owner_forgets
                .get(key)
                .and_then(|pending| pending.get(&stream_id))
                .cloned()
            else {
                continue;
            };
            let forget = tunnel_protocol::rotation_control::StreamForget {
                message_id: pending.message_id.clone(),
                reply_to: String::new(),
                session_id: key.session_id.clone(),
                epoch: key.epoch,
                stream_id,
                operation_id: pending.operation_id.clone(),
                direction: pending.direction,
                final_state: pending.final_state.clone(),
            };
            // The terminal ACK is a compatibility-preserving nested
            // extension. It came from the same live proof refresh as the
            // ordinary final state; rejected and unary entries never assign it.
            let message = if let Some(ack) = terminal_ack {
                ControlMessage::HttpStreamForget(tunnel_protocol::HttpStreamForget { forget, ack })
            } else {
                ControlMessage::StreamForget(forget)
            };
            let Ok(encoded) = wire::encode_control_message(&message) else {
                // Encoding failure is also a failed critical publication: do
                // not allow QUIESCE to overtake the retained identity.
                self.arm_owner_forget_deadline(key);
                return false;
            };
            let queued = self.session_for(key).is_some_and(|session| {
                queue_control(&session.control_tx, &session.queue_budget, encoded).is_ok()
            });
            if !queued {
                // Keep this exact message ID and tombstone for a later
                // bounded retry; never synthesize a replacement or evict it.
                self.arm_owner_forget_deadline(key);
                return false;
            }

            let mut owner_record = None;
            let mut forget_record = None;
            let mut forward_finished = false;
            let removed = if let Some(session) = self.session_mut(key) {
                let matches = session
                    .streams
                    .get(&stream_id)
                    .is_some_and(|stream| stream.operation_id == pending.operation_id);
                let unary_matches = session
                    .unary_tombstones
                    .get(&stream_id)
                    .is_some_and(|tombstone| tombstone.operation_id == pending.operation_id);
                if unary_matches {
                    // The FORGET is queued: the owner can never retry this
                    // OPEN, and nothing else references the tombstone.
                    session.unary_tombstones.remove(&stream_id);
                    session.owed_acks.remove(&stream_id);
                    session.forgotten_stream_through =
                        session.forgotten_stream_through.max(stream_id);
                    true
                } else if !matches {
                    false
                } else if let Some(mut stream) = session.streams.remove(&stream_id) {
                    session.ended.remove(&stream_id);
                    // The correlated FORGET is queued. On negotiated sessions
                    // the exit may still be waiting on a final data ACK.
                    if !is_rejected_open
                        && stream
                            .http
                            .as_ref()
                            .is_some_and(|http| http.is_http_forward())
                    {
                        session.http_reclaim.retire(stream_id);
                        forward_finished = true;
                    }
                    if !session.http_reclaim.full(session.streams.len()) {
                        session.wake_http_admission();
                    }
                    // A connector RESET can make an HTTP stream reclaimable
                    // before its relay task closes it; its bounded record
                    // is still taken exactly once.
                    owner_record = Self::http_owner_record(&mut stream);
                    forget_record = Self::http_forget_record(&stream);
                    let received = stream.sequence.direction(Direction::ConnectorToRelay);
                    if received.receive_terminal() == Some(Terminal::Fin)
                        && matches!(
                            stream
                                .sequence
                                .direction(Direction::RelayToConnector)
                                .send_terminal(),
                            Some(Terminal::Reset(_))
                        )
                    {
                        session.late_resets.expect(
                            stream_id,
                            received.recv_contiguous(),
                            Instant::now(),
                        );
                    }
                    Self::release_echo_stream_state(&mut stream, &session.queue_budget, true);
                    Self::retire_terminal_fin_failure(session, stream_id);
                    session.http_credit_waiting.retain(|&id| id != stream_id);
                    session.owed_acks.remove(&stream_id);
                    session.forgotten_stream_through =
                        session.forgotten_stream_through.max(stream_id);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if let Some(record) = owner_record {
                self.http_owner_records.stream(record);
            }
            if let Some(record) = forget_record {
                self.http_owner_records.forget(record);
            }
            if forward_finished && self.is_leaving() {
                self.prepare_exit_after_transfer(key, stream_id);
            }
            if !removed {
                // A sent FORGET must never remove a different operation.
                self.arm_owner_forget_deadline(key);
                return false;
            }
            let pending_empty = self.owner_forgets.get_mut(key).is_some_and(|pending| {
                pending.remove(&stream_id);
                pending.is_empty()
            });
            if pending_empty {
                self.owner_forgets.remove(key);
                if let Some(session) = self.session_mut(key) {
                    session.owner_forget_deadline.clear();
                }
            }
        }
        true
    }

    /// True while the relay->connector sequenced-frame writer is frozen at its
    /// immutable rotation fence and new stream admission is paused.  Per
    /// docs/protocol.md "Rotation state machine", the `Quiescing`, `Draining`,
    /// `Committing` and `Aborting` rows freeze both old sequenced-frame writers
    /// and new OPEN admission; the old writer stays frozen until the candidate
    /// is activated by COMMITTED (phase advances to `Retiring`) or the old
    /// carrier resumes after the final ABORTED is queued (phase `Active`, and
    /// nothing owed).
    /// The "Recovery control handshake" freezes admission and application
    /// writes the same way for the duration of `Recovering`.  DATA/FIN/RESET
    /// are held in the bounded per-stream FIFO while this holds; ACKs, window
    /// updates, heartbeats and rotation control remain responsive.
    /// The snapshot ID of the rotation attempt whose writer is frozen, if
    /// any: the roster a unary echo leaving `pending` now belongs to.
    pub(in crate::actor) fn frozen_snapshot_id(session: &DeviceSession) -> Option<String> {
        if !Self::rotation_frozen(session) {
            return None;
        }
        session
            .rotation
            .as_ref()
            .map(|rotation| rotation.snapshot_id.clone())
            .filter(|snapshot_id| !snapshot_id.is_empty())
    }

    /// Whether the session's expired terminal-FIN window waits for a
    /// running retained-recovery episode (E1-33).
    ///
    /// Only when every stream whose FIN could not be published has that
    /// terminal retained for the successor carrier: the frozen writer cannot
    /// publish it before the episode ends, and the successor will.  A
    /// terminal that was refused and dropped (a queue-exhausted refusal on
    /// a live carrier) is owed to nobody, so its window keeps its own time
    /// and closes the session during the episode as before.
    ///
    /// The wait has an absolute bound: the armed deadline plus one recovery
    /// timeout.  One episode that began before the window ran out fits
    /// inside it whenever it began; back-to-back episodes do not extend it,
    /// so a session that keeps losing each successor before its retained
    /// terminal is published still closes `TERMINAL_FIN_TIMEOUT` then.
    pub(in crate::actor) fn terminal_fin_window_waits_for_recovery(
        session: &DeviceSession,
        now: Instant,
    ) -> bool {
        let Some(rotation) = session.rotation.as_ref() else {
            return false;
        };
        if rotation.state.phase() != RotationPhase::Recovering {
            return false;
        }
        let bound = Duration::from_millis(rotation.state.config().recovery_timeout_ms);
        if session
            .terminal_fin_failure_deadline
            .expired_past(now, bound)
        {
            return false;
        }
        let mut failing = session
            .streams
            .values()
            .filter(|stream| stream.terminal_fin_failure)
            .peekable();
        failing.peek().is_some() && failing.all(|stream| stream.pending_terminal.is_some())
    }

    /// Whether the session can take no OPEN now, apart from a rotation.
    pub(in crate::actor) fn owner_not_ready(session: &DeviceSession) -> bool {
        !session
            .active_carrier
            .as_ref()
            .is_some_and(DataCarrier::accepts_open)
            || session.owner_fencing.is_awaiting_ack()
            || session.lease_maintenance.blocks_admission()
    }

    pub(in crate::actor) fn rotation_frozen(session: &DeviceSession) -> bool {
        session.rotation.as_ref().is_some_and(|rotation| {
            matches!(
                rotation.state.phase(),
                RotationPhase::Quiescing
                    | RotationPhase::Draining
                    | RotationPhase::Committing
                    | RotationPhase::Aborting
                    | RotationPhase::Recovering
            ) || rotation.owes_final_aborted()
        })
    }

    /// Whether the exact owner selected for an active-active HTTP group still
    /// has a usable local M2 session.  This is deliberately a pure read: the
    /// final HTTP admission repeats its own authorization, stream, rotation
    /// and queue checks after this hint, so this method grants no permission
    /// and reserves no state.
    pub(in crate::actor) fn http_group_availability(
        &self,
        owner: &OwnerToken,
    ) -> HttpGroupAvailability {
        if self.node_fence.is_fenced() {
            return HttpGroupAvailability::Offline;
        }
        let scope = DeviceScope::new(owner.tenant_id, owner.device_id);
        let Some(session) = self.sessions.get(&scope) else {
            return HttpGroupAvailability::Offline;
        };
        if session.closed
            || session.key.tenant_id != owner.tenant_id
            || session.key.device_id != owner.device_id
            || session.identity.tenant_id != owner.tenant_id
            || session.identity.device_id != owner.device_id
            || !session.owner.eq(owner)
            || !session.profile.supports_rotation()
            || !session.owner_fencing.is_settled()
            || session.lease_maintenance.blocks_admission()
            || session.last_lease_renewal.elapsed() >= self.options.owner_lease
            || session.control_tx.is_closed()
        {
            return HttpGroupAvailability::Offline;
        }
        let Some(carrier) = session.active_carrier.as_ref() else {
            if session.idle_park.parked_or_waking() {
                return HttpGroupAvailability::Ready;
            }
            return HttpGroupAvailability::Offline;
        };
        if !carrier.accepts_open_for(session) {
            return HttpGroupAvailability::Offline;
        }
        // A retained recovery freezes admission until a successor carrier is
        // activated.  Treat even a stalled/incomplete recovery as unavailable
        // so group selection cannot send work into a session that cannot
        // admit it now.
        if session.rotation.as_ref().is_some_and(|rotation| {
            rotation.recovery.is_some() || rotation.state.phase() == RotationPhase::Recovering
        }) {
            return HttpGroupAvailability::Offline;
        }
        if session.http_reclaim.full(session.streams.len()) {
            return HttpGroupAvailability::ProxyHold;
        }
        match (
            Self::rotation_frozen(session),
            self.busy_proxy_hold_cap(session).is_some(),
        ) {
            (false, _) => HttpGroupAvailability::Ready,
            (true, true) => HttpGroupAvailability::ProxyHold,
            (true, false) => HttpGroupAvailability::ScheduledFreeze,
        }
    }
}
