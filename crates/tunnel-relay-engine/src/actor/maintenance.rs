use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MaintenanceAuthorityOperation {
    RenewOwner,
    ResolveDevice,
    /// The authoritative owner read that reconciles a lost-reply renewal.
    CurrentOwner,
}

impl MaintenanceAuthorityOperation {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::RenewOwner => "renew_owner",
            Self::ResolveDevice => "resolve_device",
            Self::CurrentOwner => "current_owner",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MaintenanceAuthorityCategory {
    Timeout,
    /// The connection was refused or lost.
    RedisIo,
    /// Redis is up and still reads its data after a restart.
    RedisLoading,
    RedisBackend,
    WrongType,
    Serialization,
    Conflict,
    Authorization,
    NotFound,
    InvalidInput,
    RevisionOverflow,
    /// An owner-affecting write was dispatched but its reply was lost
    /// (`CatalogError::WriteOutcomeUnknown`).  The write may have committed;
    /// the session stays unready until a fresh owner read reconciles it.
    OutcomeUnknown,
}

impl MaintenanceAuthorityCategory {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::RedisIo => "redis_io",
            Self::RedisLoading => "redis_loading",
            Self::RedisBackend => "redis_backend",
            Self::WrongType => "wrongtype",
            Self::Serialization => "serialization",
            Self::Conflict => "conflict",
            Self::Authorization => "authorization",
            Self::NotFound => "not_found",
            Self::InvalidInput => "invalid_input",
            Self::RevisionOverflow => "revision_overflow",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }

    /// Redis said nothing, neither yes nor no, so asking again may tell
    /// (T3C-67). What proved to be another Redis, or is not understood, is not
    /// among these. A write that failed so was never sent: one that was sent
    /// and lost its answer is `OutcomeUnknown`.
    pub(super) fn is_silence(self) -> bool {
        matches!(self, Self::Timeout | Self::RedisIo | Self::RedisLoading)
    }
}

/// This snapshot lives only inside one actor turn. Copy the full session
/// key only when actually queueing it. Queued work always carries both the
/// session identity and epoch, and dispatch checks those again.
pub(super) struct MaintenanceEpochKey {
    pub(super) scope: DeviceScope,
    pub(super) last_lease_renewal: Instant,
    /// The session's last renewal has an unknown outcome: this round reads
    /// the authoritative owner instead of renewing again.
    pub(super) owner_write_unknown: bool,
    /// Its device needs no read of its own now (M6-C900).
    pub(super) settled: bool,
}

/// Return the start of the due suffix. A write with an unknown
/// outcome needs an authoritative read even if its lease is still fresh.
pub(super) fn partition_renewals(
    epoch: &mut [MaintenanceEpochKey],
    now: Instant,
    renewal_age: Duration,
) -> usize {
    let mut first_due = epoch.len();
    for i in (0..epoch.len()).rev() {
        let candidate = &epoch[i];
        if candidate.owner_write_unknown
            || now.saturating_duration_since(candidate.last_lease_renewal) >= renewal_age
        {
            first_due -= 1;
            epoch.swap(i, first_due);
        }
    }
    first_due
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MaintenanceQueueOrigin {
    Due,
    IdentityRecheck,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct MaintenanceBacklogEntry {
    pub(super) origin: MaintenanceQueueOrigin,
    pub(super) priority: bool,
}

/// Bounded actor-owned maintenance work.  A recheck promoted because its
/// lease became due can have one stale entry in the recheck queue while its
/// priority entry is serviced; the entry map makes that duplicate harmless and
/// bounds the retained key set by the configured session ceiling plus the
/// in-flight allowance.
#[derive(Default)]
pub(super) struct MaintenanceBacklog {
    // A delayed completion can make an older lease eligible in a later
    // tick. Order across epochs, with the exact key breaking timestamp ties.
    pub(super) due: BinaryHeap<Reverse<(Instant, SessionKey)>>,
    pub(super) rechecks: VecDeque<SessionKey>,
    pub(super) entries: IssuedMap<SessionKey, MaintenanceBacklogEntry>,
    pub(super) promoted: bool,
}

impl MaintenanceBacklog {
    pub(super) fn enqueue_due(
        &mut self,
        key: SessionKey,
        last_renewal: Instant,
        capacity: usize,
    ) -> bool {
        if let Some(entry) = self.entries.get_mut(&key) {
            if !entry.priority {
                entry.priority = true;
                self.promoted = true;
                self.due.push(Reverse((last_renewal, key)));
            }
            return false;
        }
        if self.entries.len() >= capacity {
            return false;
        }
        self.entries.insert(
            key.clone(),
            MaintenanceBacklogEntry {
                origin: MaintenanceQueueOrigin::Due,
                priority: true,
            },
        );
        self.due.push(Reverse((last_renewal, key)));
        true
    }

    pub(super) fn enqueue_recheck(&mut self, key: SessionKey, capacity: usize) -> bool {
        if self.entries.contains_key(&key) || self.entries.len() >= capacity {
            return false;
        }
        self.entries.insert(
            key.clone(),
            MaintenanceBacklogEntry {
                origin: MaintenanceQueueOrigin::IdentityRecheck,
                priority: false,
            },
        );
        self.rechecks.push_back(key);
        true
    }

    pub(super) fn pop_next(&mut self) -> Option<(SessionKey, MaintenanceQueueOrigin)> {
        if std::mem::take(&mut self.promoted) {
            // Compact once per promotion batch, before any entry can be
            // reused. The due queue can stay busy for many epochs. Leaving
            // old recheck copies in the other queue would grow memory and break FIFO.
            self.rechecks
                .retain(|key| self.entries.get(key).is_some_and(|entry| !entry.priority));
        }
        while let Some(Reverse((_, key))) = self.due.pop() {
            let Some(entry) = self.entries.get(&key).copied() else {
                continue;
            };
            if !entry.priority {
                continue;
            }
            self.entries.remove(&key);
            return Some((key, entry.origin));
        }
        while let Some(key) = self.rechecks.pop_front() {
            let Some(entry) = self.entries.get(&key).copied() else {
                continue;
            };
            if entry.priority || entry.origin != MaintenanceQueueOrigin::IdentityRecheck {
                continue;
            }
            self.entries.remove(&key);
            return Some((key, entry.origin));
        }
        None
    }

    /// How much may be in flight for the next entry to go.
    pub(super) fn window(&self) -> usize {
        if self.due.is_empty() {
            MAX_RECHECKS_IN_FLIGHT
        } else {
            MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT
        }
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn contains(&self, key: &SessionKey) -> bool {
        self.entries.contains_key(key)
    }
}

pub(super) fn maintenance_recheck_target(eligible: usize, rechecks: usize) -> usize {
    rechecks.min(MAX_RECHECKS_IN_FLIGHT.max(eligible.div_ceil(4)))
}

/// Iterate sorted identity candidates after the last *dispatched* scope and
/// wrap once. The caller advances the cursor only for work it actually starts.
pub(super) fn maintenance_recheck_order<'a>(
    rechecks: &'a [MaintenanceEpochKey],
    cursor: Option<&DeviceScope>,
) -> impl Iterator<Item = &'a MaintenanceEpochKey> + use<'a> {
    let resume_at = cursor.map_or(0, |cursor| {
        rechecks.partition_point(|candidate| candidate.scope <= *cursor)
    });
    rechecks[resume_at..]
        .iter()
        .chain(rechecks[..resume_at].iter())
}

/// Select the next circular prefix without sorting the whole candidate set.
/// The caller filters known queued work and resumes a full sorted walk if
/// stale or duplicate scopes leave this prefix short of the requested count.
pub(super) fn select_maintenance_rechecks<'a>(
    rechecks: &'a mut [MaintenanceEpochKey],
    cursor: Option<&DeviceScope>,
    target: usize,
) -> &'a [MaintenanceEpochKey] {
    let target = target.min(rechecks.len());
    if target == 0 {
        return &rechecks[..0];
    }
    let compare = |left: &MaintenanceEpochKey, right: &MaintenanceEpochKey| {
        let Some(cursor) = cursor else {
            return left.scope.cmp(&right.scope);
        };
        let left_after = left.scope > *cursor;
        let right_after = right.scope > *cursor;
        if left_after != right_after {
            return right_after.cmp(&left_after);
        }
        left.scope.cmp(&right.scope)
    };
    if target < rechecks.len() {
        rechecks.select_nth_unstable_by(target - 1, compare);
    }
    rechecks[..target].sort_unstable_by(compare);
    &rechecks[..target]
}

/// A lease renewal for one session was dispatched but its reply was lost.
/// While set, the session is unready for dispatch and stream admission, its
/// `last_lease_renewal` keeps the pre-write value so the local lease clock
/// never assumes the write committed, and the renewal is never replayed:
/// only a fresh authoritative owner read clears it (docs/cluster.md, EC-020).
#[derive(Clone, Copy, Debug)]
pub(super) struct UnknownOwnerWrite {
    pub(super) since: Instant,
    pub(super) cause: Option<UnknownWriteCause>,
}

impl UnknownOwnerWrite {
    pub(super) fn cause_str(self) -> &'static str {
        self.cause.map_or("unknown", |cause| cause.as_str())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct MaintenanceAuthorityFailure {
    pub(super) operation: MaintenanceAuthorityOperation,
    pub(super) category: MaintenanceAuthorityCategory,
    pub(super) elapsed_ms: u64,
    /// Present only for `OutcomeUnknown`: the payload-free lost-reply cause.
    pub(super) unknown_cause: Option<UnknownWriteCause>,
}

impl MaintenanceAuthorityFailure {
    pub(super) fn from_catalog(
        operation: MaintenanceAuthorityOperation,
        error: &CatalogError,
        elapsed: Duration,
    ) -> Self {
        Self {
            operation,
            category: maintenance_authority_category(error),
            elapsed_ms: elapsed.as_millis().min(u128::from(u64::MAX)) as u64,
            unknown_cause: match error {
                CatalogError::WriteOutcomeUnknown(cause) => Some(*cause),
                _ => None,
            },
        }
    }
}

pub(super) fn maintenance_authority_category(error: &CatalogError) -> MaintenanceAuthorityCategory {
    match error {
        CatalogError::Database(redis) => {
            // redis-rs wraps the I/O error behind a shared pointer, so the
            // `source()` chain never downcasts to `std::io::Error`; ask the
            // library directly whether this was a reply deadline.
            if redis.is_timeout() {
                MaintenanceAuthorityCategory::Timeout
            } else if redis
                .detail()
                .is_some_and(|detail| detail.contains("WRONGTYPE"))
                || redis.category() == "type error"
            {
                MaintenanceAuthorityCategory::WrongType
            } else if redis.code() == Some("LOADING") {
                MaintenanceAuthorityCategory::RedisLoading
            } else if error.is_no_answer() {
                MaintenanceAuthorityCategory::RedisIo
            } else {
                // A certificate that is not accepted among them.
                MaintenanceAuthorityCategory::RedisBackend
            }
        }
        CatalogError::WriteOutcomeUnknown(_) => MaintenanceAuthorityCategory::OutcomeUnknown,
        CatalogError::Serialization(_) => MaintenanceAuthorityCategory::Serialization,
        CatalogError::Conflict(_)
        | CatalogError::OwnerBusy
        | CatalogError::StaleOwner
        | CatalogError::InvalidOwner => MaintenanceAuthorityCategory::Conflict,
        CatalogError::Unauthorized => MaintenanceAuthorityCategory::Authorization,
        CatalogError::NotFound => MaintenanceAuthorityCategory::NotFound,
        CatalogError::InvalidInput(_) => MaintenanceAuthorityCategory::InvalidInput,
        CatalogError::RevisionOverflow => MaintenanceAuthorityCategory::RevisionOverflow,
    }
}

impl RelayActor {
    pub(super) async fn tick(&mut self) {
        let tick_started = Instant::now();
        self.close_sessions_when_node_fenced().await;
        let now = Instant::now();
        let wall = Utc::now();
        self.ask_for_device_changes();
        let mut keys = Vec::new();
        self.maintain_idle_parks(now);
        let mut maintenance_epoch = Vec::with_capacity(self.sessions.len());
        let mut oldest_confirmed_lease_age = Duration::ZERO;
        if let Some(pause) = self.pause_watch.tick(now, wall) {
            self.stood_still(pause, now);
        }
        let mut lease_ended = Vec::new();
        for session in self.sessions.values() {
            let age = now.saturating_duration_since(session.last_lease_renewal);
            if !session.lease_maintenance.is_outcome_unknown() && age > oldest_confirmed_lease_age {
                oldest_confirmed_lease_age = age;
            }
            // Its renewal got no turn or no answer in all that time. One that
            // is still under way is not waited for: it could take seconds,
            // and Redis has let go of the lease by now.
            if age >= self.options.owner_lease {
                lease_ended.push(session.key.clone());
                continue;
            }
            if session
                .lease_maintenance
                .identity_recheck_deadline()
                .is_none()
                && session.only_authority_due(now)
                && !self.owner_forgets.contains_key(&session.key)
                && !self.http_maintenance.is_writer_held_session(&session.key)
            {
                if !session.lease_maintenance.is_in_flight() {
                    maintenance_epoch.push(MaintenanceEpochKey {
                        scope: session.key.scope(),
                        last_lease_renewal: session.last_lease_renewal,
                        owner_write_unknown: false,
                        settled: self.device_watch.is_settled(&session.settled, now, wall),
                    });
                }
            } else {
                keys.push(session.key.clone());
            }
        }
        for key in lease_ended {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                reason = AUTHORITY_UNAVAILABLE,
                phase = "owner_lease_ran_out",
            );
            self.actor_load
                .record_maintenance_authority_session_closure();
            self.close_session(&key, AUTHORITY_UNAVAILABLE).await;
        }
        // E1-34: the due scheduled rotations this relay's readiness lets
        // start, with when each became due; started under the cap, longest
        // due first, once every session has been visited.
        let mut due_rotations: Vec<(Instant, SessionKey)> = Vec::new();
        for key in &keys {
            let mut held = false;
            if let Some(deadline) = self
                .session_for(key)
                .and_then(|session| session.lease_maintenance.identity_recheck_deadline())
            {
                // Reserve no rotation or maintenance work until the bounded
                // lookup finishes. A late result cannot reopen the session.
                if now >= deadline {
                    self.close_idle_identity_recheck(key, AUTHORITY_UNAVAILABLE)
                        .await;
                    continue;
                }
                held = true;
                if self
                    .session_for(key)
                    .is_some_and(|session| session.only_authority_due(now))
                {
                    continue;
                }
                // Its streams go on as far as their permissions, and what
                // they owe is due as ever.
            }
            let owner_fence_expired = self
                .session_for(key)
                .is_some_and(|session| session.owner_fencing.handshake_expired(now));
            if owner_fence_expired {
                self.close_session(key, "OWNER_FENCE_TIMEOUT").await;
                continue;
            }
            let detached_open_expired = self.session_for(key).is_some_and(|session| {
                session.streams.values().any(|stream| {
                    stream.admission.registration_dropped()
                        && stream.admission.open_pending()
                        && now >= stream.admission_deadline
                })
            });
            if detached_open_expired {
                // A dropped registration cannot be compacted until the
                // owner proves OPENED or REJECTED. If neither arrives by the
                // admission deadline, close the fenced session instead of
                // inventing a no-stream terminal proof.
                self.close_session(key, "OPEN_ADMISSION_TIMEOUT").await;
                continue;
            }
            self.expire_unclaimed_echo_streams(key, now);
            self.end_streams_without_permission(key, now, held);
            let owner_forgets_ready = self.flush_owner_stream_forgets(key);
            let retry_quiesce = owner_forgets_ready
                && self.session_for(key).is_some_and(|session| {
                    session.rotation.as_ref().is_some_and(|rotation| {
                        rotation.state.phase() == RotationPhase::Preparing
                            && rotation.state.status().candidate_ready
                            && rotation.candidate.is_some()
                    })
                });
            if retry_quiesce {
                // Candidate attachment can have succeeded while the control
                // queue was full of an earlier terminal item. Retry the
                // single PREPARING attempt from the actor tick; the phase and
                // message IDs make this idempotent once QUIESCE is queued.
                self.quiesce_when_warm(key, monotonic_millis());
            }
            // Parked DATA before the terminals that wait behind it (M6-C190).
            if self.http_maintenance.is_writer_held_session(key) {
                self.retry_writer_held_http_for(key);
            }
            self.retry_failed_terminals(key);
            // Quiet sessions may see neither another read nor a session
            // command to retry a refused WINDOW_UPDATE (M4-29, M6-C474).
            self.redrive_owed_http_credit(key);
            // ACKs a full carrier refused are owed, not dropped; a carrier
            // that takes none of them for the whole window is fenced under
            // the typed backpressure reason (task row M6-C160).  ACKs for
            // streams the session no longer retains are dropped first.
            if let Some(session) = self.session_mut(key) {
                Self::prune_owed_acks(session);
            }
            self.retry_owed_acks(key);
            self.retry_recovery_step(key).await;
            let flow_control_owed_expired = self
                .session_for(key)
                .is_some_and(|session| session.flow_control_owed_deadline.expired(now));
            if flow_control_owed_expired {
                self.close_session(key, FLOW_CONTROL_UNDELIVERABLE).await;
                continue;
            }
            // A terminal retained for the successor carrier waits for a
            // running recovery episode: the writer is frozen, so nothing can
            // publish it before the episode ends.  The window is not
            // re-armed; it is checked again on the first tick after the
            // episode ends, by which time `flush_frozen_writes` has either
            // published the terminal on the activated carrier or the window
            // closes the session as before (E1-33).  A failed episode closes
            // the session itself, and the wait is bounded absolutely; see
            // `terminal_fin_window_waits_for_recovery`.
            let terminal_fin_failure_expired = self.session_for(key).is_some_and(|session| {
                session.terminal_fin_failure_deadline.expired(now)
                    && !Self::terminal_fin_window_waits_for_recovery(session, now)
            });
            if terminal_fin_failure_expired {
                self.close_session(key, "TERMINAL_FIN_TIMEOUT").await;
                continue;
            }
            let owner_forget_expired = self
                .session_for(key)
                .is_some_and(|session| session.owner_forget_deadline.expired(now));
            if owner_forget_expired {
                self.close_session(key, "OWNER_FORGET_TIMEOUT").await;
                continue;
            }
            if let Some(reason) =
                self.poll_recovery_and_rotation_deadline_at(key, monotonic_millis())
            {
                self.close_session(key, reason).await;
                continue;
            }
            self.poll_rotation_barrier(key);
            if let Err(error) = self.progress_rotation_drain(key) {
                tracing::warn!(
                    device_id = %key.device_id,
                    session_id = %key.session_id,
                    epoch = key.epoch,
                    phase = ?self
                        .session_for(key)
                        .and_then(|session| session.rotation.as_ref())
                        .map(|rotation| rotation.state.phase()),
                    stage = "drain_progress_tick",
                    error = %error,
                );
            }
            self.retry_owed_rotation_end(key);
            self.advance_freeze_timing(
                key,
                FreezeEvent::Poll {
                    now_ms: monotonic_millis(),
                },
            );
            // Safety net for frames held while the writer was frozen: once the
            // carrier is writable again, flush any that a transiently full
            // writer queue (or a recovery reactivation) could not emit at the
            // activation/abort callback.  A no-op while still frozen.
            self.flush_frozen_writes(key);
            let rotation_due_at = self.session_for(key).and_then(|session| {
                if !session.profile.supports_rotation()
                    || session.data_tx().is_none()
                    || session.idle_park.parked_or_waking()
                {
                    return None;
                }
                let rotation = session.rotation.as_ref()?;
                if !matches!(rotation.state.phase(), RotationPhase::Active)
                    || rotation.owes_end_message()
                {
                    return None;
                }
                let interval = Duration::from_millis(rotation.state.config().rotation_interval_ms);
                (session.last_rotation.elapsed() >= interval)
                    .then(|| session.last_rotation + interval)
            });
            // E1-34: a scheduled rotation waits while this relay would refuse
            // its own candidate, or while enough rotations are still
            // preparing.  The session stays due, so a later tick starts it;
            // nothing is skipped.
            // The same goes while Redis is silent, which could give no ticket.
            if !held
                && !self.device_watch.is_silent(now)
                && let Some(due_at) = self.scheduled_rotation_candidate(key, rotation_due_at)
            {
                due_rotations.push((due_at, key.clone()));
            }
            self.expire_pending_echoes(key);
            // An abandoned unary echo is retained only while its terminal
            // proofs can still arrive (task row M7-C94).  The connector ends
            // an admitted stream by its own deadlines, so one still waiting
            // past this bound belongs to a peer that stopped making
            // progress: close the session rather than retain it.
            let abandon_overdue = self.session_for(key).is_some_and(|session| {
                let bound = self.unary_abandon_bound(session);
                session.pending.values().any(|pending| {
                    pending
                        .exchange
                        .abandoned_at()
                        .is_some_and(|at| at.elapsed() > bound)
                })
            });
            if abandon_overdue {
                self.close_session(key, UNARY_ABANDON_TIMEOUT_REASON).await;
                continue;
            }
            // An unknown renewal outcome never extends the local lease
            // clock.  If the authority could not be re-read before the last
            // confirmed lease ran out, the owner may already be fenced:
            // close explicitly instead of dispatching under it.
            let unknown_lease_expired = self.session_for(key).is_some_and(|session| {
                session.lease_maintenance.is_outcome_unknown()
                    && session.last_lease_renewal.elapsed() >= self.options.owner_lease
            });
            if unknown_lease_expired {
                self.close_session(key, AUTHORITY_UNAVAILABLE).await;
                continue;
            }
            let Some(session) = self.session_for(key) else {
                continue;
            };
            if session.lease_maintenance.is_in_flight() {
                continue;
            }
            maintenance_epoch.push(MaintenanceEpochKey {
                scope: key.scope(),
                last_lease_renewal: session.last_lease_renewal,
                owner_write_unknown: session.lease_maintenance.is_outcome_unknown(),
                settled: self.device_watch.is_settled(&session.settled, now, wall),
            });
        }
        for (key, close_reason) in self.start_scheduled_rotations(due_rotations, &keys) {
            maintenance_epoch.retain(|candidate| candidate.scope != key.scope());
            self.close_session(&key, close_reason).await;
        }
        self.start_maintenance_epoch(maintenance_epoch);
        // Sessions omitted by only_authority_due have no streams, an
        // inactive freeze and no rotation work. Recheck every other exact
        // key after rotation and closure, including in-flight lease reads.
        self.refresh_tick_http_freezes(&keys);
        let wall_now = Utc::now();
        self.tickets.retain(|_, ticket| {
            ticket.expires_at > now
                && wall_now >= ticket.issued_at_wall
                && wall_now < ticket.expires_at_wall
        });
        self.actor_load
            .record_oldest_confirmed_lease_age(oldest_confirmed_lease_age);
        self.actor_load.record_policy_tick(tick_started.elapsed());
    }

    /// Say that the relay stood still, and what that did to its leases.
    pub(super) fn stood_still(&self, pause: pause::Pause, now: Instant) {
        let owner_lease = self.options.owner_lease;
        // What the steady clock slept through, Redis did not.
        let unseen = pause.wall.saturating_sub(pause.steady);
        let (mut ended, mut due) = (0_usize, 0_usize);
        for session in self.sessions.values() {
            let age = now.saturating_duration_since(session.last_lease_renewal) + unseen;
            if age >= owner_lease {
                ended += 1;
            } else if age >= owner_lease / 3 {
                due += 1;
            }
        }
        self.actor_load.record_pause(pause.longest());
        tracing::warn!(
            phase = "relay_stood_still",
            steady_ms = u64::try_from(pause.steady.as_millis()).unwrap_or(u64::MAX),
            wall_ms = u64::try_from(pause.wall.as_millis()).unwrap_or(u64::MAX),
            sessions = self.sessions.len(),
            leases_ended = ended,
            leases_due = due,
        );
    }

    /// One maintenance epoch contributes due work and at least a quarter of
    /// the currently eligible identity rechecks (with a floor of 64, bounded
    /// by the live population).  Only exact keys enter the bounded backlog;
    /// result callbacks refill the 64 authority slots without another session
    /// scan.
    pub(super) fn start_maintenance_epoch(&mut self, mut epoch: Vec<MaintenanceEpochKey>) {
        self.device_watch.taken = 0;
        if epoch.is_empty() {
            self.pump_maintenance();
            return;
        }
        // Of all sessions: those with a round under way now are due as well
        // before the fourth round.
        let eligible = epoch.len().max(self.sessions.len());
        let owner_lease = self.options.owner_lease;
        let backlog_capacity = self.maintenance_backlog_capacity();
        let now = Instant::now();
        // Queue renewals from the end of the same allocation. Walking
        // backwards preserves their input order, including equal lease
        // times. Rechecks are selected by scope, independent of input order.
        let first_due = partition_renewals(&mut epoch, now, owner_lease / 3);
        let renewals = &mut epoch[first_due..];
        // A single epoch partitions distinct session scopes. Its own
        // renewals cannot overlap the rechecks. Only a previous backlog
        // can preempt the prefix under normal operation.
        let had_backlog = !self.maintenance_backlog.is_empty();
        // The heap orders dispatched work. When space is scarce, admit
        // the earliest renewals first too. Promoting a recheck is free.
        if renewals.len() > backlog_capacity.saturating_sub(self.maintenance_backlog.len()) {
            renewals.sort_unstable_by_key(|candidate| candidate.last_lease_renewal);
        }
        for candidate in renewals {
            if let Some(session) = self.sessions.get(&candidate.scope) {
                self.maintenance_backlog.enqueue_due(
                    session.key.clone(),
                    candidate.last_lease_renewal,
                    backlog_capacity,
                );
            }
        }

        epoch.truncate(first_due);
        epoch.retain(|candidate| !candidate.settled);
        let target = maintenance_recheck_target(eligible, epoch.len());
        self.start_rechecks(epoch, target, had_backlog);
        self.pump_maintenance();
    }

    /// Queue the next `target` of these devices for a read, in their turn.
    pub(super) fn start_rechecks(
        &mut self,
        mut rechecks: Vec<MaintenanceEpochKey>,
        target: usize,
        had_backlog: bool,
    ) {
        let backlog_capacity = self.maintenance_backlog_capacity();
        let available = backlog_capacity.saturating_sub(self.maintenance_backlog.len());
        let target = target.min(available);
        self.device_watch.taken += target;
        if target > 0 {
            let cursor = self.maintenance_cursor.clone();
            if had_backlog {
                // Check the current full key, including its session epoch.
                // A queued predecessor must never hide a replacement.
                self.retain_unqueued_maintenance_rechecks(&mut rechecks);
            }
            let candidate_count = rechecks.len();
            let selected = select_maintenance_rechecks(&mut rechecks, cursor.as_ref(), target);
            let needed =
                self.enqueue_maintenance_rechecks(selected.iter(), target, backlog_capacity);
            if needed > 0 && selected.len() < candidate_count {
                // Keep walking past already queued, stale or duplicate
                // scopes. An incomplete prefix cannot hide eligible work.
                rechecks.sort_unstable_by(|a, b| a.scope.cmp(&b.scope));
                self.enqueue_maintenance_rechecks(
                    maintenance_recheck_order(&rechecks, cursor.as_ref()),
                    needed,
                    backlog_capacity,
                );
            }
        }
    }

    pub(super) fn retain_unqueued_maintenance_rechecks(
        &self,
        rechecks: &mut Vec<MaintenanceEpochKey>,
    ) {
        rechecks.retain(|candidate| {
            self.sessions
                .get(&candidate.scope)
                .is_some_and(|session| !self.maintenance_backlog.contains(&session.key))
        });
    }

    /// Return the number of slots that could not be filled.
    pub(super) fn enqueue_maintenance_rechecks<'a>(
        &mut self,
        candidates: impl Iterator<Item = &'a MaintenanceEpochKey>,
        mut needed: usize,
        capacity: usize,
    ) -> usize {
        for candidate in candidates {
            if let Some(session) = self.sessions.get(&candidate.scope)
                && self
                    .maintenance_backlog
                    .enqueue_recheck(session.key.clone(), capacity)
            {
                needed -= 1;
                if needed == 0 {
                    break;
                }
            }
        }
        needed
    }

    pub(super) fn maintenance_backlog_capacity(&self) -> usize {
        self.options
            .limits
            .max_devices
            .saturating_add(MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT)
    }

    /// Refill every free authority slot from due work first, then from the
    /// round-robin identity backlog.  Stale keys are discarded without ever
    /// dispatching a command; a replacement session with the same device is
    /// protected by the complete SessionKey equality check.
    pub(super) fn pump_maintenance(&mut self) {
        while self.maintenance_in_flight < self.maintenance_backlog.window() {
            let Some((key, origin)) = self.maintenance_backlog.pop_next() else {
                break;
            };
            let (now, wall) = (Instant::now(), Utc::now());
            let Some((owner_write_unknown, renew, read, spki, owner)) =
                self.sessions.get(&key.scope()).and_then(|session| {
                    if session.closed
                        || session.key != key
                        || session.lease_maintenance.is_in_flight()
                        // There is no lease left to renew: the next tick ends it.
                        || session.last_lease_renewal.elapsed() >= self.options.owner_lease
                    {
                        return None;
                    }
                    let owner_write_unknown = session.lease_maintenance.is_outcome_unknown();
                    let renew = owner_write_unknown
                        || session.last_lease_renewal.elapsed() >= self.options.owner_lease / 3;
                    let read = !owner_write_unknown
                        && !self.device_watch.is_settled(&session.settled, now, wall);
                    if !renew && !read {
                        // Its device was read since it was queued.
                        return None;
                    }
                    Some((
                        owner_write_unknown,
                        renew,
                        read,
                        (!owner_write_unknown).then(|| session.identity.spki_fingerprint.clone()),
                        renew.then(|| session.owner.clone()),
                    ))
                })
            else {
                continue;
            };
            let Some(session) = self.sessions.get_mut(&key.scope()) else {
                continue;
            };
            if session.key != key
                || session.closed
                || session
                    .lease_maintenance
                    .on_event(LeaseEvent::RoundStarted)
                    .is_err()
            {
                continue;
            }
            self.device_watch.ask(&mut session.settled);
            self.maintenance_in_flight += 1;
            if owner_write_unknown || renew {
                // Count the authority operation actually dispatched, rather
                // than the queue from which its entry originated. A recheck
                // promoted after its lease became due is a renewal here, and
                // an uncertain renewal is an owner readback.
                self.actor_load.record_maintenance_due_dispatch();
            } else {
                self.actor_load.record_maintenance_identity_recheck();
            }
            if matches!(origin, MaintenanceQueueOrigin::IdentityRecheck) && !owner_write_unknown {
                // The cursor records dispatched identity work, never merely
                // queued work. A promoted recheck still sends its identity
                // read after the renewal, while an owner readback does not
                // send one and therefore does not consume a recheck turn.
                self.maintenance_cursor = Some(key.scope());
            }
            let catalog = self.catalog.clone();
            let command_tx = self.command_tx.clone();
            let cancel = self.options.shutdown.clone();
            let node_fence = Arc::clone(&self.node_fence);
            let owner_lease = self.options.owner_lease;
            self.spawn_background(async move {
                if owner_write_unknown {
                    // Never replay the renewal whose reply was lost; read
                    // the exact owner back from the authority instead.
                    let started = Instant::now();
                    let read = catalog
                        .current_owner(key.tenant_id, key.device_id, Utc::now())
                        .await
                        .map_err(|error| {
                            MaintenanceAuthorityFailure::from_catalog(
                                MaintenanceAuthorityOperation::CurrentOwner,
                                &error,
                                started.elapsed(),
                            )
                        });
                    send_background_command(
                        &cancel,
                        &command_tx,
                        Command::OwnerWriteReconciled {
                            key,
                            read: Box::new(read),
                        },
                    )
                    .await;
                    return;
                }
                let renewed = if renew {
                    let owner = owner.expect("ordinary maintenance has an owner token");
                    let started = Instant::now();
                    let lease_expires_at = Utc::now()
                        + ChronoDuration::from_std(owner_lease)
                            .unwrap_or_else(|_| ChronoDuration::seconds(30));
                    Some((
                        started,
                        catalog
                            .renew_owner(&owner, lease_expires_at)
                            .await
                            // M6-C40: a fenced boot's renewal is a definite
                            // refusal; the session is no longer this
                            // relay's to keep.
                            .or_else(|error| {
                                if node_fence.observe_refusal(
                                    &error,
                                    crate::node_fence::NodeFenceEvidence::Renew,
                                ) {
                                    Ok(false)
                                } else {
                                    Err(error)
                                }
                            })
                            .map_err(|error| {
                                MaintenanceAuthorityFailure::from_catalog(
                                    MaintenanceAuthorityOperation::RenewOwner,
                                    &error,
                                    started.elapsed(),
                                )
                            }),
                    ))
                } else {
                    None
                };
                let spki = spki.expect("ordinary maintenance has an SPKI fingerprint");
                let started = Instant::now();
                // A refused renewal can be the first sign of a revocation,
                // which ends the session for another reason than a new owner.
                let read = read || matches!(renewed, Some((_, Ok(false))));
                let identity = if read {
                    let identity = catalog.resolve_device(&spki, Utc::now()).await;
                    Some(identity.map_err(|error| {
                        MaintenanceAuthorityFailure::from_catalog(
                            MaintenanceAuthorityOperation::ResolveDevice,
                            &error,
                            started.elapsed(),
                        )
                    }))
                } else {
                    None
                };
                send_background_command(
                    &cancel,
                    &command_tx,
                    Command::MaintenanceResult {
                        key,
                        renewed,
                        identity: identity.map(Box::new),
                    },
                )
                .await;
            });
        }
        self.actor_load
            .record_maintenance_state(self.maintenance_backlog.len(), self.maintenance_in_flight);
    }

    pub(super) fn maintenance_round_returned(&mut self) {
        self.maintenance_in_flight = self.maintenance_in_flight.saturating_sub(1);
        self.actor_load
            .record_maintenance_state(self.maintenance_backlog.len(), self.maintenance_in_flight);
    }

    /// Resolve an unknown renewal outcome from the authoritative owner read.
    ///
    /// The exact token with lease lifetime remaining confirms the owner: the
    /// local lease clock is re-anchored on the authority's remaining lifetime
    /// (whichever lease the lost write left behind) and the session becomes
    /// ready again.  A different or absent owner fences the session.  A
    /// failed read keeps the session unready; the tick re-reads until the
    /// last confirmed lease runs out, then closes.  The renewal itself is
    /// never replayed.
    pub(super) async fn finish_owner_write_reconciliation(
        &mut self,
        key: SessionKey,
        read: Result<Option<OwnerClaim>, MaintenanceAuthorityFailure>,
    ) {
        self.maintenance_round_returned();
        let owner_lease = self.options.owner_lease;
        let mut close_reason = None;
        let mut authority_failure = None;
        let mut successful_readback = false;
        if let Some(session) = self.session_mut(&key) {
            let _ = session
                .lease_maintenance
                .on_event(LeaseEvent::OwnerReadReturned);
            if let Some(unknown) = session.lease_maintenance.unknown() {
                match read {
                    Ok(Some(claim)) if claim.token == session.owner => {
                        let remaining = (claim.lease_expires_at - Utc::now())
                            .to_std()
                            .unwrap_or_default();
                        if remaining.is_zero() {
                            close_reason = Some("OWNER_FENCED");
                        } else {
                            successful_readback = true;
                            let consumed = owner_lease.saturating_sub(remaining);
                            session.last_lease_renewal = Instant::now()
                                .checked_sub(consumed)
                                .unwrap_or_else(Instant::now);
                            let _ = session
                                .lease_maintenance
                                .on_event(LeaseEvent::OwnerConfirmed);
                            tracing::info!(
                                device_id = %key.device_id,
                                session_id = %key.session_id,
                                epoch = key.epoch,
                                phase = "owner_write_reconciled",
                                unknown_cause = unknown.cause_str(),
                                unknown_for_ms = u64::try_from(unknown.since.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                lease_remaining_ms = u64::try_from(remaining.as_millis())
                                    .unwrap_or(u64::MAX),
                            );
                        }
                    }
                    Ok(_) => close_reason = Some("OWNER_FENCED"),
                    Err(error) => {
                        authority_failure = Some(error);
                        if session.last_lease_renewal.elapsed() >= owner_lease {
                            close_reason = Some(AUTHORITY_UNAVAILABLE);
                        }
                    }
                }
            }
        }
        if successful_readback {
            self.actor_load.record_maintenance_unknown_owner_readback();
        }
        if let Some(reason) = close_reason {
            if reason != crate::node_fence::NODE_FENCED
                && self
                    .session_for(&key)
                    .is_some_and(|session| !session.closed)
            {
                self.actor_load
                    .record_maintenance_authority_session_closure();
            }
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                reason = %reason,
                phase = "owner_write_reconciliation_failed",
                authority_operation = authority_failure
                    .map_or("none", |failure| failure.operation.as_str()),
                authority_category = authority_failure
                    .map_or("none", |failure| failure.category.as_str()),
                authority_elapsed_ms = authority_failure.map_or(0, |failure| failure.elapsed_ms),
            );
            self.close_session(&key, reason).await;
        } else if let Some(failure) = authority_failure {
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                phase = "owner_write_reconciliation_retry",
                authority_operation = failure.operation.as_str(),
                authority_category = failure.category.as_str(),
                authority_elapsed_ms = failure.elapsed_ms,
            );
        }
        self.pump_maintenance();
    }

    pub(super) fn expire_unclaimed_echo_streams(&mut self, key: &SessionKey, now: Instant) {
        let expired_admissions = self
            .session_for(key)
            .map(|session| {
                session
                    .streams
                    .iter()
                    .filter(|(_, stream)| {
                        !stream.terminal
                            && !stream.open_refusal.admission_claimed()
                            && now >= stream.admission_deadline
                    })
                    .map(|(stream_id, stream)| (*stream_id, stream.operation_id.clone()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for (stream_id, operation_id) in expired_admissions {
            // The filter above *is* the proof: an uncancelled admission lease
            // whose absolute admission deadline has passed. Attribute the
            // terminal to that lease instead of closing it generically.
            let _ = self.close_echo_stream_with_cause(
                key,
                stream_id,
                &operation_id,
                Some(StreamTerminalCause::AdmissionLeaseExpired),
            );
        }
    }

    /// While Redis is silent, or gives this session's check no answer, end
    /// what goes on without its word (M6-C906).
    ///
    /// The exit asks for a new permission long before the last one ends, and
    /// the relay refuses it when Redis does not answer. That leaves a device
    /// that keeps sending and does not ask. It is of no matter while Redis
    /// answers, since the session's own check or the change number then ends
    /// a revoked device; without an answer, nothing else would.
    pub(super) fn end_streams_without_permission(
        &mut self,
        key: &SessionKey,
        now: Instant,
        held: bool,
    ) {
        // A session can be held while the change number still answers, if only
        // the connection of its check hangs.
        if !held && !self.device_watch.is_silent(now) {
            return;
        }
        let Some(session) = self.session_for(key) else {
            return;
        };
        let ended: Vec<_> = session
            .streams
            .iter()
            .filter(|(_, stream)| {
                !stream.terminal
                    && stream
                        .authorized_until
                        // One that never had any, in a session that a rotation
                        // keeps from being held, gets as long as one lasts.
                        .map_or(
                            held || now >= stream.opened_at + AUTHORIZATION_LIFETIME,
                            |end| now >= end + PERMISSION_GRACE,
                        )
            })
            .map(|(stream_id, stream)| (*stream_id, stream.operation_id.clone()))
            .collect();
        for (stream_id, operation_id) in ended {
            if let Some(session) = self.session_mut(key) {
                let queue_budget = session.queue_budget.clone();
                if let Some(stream) = session.streams.get_mut(&stream_id) {
                    stream.authorization_failure_code = Some("AUTHORIZATION_STALE");
                    if let Some(http) = stream.http.as_mut() {
                        let reason = tunnel_protocol::reset_reason::AUTHORIZATION_STALE;
                        http.mark_local_reset(reason);
                        // The caller may ask again, on the same session.
                        let discarded = http.accept_reset(reason);
                        release_m2_bytes(&queue_budget, stream, discarded);
                    }
                }
            }
            let _ = self.close_echo_stream_with_cause(
                key,
                stream_id,
                &operation_id,
                Some(StreamTerminalCause::PermissionRanOut),
            );
        }
    }

    #[cfg(test)]
    pub(super) async fn finish_maintenance(
        &mut self,
        key: SessionKey,
        renewed: Option<(Instant, Result<bool, MaintenanceAuthorityFailure>)>,
        identity: Result<Option<DeviceIdentity>, MaintenanceAuthorityFailure>,
    ) {
        self.finish_maintenance_round(key, renewed, Some(identity))
            .await;
    }

    pub(super) async fn finish_maintenance_round(
        &mut self,
        key: SessionKey,
        renewed: Option<(Instant, Result<bool, MaintenanceAuthorityFailure>)>,
        identity: Option<Result<Option<DeviceIdentity>, MaintenanceAuthorityFailure>>,
    ) {
        self.maintenance_round_returned();
        // A renewal that could not be sent changed nothing, and the
        // lease of the last one stands (M6-C894).  One whose reply was lost
        // has its own state, and a refusal ends the session below.
        let renewal_not_sent = matches!(
            &renewed,
            Some((_, Err(error))) if error.category.is_silence()
        );
        // The checks of a held session read the owner too, so they also tell
        // what became of a renewal that was sent.
        let renewal_lost = matches!(
            &renewed,
            Some((_, Err(error))) if error.category == MaintenanceAuthorityCategory::OutcomeUnknown
        );
        if let Some(Err(error)) = &identity
            && (renewal_not_sent || renewal_lost || matches!(renewed, None | Some((_, Ok(true)))))
        {
            if let Some((asked, Ok(true))) = renewed
                && let Some(session) = self.session_mut(&key)
            {
                session.last_lease_renewal = asked;
            }
            if self.start_idle_identity_recheck(&key, *error) {
                if renewal_not_sent {
                    self.actor_load.record_maintenance_renew_error();
                }
                if renewal_lost {
                    self.actor_load.record_maintenance_unknown_owner_write();
                }
                self.pump_maintenance();
                return;
            }
        }
        let lease = self
            .options
            .owner_lease
            .saturating_sub(OWNER_LEASE_SAFETY_MARGIN);
        let mut close_reason = None;
        let mut authority_failure = None;
        let mut identity_lookup_timeout = None;
        let mut renew_error = false;
        let mut unknown_owner_write = false;
        let node_fenced = self.node_fence.is_fenced();
        let device_watch = &self.device_watch;
        if let Some(session) = self
            .sessions
            .get_mut(&key.scope())
            .filter(|session| session.key == key)
        {
            // The round is settled here; only a renewal whose reply was lost
            // leaves the unknown-outcome state behind.
            let lost_reply = match &renewed {
                Some((_, Err(error)))
                    if error.category == MaintenanceAuthorityCategory::OutcomeUnknown =>
                {
                    unknown_owner_write =
                        error.operation == MaintenanceAuthorityOperation::RenewOwner;
                    Some(UnknownOwnerWrite {
                        since: Instant::now(),
                        cause: error.unknown_cause,
                    })
                }
                _ => None,
            };
            if lost_reply.is_some() {
                // Only the owner is read until it is confirmed, and then the
                // device, whatever this round read of it.
                session.settled.unsettle();
            }
            let _ = session
                .lease_maintenance
                .on_event(LeaseEvent::RoundFinished { lost_reply });
            if let Some((asked, renewed)) = renewed {
                match renewed {
                    Ok(true) => session.last_lease_renewal = asked,
                    Ok(false) if node_fenced => {
                        close_reason = Some(crate::node_fence::NODE_FENCED);
                    }
                    Ok(false) => close_reason = Some("OWNER_FENCED"),
                    Err(error)
                        if error.category == MaintenanceAuthorityCategory::OutcomeUnknown =>
                    {
                        // The renewal was dispatched and its reply lost.  It
                        // may have committed, so this is neither a failed
                        // authority nor a fenced owner: keep the session
                        // unready and let the next maintenance round read
                        // the owner back.  `last_lease_renewal` is left at
                        // its pre-write value.  The unknown outcome itself was
                        // recorded by the `RoundFinished` transition above.
                        tracing::warn!(
                            device_id = %key.device_id,
                            session_id = %key.session_id,
                            epoch = key.epoch,
                            phase = "owner_write_unknown",
                            authority_operation = error.operation.as_str(),
                            authority_category = error.category.as_str(),
                            unknown_cause = error.unknown_cause.map_or("unknown", |cause| cause.as_str()),
                            authority_elapsed_ms = error.elapsed_ms,
                        );
                    }
                    Err(error) => {
                        renew_error = error.operation == MaintenanceAuthorityOperation::RenewOwner
                            && error.category != MaintenanceAuthorityCategory::OutcomeUnknown;
                        // The next tick tries again while there is a lease to
                        // renew.  The identity below was read in this round,
                        // or is as it was last read.
                        if !renewal_not_sent || session.last_lease_renewal.elapsed() >= lease {
                            authority_failure = Some(error);
                            close_reason = Some(AUTHORITY_UNAVAILABLE);
                        }
                    }
                }
            }
            match identity {
                // Nothing changed since the last read, and the credential of
                // that read is still valid (M6-C900).
                None => {}
                Some(Ok(Some(current)))
                    if current.tenant_id == key.tenant_id
                        && current.device_id == key.device_id
                        && current.device_version == session.identity.device_version
                        && current.spki_fingerprint == session.identity.spki_fingerprint
                        && current.device_active
                        && current.credential_active
                        && current.credential_revoked_at.is_none() =>
                {
                    device_watch.settle(&mut session.settled, &current);
                }
                Some(Ok(_)) => {
                    // A confirmed authorization denial is more specific than
                    // an independent authority error, and it also outranks a
                    // failed renewal seen in the same round: revoking a
                    // device deletes its owner lease in the same script
                    // (`revoke_device`), so a renewal that lands on that tick
                    // fails *because of* the revocation.  Reporting
                    // OWNER_FENCED there would tell the device to find its
                    // new owner and retry, when the true cause -- and the
                    // one the operator acted on -- is that it is no longer
                    // authorized (task row M6-C31 review).  An owner fence
                    // with a still-authorized identity stays OWNER_FENCED.
                    close_reason = Some("AUTHORIZATION_REVOKED");
                }
                // It can't be held just now, mostly because of a rotation.
                // It goes on, and the next tick asks again, as long as the
                // lease lasts (M6-C906). Nothing new gets in without Redis,
                // and the first answer ends a revoked one. As for a hold,
                // streams need a relay that notices silence.
                Some(Err(error))
                    if error.operation == MaintenanceAuthorityOperation::ResolveDevice
                        && error.category.is_silence()
                        && close_reason.is_none()
                        && session.may_be_checked_again()
                        && (session.streams.is_empty() || device_watch.notices_silence())
                        && session.last_lease_renewal.elapsed() < lease
                        && session.identity.expires_at > Utc::now() =>
                {
                    session.settled.unsettle();
                    identity_lookup_timeout =
                        Some(error.category == MaintenanceAuthorityCategory::Timeout);
                }
                Some(Err(error)) => {
                    if error.operation == MaintenanceAuthorityOperation::ResolveDevice {
                        identity_lookup_timeout =
                            Some(error.category == MaintenanceAuthorityCategory::Timeout);
                    }
                    authority_failure.get_or_insert(error);
                    if close_reason.is_none() {
                        close_reason = Some(AUTHORITY_UNAVAILABLE);
                    }
                }
            };
        }
        if let Some(timeout) = identity_lookup_timeout {
            self.actor_load
                .record_maintenance_identity_lookup_error(timeout);
        }
        if renew_error {
            self.actor_load.record_maintenance_renew_error();
        }
        if unknown_owner_write {
            self.actor_load.record_maintenance_unknown_owner_write();
        }
        if let Some(reason) = close_reason {
            if reason != crate::node_fence::NODE_FENCED
                && self
                    .session_for(&key)
                    .is_some_and(|session| !session.closed)
            {
                self.actor_load
                    .record_maintenance_authority_session_closure();
            }
            tracing::warn!(
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                reason = %reason,
                phase = "owner_check_failed",
                authority_operation = authority_failure
                    .map_or("none", |failure| failure.operation.as_str()),
                authority_category = authority_failure
                    .map_or("none", |failure| failure.category.as_str()),
                authority_elapsed_ms = authority_failure.map_or(0, |failure| failure.elapsed_ms),
            );
            self.close_session(&key, reason).await;
        }
        self.pump_maintenance();
    }
}
