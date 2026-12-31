use super::*;

/// How a live session's watch ended.
#[derive(Debug)]
pub(super) enum SessionWatchEnd {
    Stop(Result<StopRequest, SupervisorError>),
    Closed(String),
    ReadinessStopped,
    StatusStopped,
}

/// Watch a live session until a stop request, a terminal readiness state or a
/// stopped channel, forwarding every status snapshot to `on_status` and the
/// ones worth a `connect-status` event to `emit` (through `emitter`).
///
/// **The final snapshot is never lost** (M7-C167 review): on every exit the
/// latest status is read once more, and emitted if it holds anything not yet
/// printed, including refusal counts still held back by the rate bound. A
/// dropped status sender keeps its last value, so this also covers the
/// publisher stopping.
pub(super) async fn watch_session<F>(
    stop: F,
    readiness: &mut tokio::sync::watch::Receiver<crate::Readiness>,
    status: &mut tokio::sync::watch::Receiver<crate::ConnectionStatus>,
    emitter: &mut ConnectStatusEmitter,
    mut on_status: impl FnMut(&crate::ConnectionStatus),
    mut emit: impl FnMut(&crate::ConnectionStatus),
) -> SessionWatchEnd
where
    F: std::future::Future<Output = Result<StopRequest, SupervisorError>>,
{
    tokio::pin!(stop);
    let end = loop {
        let trailing = emitter.trailing_deadline();
        tokio::select! {
            signal = &mut stop => break SessionWatchEnd::Stop(signal),
            changed = readiness.changed() => {
                if changed.is_err() {
                    break SessionWatchEnd::ReadinessStopped;
                }
                let state = readiness.borrow_and_update().clone();
                if let crate::Readiness::Closed { reason } = state {
                    break SessionWatchEnd::Closed(reason);
                }
            }
            changed = status.changed() => {
                if changed.is_err() {
                    break SessionWatchEnd::StatusStopped;
                }
                // Keep a single owned copy for both consumers and any
                // trailing event. Release the watch borrow before callbacks.
                let print = emitter.observe(&status.borrow_and_update(), tokio::time::Instant::now());
                on_status(&emitter.last_observed);
                if print {
                    emit(&emitter.last_observed);
                }
            }
            () = tokio::time::sleep_until(trailing.unwrap_or_else(tokio::time::Instant::now)),
                if trailing.is_some() =>
            {
                if let Some(pending) = emitter.fire(tokio::time::Instant::now()) {
                    emit(&pending);
                }
            }
        }
    };
    let print = emitter.finish(&status.borrow_and_update());
    on_status(&emitter.last_observed);
    if print {
        emit(&emitter.last_observed);
    }
    end
}

/// The minimum spacing of `connect-status` events caused **only** by a new
/// refusal count (M7-C167 review).  A refusal storm would otherwise print one
/// event per refused OPEN; with this bound it prints at most one per second,
/// plus a trailing event carrying the final counts.
pub(super) const REFUSAL_STATUS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Decides which status snapshots become `connect-status` events.
///
/// A change to any field `should_emit_connect_status` compares is emitted at
/// once, with the current refusal counts.  A change to `open_refusals_sent`
/// alone is emitted at most once per [`REFUSAL_STATUS_INTERVAL`]; a change
/// held back is emitted when the interval ends (the trailing event), or at
/// the end of the session by `finish`, whichever comes first.
pub(super) struct ConnectStatusEmitter {
    last_observed: crate::ConnectionStatus,
    printed_refusals: crate::OpenRefusalCounts,
    refusal_rate: RefusalRate,
}

/// Where the refusal-count rate bound stands.
///
/// ```text
/// Unlimited --printed counts--> Cooling --counts held back--> Holding
/// Holding --printed counts--> Cooling (window restarts)
/// Holding --printed, or nothing left to hold--> Cooling (window kept)
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RefusalRate {
    /// No refusal count has been printed yet: the next one prints at once.
    Unlimited,
    /// Counts were printed at `printed_at`; nothing is held back.
    Cooling { printed_at: tokio::time::Instant },
    /// Newer counts are held back until the window that began at
    /// `printed_at` ends.
    Holding { printed_at: tokio::time::Instant },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RefusalRateEvent {
    /// A status event was printed at `now`; `refusals_changed` says whether
    /// it carried refusal counts not printed before.
    Printed {
        now: tokio::time::Instant,
        refusals_changed: bool,
    },
    /// A snapshot was observed and not printed; `refusals_unprinted` says
    /// whether it holds refusal counts not printed yet.
    Withheld { refusals_unprinted: bool },
}

/// Counts can only be held back inside a window, and a window only exists
/// once counts have been printed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HeldWithoutWindow;

impl RefusalRate {
    /// When refusal counts were last printed.
    pub(super) fn printed_at(self) -> Option<tokio::time::Instant> {
        match self {
            Self::Unlimited => None,
            Self::Cooling { printed_at } | Self::Holding { printed_at } => Some(printed_at),
        }
    }

    pub(super) fn holding(self) -> bool {
        matches!(self, Self::Holding { .. })
    }

    /// The only place the rate bound's state changes.
    pub(super) fn on_event(self, event: RefusalRateEvent) -> Result<Self, HeldWithoutWindow> {
        match (self, event) {
            (
                _,
                RefusalRateEvent::Printed {
                    now,
                    refusals_changed: true,
                },
            ) => Ok(Self::Cooling { printed_at: now }),
            (
                Self::Unlimited,
                RefusalRateEvent::Printed {
                    refusals_changed: false,
                    ..
                }
                | RefusalRateEvent::Withheld {
                    refusals_unprinted: false,
                },
            ) => Ok(Self::Unlimited),
            (
                Self::Cooling { printed_at } | Self::Holding { printed_at },
                RefusalRateEvent::Printed {
                    refusals_changed: false,
                    ..
                }
                | RefusalRateEvent::Withheld {
                    refusals_unprinted: false,
                },
            ) => Ok(Self::Cooling { printed_at }),
            (
                Self::Cooling { printed_at } | Self::Holding { printed_at },
                RefusalRateEvent::Withheld {
                    refusals_unprinted: true,
                },
            ) => Ok(Self::Holding { printed_at }),
            (
                Self::Unlimited,
                RefusalRateEvent::Withheld {
                    refusals_unprinted: true,
                },
            ) => Err(HeldWithoutWindow),
        }
    }
}

impl ConnectStatusEmitter {
    /// Start from the snapshot already printed at ready.
    pub(super) fn new(printed: &crate::ConnectionStatus) -> Self {
        Self {
            last_observed: printed.clone(),
            printed_refusals: printed.open_refusals_sent,
            refusal_rate: RefusalRate::Unlimited,
        }
    }

    pub(super) fn reportable(status: &crate::ConnectionStatus) -> bool {
        status.session_id.is_some() && status.control_local_addr.is_some()
    }

    pub(super) fn mark_printed(&mut self, now: tokio::time::Instant, refusals_changed: bool) {
        self.advance(RefusalRateEvent::Printed {
            now,
            refusals_changed,
        });
        self.printed_refusals = self.last_observed.open_refusals_sent;
    }

    pub(super) fn advance(&mut self, event: RefusalRateEvent) {
        // Counts are only withheld while a window is open, so the one
        // refusal cannot arise from `observe`; the state is then kept.
        if let Ok(next) = self.refusal_rate.on_event(event) {
            self.refusal_rate = next;
        }
    }

    /// The watch may change on every turn while only its counters change.
    fn remember(&mut self, current: &crate::ConnectionStatus) {
        let previous = &mut self.last_observed;
        *previous = crate::ConnectionStatus {
            phase: refreshed(&mut previous.phase, &current.phase),
            session_id: refreshed(&mut previous.session_id, &current.session_id),
            owner_id: refreshed(&mut previous.owner_id, &current.owner_id),
            active_connection_id: refreshed(
                &mut previous.active_connection_id,
                &current.active_connection_id,
            ),
            candidate_connection_id: refreshed(
                &mut previous.candidate_connection_id,
                &current.candidate_connection_id,
            ),
            rotation_id: refreshed(&mut previous.rotation_id, &current.rotation_id),
            open_journal_stream_ids: refreshed(
                &mut previous.open_journal_stream_ids,
                &current.open_journal_stream_ids,
            ),
            recovery_closed_connection_ids: refreshed(
                &mut previous.recovery_closed_connection_ids,
                &current.recovery_closed_connection_ids,
            ),
            recovery_old_connection_id: refreshed(
                &mut previous.recovery_old_connection_id,
                &current.recovery_old_connection_id,
            ),
            recovery_successor_connection_id: refreshed(
                &mut previous.recovery_successor_connection_id,
                &current.recovery_successor_connection_id,
            ),
            ..*current
        };
    }

    /// Record `current`; `true` means print it now.
    pub(super) fn observe(
        &mut self,
        current: &crate::ConnectionStatus,
        now: tokio::time::Instant,
    ) -> bool {
        let other = should_emit_connect_status(&self.last_observed, current);
        let refusals =
            Self::reportable(current) && current.open_refusals_sent != self.printed_refusals;
        self.remember(current);
        let window_open = self
            .refusal_rate
            .printed_at()
            .is_none_or(|last| now >= last + REFUSAL_STATUS_INTERVAL);
        if other || (refusals && window_open) {
            self.mark_printed(now, refusals);
            return true;
        }
        self.advance(RefusalRateEvent::Withheld {
            refusals_unprinted: refusals,
        });
        false
    }

    /// When the held-back refusal counts are due, if any are held back.
    pub(super) fn trailing_deadline(&self) -> Option<tokio::time::Instant> {
        match self.refusal_rate {
            RefusalRate::Holding { printed_at } => Some(printed_at + REFUSAL_STATUS_INTERVAL),
            RefusalRate::Unlimited | RefusalRate::Cooling { .. } => None,
        }
    }

    /// The trailing event: the latest snapshot, if counts are held back.
    pub(super) fn fire(&mut self, now: tokio::time::Instant) -> Option<crate::ConnectionStatus> {
        if !self.refusal_rate.holding() {
            return None;
        }
        self.mark_printed(now, true);
        Some(self.last_observed.clone())
    }

    /// The session is ending: `true` means print `current`, whatever the rate
    /// bound, because it holds something not yet printed.
    pub(super) fn finish(&mut self, current: &crate::ConnectionStatus) -> bool {
        let other = should_emit_connect_status(&self.last_observed, current);
        let refusals =
            Self::reportable(current) && current.open_refusals_sent != self.printed_refusals;
        self.remember(current);
        if other || refusals {
            self.mark_printed(tokio::time::Instant::now(), refusals);
            return true;
        }
        false
    }
}

/// A socket's algorithm could not be changed at least once.
pub(super) fn tcp_start_failed(status: &crate::ConnectionStatus) -> bool {
    status
        .tcp_start
        .is_some_and(|counts| counts.sets_failed > 0)
}

pub(super) fn should_emit_connect_status(
    previous: &crate::ConnectionStatus,
    current: &crate::ConnectionStatus,
) -> bool {
    current.session_id.is_some()
        && current.control_local_addr.is_some()
        && (previous.session_id != current.session_id
            || previous.epoch != current.epoch
            || previous.active_generation != current.active_generation
            || previous.active_connection_id != current.active_connection_id
            || previous.candidate_generation != current.candidate_generation
            || previous.candidate_connection_id != current.candidate_connection_id
            || previous.phase != current.phase
            || previous.rotations_completed != current.rotations_completed
            || previous.recoveries_completed != current.recoveries_completed
            || previous.late_candidate_readiness_ignored
                != current.late_candidate_readiness_ignored
            || previous.http_body_zstd.problems() != current.http_body_zstd.problems()
            || tcp_start_failed(previous) != tcp_start_failed(current)
            || previous.recovery_attempt != current.recovery_attempt
            || previous.recovery_attempt_started_at_ms != current.recovery_attempt_started_at_ms
            || previous.recovery_attempt_deadline_ms != current.recovery_attempt_deadline_ms
            || previous.recovery_episode_deadline_ms != current.recovery_episode_deadline_ms
            || previous.recovery_closed_connection_ids != current.recovery_closed_connection_ids
            || previous.recovery_reset_reason != current.recovery_reset_reason
            || previous.recovery_old_generation != current.recovery_old_generation
            || previous.recovery_old_connection_id != current.recovery_old_connection_id
            || previous.recovery_successor_generation != current.recovery_successor_generation
            || previous.recovery_successor_connection_id
                != current.recovery_successor_connection_id
            || previous.control_local_addr != current.control_local_addr
            || previous.active_local_addr != current.active_local_addr
            || previous.candidate_local_addr != current.candidate_local_addr
            || previous.drain_fences != current.drain_fences
            || previous.drain_acks != current.drain_acks)
}

/// Recover the connector's typed terminal cause after one of its channels
/// has stopped.
///
/// The supervisor publishes its closed status and then `Readiness::Closed`
/// with the typed reason, and only afterwards returns, which drops both watch
/// senders.  Both channels therefore become ready at the same moment, and
/// `tokio::select!` picks a ready branch at random: whichever branch observes
/// its sender drop first would otherwise report a generic supervisor failure
/// and discard the typed reason the other channel is still holding.  That is
/// how an exhausted recovery episode lost its diagnostic under load.
///
/// A dropped sender does not erase a watch channel's last value, so the
/// retained readiness remains authoritative and is consulted first.  `None`
/// means there really is no terminal reason to report — a panicked or aborted
/// supervisor that never published one — and the caller's generic failure
/// stands.
pub(super) fn retained_closed_reason(
    readiness: &mut tokio::sync::watch::Receiver<crate::Readiness>,
) -> Option<String> {
    match readiness.borrow_and_update().clone() {
        crate::Readiness::Closed { reason } => Some(reason),
        _ => None,
    }
}

/// Terminal error for a connector channel that has stopped, preferring the
/// retained typed cause over the generic supervisor failure.
pub(super) async fn stopped_connector_error<S: StopSource>(
    readiness: &mut tokio::sync::watch::Receiver<crate::Readiness>,
    handle: &crate::ConnectionHandle,
    stop: &mut Stops<'_, S>,
    bound: std::time::Duration,
    fallback_message: &'static str,
) -> Result<SupervisorError, SupervisorError> {
    Ok(match retained_closed_reason(readiness) {
        Some(reason) => closed_session_error(reason, join_after_close(handle, stop, bound).await?),
        None => SupervisorError {
            cause: Cause::SupervisorFailed,
            message: fallback_message.to_owned(),
            retryable: false,
        },
    })
}

pub(super) fn closed_session_error(
    reason: String,
    stop_result: Result<(), ClientError>,
) -> SupervisorError {
    match stop_result {
        Ok(()) => SupervisorError {
            cause: Cause::SessionClosed,
            message: reason,
            retryable: true,
        },
        Err(error) => SupervisorError::from_client(error),
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    #[test]
    fn counter_updates_reuse_the_watch_copy_and_track_identity_changes() {
        let mut current = crate::ConnectionStatus {
            phase: "active".to_owned(),
            session_id: Some("session".to_owned()),
            active_connection_id: Some("old".to_owned()),
            control_local_addr: Some("127.0.0.1:1".parse().unwrap()),
            open_journal_stream_ids: vec![1, 3, 5],
            ..Default::default()
        };
        let mut emitter = ConnectStatusEmitter::new(&current);
        let buffers = |s: &crate::ConnectionStatus| {
            (
                s.phase.as_ptr(),
                s.session_id.as_ref().unwrap().as_ptr(),
                s.active_connection_id.as_ref().unwrap().as_ptr(),
                s.open_journal_stream_ids.as_ptr(),
            )
        };
        let original = buffers(&emitter.last_observed);
        current.received_sequences = 100;
        current.queue_bytes = 1024;
        current.open_journal_stream_ids[2] = 7;
        assert!(!emitter.observe(&current, tokio::time::Instant::now()));
        assert_eq!(buffers(&emitter.last_observed), original);
        assert_eq!(emitter.last_observed, current);

        current.active_connection_id = Some("new".to_owned());
        current.candidate_connection_id = Some("candidate".to_owned());
        current
            .recovery_closed_connection_ids
            .push("old".to_owned());
        assert!(emitter.observe(&current, tokio::time::Instant::now()));
        assert_eq!(emitter.last_observed, current);
        current.candidate_connection_id = None;
        current.recovery_closed_connection_ids.clear();
        assert!(emitter.finish(&current));
        assert_eq!(emitter.last_observed, current);
    }
}
