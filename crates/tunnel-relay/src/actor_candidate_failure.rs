//! The owner's answer to a connector's `ROTATE_CANDIDATE_FAILED` (task rows
//! E1-41, E1-51).
//!
//! A connector that has closed its rotation candidate says so, and the owner
//! decides `ROTATE_ABORT` then, not at its candidate handshake deadline.
//! Until this message the owner learnt of such a loss only by that deadline
//! passing (ten seconds by default), and for all of that time the connector,
//! which freezes admission when it loses a candidate it cannot prove was
//! never attached, refused every OPEN the owner forwarded.
//!
//! The report is advice.  It carries no authority the deadline does not
//! already have: the only thing it can bring forward is the abort of the
//! attempt it names, and only while that attempt is the session's current
//! one, published to the connector, not yet committing, and with no abort
//! already sent.  If the owner still holds the candidate's socket, the
//! report is that socket's loss: the connector closed its end, but the close
//! can be stuck behind unsent filler on a stalled path, or behind a peer
//! hop.  Everything else is counted and ignored, and the deadline
//! (`deadline_wake`) remains the fallback for a report that is lost, late or
//! never sent.
//!
//! # Bound
//!
//! One report can end one attempt, and an attempt ends once.  An aborted
//! scheduled rotation resets the session's rotation timer exactly as a
//! deadline abort does (`finish_rotation_abort_if_ready`), so a connector
//! that reports every candidate failed gets no more attempts than one that
//! lets every candidate time out: one per rotation interval.  Nothing is
//! queued or retained for a report; the two counters are the only state.

use serde::Serialize;
use tunnel_protocol::rotation::RotationPhase;
use tunnel_protocol::rotation_control::RotationAttemptIdentity;

/// What the owner knows about a session's rotation when a report arrives.
#[derive(Clone, Copy, Debug)]
pub(super) struct AttemptView<'a> {
    /// The attempt in flight, if any.
    pub(super) attempt: Option<&'a RotationAttemptIdentity>,
    pub(super) phase: RotationPhase,
    /// A retained-recovery episode is in progress; its candidates are the
    /// coordinator's to replace, not an ordinary rotation's to abort.
    pub(super) recovering: bool,
    /// A candidate carrier is attached at the owner.
    pub(super) candidate_attached: bool,
    /// `ROTATE_ABORT` for this attempt was already queued.
    pub(super) abort_sent: bool,
    /// The attempt's `ROTATE_PREPARE` was queued.  Before that (its ticket
    /// is still being issued) the connector has never heard of the attempt
    /// (task row M6-C275).
    pub(super) prepare_published: bool,
}

/// Why a report changed nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Ignored {
    /// No attempt is in flight: the report is late.
    NoAttempt,
    /// The report names another attempt: an earlier one of this session, or
    /// another session's.
    OtherAttempt,
    /// The session is in retained recovery.
    Recovering,
    /// The attempt is too far on: committing, retiring, or already aborting
    /// by the deadline; or past `Preparing` without a candidate.
    NotPreparing,
    /// The abort was already sent: a duplicate report, or one that crossed
    /// the owner's own decision.
    AbortSent,
    /// The attempt's `ROTATE_PREPARE` has not been queued: the connector
    /// cannot have dialled a candidate for an attempt it was never sent.
    Unpublished,
    /// The pure machine refused the abort (its deadline had passed).
    Refused,
}

impl Ignored {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::NoAttempt => "no_attempt",
            Self::OtherAttempt => "other_attempt",
            Self::Recovering => "recovering",
            Self::NotPreparing => "not_preparing",
            Self::AbortSent => "abort_sent",
            Self::Unpublished => "unpublished",
            Self::Refused => "refused",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Decision {
    /// Abort the reported attempt now.
    Abort,
    /// Treat the attached candidate as lost, which aborts the attempt.
    DropCandidate,
    Ignore(Ignored),
}

/// The only place a report is judged.
pub(super) fn decide(view: AttemptView<'_>, reported: &RotationAttemptIdentity) -> Decision {
    let Some(current) = view.attempt else {
        return Decision::Ignore(Ignored::NoAttempt);
    };
    if current != reported {
        return Decision::Ignore(Ignored::OtherAttempt);
    }
    if view.recovering {
        return Decision::Ignore(Ignored::Recovering);
    }
    if view.abort_sent {
        return Decision::Ignore(Ignored::AbortSent);
    }
    // Until COMMIT is sent, losing the candidate only costs the attempt.
    if view.candidate_attached
        && matches!(
            view.phase,
            RotationPhase::Preparing | RotationPhase::Quiescing | RotationPhase::Draining
        )
    {
        return Decision::DropCandidate;
    }
    if view.phase != RotationPhase::Preparing {
        return Decision::Ignore(Ignored::NotPreparing);
    }
    if !view.prepare_published {
        return Decision::Ignore(Ignored::Unpublished);
    }
    Decision::Abort
}

/// Monotonic counts of the reports this relay received on sessions that
/// negotiated them.  No identity, reason text or payload.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CandidateFailureReports {
    /// Reports that brought an attempt's `ROTATE_ABORT` forward.
    pub accepted: u64,
    /// Reports that changed nothing: stale, duplicate, for another attempt,
    /// or for an attempt the owner had already decided.
    pub ignored: u64,
}

impl CandidateFailureReports {
    pub(super) fn record(&mut self, decision: Decision) {
        let counter = match decision {
            Decision::Abort | Decision::DropCandidate => &mut self.accepted,
            Decision::Ignore(_) => &mut self.ignored,
        };
        *counter = counter.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(rotation: &str, session: &str) -> RotationAttemptIdentity {
        RotationAttemptIdentity::new(
            session,
            1,
            "owner",
            rotation,
            1,
            2,
            "old-connection",
            format!("{rotation}-candidate"),
        )
    }

    fn preparing(current: &RotationAttemptIdentity) -> AttemptView<'_> {
        AttemptView {
            attempt: Some(current),
            phase: RotationPhase::Preparing,
            recovering: false,
            candidate_attached: false,
            abort_sent: false,
            prepare_published: true,
        }
    }

    #[test]
    fn only_the_current_unattached_preparing_attempt_is_aborted() {
        let current = attempt("rotation-2", "session");
        assert_eq!(decide(preparing(&current), &current), Decision::Abort);
    }

    /// M6-C275: the owner reserves an attempt before it can publish it.  A
    /// report naming it cannot come from a connector that dialled for it.
    #[test]
    fn a_report_for_an_attempt_whose_prepare_was_never_queued_is_ignored() {
        let current = attempt("rotation-2", "session");
        let view = AttemptView {
            prepare_published: false,
            ..preparing(&current)
        };
        assert_eq!(
            decide(view, &current),
            Decision::Ignore(Ignored::Unpublished)
        );
    }

    #[test]
    fn a_report_with_no_attempt_in_flight_is_late() {
        let reported = attempt("rotation-1", "session");
        let view = AttemptView {
            attempt: None,
            phase: RotationPhase::Active,
            recovering: false,
            candidate_attached: false,
            abort_sent: false,
            prepare_published: true,
        };
        assert_eq!(
            decide(view, &reported),
            Decision::Ignore(Ignored::NoAttempt)
        );
    }

    #[test]
    fn a_report_for_an_earlier_attempt_or_another_session_is_ignored() {
        let current = attempt("rotation-2", "session");
        for other in [
            attempt("rotation-1", "session"),
            attempt("rotation-2", "another-session"),
        ] {
            assert_eq!(
                decide(preparing(&current), &other),
                Decision::Ignore(Ignored::OtherAttempt)
            );
        }
    }

    #[test]
    fn a_duplicate_report_finds_the_abort_already_sent() {
        let current = attempt("rotation-2", "session");
        let view = AttemptView {
            phase: RotationPhase::Aborting,
            abort_sent: true,
            prepare_published: true,
            ..preparing(&current)
        };
        assert_eq!(decide(view, &current), Decision::Ignore(Ignored::AbortSent));
    }

    #[test]
    fn no_phase_past_preparing_can_be_aborted_by_a_report() {
        let current = attempt("rotation-2", "session");
        for phase in [
            RotationPhase::Active,
            RotationPhase::Quiescing,
            RotationPhase::Draining,
            RotationPhase::Committing,
            RotationPhase::Retiring,
            RotationPhase::Aborting,
            RotationPhase::Recovering,
            RotationPhase::Closed,
        ] {
            let view = AttemptView {
                phase,
                ..preparing(&current)
            };
            assert_eq!(
                decide(view, &current),
                Decision::Ignore(Ignored::NotPreparing),
                "{phase:?}"
            );
        }
    }

    #[test]
    fn an_attached_candidate_is_dropped_until_commit() {
        let current = attempt("rotation-2", "session");
        for (phase, expected) in [
            (RotationPhase::Preparing, Decision::DropCandidate),
            (RotationPhase::Quiescing, Decision::DropCandidate),
            (RotationPhase::Draining, Decision::DropCandidate),
            (
                RotationPhase::Committing,
                Decision::Ignore(Ignored::NotPreparing),
            ),
            (
                RotationPhase::Retiring,
                Decision::Ignore(Ignored::NotPreparing),
            ),
        ] {
            let attached = AttemptView {
                phase,
                candidate_attached: true,
                ..preparing(&current)
            };
            assert_eq!(decide(attached, &current), expected, "{phase:?}");
            let sent = AttemptView {
                abort_sent: true,
                ..attached
            };
            assert_eq!(decide(sent, &current), Decision::Ignore(Ignored::AbortSent));
            let other = attempt("rotation-1", "session");
            assert_eq!(
                decide(attached, &other),
                Decision::Ignore(Ignored::OtherAttempt)
            );
        }
    }

    #[test]
    fn a_recovery_episode_is_left_alone() {
        let current = attempt("rotation-2", "session");
        let recovering = AttemptView {
            recovering: true,
            ..preparing(&current)
        };
        assert_eq!(
            decide(recovering, &current),
            Decision::Ignore(Ignored::Recovering)
        );
    }

    #[test]
    fn every_report_is_counted_once() {
        let mut reports = CandidateFailureReports::default();
        reports.record(Decision::Abort);
        reports.record(Decision::Ignore(Ignored::AbortSent));
        reports.record(Decision::Ignore(Ignored::OtherAttempt));
        assert_eq!(
            reports,
            CandidateFailureReports {
                accepted: 1,
                ignored: 2
            }
        );
    }
}
