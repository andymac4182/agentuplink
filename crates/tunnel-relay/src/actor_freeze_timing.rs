//! When each step of a rotation freeze happened, for one log event and for
//! the freeze metrics.
//!
//! This only observes. Nothing here decides when a rotation goes on.
//!
//! The clock starts when QUIESCE is queued. The event is written once per
//! freeze: when the attempt is aborted or lost, or up to [`SETTLE_MS`] after
//! COMPLETE, so that it can name what the first calls after it met.

use serde::Serialize;

use super::warm::ByteTotals;

/// How long after COMPLETE the last steps may still be seen.
const SETTLE_MS: u64 = 2_000;

/// One step of a freeze. Only the first time counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Step {
    /// The relay's old writer has sent everything before the fence.
    OwnBarrier,
    OwnFrozen,
    ExitFrozen,
    BothProofs,
    CommitSent,
    /// COMMITTED arrived and the relay switched to the new connection.
    Switched,
    FirstOpened,
    /// Request DATA queued on the new connection, for any stream.
    FirstRequestBody,
    /// The same, for a stream that was opened after QUIESCE.
    FirstNewRequestBody,
    /// Reply DATA received on the new connection, for any stream.
    FirstReply,
    FirstNewReply,
    CompleteSent,
    FirstReclaimed,
}

const STEPS: usize = Step::FirstReclaimed as usize + 1;

/// Which way a DATA frame went.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DataWay {
    Request,
    Reply,
}

impl DataWay {
    /// The step for any stream, and the one for a stream opened later.
    const fn steps(self) -> (Step, Step) {
        match self {
            Self::Request => (Step::FirstRequestBody, Step::FirstNewRequestBody),
            Self::Reply => (Step::FirstReply, Step::FirstNewReply),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FreezeOutcome {
    Completed,
    Aborted,
    /// The active connection was lost and recovery took over.
    Recovery,
    SessionEnded,
}

impl FreezeOutcome {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Aborted => "aborted",
            Self::Recovery => "recovery",
            Self::SessionEnded => "session_ended",
        }
    }
}

/// What a freeze has shown so far.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Marks {
    /// The generation of the new connection.
    generation: u64,
    /// Streams from this ID on were opened after QUIESCE.
    first_new_stream: u64,
    started_ms: u64,
    steps: [Option<ByteTotals>; STEPS],
}

impl Marks {
    fn at(&self, step: Step) -> Option<ByteTotals> {
        self.steps[step as usize]
    }

    fn set(&mut self, step: Step, now: ByteTotals) {
        self.steps[step as usize].get_or_insert(now);
    }
}

/// One session's freeze.
///
/// | state | event | next |
/// |---|---|---|
/// | `Idle` | `Quiesced` | `Frozen` |
/// | `Frozen` | `Step(Switched)` | `Switched` |
/// | `Switched` | `Step(CompleteSent)` | `Settling` |
/// | `Settling` | `Poll`, every step seen or the time is over | `Idle`, reports `Completed` |
/// | `Settling` | `Ended`, `Quiesced` | `Idle` or `Frozen`, reports `Completed` |
/// | `Frozen`, `Switched` | `Ended` | `Idle`, reports that outcome |
/// | `Frozen`, `Switched` | `Quiesced` | `Frozen`, reports `Aborted` |
/// | any | anything else | unchanged; a step the state allows is noted |
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) enum FreezeTiming {
    #[default]
    Idle,
    Frozen(Box<Marks>),
    Switched(Box<Marks>),
    Settling {
        marks: Box<Marks>,
        until_ms: u64,
    },
}

#[derive(Clone, Copy, Debug)]
pub(super) enum FreezeEvent {
    Quiesced {
        generation: u64,
        first_new_stream: u64,
        now_ms: u64,
    },
    Step(Step, ByteTotals),
    Poll {
        now_ms: u64,
    },
    Ended {
        outcome: FreezeOutcome,
        now_ms: u64,
    },
}

/// One finished freeze.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct FreezeReport {
    pub(super) outcome: FreezeOutcome,
    marks: Box<Marks>,
    /// When a freeze that did not complete ended.
    ended_ms: Option<u64>,
}

impl FreezeTiming {
    /// The only place the state changes.
    fn transition(self, event: FreezeEvent) -> (Self, Option<FreezeReport>) {
        let report = |outcome, marks, ended_ms| {
            Some(FreezeReport {
                outcome,
                marks,
                ended_ms,
            })
        };
        match (self, event) {
            (
                state,
                FreezeEvent::Quiesced {
                    generation,
                    first_new_stream,
                    now_ms,
                },
            ) => {
                let (_, unfinished) = state.transition(FreezeEvent::Ended {
                    outcome: FreezeOutcome::Aborted,
                    now_ms,
                });
                let marks = Box::new(Marks {
                    generation,
                    first_new_stream,
                    started_ms: now_ms,
                    steps: [None; STEPS],
                });
                (Self::Frozen(marks), unfinished)
            }
            (Self::Frozen(mut marks), FreezeEvent::Step(step, now)) => {
                match step {
                    // These belong to the time after the switch. One seen
                    // now is about a stream of the old connection.
                    Step::FirstOpened
                    | Step::FirstRequestBody
                    | Step::FirstNewRequestBody
                    | Step::CompleteSent
                    | Step::FirstReclaimed => {}
                    // Replies on the new connection can overtake COMMITTED.
                    Step::OwnBarrier
                    | Step::OwnFrozen
                    | Step::ExitFrozen
                    | Step::BothProofs
                    | Step::CommitSent
                    | Step::FirstReply
                    | Step::FirstNewReply => marks.set(step, now),
                    Step::Switched => {
                        marks.set(step, now);
                        return (Self::Switched(marks), None);
                    }
                }
                (Self::Frozen(marks), None)
            }
            (Self::Switched(mut marks), FreezeEvent::Step(step, now)) => {
                match step {
                    Step::FirstReclaimed => {}
                    Step::CompleteSent => {
                        marks.set(step, now);
                        let until_ms = now.at_ms.saturating_add(SETTLE_MS);
                        return (Self::Settling { marks, until_ms }, None);
                    }
                    step => marks.set(step, now),
                }
                (Self::Switched(marks), None)
            }
            (
                Self::Settling {
                    mut marks,
                    until_ms,
                },
                FreezeEvent::Step(step, now),
            ) => {
                marks.set(step, now);
                (Self::Settling { marks, until_ms }, None)
            }
            (Self::Settling { marks, until_ms }, FreezeEvent::Poll { now_ms }) => {
                if now_ms >= until_ms || marks.steps.iter().all(Option::is_some) {
                    (Self::Idle, report(FreezeOutcome::Completed, marks, None))
                } else {
                    (Self::Settling { marks, until_ms }, None)
                }
            }
            (Self::Settling { marks, .. }, FreezeEvent::Ended { .. }) => {
                (Self::Idle, report(FreezeOutcome::Completed, marks, None))
            }
            (
                Self::Frozen(marks) | Self::Switched(marks),
                FreezeEvent::Ended { outcome, now_ms },
            ) => (Self::Idle, report(outcome, marks, Some(now_ms))),
            (state @ (Self::Frozen(_) | Self::Switched(_)), FreezeEvent::Poll { .. })
            | (
                state @ Self::Idle,
                FreezeEvent::Step(..) | FreezeEvent::Poll { .. } | FreezeEvent::Ended { .. },
            ) => (state, None),
        }
    }

    pub(super) fn on_event(&mut self, event: FreezeEvent) -> Option<FreezeReport> {
        let (next, report) = std::mem::take(self).transition(event);
        *self = next;
        report
    }

    pub(super) const fn is_idle(&self) -> bool {
        matches!(self, Self::Idle)
    }

    /// Whether this DATA frame is a step not seen yet. Called for every
    /// frame, so it must stay cheap.
    pub(super) fn wants_data(&self, way: DataWay, generation: u64, stream_id: u64) -> bool {
        let marks = match self {
            Self::Idle => return false,
            Self::Frozen(marks) | Self::Switched(marks) | Self::Settling { marks, .. } => marks,
        };
        let (any, new) = way.steps();
        marks.generation == generation
            && (marks.at(any).is_none()
                || (stream_id >= marks.first_new_stream && marks.at(new).is_none()))
    }

    pub(super) fn note_data(
        &mut self,
        way: DataWay,
        generation: u64,
        stream_id: u64,
        now: ByteTotals,
    ) {
        if !self.wants_data(way, generation, stream_id) {
            return;
        }
        let is_new = match self {
            Self::Idle => false,
            Self::Frozen(marks) | Self::Switched(marks) | Self::Settling { marks, .. } => {
                stream_id >= marks.first_new_stream
            }
        };
        let (any, new) = way.steps();
        let _ = self.on_event(FreezeEvent::Step(any, now));
        if is_new {
            let _ = self.on_event(FreezeEvent::Step(new, now));
        }
    }
}

impl FreezeReport {
    pub(super) const fn generation(&self) -> u64 {
        self.marks.generation
    }

    /// Milliseconds from QUIESCE to `step`.
    pub(super) fn ms(&self, step: Step) -> Option<u64> {
        let at = self.marks.at(step)?;
        Some(at.at_ms.saturating_sub(self.marks.started_ms))
    }

    /// Milliseconds from QUIESCE to the end of a freeze that did not
    /// complete.
    pub(super) fn ended_ms(&self) -> Option<u64> {
        Some(self.ended_ms?.saturating_sub(self.marks.started_ms))
    }

    /// Bytes the relay queued on the new connection from the switch to
    /// `step`, frame headers included.
    pub(super) fn bytes_after_switch(&self, step: Step) -> Option<u64> {
        let switched = self.marks.at(Step::Switched)?;
        let at = self.marks.at(step)?;
        Some(at.outbound.saturating_sub(switched.outbound))
    }

    fn between(&self, from: Step, to: Step) -> Option<u64> {
        Some(self.ms(to)?.saturating_sub(self.ms(from)?))
    }
}

/// How often one part of a freeze was timed, and its time in all.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct FreezePartTotal {
    pub count: u64,
    pub ms: u64,
}

impl FreezePartTotal {
    fn add(&mut self, ms: Option<u64>) {
        if let Some(ms) = ms {
            self.count = self.count.saturating_add(1);
            self.ms = self.ms.saturating_add(ms);
        }
    }
}

/// The freezes this relay has timed as owner. No identities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct RotationFreezeTimes {
    /// QUIESCE until both sides' fences are known.
    pub fence: FreezePartTotal,
    /// Then until COMMIT is queued.
    pub drain: FreezePartTotal,
    /// Then until COMMITTED arrives.
    pub commit: FreezePartTotal,
    /// Then until the first reply DATA on the new connection.
    pub first_reply: FreezePartTotal,
    /// QUIESCE until a freeze ended without a switch, by how it ended.
    pub aborted: FreezePartTotal,
    pub recovery: FreezePartTotal,
    pub session_ended: FreezePartTotal,
}

impl RotationFreezeTimes {
    pub(super) fn add(&mut self, report: &FreezeReport) {
        // The later of the two fences.
        let (fenced, fence_ms) = match (report.ms(Step::OwnBarrier), report.ms(Step::ExitFrozen)) {
            (Some(own), Some(exit)) if own > exit => (Step::OwnBarrier, Some(own)),
            (Some(_), Some(exit)) => (Step::ExitFrozen, Some(exit)),
            _ => (Step::ExitFrozen, None),
        };
        self.fence.add(fence_ms);
        self.drain.add(report.between(fenced, Step::CommitSent));
        self.commit
            .add(report.between(Step::CommitSent, Step::Switched));
        self.first_reply
            .add(report.between(Step::Switched, Step::FirstReply));
        // Writes go on at the switch, whatever happens to the attempt later.
        if report.ms(Step::Switched).is_none() {
            let unfinished = match report.outcome {
                FreezeOutcome::Completed => return,
                FreezeOutcome::Aborted => &mut self.aborted,
                FreezeOutcome::Recovery => &mut self.recovery,
                FreezeOutcome::SessionEnded => &mut self.session_ended,
            };
            unfinished.add(report.ended_ms());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENERATION: u64 = 5;
    const NEW_STREAM: u64 = 100;

    fn at(at_ms: u64) -> ByteTotals {
        ByteTotals {
            at_ms,
            outbound: at_ms * 10,
            inbound: 0,
        }
    }

    fn quiesced(now_ms: u64) -> FreezeEvent {
        FreezeEvent::Quiesced {
            generation: GENERATION,
            first_new_stream: NEW_STREAM,
            now_ms,
        }
    }

    /// Apply steps that must not end the freeze.
    fn steps(timing: &mut FreezeTiming, steps: &[(Step, u64)]) {
        for (step, at_ms) in steps {
            assert_eq!(timing.on_event(FreezeEvent::Step(*step, at(*at_ms))), None);
        }
    }

    const TO_COMMIT: [(Step, u64); 5] = [
        (Step::OwnBarrier, 1_010),
        (Step::ExitFrozen, 1_200),
        (Step::OwnFrozen, 1_201),
        (Step::BothProofs, 1_400),
        (Step::CommitSent, 1_401),
    ];

    fn frozen() -> FreezeTiming {
        let mut timing = FreezeTiming::default();
        assert_eq!(timing.on_event(quiesced(1_000)), None);
        timing
    }

    fn switched() -> FreezeTiming {
        let mut timing = frozen();
        steps(&mut timing, &TO_COMMIT);
        steps(&mut timing, &[(Step::Switched, 1_600)]);
        timing
    }

    fn settling() -> FreezeTiming {
        let mut timing = switched();
        steps(&mut timing, &[(Step::CompleteSent, 1_800)]);
        timing
    }

    #[test]
    fn transition_table() {
        let name = |timing: &FreezeTiming| match timing {
            FreezeTiming::Idle => "idle",
            FreezeTiming::Frozen(_) => "frozen",
            FreezeTiming::Switched(_) => "switched",
            FreezeTiming::Settling { .. } => "settling",
        };
        let idle = FreezeTiming::default;
        type Row = (
            fn() -> FreezeTiming,
            FreezeEvent,
            &'static str,
            Option<FreezeOutcome>,
        );
        let ended = |outcome| FreezeEvent::Ended {
            outcome,
            now_ms: 1_900,
        };
        let step = |step| FreezeEvent::Step(step, at(1_700));
        let poll = |now_ms| FreezeEvent::Poll { now_ms };
        use FreezeOutcome::{Aborted, Completed, Recovery, SessionEnded};
        let rows: [Row; 21] = [
            (idle, quiesced(1), "frozen", None),
            (idle, step(Step::Switched), "idle", None),
            (idle, poll(u64::MAX), "idle", None),
            (idle, ended(Aborted), "idle", None),
            (frozen, step(Step::OwnBarrier), "frozen", None),
            (frozen, step(Step::Switched), "switched", None),
            (frozen, step(Step::CompleteSent), "frozen", None),
            (frozen, poll(u64::MAX), "frozen", None),
            (frozen, ended(Aborted), "idle", Some(Aborted)),
            (frozen, ended(Recovery), "idle", Some(Recovery)),
            (frozen, quiesced(9), "frozen", Some(Aborted)),
            (switched, step(Step::FirstOpened), "switched", None),
            (switched, step(Step::CompleteSent), "settling", None),
            (switched, poll(u64::MAX), "switched", None),
            (switched, ended(SessionEnded), "idle", Some(SessionEnded)),
            (settling, step(Step::FirstReclaimed), "settling", None),
            (settling, poll(3_799), "settling", None),
            (settling, poll(3_800), "idle", Some(Completed)),
            (settling, ended(SessionEnded), "idle", Some(Completed)),
            (settling, ended(Aborted), "idle", Some(Completed)),
            (settling, quiesced(9), "frozen", Some(Completed)),
        ];
        for (index, (state, event, next, outcome)) in rows.into_iter().enumerate() {
            let mut timing = state();
            let report = timing.on_event(event);
            assert_eq!(name(&timing), next, "row {index}");
            assert_eq!(report.map(|report| report.outcome), outcome, "row {index}");
        }
    }

    #[test]
    fn a_full_freeze_reports_each_step_and_part() {
        let mut timing = switched();
        steps(&mut timing, &[(Step::FirstOpened, 1_600)]);
        timing.note_data(DataWay::Request, GENERATION, 7, at(1_610));
        timing.note_data(DataWay::Request, GENERATION, NEW_STREAM, at(1_620));
        timing.note_data(DataWay::Reply, GENERATION, 7, at(1_650));
        timing.note_data(DataWay::Reply, GENERATION, NEW_STREAM, at(2_000));
        assert!(!timing.wants_data(DataWay::Reply, GENERATION, NEW_STREAM));
        steps(
            &mut timing,
            &[(Step::CompleteSent, 2_010), (Step::FirstReclaimed, 2_200)],
        );
        // A second one does not replace the first.
        steps(&mut timing, &[(Step::FirstReclaimed, 2_300)]);
        // Every step is known, so the event does not wait any longer.
        let report = timing
            .on_event(FreezeEvent::Poll { now_ms: 2_301 })
            .expect("a finished freeze");
        assert_eq!(report.generation(), GENERATION);
        for (step, ms) in [
            (Step::OwnBarrier, 10),
            (Step::OwnFrozen, 201),
            (Step::ExitFrozen, 200),
            (Step::BothProofs, 400),
            (Step::CommitSent, 401),
            (Step::Switched, 600),
            (Step::FirstOpened, 600),
            (Step::FirstRequestBody, 610),
            (Step::FirstNewRequestBody, 620),
            (Step::FirstReply, 650),
            (Step::FirstNewReply, 1_000),
            (Step::CompleteSent, 1_010),
            (Step::FirstReclaimed, 1_200),
        ] {
            assert_eq!(report.ms(step), Some(ms), "{step:?}");
        }
        assert_eq!(report.bytes_after_switch(Step::FirstNewReply), Some(4_000));

        let mut times = RotationFreezeTimes::default();
        times.add(&report);
        times.add(&report);
        let twice = |ms: u64| FreezePartTotal {
            count: 2,
            ms: 2 * ms,
        };
        assert_eq!(
            times,
            RotationFreezeTimes {
                fence: twice(200),
                drain: twice(201),
                commit: twice(199),
                first_reply: twice(50),
                ..RotationFreezeTimes::default()
            }
        );
    }

    #[test]
    fn an_early_end_counts_only_the_parts_that_ended() {
        let mut timing = frozen();
        steps(
            &mut timing,
            &[(Step::ExitFrozen, 1_100), (Step::OwnBarrier, 1_300)],
        );
        let report = timing
            .on_event(FreezeEvent::Ended {
                outcome: FreezeOutcome::Aborted,
                now_ms: 9_000,
            })
            .expect("report");
        assert_eq!(report.ended_ms(), Some(8_000));
        assert_eq!(report.ms(Step::CommitSent), None);
        assert_eq!(report.bytes_after_switch(Step::CompleteSent), None);
        let mut times = RotationFreezeTimes::default();
        times.add(&report);
        assert_eq!(times.fence, FreezePartTotal { count: 1, ms: 300 });
        assert_eq!(times.drain, FreezePartTotal::default());
        assert_eq!(times.commit, FreezePartTotal::default());
        assert_eq!(times.first_reply, FreezePartTotal::default());
        // The stalled drain shows in the time of the whole freeze.
        assert_eq!(
            times.aborted,
            FreezePartTotal {
                count: 1,
                ms: 8_000
            }
        );
    }

    #[test]
    fn only_data_of_the_new_connection_counts() {
        let mut timing = frozen();
        assert!(!timing.wants_data(DataWay::Reply, GENERATION - 1, 7));
        timing.note_data(DataWay::Reply, GENERATION - 1, 7, at(1_100));
        // The exit may send on the new connection before the relay has read
        // its COMMITTED.
        timing.note_data(DataWay::Reply, GENERATION, 7, at(1_590));
        steps(&mut timing, &[(Step::CommitSent, 1_400)]);
        steps(&mut timing, &[(Step::Switched, 1_600)]);
        let report = timing
            .on_event(FreezeEvent::Ended {
                outcome: FreezeOutcome::Recovery,
                now_ms: 1_700,
            })
            .expect("report");
        // Writes were held only until the switch.
        assert_eq!(report.ended_ms(), Some(700));
        let mut times = RotationFreezeTimes::default();
        times.add(&report);
        assert_eq!(times.recovery, FreezePartTotal::default());
        assert_eq!(report.ms(Step::FirstReply), Some(590));
        assert_eq!(report.ms(Step::FirstNewReply), None);
        assert_eq!(report.between(Step::Switched, Step::FirstReply), Some(0));
        assert_eq!(report.bytes_after_switch(Step::FirstReply), Some(0));
    }
}
