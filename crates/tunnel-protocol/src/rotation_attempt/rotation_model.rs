//! Bounded conformance checks for the rotation-attempt transition machine.
//!
//! The reference state below intentionally uses only phases and booleans. It
//! does not reuse `Handover`, `SideFence`, or `AttemptProgress` transition
//! helpers, so a production transition regression can disagree with it.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use super::{
    AttemptKind, AttemptProgress, CommitDecision, Handover, RecoverySocket, Retirement, SideFence,
    SocketClosure, direction_index,
};
use crate::rotation::RotationSide;
use crate::rotation_control::{DrainProof, DrainSet, FenceSnapshot, StreamFence, StreamRoster};
use crate::sequence::Direction;

const RELAY: Direction = Direction::RelayToConnector;
const CONNECTOR: Direction = Direction::ConnectorToRelay;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Phase {
    Preparing,
    Fencing,
    Committing,
    Retiring,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RefRecoverySocket {
    NeverReserved,
    Reserved,
    Released,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RefKind {
    Scheduled {
        phase: Phase,
        candidate_ready: bool,
        frozen: [bool; 2],
        drained: [bool; 2],
        commit_sent: bool,
        retire_sent: bool,
        old_closed: [bool; 2],
    },
    Recovery {
        socket: RefRecoverySocket,
    },
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct RefState {
    kind: RefKind,
    candidate_closed: [bool; 2],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    CandidateReady,
    Quiesce,
    Freeze(Direction),
    Drain(Direction),
    SendCommit,
    AcceptCommit,
    SendRetire,
    CloseOld(RotationSide),
    CloseCandidate(RotationSide),
    ReserveRecovery,
    ReleaseRecovery,
}

const EVENTS: [Event; 13] = [
    Event::CandidateReady,
    Event::Quiesce,
    Event::Freeze(RELAY),
    Event::Freeze(CONNECTOR),
    Event::Drain(RELAY),
    Event::Drain(CONNECTOR),
    Event::SendCommit,
    Event::AcceptCommit,
    Event::SendRetire,
    Event::CloseOld(RotationSide::Owner),
    Event::CloseOld(RotationSide::Connector),
    Event::CloseCandidate(RotationSide::Owner),
    Event::CloseCandidate(RotationSide::Connector),
];

const RECOVERY_EVENTS: [Event; 2] = [Event::ReserveRecovery, Event::ReleaseRecovery];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Refusal;

type StepResult = Result<Option<bool>, Refusal>;

#[derive(Clone, Debug, Eq, PartialEq)]
struct View {
    recovery: bool,
    candidate_ready: bool,
    in_fencing: bool,
    in_committing: bool,
    in_retiring: bool,
    recovery_roster: bool,
    recovery_socket: Option<RecoverySocket>,
    frozen: [bool; 2],
    drained: [bool; 2],
    commit_sent: bool,
    commit_accepted: bool,
    retire_sent: bool,
    old_closed: [bool; 2],
    candidate_closed: [bool; 2],
}

impl RefState {
    fn scheduled() -> Self {
        Self {
            kind: RefKind::Scheduled {
                phase: Phase::Preparing,
                candidate_ready: false,
                frozen: [false; 2],
                drained: [false; 2],
                commit_sent: false,
                retire_sent: false,
                old_closed: [false; 2],
            },
            candidate_closed: [false; 2],
        }
    }

    fn recovery() -> Self {
        Self {
            kind: RefKind::Recovery {
                socket: RefRecoverySocket::NeverReserved,
            },
            candidate_closed: [false; 2],
        }
    }

    fn step(&mut self, event: Event) -> StepResult {
        if let Event::CloseCandidate(side) = event {
            self.candidate_closed[side_index(side)] = true;
            return Ok(None);
        }

        match (&mut self.kind, event) {
            (
                RefKind::Scheduled {
                    phase: Phase::Preparing,
                    candidate_ready,
                    ..
                },
                Event::CandidateReady,
            ) => {
                *candidate_ready = true;
                Ok(None)
            }
            (
                RefKind::Scheduled {
                    phase,
                    candidate_ready: true,
                    frozen,
                    drained,
                    ..
                },
                Event::Quiesce,
            ) if *phase == Phase::Preparing => {
                *phase = Phase::Fencing;
                *frozen = [false; 2];
                *drained = [false; 2];
                Ok(None)
            }
            (
                RefKind::Scheduled {
                    phase,
                    frozen,
                    drained,
                    ..
                },
                Event::Freeze(direction),
            ) if *phase == Phase::Fencing
                && !drained.iter().any(|is_drained| *is_drained)
                && !frozen[direction_index(direction)] =>
            {
                frozen[direction_index(direction)] = true;
                Ok(Some(frozen.iter().all(|is_frozen| *is_frozen)))
            }
            (
                RefKind::Scheduled {
                    phase,
                    frozen,
                    drained,
                    ..
                },
                Event::Drain(direction),
            ) if *phase == Phase::Fencing
                && *frozen == [true, true]
                && !drained[direction_index(direction)] =>
            {
                drained[direction_index(direction)] = true;
                let complete = drained.iter().all(|is_drained| *is_drained);
                if complete {
                    *phase = Phase::Committing;
                }
                Ok(Some(complete))
            }
            (
                RefKind::Scheduled {
                    phase: Phase::Committing,
                    commit_sent,
                    ..
                },
                Event::SendCommit,
            ) => {
                *commit_sent = true;
                Ok(None)
            }
            (
                RefKind::Scheduled {
                    phase,
                    commit_sent: true,
                    ..
                },
                Event::AcceptCommit,
            ) if *phase == Phase::Committing => {
                *phase = Phase::Retiring;
                Ok(None)
            }
            (
                RefKind::Scheduled {
                    phase: Phase::Retiring,
                    retire_sent,
                    ..
                },
                Event::SendRetire,
            ) => {
                *retire_sent = true;
                Ok(None)
            }
            (
                RefKind::Scheduled {
                    phase: Phase::Retiring,
                    retire_sent: true,
                    old_closed,
                    ..
                },
                Event::CloseOld(side),
            ) => {
                old_closed[side_index(side)] = true;
                Ok(None)
            }
            (RefKind::Recovery { socket }, Event::ReserveRecovery)
                if *socket == RefRecoverySocket::NeverReserved =>
            {
                *socket = RefRecoverySocket::Reserved;
                Ok(None)
            }
            (RefKind::Recovery { socket }, Event::ReleaseRecovery)
                if *socket == RefRecoverySocket::Reserved =>
            {
                *socket = RefRecoverySocket::Released;
                Ok(None)
            }
            _ => Err(Refusal),
        }
    }

    fn view(&self) -> View {
        let mut view = View {
            recovery: false,
            candidate_ready: false,
            in_fencing: false,
            in_committing: false,
            in_retiring: false,
            recovery_roster: false,
            recovery_socket: None,
            frozen: [false; 2],
            drained: [false; 2],
            commit_sent: false,
            commit_accepted: false,
            retire_sent: false,
            old_closed: [false; 2],
            candidate_closed: self.candidate_closed,
        };
        match &self.kind {
            RefKind::Scheduled {
                phase,
                candidate_ready,
                frozen,
                drained,
                commit_sent,
                retire_sent,
                old_closed,
            } => {
                view.candidate_ready = *candidate_ready || *phase != Phase::Preparing;
                view.in_fencing = *phase == Phase::Fencing;
                view.in_committing = *phase == Phase::Committing;
                view.in_retiring = *phase == Phase::Retiring;
                view.frozen = match phase {
                    Phase::Preparing => [false; 2],
                    Phase::Fencing => *frozen,
                    Phase::Committing | Phase::Retiring => [true; 2],
                };
                view.drained = match phase {
                    Phase::Preparing => [false; 2],
                    Phase::Fencing => *drained,
                    Phase::Committing | Phase::Retiring => [true; 2],
                };
                view.commit_sent = *commit_sent || *phase == Phase::Retiring;
                view.commit_accepted = *phase == Phase::Retiring;
                view.retire_sent = *phase == Phase::Retiring && *retire_sent;
                if view.retire_sent {
                    view.old_closed = *old_closed;
                }
            }
            RefKind::Recovery { socket } => {
                view.recovery = true;
                view.recovery_roster = true;
                view.recovery_socket = Some(match socket {
                    RefRecoverySocket::NeverReserved => RecoverySocket::NeverReserved,
                    RefRecoverySocket::Reserved => RecoverySocket::Reserved,
                    RefRecoverySocket::Released => RecoverySocket::Released,
                });
            }
        }
        view
    }

    fn is_terminal(&self) -> bool {
        matches!(
            &self.kind,
            RefKind::Scheduled {
                phase: Phase::Retiring,
                retire_sent: true,
                old_closed: [true, true],
                ..
            }
        )
    }

    /// Select one enabled event that advances a scheduled handover. Fair
    /// delivery of each selected event reaches both-side retirement closure.
    fn fair_progress_event(&self) -> Option<Event> {
        match &self.kind {
            RefKind::Scheduled {
                phase: Phase::Preparing,
                candidate_ready: false,
                ..
            } => Some(Event::CandidateReady),
            RefKind::Scheduled {
                phase: Phase::Preparing,
                candidate_ready: true,
                ..
            } => Some(Event::Quiesce),
            RefKind::Scheduled {
                phase: Phase::Fencing,
                frozen,
                ..
            } if !frozen[0] => Some(Event::Freeze(RELAY)),
            RefKind::Scheduled {
                phase: Phase::Fencing,
                frozen,
                ..
            } if !frozen[1] => Some(Event::Freeze(CONNECTOR)),
            RefKind::Scheduled {
                phase: Phase::Fencing,
                drained,
                ..
            } if !drained[0] => Some(Event::Drain(RELAY)),
            RefKind::Scheduled {
                phase: Phase::Fencing,
                drained,
                ..
            } if !drained[1] => Some(Event::Drain(CONNECTOR)),
            RefKind::Scheduled {
                phase: Phase::Committing,
                commit_sent: false,
                ..
            } => Some(Event::SendCommit),
            RefKind::Scheduled {
                phase: Phase::Committing,
                commit_sent: true,
                ..
            } => Some(Event::AcceptCommit),
            RefKind::Scheduled {
                phase: Phase::Retiring,
                retire_sent: false,
                ..
            } => Some(Event::SendRetire),
            RefKind::Scheduled {
                phase: Phase::Retiring,
                retire_sent: true,
                old_closed,
                ..
            } if !old_closed[0] => Some(Event::CloseOld(RotationSide::Owner)),
            RefKind::Scheduled {
                phase: Phase::Retiring,
                retire_sent: true,
                old_closed,
                ..
            } if !old_closed[1] => Some(Event::CloseOld(RotationSide::Connector)),
            RefKind::Scheduled { .. } | RefKind::Recovery { .. } => None,
        }
    }
}

fn side_index(side: RotationSide) -> usize {
    match side {
        RotationSide::Owner => 0,
        RotationSide::Connector => 1,
    }
}

fn roster() -> StreamRoster {
    StreamRoster {
        snapshot_id: "model-snapshot".to_owned(),
        stream_ids: vec![11],
    }
}

fn fences(direction: Direction) -> FenceSnapshot {
    FenceSnapshot {
        snapshot_id: "model-snapshot".to_owned(),
        entries: vec![StreamFence {
            stream_id: 11,
            direction,
            last_emitted: 4,
        }],
    }
}

fn proof(direction: Direction) -> DrainProof {
    DrainProof::new("model-snapshot", "digest", direction, Vec::new())
}

fn drain_set() -> DrainSet {
    DrainSet {
        relay_to_connector: proof(RELAY),
        connector_to_relay: proof(CONNECTOR),
    }
}

fn production_view(progress: &AttemptProgress) -> View {
    View {
        recovery: progress.is_recovery(),
        candidate_ready: progress.candidate_ready(),
        in_fencing: progress.fencing_roster().is_some(),
        in_committing: progress.drain_set().is_some(),
        in_retiring: progress.commit_accepted(),
        recovery_roster: progress.recovery_roster().is_some(),
        recovery_socket: progress.recovery_socket(),
        frozen: progress.writers_frozen(),
        drained: progress.drain_proofs(),
        commit_sent: progress.commit_sent(),
        commit_accepted: progress.commit_accepted(),
        retire_sent: matches!(progress.retirement(), Some(Retirement::Sent { .. })),
        old_closed: progress.old_socket().flags(),
        candidate_closed: progress.candidate_socket().flags(),
    }
}

fn apply_production(progress: &mut AttemptProgress, event: Event) -> StepResult {
    match event {
        Event::CandidateReady => progress
            .mark_candidate_ready()
            .map(|()| None)
            .map_err(|_| Refusal),
        Event::Quiesce => progress
            .quiesce(roster())
            .map(|()| None)
            .map_err(|_| Refusal),
        Event::Freeze(direction) => progress
            .freeze(direction, fences(direction))
            .map(Some)
            .map_err(|_| Refusal),
        Event::Drain(direction) => progress
            .drain(proof(direction))
            .map(Some)
            .map_err(|_| Refusal),
        Event::SendCommit => progress.send_commit().map(|()| None).map_err(|_| Refusal),
        Event::AcceptCommit => progress.accept_commit().map(|()| None).map_err(|_| Refusal),
        Event::SendRetire => progress.send_retire().map(|()| None).map_err(|_| Refusal),
        Event::CloseOld(side) => progress
            .close_old_socket(side)
            .map(|_| None)
            .map_err(|_| Refusal),
        Event::CloseCandidate(side) => {
            progress.close_candidate_socket(side);
            Ok(None)
        }
        Event::ReserveRecovery => progress
            .reserve_recovery_socket()
            .map(|()| None)
            .map_err(|_| Refusal),
        Event::ReleaseRecovery => progress
            .release_recovery_socket()
            .map(|()| None)
            .map_err(|_| Refusal),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mutation {
    AllowOldWriterAfterFreeze,
    CommitAfterOneDrain,
    AcceptUnsentCommit,
    CloseOldBeforeRetire,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Invariant {
    FrozenDirectionRemainsFenced,
    BothDirectionsDrainBeforeCommit,
    CommitSentBeforeAcceptance,
    RetireSentBeforeOldSocketClosure,
}

fn apply_mutation(progress: &mut AttemptProgress, event: Event, mutation: Mutation) -> StepResult {
    // These are test-only transition-boundary mutants. They deliberately
    // corrupt production state after/bypassing one transition; production
    // code itself remains untouched.
    let result = apply_production(progress, event);
    match (mutation, event, result) {
        (Mutation::AllowOldWriterAfterFreeze, Event::Freeze(direction), Ok(_)) => {
            if let AttemptKind::Scheduled(Handover::Fencing { sides, .. }) = &mut progress.kind {
                sides[direction_index(direction)] = SideFence::Open;
            }
            Ok(Some(false))
        }
        (Mutation::CommitAfterOneDrain, Event::Drain(_), Ok(Some(false))) => {
            progress.kind = AttemptKind::Scheduled(Handover::Committing {
                proofs: Arc::new(drain_set()),
                commit: CommitDecision::NotSent,
            });
            Ok(Some(true))
        }
        (Mutation::AcceptUnsentCommit, Event::AcceptCommit, Err(_))
            if matches!(
                &progress.kind,
                AttemptKind::Scheduled(Handover::Committing {
                    commit: CommitDecision::NotSent,
                    ..
                })
            ) =>
        {
            progress.kind = AttemptKind::Scheduled(Handover::Retiring(Retirement::NotSent));
            Ok(None)
        }
        (Mutation::CloseOldBeforeRetire, Event::CloseOld(side), Err(_))
            if matches!(
                &progress.kind,
                AttemptKind::Scheduled(Handover::Retiring(Retirement::NotSent))
            ) =>
        {
            progress.kind = AttemptKind::Scheduled(Handover::Retiring(Retirement::Sent {
                old_socket: SocketClosure::ClosedBy(side),
            }));
            Ok(None)
        }
        _ => result,
    }
}

fn invariant_for(expected: &RefState, actual: &AttemptProgress, event: Event) -> Option<Invariant> {
    let expected_view = expected.view();
    let actual_view = production_view(actual);
    if let Event::Freeze(direction) = event {
        let index = direction_index(direction);
        if expected_view.frozen[index] && !actual_view.frozen[index] {
            return Some(Invariant::FrozenDirectionRemainsFenced);
        }
    }
    if let Event::Drain(_) = event
        && expected_view.in_fencing
        && expected_view.drained != [true, true]
        && (actual_view.in_committing || actual_view.drained == [true, true])
    {
        return Some(Invariant::BothDirectionsDrainBeforeCommit);
    }
    if event == Event::AcceptCommit && !expected_view.commit_sent && actual_view.commit_accepted {
        return Some(Invariant::CommitSentBeforeAcceptance);
    }
    if matches!(event, Event::CloseOld(_))
        && !expected_view.retire_sent
        && actual_view.old_closed != [false, false]
    {
        return Some(Invariant::RetireSentBeforeOldSocketClosure);
    }
    None
}

fn state_mismatch(expected: &RefState, actual: &AttemptProgress) -> bool {
    expected.view() != production_view(actual)
}

#[test]
fn bounded_reference_model_matches_every_reachable_production_transition() {
    let roots = [
        (RefState::scheduled(), AttemptProgress::scheduled()),
        (RefState::recovery(), AttemptProgress::recovery(roster())),
    ];
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    for (reference, production) in roots {
        assert_eq!(reference.view(), production_view(&production));
        visited.insert(reference.clone());
        queue.push_back((reference, production, Vec::<Event>::new()));
    }

    while let Some((reference, production, trace)) = queue.pop_front() {
        for event in EVENTS.into_iter().chain(RECOVERY_EVENTS) {
            let mut next_reference = reference.clone();
            let mut next_production = production.clone();
            let expected = next_reference.step(event);
            let actual = apply_production(&mut next_production, event);
            assert_eq!(
                actual, expected,
                "transition result mismatch after {trace:?} + {event:?}"
            );
            assert_eq!(
                production_view(&next_production),
                next_reference.view(),
                "state mismatch after {trace:?} + {event:?}"
            );
            if next_reference != reference && visited.insert(next_reference.clone()) {
                let mut next_trace = trace.clone();
                next_trace.push(event);
                queue.push_back((next_reference, next_production, next_trace));
            }
        }
    }

    // Model-level liveness: assuming each selected enabled control event is
    // eventually delivered and both old-socket close attestations arrive,
    // every reachable scheduled state has a finite path to retirement.
    for state in &visited {
        if !matches!(&state.kind, RefKind::Scheduled { .. }) || state.is_terminal() {
            continue;
        }
        let mut progress = state.clone();
        for _ in 0..16 {
            if progress.is_terminal() {
                break;
            }
            let before = progress.clone();
            let event = progress
                .fair_progress_event()
                .expect("every nonterminal scheduled state has a fair progress event");
            assert!(progress.step(event).is_ok(), "{before:?} + {event:?}");
            assert_ne!(
                progress, before,
                "progress event must decrease remaining work"
            );
        }
        assert!(
            progress.is_terminal(),
            "liveness path stalled at {progress:?}"
        );
    }
}

#[derive(Debug)]
struct Counterexample {
    trace: Vec<Event>,
    invariant: Invariant,
}

fn shortest_counterexample(mutation: Mutation) -> Counterexample {
    let initial = RefState::scheduled();
    let mut queue = VecDeque::new();
    queue.push_back((
        initial.clone(),
        AttemptProgress::scheduled(),
        Vec::<Event>::new(),
    ));
    let mut visited = BTreeSet::new();
    visited.insert(initial);

    while let Some((reference, production, trace)) = queue.pop_front() {
        for event in EVENTS {
            let mut next_reference = reference.clone();
            let mut next_production = production.clone();
            let expected = next_reference.step(event);
            let actual = apply_mutation(&mut next_production, event, mutation);
            let outcome_mismatch = expected != actual;
            let view_mismatch = state_mismatch(&next_reference, &next_production);
            if outcome_mismatch || view_mismatch {
                let invariant = invariant_for(&next_reference, &next_production, event)
                    .unwrap_or_else(|| panic!("{mutation:?} diverged without a named invariant"));
                let mut counterexample = trace;
                counterexample.push(event);
                return Counterexample {
                    trace: counterexample,
                    invariant,
                };
            }
            if next_reference != reference && visited.insert(next_reference.clone()) {
                let mut next_trace = trace.clone();
                next_trace.push(event);
                queue.push_back((next_reference, next_production, next_trace));
            }
        }
    }
    panic!("mutation {mutation:?} survived the bounded rotation gate")
}

#[test]
fn mutation_gate_requires_named_invariants_and_minimal_repro_traces() {
    let required = [
        (
            Mutation::AllowOldWriterAfterFreeze,
            Invariant::FrozenDirectionRemainsFenced,
            vec![Event::CandidateReady, Event::Quiesce, Event::Freeze(RELAY)],
        ),
        (
            Mutation::CommitAfterOneDrain,
            Invariant::BothDirectionsDrainBeforeCommit,
            vec![
                Event::CandidateReady,
                Event::Quiesce,
                Event::Freeze(RELAY),
                Event::Freeze(CONNECTOR),
                Event::Drain(RELAY),
            ],
        ),
        (
            Mutation::AcceptUnsentCommit,
            Invariant::CommitSentBeforeAcceptance,
            vec![
                Event::CandidateReady,
                Event::Quiesce,
                Event::Freeze(RELAY),
                Event::Freeze(CONNECTOR),
                Event::Drain(RELAY),
                Event::Drain(CONNECTOR),
                Event::AcceptCommit,
            ],
        ),
        (
            Mutation::CloseOldBeforeRetire,
            Invariant::RetireSentBeforeOldSocketClosure,
            vec![
                Event::CandidateReady,
                Event::Quiesce,
                Event::Freeze(RELAY),
                Event::Freeze(CONNECTOR),
                Event::Drain(RELAY),
                Event::Drain(CONNECTOR),
                Event::SendCommit,
                Event::AcceptCommit,
                Event::CloseOld(RotationSide::Owner),
            ],
        ),
    ];

    for (mutation, invariant, minimal_trace) in required {
        let counterexample = shortest_counterexample(mutation);
        assert_eq!(counterexample.invariant, invariant, "{mutation:?}");
        assert_eq!(
            counterexample.trace, minimal_trace,
            "minimal {mutation:?} trace"
        );
    }
}
