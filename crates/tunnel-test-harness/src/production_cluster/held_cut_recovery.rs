//! E1-33: retained recovery across a held cut of the owner's peer path.
//!
//! One real three-relay cluster and one real `tunnel-exit-node connect
//! --no-reconnect` process per episode.  The device's control socket is on
//! the owner (`relay-a`) and its data socket rides a non-owner ingress, so
//! the data carrier and every recovery candidate reach the owner over the
//! owner's private peer path.  The fixture cuts that path (all UDP to the
//! owner's peer endpoint is dropped) and holds the cut.  Membership, Redis and
//! the control socket stay up; so does the consumer's stream, except in the
//! episode that sends it through a non-owner ingress on purpose.
//!
//! What a held cut does, measured (see docs/m7-verification.md): the owner
//! loses the data carrier when the peer transport's idle timeout expires and
//! begins a retained-recovery episode; the connector dials the candidate
//! through an ingress that cannot reach the owner and is refused within
//! milliseconds; nothing ever reaches the owner for that candidate.  Before
//! E1-33 both ends then ended the episode at the first candidate's attempt
//! deadline (2 seconds into a 30 second episode with this fixture's policy).
//!
//! Three episodes, each on a fresh cluster:
//!
//! * `released_mid_episode`: the cut is held through the whole of attempt 1
//!   and released when the connector reports attempt 2, a signal and not a
//!   timer.  The same process, session, epoch, control socket and stream
//!   must come back on a later candidate, and the record sent after recovery
//!   is dispatched exactly once on cursors that never rewound.
//! * `released_through_ingress`: the same release, with the consumer's stream
//!   entering at a non-owner relay so that it crosses the cut too.  That
//!   stream is lost with the path, at about the instant the data carrier is,
//!   and its terminal cannot be published until a successor carrier exists.
//!   The session must still recover (before E1-33 an unpublishable FIN ended
//!   it 5 seconds into the episode, `TERMINAL_FIN_TIMEOUT`), the lost stream
//!   must end explicitly, and a fresh stream through the same ingress must
//!   carry the next record exactly once.
//! * `held_past_budget`: the cut is never released.  Attempts 1, 2 and 3
//!   must each be reported under one immutable episode deadline, spaced by
//!   the coordinator's unattached-candidate window, before the CLI exits with
//!   its published retryable diagnostic; nothing is dispatched after the
//!   fault, a record in flight gets an explicit failure, and no carrier
//!   beyond the three candidates is ever dialled.
//!
//! The same two outcomes are then driven through the embedded entry point,
//! `tunnel_exit_node::supervisor::run` with `Resilience::Unattended`, in this
//! process and with no CLI: `embedded_released_mid_episode` must recover the
//! same session with no `Disconnected` event, and `embedded_held_past_budget`
//! must use all three attempts, report one retryable `Disconnected` for the
//! session, keep the supervisor running, and reconnect by itself to a fresh
//! session once the cut is released.
//!
//! **Sockets per attempt (E1-34).**  The ingress that cannot reach the owner
//! is unready and answers the candidate's upgrade `503 CLUSTER_UNREADY`,
//! and since E1-34 the connector dials such a candidate again inside the
//! same attempt.  One attempt is therefore one *or more* sockets, bounded by
//! [`tunnel_exit_node::max_candidate_dials`] of its deadline (seven under this
//! fixture's two-second attempt deadline).  The owner's own device listener
//! stays ready during the cut -- only traffic *to* its peer endpoint is
//! dropped -- so a candidate routed there attaches at once and the cut is
//! not held at all.  The cluster's default fanout schedule returns to the
//! owner on its eighth socket, which no episode reached at one socket per
//! attempt; the redials reach it.  So these gates bind their own schedule
//! ([`held_cut_fanout_schedule`]): the owner first, for the control socket,
//! then only the two ingresses for more sockets than an episode can dial,
//! and they check that no candidate socket was routed to the owner.
//!
//! Every wait below is bounded by a named constant and ends on an observed
//! condition; the only clock that decides anything is the product's own.

use chrono::Utc;
use std::{
    fs,
    time::{Duration, Instant},
};
use tempfile::tempdir;
use tokio::time::{sleep, timeout, timeout_at};
use tunnel_core::RotationConfig;
use tunnel_protocol::rotation::{
    DEFAULT_RECOVERY_TIMEOUT_MS, MAX_RECOVERY_ATTEMPTS, unattached_recovery_window_ms,
};
use tunnel_relay::RelaySessionSnapshot;

use crate::{
    Harness, HarnessError, HarnessOptions, ManagedProcess, OidcTokenOptions, Result, RunningHarness,
};

use super::{
    CLEANUP_TIMEOUT, ConsumerStream, ProductionCluster, STARTUP_TIMEOUT,
    m7_i08_rotation_faults::{
        CliStatus, POLL, RecoveryStatusEvidence, assert_recovery_metadata_clear,
        collect_recovery_status_evidence, latest_status, parse_statuses_from, relay_snapshot_until,
        send_record, session_for_status, shutdown_cli, shutdown_cluster, wait_for_status,
    },
    start_cli_smoke,
};

/// The production fixture's own handshake and overlap budgets, which put the
/// attempt deadline (2 s) far inside the 30 s episode: the policy under which
/// E1-33 was observed.  The long interval keeps the scheduled rotation timer
/// out of the episode.
const EPISODE_ROTATION: RotationConfig = RotationConfig {
    interval_seconds: 300,
    handshake_timeout_seconds: 1,
    overlap_seconds: 2,
};
const OWNER_NODE: &str = "relay-a";
/// The non-owner relay the consumer enters at in `released_through_ingress`.
const CONSUMER_INGRESS_NODE: &str = "relay-c";
/// Whole-episode bound: startup is separate; this covers the idle-timeout
/// detection (10 s), the 30 s episode and the observations around it.
const EPISODE_TIMEOUT: Duration = Duration::from_secs(100);
/// From the cut until the connector reports recovery attempt 1.  The carrier
/// is lost at the peer transport's 10 s idle timeout.
const DETECTION_BOUND: Duration =
    Duration::from_millis(super::PRODUCTION_PEER_IDLE_TIMEOUT.as_millis() as u64 + 10_000);
/// Slack allowed on one unattached-candidate window: the owner decides on
/// its maintenance tick and the two ends sample their clocks separately.
const WINDOW_SLACK_MS: u64 = 2_500;
/// From the first attempt until the episode's outcome: the 30 s episode plus
/// the exit and owner-cleanup observation.
const OUTCOME_BOUND: Duration = Duration::from_millis(DEFAULT_RECOVERY_TIMEOUT_MS + 10_000);
/// Bound on an explicit outcome for a record that was in flight when the
/// session ended.
const EXPLICIT_OUTCOME_BOUND: Duration = Duration::from_secs(10);
/// How long after the cut the across-the-cut record is sent.  The owner
/// still believes its data carrier is up (it learns otherwise at the peer
/// idle timeout), so the record is emitted onto a carrier that can no
/// longer deliver it; the wait is short enough that the whole exchange,
/// which completes only after recovery, fits the harness's 30 second
/// exchange bound.  This is not a stand-in for a condition: the condition
/// itself -- emitted, unacknowledged, session still active -- is sampled
/// from the owner afterwards and required.
const IN_FLIGHT_DELAY: Duration = Duration::from_secs(5);
/// Bound on observing that emitted-and-unacknowledged state.
const IN_FLIGHT_OBSERVATION_BOUND: Duration = Duration::from_secs(3);
/// Quiet window after the outcome in which the fanout must accept nothing.
const RECONNECT_QUIET_WINDOW: Duration = Duration::from_millis(1_500);
/// `tunnel-exit-node`'s published exit status for a retryable transport or
/// session failure.
const RETRYABLE_EXIT_CODE: i32 = 4;

/// The most sockets one recovery attempt can dial whatever its deadline: the
/// ticket's lifetime bounds the redials.
fn attempt_dial_ceiling() -> u64 {
    u64::from(tunnel_exit_node::max_candidate_dials(
        Duration::from_millis(tunnel_protocol::rotation::ATTACHMENT_TICKET_TTL_MS),
    ))
}

/// The most sockets an attempt with this start and deadline can dial.
fn attempt_dial_bound(start_ms: u64, deadline_ms: u64) -> u64 {
    u64::from(tunnel_exit_node::max_candidate_dials(
        Duration::from_millis(deadline_ms.saturating_sub(start_ms)),
    ))
}

/// The device fanout schedule of a held-cut episode: the owner for the
/// control socket, then the two non-owner ingresses in turn for the data
/// socket and every candidate an episode can dial at the protocol's bound
/// (three attempts of [`attempt_dial_ceiling`] sockets).  The schedule
/// repeats after that, which [`candidate_sockets_routed_to_owner`] would
/// report.
fn held_cut_fanout_schedule() -> Vec<&'static str> {
    let after_control = 1 + u64::from(MAX_RECOVERY_ATTEMPTS) * attempt_dial_ceiling();
    let mut schedule = vec![OWNER_NODE];
    schedule.extend((0..after_control).map(|index| {
        if index % 2 == 0 {
            "relay-b"
        } else {
            CONSUMER_INGRESS_NODE
        }
    }));
    schedule
}

/// Of the sockets accepted after control and data, how many the fanout sent
/// to the owner's own device listener.  Such a candidate needs no peer path
/// and attaches although the cut is held: the episode would be measuring
/// the fixture's schedule, not a held cut.
fn candidate_sockets_routed_to_owner(cluster: &ProductionCluster) -> Result<u64> {
    let owner = cluster
        .relay(OWNER_NODE)?
        .running
        .as_ref()
        .map(|running| running.device_addr)
        .ok_or_else(|| HarnessError::InvalidInput("the owner has no device listener".into()))?;
    let accepted = cluster.device_fanout.diagnostics().accepted;
    Ok((2..accepted)
        .filter(|index| cluster.device_fanout.target_for_accept_index(*index) == owner)
        .count() as u64)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    ReleasedMidEpisode,
    ReleasedThroughIngress,
    HeldPastBudget,
}

impl Mode {
    const fn scope(self) -> &'static str {
        match self {
            Self::ReleasedMidEpisode => "released_mid_episode",
            Self::ReleasedThroughIngress => "released_through_ingress",
            Self::HeldPastBudget => "held_past_budget",
        }
    }
}

/// Owner-side retained cursors of the admitted stream; counters only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeldCutCursors {
    pub last_emitted_relay_to_connector: u64,
    pub peer_acked_relay_to_connector: u64,
    pub recv_contiguous_connector_to_relay: u64,
    pub delivered_contiguous_connector_to_relay: u64,
}

impl HeldCutCursors {
    /// Every cursor moved by exactly `records` since `previous`: one echo
    /// record is one sequenced frame each way.  `>=` would hide a rewind of
    /// one that the next record then covered.
    fn advanced_exactly(&self, previous: &Self, records: u64) -> bool {
        self.last_emitted_relay_to_connector == previous.last_emitted_relay_to_connector + records
            && self.peer_acked_relay_to_connector
                == previous.peer_acked_relay_to_connector + records
            && self.recv_contiguous_connector_to_relay
                == previous.recv_contiguous_connector_to_relay + records
            && self.delivered_contiguous_connector_to_relay
                == previous.delivered_contiguous_connector_to_relay + records
    }
}

/// Payload-free evidence for one held-cut episode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldCutEpisodeEvidence {
    pub scope: &'static str,
    pub relay_count: usize,
    pub data_route_through_non_owner: bool,
    /// The consumer's stream entered at a non-owner relay and crossed the cut.
    pub consumer_through_ingress: bool,
    /// The stream that crossed the cut ended with an explicit outcome, not a
    /// harness timeout.  `None` when the stream did not cross the cut.
    pub cut_stream_ended_explicitly: Option<bool>,
    pub session_id: String,
    pub epoch: u64,
    pub stream_id: u64,
    pub fault_generation: u64,
    /// From the cut until the connector reported attempt 1.
    pub detection_ms: u64,
    /// How long the cut was held; the whole episode when never released.
    pub cut_held_ms: u64,
    pub cut_released: bool,
    pub attempts: Vec<u64>,
    pub attempt_starts_ms: Vec<u64>,
    pub attempt_deadlines_ms: Vec<u64>,
    pub episode_deadline_ms: Option<u64>,
    pub unattached_window_ms: u64,
    /// Every failed candidate's route was closed without the owner ever
    /// holding a second socket for it.
    pub failed_candidates_never_attached: bool,
    pub outcome: &'static str,
    pub recovered_attempt: Option<u64>,
    pub recovered_generation: Option<u64>,
    pub reset_reason: Option<&'static str>,
    pub same_control_socket: bool,
    pub stream_survived: bool,
    pub cursors_before: HeldCutCursors,
    pub cursors_after: Option<HeldCutCursors>,
    pub exit_code: Option<i32>,
    pub failure_code: Option<String>,
    pub failure_retryable: Option<bool>,
    pub failure_detail: Option<String>,
    /// From the first attempt's start to the CLI's exit, on the harness
    /// clock.
    pub exit_after_first_attempt_ms: Option<u64>,
    pub owner_terminal_reason: Option<String>,
    pub catalog_owner_released: bool,
    pub in_flight_record_failed_explicitly: Option<bool>,
    /// `released_mid_episode` only: a record on a second stream was emitted
    /// onto the cut carrier and was unacknowledged while the owner still
    /// held the session active.
    pub across_cut_record_unacked_at_loss: Option<bool>,
    /// That record's exchange completed after recovery, byte for byte.
    pub across_cut_record_completed: Option<bool>,
    /// Its stream's cursors once it and one further record had completed:
    /// exactly two frames each way if nothing was lost or delivered twice.
    pub across_cut_cursors_after: Option<HeldCutCursors>,
    pub pre_fault_dispatches: u64,
    pub post_fault_dispatches: u64,
    pub records_acknowledged: u64,
    pub fanout_accepted: u64,
    pub fanout_accepted_after_quiet_window: u64,
    /// Sockets after control and data that the fanout sent to the owner's
    /// own listener: none in a held cut.
    pub candidate_sockets_routed_to_owner: u64,
    pub cli_pid_stable: bool,
    pub cleanup_joined: bool,
    pub elapsed_ms: u64,
}

impl HeldCutEpisodeEvidence {
    /// One-line payload-free summary for the gate log.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "scope={} relays={} data_via_non_owner={} consumer_via_non_owner={} cut_stream_ended_explicitly={:?} cursors_before={:?} cursors_after={:?} across_cut_unacked_at_loss={:?} across_cut_completed={:?} across_cut_cursors_after={:?} session={} epoch={} stream={} fault_generation={} detection_ms={} cut_held_ms={} cut_released={} attempts={:?} attempt_starts_ms={:?} attempt_deadlines_ms={:?} episode_deadline_ms={:?} unattached_window_ms={} never_attached={} outcome={} recovered_attempt={:?} recovered_generation={:?} reset_reason={:?} same_control={} stream_survived={} exit_code={:?} failure_code={:?} failure_retryable={:?} failure_detail={:?} exit_after_first_attempt_ms={:?} owner_terminal_reason={:?} owner_released={} in_flight_failed_explicitly={:?} pre_dispatch={} post_dispatch={} records_acknowledged={} fanout_accepted={} fanout_accepted_after_quiet={} candidates_routed_to_owner={} pid_stable={} cleanup_joined={} elapsed_ms={}",
            self.scope,
            self.relay_count,
            self.data_route_through_non_owner,
            self.consumer_through_ingress,
            self.cut_stream_ended_explicitly,
            self.cursors_before,
            self.cursors_after,
            self.across_cut_record_unacked_at_loss,
            self.across_cut_record_completed,
            self.across_cut_cursors_after,
            self.session_id,
            self.epoch,
            self.stream_id,
            self.fault_generation,
            self.detection_ms,
            self.cut_held_ms,
            self.cut_released,
            self.attempts,
            self.attempt_starts_ms,
            self.attempt_deadlines_ms,
            self.episode_deadline_ms,
            self.unattached_window_ms,
            self.failed_candidates_never_attached,
            self.outcome,
            self.recovered_attempt,
            self.recovered_generation,
            self.reset_reason,
            self.same_control_socket,
            self.stream_survived,
            self.exit_code,
            self.failure_code,
            self.failure_retryable,
            self.failure_detail,
            self.exit_after_first_attempt_ms,
            self.owner_terminal_reason,
            self.catalog_owner_released,
            self.in_flight_record_failed_explicitly,
            self.pre_fault_dispatches,
            self.post_fault_dispatches,
            self.records_acknowledged,
            self.fanout_accepted,
            self.fanout_accepted_after_quiet_window,
            self.candidate_sockets_routed_to_owner,
            self.cli_pid_stable,
            self.cleanup_joined,
            self.elapsed_ms,
        )
    }
}

/// Evidence for both episodes of the gate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldCutRecoveryEvidence {
    pub released: HeldCutEpisodeEvidence,
    pub released_through_ingress: HeldCutEpisodeEvidence,
    pub held: HeldCutEpisodeEvidence,
    pub elapsed_ms: u64,
}

fn refused(scope: &str, what: impl std::fmt::Display) -> HarnessError {
    HarnessError::Process(format!("E1-33 held-cut {scope}: {what}"))
}

/// Strict validation of one episode.  Each rule is a way the gate goes red.
pub fn validate_held_cut_episode_evidence(evidence: &HeldCutEpisodeEvidence) -> Result<()> {
    let scope = evidence.scope;
    let mode = match scope {
        "released_mid_episode" => Mode::ReleasedMidEpisode,
        "released_through_ingress" => Mode::ReleasedThroughIngress,
        "held_past_budget" => Mode::HeldPastBudget,
        other => return Err(refused(other, "unexpected scope")),
    };
    let required = [
        ("three relays", evidence.relay_count == 3),
        (
            "device data route through a non-owner ingress",
            evidence.data_route_through_non_owner,
        ),
        (
            "stable session identity",
            !evidence.session_id.is_empty() && evidence.epoch != 0 && evidence.stream_id != 0,
        ),
        (
            "failed candidates never attached at the owner",
            evidence.failed_candidates_never_attached,
        ),
        (
            "consumer route for this scope",
            evidence.consumer_through_ingress == (mode == Mode::ReleasedThroughIngress),
        ),
        ("one CLI process throughout", evidence.cli_pid_stable),
        ("cleanup joined", evidence.cleanup_joined),
        ("one pre-fault dispatch", evidence.pre_fault_dispatches == 1),
    ];
    if let Some((name, false)) = required.into_iter().find(|(_, value)| !value) {
        return Err(refused(scope, format!("missing {name}")));
    }
    // The defect itself: the episode must reach a second attempt.  Before
    // E1-33 the CLI exited on attempt 1.
    let count = evidence.attempts.len();
    if count < 2 || evidence.attempts != (1..=count as u64).collect::<Vec<_>>() {
        return Err(refused(
            scope,
            format!(
                "the episode ended without a further attempt: attempts={:?}",
                evidence.attempts
            ),
        ));
    }
    if count > usize::from(MAX_RECOVERY_ATTEMPTS)
        || evidence.attempt_starts_ms.len() != count
        || evidence.attempt_deadlines_ms.len() != count
    {
        return Err(refused(
            scope,
            "attempt metadata outside the protocol bound",
        ));
    }
    let Some(episode_deadline_ms) = evidence.episode_deadline_ms else {
        return Err(refused(scope, "no immutable episode deadline"));
    };
    let first_start = evidence.attempt_starts_ms[0];
    if episode_deadline_ms <= first_start
        || episode_deadline_ms - first_start > DEFAULT_RECOVERY_TIMEOUT_MS
    {
        return Err(refused(scope, "episode deadline is not one bounded budget"));
    }
    let window = evidence.unattached_window_ms;
    if window == 0 || window != unattached_recovery_window_ms(DEFAULT_RECOVERY_TIMEOUT_MS) {
        return Err(refused(scope, "unexpected unattached-candidate window"));
    }
    for index in 0..count {
        let start = evidence.attempt_starts_ms[index];
        let deadline = evidence.attempt_deadlines_ms[index];
        if deadline <= start || deadline > episode_deadline_ms {
            return Err(refused(
                scope,
                format!("attempt {} deadline is outside the episode", index + 1),
            ));
        }
        if index > 0 {
            // Backoff: an unattached candidate is given its whole window
            // before the next attempt, and the next attempt is not late.
            let gap = start.saturating_sub(evidence.attempt_starts_ms[index - 1]);
            if gap.saturating_add(WINDOW_SLACK_MS) < window || gap > window + WINDOW_SLACK_MS {
                return Err(refused(
                    scope,
                    format!(
                        "attempt {} started {gap} ms after its predecessor; the window is {window} ms",
                        index + 1
                    ),
                ));
            }
        }
    }
    if evidence.candidate_sockets_routed_to_owner != 0 {
        return Err(refused(
            scope,
            format!(
                "the fanout routed {} candidate sockets to the owner's own listener, which needs no peer path: not a held cut",
                evidence.candidate_sockets_routed_to_owner
            ),
        ));
    }
    // No reconnect storm and no unbounded redial: control, data, and for
    // each attempt at least its one dial and at most the redials its own
    // deadline allows (a candidate refused `503` before the upgrade is
    // dialled again inside the attempt, E1-34).  Nothing after the outcome.
    let fewest = 2 + count as u64;
    let most = 2
        + (0..count)
            .map(|index| {
                attempt_dial_bound(
                    evidence.attempt_starts_ms[index],
                    evidence.attempt_deadlines_ms[index],
                )
            })
            .sum::<u64>();
    if evidence.fanout_accepted < fewest
        || evidence.fanout_accepted > most
        || evidence.fanout_accepted_after_quiet_window != evidence.fanout_accepted
    {
        return Err(refused(
            scope,
            format!(
                "the fanout accepted {} sockets ({} after the quiet window) for {count} attempts; expected control, data and between {fewest} and {most} in all: one dial per attempt and no more redials than each attempt's deadline allows",
                evidence.fanout_accepted, evidence.fanout_accepted_after_quiet_window
            ),
        ));
    }
    match mode {
        Mode::ReleasedMidEpisode | Mode::ReleasedThroughIngress => {
            // A stream that did not cross the cut must survive, its cursors
            // moved by exactly the one record sent after recovery.  One that
            // did cross it is lost with the path: it must end explicitly, and
            // the record that follows travels on a fresh stream.
            let stream_outcome = if mode == Mode::ReleasedThroughIngress {
                !evidence.stream_survived && evidence.cut_stream_ended_explicitly == Some(true)
            } else {
                evidence.stream_survived
                    && evidence.cut_stream_ended_explicitly.is_none()
                    && evidence
                        .cursors_after
                        .is_some_and(|after| after.advanced_exactly(&evidence.cursors_before, 1))
            };
            // `released_mid_episode` also carries a record across the cut on
            // a second stream: emitted onto the dead carrier, unacknowledged
            // at the loss, completed after recovery, and followed by one
            // more record on the same stream.  Two frames each way, exactly:
            // a replay delivered twice or a lost frame moves a cursor.
            let two = HeldCutCursors {
                last_emitted_relay_to_connector: 2,
                peer_acked_relay_to_connector: 2,
                recv_contiguous_connector_to_relay: 2,
                delivered_contiguous_connector_to_relay: 2,
            };
            let (expected_records, across_cut) = if mode == Mode::ReleasedMidEpisode {
                (
                    4,
                    evidence.across_cut_record_unacked_at_loss == Some(true)
                        && evidence.across_cut_record_completed == Some(true)
                        && evidence.across_cut_cursors_after == Some(two),
                )
            } else {
                (
                    2,
                    evidence.across_cut_record_unacked_at_loss.is_none()
                        && evidence.across_cut_record_completed.is_none()
                        && evidence.across_cut_cursors_after.is_none(),
                )
            };
            let recovered = [
                ("outcome", evidence.outcome == "recovered_same_session"),
                ("cut released", evidence.cut_released),
                (
                    "cut held through the whole first attempt",
                    evidence.cut_held_ms.saturating_add(WINDOW_SLACK_MS)
                        >= evidence.detection_ms.saturating_add(window),
                ),
                (
                    "recovered on the last reported attempt",
                    evidence.recovered_attempt == Some(count as u64),
                ),
                (
                    "fenced successor generation",
                    evidence
                        .recovered_generation
                        .is_some_and(|generation| generation > evidence.fault_generation)
                        && evidence.reset_reason == Some("fenced_successor_activated"),
                ),
                ("same control socket", evidence.same_control_socket),
                (
                    "stream survived on exact cursors, or the stream that crossed the cut ended explicitly",
                    stream_outcome,
                ),
                (
                    "no exit and no diagnostic",
                    evidence.exit_code.is_none()
                        && evidence.failure_code.is_none()
                        && evidence.owner_terminal_reason.is_none()
                        && !evidence.catalog_owner_released,
                ),
                (
                    "one dispatch per record and no more",
                    evidence.post_fault_dispatches == expected_records
                        && evidence.records_acknowledged == expected_records,
                ),
                ("a record across the cut delivered exactly once", across_cut),
            ];
            if let Some((name, false)) = recovered.into_iter().find(|(_, value)| !value) {
                return Err(refused(
                    scope,
                    format!("not a same-session recovery: {name}"),
                ));
            }
        }
        Mode::HeldPastBudget => {
            let budget_floor = window.saturating_mul(u64::from(MAX_RECOVERY_ATTEMPTS) - 1);
            let exhausted = [
                ("outcome", evidence.outcome == "retryable_exit"),
                ("cut never released", !evidence.cut_released),
                (
                    "all three attempts",
                    count == usize::from(MAX_RECOVERY_ATTEMPTS),
                ),
                (
                    "published retryable exit status",
                    evidence.exit_code == Some(RETRYABLE_EXIT_CODE),
                ),
                (
                    "published retryable code",
                    matches!(
                        evidence.failure_code.as_deref(),
                        Some("TRANSPORT_ERROR" | "SESSION_CLOSED")
                    ) && evidence.failure_retryable == Some(true),
                ),
                (
                    // The connector names what began the episode: the data
                    // carrier event it saw, or the owner's RECOVERY_BEGIN if
                    // that reached it first (the owner loses the carrier at
                    // the peer idle timeout and its announcement races the
                    // ingress closing the device's data socket; a hosted
                    // Linux run took the second order).  Either way the exit
                    // is the retained-recovery diagnostic for the active
                    // carrier, on the last attempt.
                    "retained-recovery diagnostic naming what began the episode, on the final attempt",
                    evidence.failure_detail.as_deref().is_some_and(|detail| {
                        detail.starts_with("retained recovery failed: ")
                            && (detail.contains("; recovery_trigger=data_")
                                || detail.contains("; recovery_trigger=owner_recovery_begin; "))
                            && detail.contains("; recovery_role=active; ")
                            && detail
                                .ends_with(&format!("; recovery_attempt={MAX_RECOVERY_ATTEMPTS}"))
                    }),
                ),
                (
                    "budget used through the final attempt and not exceeded",
                    evidence.exit_after_first_attempt_ms.is_some_and(|elapsed| {
                        elapsed >= budget_floor
                            && elapsed <= DEFAULT_RECOVERY_TIMEOUT_MS + WINDOW_SLACK_MS
                    }),
                ),
                (
                    "owner ended the session with a typed reason",
                    matches!(
                        evidence.owner_terminal_reason.as_deref(),
                        Some("ROTATION_DEADLINE_EXPIRED" | "CONTROL_CLOSED")
                    ),
                ),
                ("catalog owner released", evidence.catalog_owner_released),
                (
                    "no recovered identity",
                    evidence.recovered_attempt.is_none()
                        && evidence.recovered_generation.is_none()
                        && evidence.reset_reason.is_none(),
                ),
                (
                    "in-flight record failed explicitly",
                    evidence.in_flight_record_failed_explicitly == Some(true),
                ),
                (
                    "nothing dispatched after the fault",
                    evidence.post_fault_dispatches == evidence.pre_fault_dispatches
                        && evidence.records_acknowledged == 1,
                ),
            ];
            if let Some((name, false)) = exhausted.into_iter().find(|(_, value)| !value) {
                return Err(refused(
                    scope,
                    format!("not a budget-exhausted retryable exit: {name}"),
                ));
            }
        }
    }
    Ok(())
}

pub fn validate_held_cut_recovery_evidence(evidence: &HeldCutRecoveryEvidence) -> Result<()> {
    validate_held_cut_episode_evidence(&evidence.released)?;
    validate_held_cut_episode_evidence(&evidence.released_through_ingress)?;
    validate_held_cut_episode_evidence(&evidence.held)?;
    if evidence.released.scope != "released_mid_episode"
        || evidence.released_through_ingress.scope != "released_through_ingress"
        || evidence.held.scope != "held_past_budget"
    {
        return Err(refused("gate", "both episode scopes are required"));
    }
    Ok(())
}

struct Failure {
    code: String,
    retryable: Option<bool>,
    detail: String,
}

/// The CLI's final `connect` failure event after `stdout_offset`.  The code
/// and the closed-vocabulary message are surfaced; nothing else is.
fn parse_failure(process: &ManagedProcess, stdout_offset: usize) -> Option<Failure> {
    let stdout = process.stdout();
    let output = stdout.get(stdout_offset..)?;
    let mut found = None;
    for line in output.split(|byte| *byte == b'\n') {
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        if value.get("command").and_then(serde_json::Value::as_str) != Some("connect")
            || value.get("ok").and_then(serde_json::Value::as_bool) != Some(false)
        {
            continue;
        }
        let Some(error) = value.get("error") else {
            continue;
        };
        found = Some(Failure {
            code: error
                .get("code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            retryable: error.get("retryable").and_then(serde_json::Value::as_bool),
            detail: error
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .chars()
                .filter(|character| character.is_ascii_graphic() || *character == ' ')
                .take(256)
                .collect(),
        });
    }
    found
}

fn cli_context(process: &ManagedProcess) -> String {
    let failure = parse_failure(process, 0);
    let last = parse_statuses_from(process, 0)
        .ok()
        .and_then(|statuses| statuses.into_iter().last());
    format!(
        "cli_failure=[{}] cli_last_status=[{}]",
        failure.map_or_else(
            || "none".to_owned(),
            |failure| format!("{} {}", failure.code, failure.detail)
        ),
        last.map_or_else(
            || "none".to_owned(),
            |status| format!(
                "phase={} generation={} recovery_attempt={:?}",
                status.phase, status.generation, status.recovery_attempt
            )
        ),
    )
}

fn cursors(session: &RelaySessionSnapshot, stream_id: u64) -> Option<HeldCutCursors> {
    session
        .streams
        .iter()
        .find(|stream| stream.stream_id == stream_id && !stream.terminal)
        .map(|stream| HeldCutCursors {
            last_emitted_relay_to_connector: stream.last_emitted_relay_to_connector,
            peer_acked_relay_to_connector: stream.peer_acked_relay_to_connector,
            recv_contiguous_connector_to_relay: stream.recv_contiguous_connector_to_relay,
            delivered_contiguous_connector_to_relay: stream.delivered_contiguous_connector_to_relay,
        })
}

/// Wait until the connector reports `attempt`, sampling the owner while it
/// waits: no recovery candidate may ever be a second socket at the owner
/// while the cut is held.  Returns the status and whether that held.
async fn wait_for_attempt(
    cluster: &ProductionCluster,
    process: &mut ManagedProcess,
    stdout_offset: usize,
    attempt: u64,
    deadline: Instant,
) -> Result<(CliStatus, bool)> {
    let mut never_attached = true;
    loop {
        if let Some(status) = parse_statuses_from(process, stdout_offset)?
            .into_iter()
            .rfind(|status| status.recovery_attempt == Some(attempt))
        {
            return Ok((status, never_attached));
        }
        if let Ok(snapshot) = relay_snapshot_until(cluster, OWNER_NODE, deadline).await
            && snapshot
                .sessions
                .iter()
                .any(|session| session.phase == "recovering" && session.sockets > 1)
        {
            never_attached = false;
        }
        if let Some(exit) = process.try_wait()? {
            return Err(HarnessError::Process(format!(
                "the CLI exited before recovery attempt {attempt} was reported ({exit})"
            )));
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::Timeout(format!(
                "recovery attempt {attempt} was not reported within its bound"
            )));
        }
        sleep(POLL).await;
    }
}

async fn owner_released(
    cluster: &ProductionCluster,
    tenant_id: uuid::Uuid,
    device_id: uuid::Uuid,
    session_id: &str,
) -> Result<bool> {
    let owner = cluster
        .catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .map_err(|error| HarnessError::Redis(format!("E1-33 catalog owner sample: {error}")))?;
    Ok(owner.is_none_or(|claim| claim.token.session_id != session_id))
}

async fn run_episode(
    cluster: &mut ProductionCluster,
    harness: &RunningHarness,
    mode: Mode,
) -> Result<HeldCutEpisodeEvidence> {
    let started = Instant::now();
    let deadline = started + EPISODE_TIMEOUT;
    if cluster.relays.len() != 3 {
        return Err(refused(mode.scope(), "the fixture requires three relays"));
    }
    cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;
    let device = harness
        .topology
        .devices_a
        .first()
        .ok_or_else(|| HarnessError::InvalidInput("E1-33 held-cut device is missing".into()))?;
    let service_id = *harness
        .topology
        .service_ids
        .get(&device.id)
        .ok_or_else(|| HarnessError::InvalidInput("E1-33 held-cut service is missing".into()))?;
    let canary = format!("e1-33-held-cut:{}:{}", mode.scope(), device.id);
    let profile_root = tempdir().map_err(HarnessError::Io)?;
    let mut profile = super::write_device_profile(
        profile_root.path(),
        device.id,
        service_id,
        &canary,
        cluster.device_fanout.local_addr(),
        &device.certificate.certificate_pem,
        &device.certificate.private_key_pem,
        &harness.pki.server_ca.certificate_pem,
    )?;
    profile.config.rotation = EPISODE_ROTATION;
    profile
        .config
        .validate()
        .map_err(|error| HarnessError::InvalidInput(format!("E1-33 held-cut profile: {error}")))?;
    let mut config_text = fs::read_to_string(&profile.config_path).map_err(HarnessError::Io)?;
    config_text.push_str(&format!(
        "\n[rotation]\ninterval_seconds = {}\nhandshake_timeout_seconds = {}\noverlap_seconds = {}\n",
        EPISODE_ROTATION.interval_seconds,
        EPISODE_ROTATION.handshake_timeout_seconds,
        EPISODE_ROTATION.overlap_seconds
    ));
    fs::write(&profile.config_path, config_text).map_err(HarnessError::Io)?;
    let token = harness.oidc.issue_with(
        &harness.topology.consumers_a[0].name,
        OidcTokenOptions {
            expires_in: Duration::from_secs(180),
            ..OidcTokenOptions::default()
        },
    )?;
    // Except in `released_through_ingress`, the consumer connects to the
    // owner itself, so its stream does not cross the path that is about to be
    // cut and can be followed through the whole episode.  The device's data
    // socket rides a non-owner ingress in every episode.
    let consumer_addr = if mode == Mode::ReleasedThroughIngress {
        cluster.relay(CONSUMER_INGRESS_NODE)?.consumer_addr()?
    } else {
        cluster.relay(OWNER_NODE)?.consumer_addr()?
    };
    let (mut process, mut stream) = start_cli_smoke(
        harness,
        cluster.device_fanout.local_addr(),
        consumer_addr,
        &profile,
        &token,
        device.id,
        service_id,
    )
    .await?;
    let process_pid = process.id();
    let scenario = drive_episode(DriveContext {
        cluster,
        process: &mut process,
        stream: &mut stream,
        mode,
        tenant_id: device.tenant_id,
        device_id: device.id,
        canary: &canary,
        reopen: Reopen {
            consumer_addr,
            server_ca_der: &harness.pki.server_ca.certificate_der,
            token: &token,
            service_id,
        },
        started,
        deadline,
    })
    .await
    .map_err(|error| HarnessError::Process(format!("{error}; {}", cli_context(&process))));
    // Restore the path whatever happened, so cleanup runs on a whole cluster.
    let _ = cluster.set_peer_path_drop(OWNER_NODE, false);
    let cli_pid_stable = process.id().is_none_or(|pid| Some(pid) == process_pid);
    let cleanup_deadline = Instant::now() + CLEANUP_TIMEOUT;
    let stream_cleanup = timeout_at(
        tokio::time::Instant::from_std(cleanup_deadline),
        stream.close(),
    )
    .await;
    let process_cleanup = shutdown_cli(process, cleanup_deadline).await;
    let mut evidence = scenario?;
    // A consumer stream whose session already ended may refuse an orderly
    // close; only a close that does not return is a cleanup failure.
    if stream_cleanup.is_err() {
        return Err(refused(mode.scope(), "consumer stream cleanup timed out"));
    }
    process_cleanup
        .map_err(|error| refused(mode.scope(), format!("CLI cleanup failed: {error}")))?;
    evidence.cli_pid_stable = evidence.cli_pid_stable && cli_pid_stable;
    evidence.cleanup_joined = true;
    evidence.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(evidence)
}

/// What a fresh consumer stream needs.
struct Reopen<'a> {
    consumer_addr: std::net::SocketAddr,
    server_ca_der: &'a [u8],
    token: &'a str,
    service_id: uuid::Uuid,
}

struct DriveContext<'a> {
    cluster: &'a mut ProductionCluster,
    process: &'a mut ManagedProcess,
    stream: &'a mut ConsumerStream,
    mode: Mode,
    tenant_id: uuid::Uuid,
    device_id: uuid::Uuid,
    canary: &'a str,
    reopen: Reopen<'a>,
    started: Instant,
    deadline: Instant,
}

async fn drive_episode(context: DriveContext<'_>) -> Result<HeldCutEpisodeEvidence> {
    let DriveContext {
        cluster,
        process,
        stream,
        mode,
        tenant_id,
        device_id,
        canary,
        reopen,
        started,
        deadline,
    } = context;
    let scope = mode.scope();
    let process_pid = process.id();
    let initial = wait_for_status(process, deadline).await?;
    if initial.phase != "active" || initial.rotations_completed != 0 || initial.generation == 0 {
        return Err(refused(scope, "the CLI did not start active and unrotated"));
    }
    assert_recovery_metadata_clear(&initial, "initial")?;
    let owner = cluster
        .catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .map_err(|error| HarnessError::Redis(format!("E1-33 owner read: {error}")))?
        .ok_or_else(|| refused(scope, "the owner claim is missing"))?;
    if owner.token.node_id != OWNER_NODE || owner.token.session_id != initial.session_id {
        return Err(refused(
            scope,
            format!("the session is owned by {}", owner.token.node_id),
        ));
    }
    let owner_device_addr = cluster
        .relay(OWNER_NODE)?
        .running
        .as_ref()
        .map(|running| running.device_addr)
        .ok_or_else(|| refused(scope, "the owner has no device listener"))?;
    let routes = cluster.device_fanout.diagnostics();
    let data_route_through_non_owner = routes.accepted == 2
        && routes
            .open
            .iter()
            .any(|route| route.index == 0 && route.target == owner_device_addr)
        && routes
            .open
            .iter()
            .any(|route| route.index == 1 && route.target != owner_device_addr);
    if !data_route_through_non_owner {
        return Err(refused(
            scope,
            "the device is not attached as control-on-owner, data-through-ingress",
        ));
    }

    // One ordered record before the fault, and the stream's cursors.
    send_record(stream, 0, canary.as_bytes(), deadline).await?;
    let mut records_acknowledged = 1_u64;
    let before = relay_snapshot_until(cluster, OWNER_NODE, deadline).await?;
    let pre_fault_dispatches = before.lifetime_application_dispatches;
    let before_session = session_for_status(before, &initial, device_id)?;
    let live_streams = before_session
        .streams
        .iter()
        .filter(|stream| !stream.terminal)
        .map(|stream| stream.stream_id)
        .collect::<Vec<_>>();
    let [stream_id] = live_streams[..] else {
        return Err(refused(scope, "expected exactly one admitted stream"));
    };
    let cursors_before = cursors(&before_session, stream_id)
        .ok_or_else(|| refused(scope, "the admitted stream has no cursors"))?;

    // The fixture's membership records live 60 seconds and no re-signer runs
    // here; refresh them so a lapsing membership cannot decide the episode.
    cluster.resign_membership_now().await?;
    cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;

    // `released_mid_episode`: a second stream for the record that will be
    // in flight across the cut.
    let mut across_cut_stream = if mode == Mode::ReleasedMidEpisode {
        Some(
            open_stream_until(
                &reopen,
                device_id,
                deadline,
                scope,
                "for the across-the-cut record",
            )
            .await?,
        )
    } else {
        None
    };

    // The fault: every packet to the owner's peer endpoint is dropped.
    let fault_stdout_offset = process.stdout().len();
    cluster.set_peer_path_drop(OWNER_NODE, true)?;
    let cut_at = Instant::now();
    let mut across_cut_unacked_at_loss = None;
    let mut across_cut_stream_id = None;
    let across_cut = if let Some(mut second) = across_cut_stream.take() {
        sleep(IN_FLIGHT_DELAY).await;
        let across_canary = canary.as_bytes().to_vec();
        let exchange = tokio::spawn(async move {
            let result = second
                .round_trip(b"e1-33-held-cut-across-the-cut", &across_canary)
                .await;
            (second, result)
        });
        // The condition, sampled: emitted on the carrier, not acknowledged,
        // and the owner has not yet learned the carrier is gone.
        let observe_until = Instant::now() + IN_FLIGHT_OBSERVATION_BOUND;
        loop {
            let snapshot = relay_snapshot_until(cluster, OWNER_NODE, deadline).await?;
            if let Ok(session) = session_for_status(snapshot, &initial, device_id) {
                let second = session
                    .streams
                    .iter()
                    .find(|candidate| candidate.stream_id != stream_id && !candidate.terminal);
                if let Some(second) = second
                    && second.last_emitted_relay_to_connector == 1
                {
                    across_cut_stream_id = Some(second.stream_id);
                    across_cut_unacked_at_loss = Some(
                        session.phase == "active" && second.peer_acked_relay_to_connector == 0,
                    );
                    break;
                }
            }
            if Instant::now() >= observe_until {
                across_cut_unacked_at_loss = Some(false);
                break;
            }
            sleep(POLL).await;
        }
        Some(exchange)
    } else {
        None
    };
    let (first, mut never_attached) = wait_for_attempt(
        cluster,
        process,
        fault_stdout_offset,
        1,
        deadline.min(cut_at + DETECTION_BOUND),
    )
    .await?;
    let first_attempt_at = Instant::now();
    let detection_ms = u64::try_from(cut_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    let outcome_deadline = deadline.min(first_attempt_at + OUTCOME_BOUND);
    let window_ms = unattached_recovery_window_ms(DEFAULT_RECOVERY_TIMEOUT_MS);

    // The red-before point: the episode must go on to attempt 2.
    let (_second, held) =
        wait_for_attempt(cluster, process, fault_stdout_offset, 2, outcome_deadline).await?;
    never_attached &= held;

    let mut evidence = HeldCutEpisodeEvidence {
        scope,
        relay_count: cluster.relays.len(),
        data_route_through_non_owner,
        consumer_through_ingress: mode == Mode::ReleasedThroughIngress,
        cut_stream_ended_explicitly: None,
        session_id: initial.session_id.clone(),
        epoch: initial.epoch,
        stream_id,
        fault_generation: initial.generation,
        detection_ms,
        cut_held_ms: 0,
        cut_released: false,
        attempts: Vec::new(),
        attempt_starts_ms: Vec::new(),
        attempt_deadlines_ms: Vec::new(),
        episode_deadline_ms: first.recovery_episode_deadline_ms,
        unattached_window_ms: window_ms,
        failed_candidates_never_attached: false,
        outcome: "undetermined",
        recovered_attempt: None,
        recovered_generation: None,
        reset_reason: None,
        same_control_socket: false,
        stream_survived: false,
        cursors_before,
        cursors_after: None,
        exit_code: None,
        failure_code: None,
        failure_retryable: None,
        failure_detail: None,
        exit_after_first_attempt_ms: None,
        owner_terminal_reason: None,
        catalog_owner_released: false,
        in_flight_record_failed_explicitly: None,
        across_cut_record_unacked_at_loss: across_cut_unacked_at_loss,
        across_cut_record_completed: None,
        across_cut_cursors_after: None,
        pre_fault_dispatches,
        post_fault_dispatches: pre_fault_dispatches,
        records_acknowledged,
        fanout_accepted: 0,
        fanout_accepted_after_quiet_window: 0,
        candidate_sockets_routed_to_owner: 0,
        cli_pid_stable: false,
        cleanup_joined: false,
        elapsed_ms: 0,
    };
    let recovery: RecoveryStatusEvidence;
    match mode {
        Mode::ReleasedMidEpisode | Mode::ReleasedThroughIngress => {
            // Attempt 2 is reported: the cut has been held through the whole
            // first attempt.  Release it and let the product recover.
            cluster.set_peer_path_drop(OWNER_NODE, false)?;
            evidence.cut_held_ms = u64::try_from(cut_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            evidence.cut_released = true;
            let (status, session) = loop {
                if let Some(status) = latest_status(process, &initial)?
                    && status.phase == "active"
                    && status.generation > initial.generation
                    && status.recovery_reset_reason == Some("fenced_successor_activated")
                {
                    let snapshot =
                        relay_snapshot_until(cluster, OWNER_NODE, outcome_deadline).await?;
                    if let Ok(session) = session_for_status(snapshot, &status, device_id)
                        && session.phase == "active"
                        && session.candidate_generation.is_none()
                        && session.active_generation == status.generation
                        && session.active_connection_id == status.active_connection_id
                    {
                        break (status, session);
                    }
                }
                if let Some(exit) = process.try_wait()? {
                    return Err(refused(
                        scope,
                        format!("the CLI exited instead of recovering ({exit})"),
                    ));
                }
                if Instant::now() >= outcome_deadline {
                    return Err(HarnessError::Timeout(format!(
                        "E1-33 held-cut {scope}: the session did not recover within the episode bound"
                    )));
                }
                sleep(POLL).await;
            };
            recovery = collect_recovery_status_evidence(process, fault_stdout_offset, &initial)?;
            evidence.outcome = "recovered_same_session";
            evidence.recovered_attempt = status.recovery_attempt;
            evidence.recovered_generation = Some(status.generation);
            evidence.reset_reason = status.recovery_reset_reason;
            evidence.same_control_socket = status.session_id == initial.session_id
                && status.epoch == initial.epoch
                && status.control_local_addr == initial.control_local_addr;
            if mode == Mode::ReleasedThroughIngress {
                // The stream crossed the cut and was lost with it.  It must
                // end explicitly: the product closing the exchange, not this
                // bound and not the harness's own exchange timeout.
                let lost = timeout_at(
                    tokio::time::Instant::from_std(
                        outcome_deadline.min(Instant::now() + EXPLICIT_OUTCOME_BOUND),
                    ),
                    stream.round_trip(b"e1-33-held-cut-lost-stream", canary.as_bytes()),
                )
                .await;
                evidence.cut_stream_ended_explicitly = Some(matches!(
                    &lost,
                    Ok(Err(error)) if !matches!(error, HarnessError::Timeout(_))
                ));
                evidence.stream_survived = matches!(lost, Ok(Ok(())));
                // A fresh stream through the same non-owner ingress carries
                // the next record, exactly once, once the ingress has proved
                // the restored path again.
                cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;
                let mut fresh = loop {
                    match super::open_consumer_stream(
                        reopen.consumer_addr,
                        reopen.server_ca_der,
                        reopen.token,
                        device_id,
                        reopen.service_id,
                    )
                    .await
                    {
                        Ok(fresh) => break fresh,
                        Err(_) if Instant::now() < outcome_deadline => sleep(POLL).await,
                        Err(_) => {
                            return Err(HarnessError::Timeout(format!(
                                "E1-33 held-cut {scope}: no fresh consumer stream through the ingress after recovery"
                            )));
                        }
                    }
                };
                let sent = send_record(&mut fresh, 1, canary.as_bytes(), outcome_deadline).await;
                let closed = timeout_at(
                    tokio::time::Instant::from_std(Instant::now() + CLEANUP_TIMEOUT),
                    fresh.close(),
                )
                .await;
                sent?;
                if closed.is_err() {
                    return Err(refused(scope, "fresh consumer stream cleanup timed out"));
                }
                records_acknowledged += 1;
                let after = relay_snapshot_until(cluster, OWNER_NODE, outcome_deadline).await?;
                evidence.post_fault_dispatches = after.lifetime_application_dispatches;
            } else {
                evidence.stream_survived = cursors(&session, stream_id).is_some();
                // The same stream carries the next record, exactly once.
                send_record(stream, 1, canary.as_bytes(), outcome_deadline).await?;
                records_acknowledged += 1;
                // The record that was in flight across the cut completes
                // now, on the successor carrier, and its stream carries one
                // more.
                let mut across_cut_open = None;
                if let Some(exchange) = across_cut {
                    let (mut second, result) = timeout_at(
                        tokio::time::Instant::from_std(outcome_deadline),
                        exchange,
                    )
                    .await
                    .map_err(|_| {
                        HarnessError::Timeout(format!(
                            "E1-33 held-cut {scope}: the record across the cut never completed"
                        ))
                    })?
                    .map_err(|error| refused(scope, format!("across-the-cut task: {error}")))?;
                    evidence.across_cut_record_completed = Some(result.is_ok());
                    result.map_err(|error| {
                        refused(scope, format!("the record across the cut failed: {error}"))
                    })?;
                    records_acknowledged += 1;
                    let followed = second
                        .round_trip(b"e1-33-held-cut-after-the-cut", canary.as_bytes())
                        .await;
                    followed?;
                    records_acknowledged += 1;
                    across_cut_open = Some(second);
                }
                let after = relay_snapshot_until(cluster, OWNER_NODE, outcome_deadline).await?;
                evidence.post_fault_dispatches = after.lifetime_application_dispatches;
                let after_session = session_for_status(after, &status, device_id)?;
                evidence.cursors_after = cursors(&after_session, stream_id);
                evidence.across_cut_cursors_after = across_cut_stream_id.and_then(|second| {
                    after_session
                        .streams
                        .iter()
                        .find(|candidate| candidate.stream_id == second)
                        .map(|candidate| HeldCutCursors {
                            last_emitted_relay_to_connector: candidate
                                .last_emitted_relay_to_connector,
                            peer_acked_relay_to_connector: candidate.peer_acked_relay_to_connector,
                            recv_contiguous_connector_to_relay: candidate
                                .recv_contiguous_connector_to_relay,
                            delivered_contiguous_connector_to_relay: candidate
                                .delivered_contiguous_connector_to_relay,
                        })
                });
                // Sampled while the stream is open: a closed stream leaves
                // the snapshot.
                if let Some(mut second) = across_cut_open
                    && timeout(CLEANUP_TIMEOUT, second.close()).await.is_err()
                {
                    return Err(refused(scope, "second consumer stream cleanup timed out"));
                }
            }
            if process.try_wait()?.is_some() {
                return Err(refused(scope, "the CLI exited after recovering"));
            }
            evidence.catalog_owner_released =
                owner_released(cluster, tenant_id, device_id, &initial.session_id).await?;
        }
        Mode::HeldPastBudget => {
            let (_third, held) = wait_for_attempt(
                cluster,
                process,
                fault_stdout_offset,
                u64::from(MAX_RECOVERY_ATTEMPTS),
                outcome_deadline,
            )
            .await?;
            never_attached &= held;
            // A record put in flight while the session is recovering.  It
            // must end in an explicit failure once the session ends, never a
            // silent hang and never a dispatch.
            let in_flight_payload = b"e1-33-held-cut-in-flight".to_vec();
            let in_flight = async {
                timeout_at(
                    tokio::time::Instant::from_std(outcome_deadline + EXPLICIT_OUTCOME_BOUND),
                    stream.round_trip(&in_flight_payload, canary.as_bytes()),
                )
                .await
            };
            let exit = async {
                let mut never_attached = true;
                loop {
                    if let Some(exit) = process.try_wait()? {
                        return Ok::<_, HarnessError>((exit, never_attached));
                    }
                    // The final candidate must not become a second socket at
                    // the owner either, right up to the exit.
                    if let Ok(snapshot) =
                        relay_snapshot_until(cluster, OWNER_NODE, outcome_deadline).await
                        && snapshot
                            .sessions
                            .iter()
                            .any(|session| session.phase == "recovering" && session.sockets > 1)
                    {
                        never_attached = false;
                    }
                    if Instant::now() >= outcome_deadline {
                        return Err(HarnessError::Timeout(format!(
                            "E1-33 held-cut {scope}: the CLI did not exit within the episode bound"
                        )));
                    }
                    sleep(POLL).await;
                }
            };
            let (in_flight, exit) = tokio::join!(in_flight, exit);
            let (exit, held) = exit?;
            never_attached &= held;
            evidence.exit_after_first_attempt_ms =
                Some(u64::try_from(first_attempt_at.elapsed().as_millis()).unwrap_or(u64::MAX));
            evidence.cut_held_ms = u64::try_from(cut_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            // Only the product ending the exchange counts as explicit: the
            // harness's own exchange timeout and this bound do not.
            evidence.in_flight_record_failed_explicitly = Some(matches!(
                &in_flight,
                Ok(Err(error)) if !matches!(error, HarnessError::Timeout(_))
            ));
            if matches!(in_flight, Ok(Ok(()))) {
                records_acknowledged += 1;
            }
            evidence.exit_code = exit.code();
            if let Some(failure) = parse_failure(process, fault_stdout_offset) {
                evidence.failure_code = Some(failure.code);
                evidence.failure_retryable = failure.retryable;
                evidence.failure_detail = Some(failure.detail);
            }
            recovery = collect_recovery_status_evidence(process, fault_stdout_offset, &initial)?;
            evidence.outcome = "retryable_exit";
            // Owner-side terminal observation and release.
            loop {
                let snapshot = relay_snapshot_until(cluster, OWNER_NODE, outcome_deadline).await?;
                let live = snapshot.sessions.iter().any(|session| {
                    session.session_id == initial.session_id && session.epoch == initial.epoch
                });
                let reason = snapshot
                    .session_terminal_events
                    .iter()
                    .rev()
                    .find(|event| {
                        event.session_id == initial.session_id && event.epoch == initial.epoch
                    })
                    .map(|event| event.reason.to_owned());
                let released =
                    owner_released(cluster, tenant_id, device_id, &initial.session_id).await?;
                if !live && reason.is_some() && released {
                    evidence.owner_terminal_reason = reason;
                    evidence.catalog_owner_released = true;
                    evidence.post_fault_dispatches = snapshot.lifetime_application_dispatches;
                    break;
                }
                if Instant::now() >= outcome_deadline + EXPLICIT_OUTCOME_BOUND {
                    return Err(HarnessError::Timeout(format!(
                        "E1-33 held-cut {scope}: the owner did not record the session's end"
                    )));
                }
                sleep(POLL).await;
            }
        }
    }
    evidence.records_acknowledged = records_acknowledged;
    evidence.attempts = recovery.attempts;
    evidence.attempt_starts_ms = recovery.attempt_starts_ms;
    evidence.attempt_deadlines_ms = recovery.attempt_deadlines_ms;
    evidence.episode_deadline_ms = recovery.episode_deadline_ms;
    evidence.failed_candidates_never_attached = never_attached;
    // No reconnect storm: control, data and each attempt's bounded dials.
    evidence.fanout_accepted = cluster.device_fanout.diagnostics().accepted;
    sleep(RECONNECT_QUIET_WINDOW).await;
    evidence.fanout_accepted_after_quiet_window = cluster.device_fanout.diagnostics().accepted;
    evidence.candidate_sockets_routed_to_owner = candidate_sockets_routed_to_owner(cluster)?;
    evidence.cli_pid_stable = process.id().is_none_or(|pid| Some(pid) == process_pid);
    evidence.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(evidence)
}

/// What the embedded host saw, owned.  Identifiers, phases and counters
/// only.
#[derive(Clone, Debug)]
enum EmbeddedEvent {
    Ready {
        session_id: String,
        generation: u64,
    },
    Status {
        phase: String,
        generation: Option<u64>,
        recovery_attempt: Option<u64>,
        reset_reason: Option<&'static str>,
    },
    Disconnected {
        session_id: Option<String>,
        code: &'static str,
    },
    Backoff {
        attempt: u32,
        delay_ms: u64,
        code: &'static str,
    },
    Reconnected {
        session_id: Option<String>,
    },
    Stopped,
    Other,
}

/// Bound on the events an episode may leave unread; the observer never
/// blocks the supervisor's task and counts what it had to drop.
const EMBEDDED_EVENT_CAPACITY: usize = 4_096;

struct EmbeddedObserver {
    events: tokio::sync::mpsc::Sender<EmbeddedEvent>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl tunnel_exit_node::supervisor::Observer for EmbeddedObserver {
    fn event(&mut self, event: tunnel_exit_node::supervisor::Event<'_>) {
        use tunnel_exit_node::supervisor::Event;
        let seen = match event {
            Event::Ready {
                session_id,
                generation,
                ..
            } => EmbeddedEvent::Ready {
                session_id: session_id.to_owned(),
                generation,
            },
            Event::Status(status) => EmbeddedEvent::Status {
                phase: status.phase.clone(),
                generation: status.active_generation,
                recovery_attempt: status.recovery_attempt,
                reset_reason: status.recovery_reset_reason,
            },
            Event::Disconnected {
                session_id, code, ..
            } => EmbeddedEvent::Disconnected {
                session_id: session_id.map(str::to_owned),
                code,
            },
            Event::Backoff {
                attempt,
                delay_ms,
                code,
                ..
            } => EmbeddedEvent::Backoff {
                attempt,
                delay_ms,
                code,
            },
            Event::Reconnected { session_id, .. } => EmbeddedEvent::Reconnected {
                session_id: session_id.map(str::to_owned),
            },
            Event::Stopped { .. } => EmbeddedEvent::Stopped,
            _ => EmbeddedEvent::Other,
        };
        if self.events.try_send(seen).is_err() {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Payload-free evidence for one embedded (`Unattended`) held-cut episode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldCutEmbeddedEvidence {
    pub scope: &'static str,
    pub data_route_through_non_owner: bool,
    pub first_session_id: String,
    pub initial_generation: u64,
    pub attempts: Vec<u64>,
    pub cut_released_after_attempt: u64,
    pub outcome: &'static str,
    pub recovered_generation: Option<u64>,
    pub reset_reason: Option<&'static str>,
    /// `Disconnected` events seen for any session during the episode.
    pub disconnected_events: u64,
    pub disconnected_code: Option<&'static str>,
    pub disconnected_first_session: Option<bool>,
    /// From the first reported attempt to the session's `Disconnected`.
    pub end_after_first_attempt_ms: Option<u64>,
    /// The supervisor's task had not returned when the session ended.
    pub supervisor_running_after_end: Option<bool>,
    pub reconnected_session_id: Option<String>,
    /// Sockets the fanout accepted after control and data, up to the
    /// episode's outcome and before any reconnect: the candidates' dials.
    pub candidate_sockets: u64,
    /// How many of those it sent to the owner's own listener.
    pub candidate_sockets_routed_to_owner: u64,
    pub records_acknowledged: u64,
    /// Application dispatches summed over every relay.
    pub dispatches_before: u64,
    pub dispatches_after: u64,
    pub stopped_in_order: bool,
    pub events_dropped: u64,
    pub elapsed_ms: u64,
}

impl HeldCutEmbeddedEvidence {
    /// One-line payload-free summary for the gate log.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "scope={} resilience=unattended data_via_non_owner={} first_session={} initial_generation={} attempts={:?} cut_released_after_attempt={} outcome={} recovered_generation={:?} reset_reason={:?} disconnected_events={} disconnected_code={:?} disconnected_first_session={:?} end_after_first_attempt_ms={:?} supervisor_running_after_end={:?} reconnected_session={:?} candidate_sockets={} candidates_routed_to_owner={} records_acknowledged={} dispatches_before={} dispatches_after={} stopped_in_order={} events_dropped={} elapsed_ms={}",
            self.scope,
            self.data_route_through_non_owner,
            self.first_session_id,
            self.initial_generation,
            self.attempts,
            self.cut_released_after_attempt,
            self.outcome,
            self.recovered_generation,
            self.reset_reason,
            self.disconnected_events,
            self.disconnected_code,
            self.disconnected_first_session,
            self.end_after_first_attempt_ms,
            self.supervisor_running_after_end,
            self.reconnected_session_id,
            self.candidate_sockets,
            self.candidate_sockets_routed_to_owner,
            self.records_acknowledged,
            self.dispatches_before,
            self.dispatches_after,
            self.stopped_in_order,
            self.events_dropped,
            self.elapsed_ms,
        )
    }
}

/// Strict validation of one embedded episode.
pub fn validate_held_cut_embedded_evidence(evidence: &HeldCutEmbeddedEvidence) -> Result<()> {
    let scope = evidence.scope;
    let held = match scope {
        "embedded_released_mid_episode" => false,
        "embedded_held_past_budget" => true,
        other => return Err(refused(other, "unexpected scope")),
    };
    let count = evidence.attempts.len();
    let common = [
        (
            "device data route through a non-owner ingress",
            evidence.data_route_through_non_owner,
        ),
        (
            "a first session",
            !evidence.first_session_id.is_empty() && evidence.initial_generation != 0,
        ),
        (
            "a further attempt inside the episode",
            count >= 2
                && count <= usize::from(MAX_RECOVERY_ATTEMPTS)
                && evidence.attempts == (1..=count as u64).collect::<Vec<_>>(),
        ),
        ("no observer event dropped", evidence.events_dropped == 0),
        (
            "no candidate socket routed to the owner's own listener",
            evidence.candidate_sockets_routed_to_owner == 0,
        ),
        (
            "at least one candidate socket per attempt and no more than the redial bound",
            evidence.candidate_sockets >= count as u64
                && evidence.candidate_sockets <= count as u64 * attempt_dial_ceiling(),
        ),
        ("one pre-fault dispatch", evidence.dispatches_before == 1),
        (
            "exactly one dispatch after the episode",
            evidence.dispatches_after == 2 && evidence.records_acknowledged == 2,
        ),
        (
            "the host's stop ended the supervisor in order",
            evidence.stopped_in_order,
        ),
    ];
    if let Some((name, false)) = common.into_iter().find(|(_, value)| !value) {
        return Err(refused(scope, format!("missing {name}")));
    }
    let window = unattached_recovery_window_ms(DEFAULT_RECOVERY_TIMEOUT_MS);
    let specific = if held {
        vec![
            ("outcome", evidence.outcome == "reconnected_new_session"),
            (
                "all three attempts",
                count == usize::from(MAX_RECOVERY_ATTEMPTS),
            ),
            (
                "cut held past the final attempt",
                evidence.cut_released_after_attempt == u64::from(MAX_RECOVERY_ATTEMPTS),
            ),
            (
                "one retryable end for the first session",
                evidence.disconnected_first_session == Some(true)
                    && matches!(
                        evidence.disconnected_code,
                        Some("TRANSPORT_ERROR" | "SESSION_CLOSED")
                    ),
            ),
            (
                "budget used through the final attempt and not exceeded",
                evidence.end_after_first_attempt_ms.is_some_and(|elapsed| {
                    elapsed >= window.saturating_mul(u64::from(MAX_RECOVERY_ATTEMPTS) - 1)
                        && elapsed <= DEFAULT_RECOVERY_TIMEOUT_MS + WINDOW_SLACK_MS
                }),
            ),
            (
                "supervisor kept running after the session ended",
                evidence.supervisor_running_after_end == Some(true),
            ),
            (
                "reconnected to a fresh session",
                evidence
                    .reconnected_session_id
                    .as_deref()
                    .is_some_and(|session| {
                        !session.is_empty() && session != evidence.first_session_id
                    }),
            ),
            (
                "no recovered identity",
                evidence.recovered_generation.is_none(),
            ),
        ]
    } else {
        vec![
            ("outcome", evidence.outcome == "recovered_same_session"),
            (
                "cut released on attempt two",
                evidence.cut_released_after_attempt == 2,
            ),
            (
                "fenced successor generation",
                evidence
                    .recovered_generation
                    .is_some_and(|generation| generation > evidence.initial_generation)
                    && evidence.reset_reason == Some("fenced_successor_activated"),
            ),
            (
                "no disconnect and no reconnect",
                evidence.disconnected_events == 0
                    && evidence.disconnected_code.is_none()
                    && evidence.reconnected_session_id.is_none(),
            ),
        ]
    };
    if let Some((name, false)) = specific.into_iter().find(|(_, value)| !value) {
        return Err(refused(scope, format!("not the embedded outcome: {name}")));
    }
    Ok(())
}

async fn next_embedded(
    events: &mut tokio::sync::mpsc::Receiver<EmbeddedEvent>,
    deadline: Instant,
    waiting_for: &str,
) -> Result<EmbeddedEvent> {
    match timeout_at(tokio::time::Instant::from_std(deadline), events.recv()).await {
        Ok(Some(event)) => Ok(event),
        Ok(None) => Err(HarnessError::Process(format!(
            "the embedded supervisor ended while waiting for {waiting_for}"
        ))),
        Err(_) => Err(HarnessError::Timeout(format!(
            "the embedded supervisor reported no {waiting_for} within its bound"
        ))),
    }
}

async fn dispatches_over_all_relays(cluster: &ProductionCluster, deadline: Instant) -> Result<u64> {
    let mut total = 0_u64;
    let nodes = cluster
        .relays
        .iter()
        .map(|relay| relay.node_id.clone())
        .collect::<Vec<_>>();
    for node in nodes {
        total = total.saturating_add(
            relay_snapshot_until(cluster, &node, deadline)
                .await?
                .lifetime_application_dispatches,
        );
    }
    Ok(total)
}

// Retain only known error labels. A failed upgrade may also contain a free-form
// message, unrecognized JSON fields or a transport error with the full URI.
fn stream_open_summary(failure: super::StreamConnectFailure) -> String {
    use super::StreamConnectFailure;
    match failure {
        StreamConnectFailure::Harness(HarnessError::Timeout(_)) => "handshake_timeout".into(),
        StreamConnectFailure::Harness(_) => "handshake_failed".into(),
        StreamConnectFailure::Status { status, body } => {
            let parsed = body
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok());
            let field = |key: &str| parsed.as_ref()?.get(key)?.as_str();
            let code = field("code")
                .filter(|&code| {
                    matches!(
                        code,
                        "CLUSTER_UNREADY"
                            | "UNAUTHORIZED"
                            | "FORBIDDEN"
                            | "DEVICE_OFFLINE"
                            | "NOT_FOUND"
                            | "PEER_UNAVAILABLE"
                            | "OWNER_CHANGED"
                            | "AUTHORIZATION_UNAVAILABLE"
                            | "REVERSE_CHANNEL_UNAVAILABLE"
                            | "REVERSE_CHANNEL_INTERRUPTED"
                            | "ADMISSION_LIMIT"
                            | "ROTATION_FREEZE"
                            | "STREAM_LIMIT"
                    )
                })
                .unwrap_or("other");
            let execution = field("execution")
                .filter(|&value| matches!(value, "not_dispatched" | "unknown"))
                .unwrap_or("other");
            format!("status={status} code={code} execution={execution}")
        }
    }
}

async fn open_stream_until(
    reopen: &Reopen<'_>,
    device_id: uuid::Uuid,
    deadline: Instant,
    scope: &str,
    what: &str,
) -> Result<ConsumerStream> {
    let mut attempts = 0_u64;
    let mut last = String::from("none");
    let mut pending = false;
    while Instant::now() < deadline {
        attempts += 1;
        let attempt = super::open_consumer_stream(
            reopen.consumer_addr,
            reopen.server_ca_der,
            reopen.token,
            device_id,
            reopen.service_id,
        );
        match timeout_at(deadline.into(), attempt).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(failure)) => last = stream_open_summary(failure),
            Err(_) => {
                pending = true;
                break;
            }
        }
        sleep(POLL.min(deadline.saturating_duration_since(Instant::now()))).await;
    }
    Err(HarnessError::Timeout(format!(
        "E1-33 {scope}: no consumer stream {what}, attempts={attempts} pending={pending} last={last}"
    )))
}

async fn run_embedded_episode(
    cluster: &mut ProductionCluster,
    harness: &RunningHarness,
    held: bool,
) -> Result<HeldCutEmbeddedEvidence> {
    use tunnel_exit_node::supervisor::{
        self, OfflineStop, ReconnectNow, Resilience, StopChannel, SupervisorIpcMode,
        SupervisorOptions,
    };
    let scope = if held {
        "embedded_held_past_budget"
    } else {
        "embedded_released_mid_episode"
    };
    let started = Instant::now();
    let deadline = started + EPISODE_TIMEOUT + STARTUP_TIMEOUT * 3;
    cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;
    let device = harness
        .topology
        .devices_a
        .first()
        .ok_or_else(|| HarnessError::InvalidInput("E1-33 embedded device is missing".into()))?;
    let service_id = *harness
        .topology
        .service_ids
        .get(&device.id)
        .ok_or_else(|| HarnessError::InvalidInput("E1-33 embedded service is missing".into()))?;
    let canary = format!("e1-33-held-cut:{scope}:{}", device.id);
    let profile_root = tempdir().map_err(HarnessError::Io)?;
    let mut profile = super::write_device_profile(
        profile_root.path(),
        device.id,
        service_id,
        &canary,
        cluster.device_fanout.local_addr(),
        &device.certificate.certificate_pem,
        &device.certificate.private_key_pem,
        &harness.pki.server_ca.certificate_pem,
    )?;
    profile.config.rotation = EPISODE_ROTATION;
    profile
        .config
        .validate()
        .map_err(|error| HarnessError::InvalidInput(format!("E1-33 embedded profile: {error}")))?;
    let token = harness.oidc.issue_with(
        &harness.topology.consumers_a[0].name,
        OidcTokenOptions {
            expires_in: Duration::from_secs(300),
            ..OidcTokenOptions::default()
        },
    )?;
    let reopen = Reopen {
        consumer_addr: cluster.relay(OWNER_NODE)?.consumer_addr()?,
        server_ca_der: &harness.pki.server_ca.certificate_der,
        token: &token,
        service_id,
    };

    // The embedded entry point, as a host drives it: no CLI, no profile
    // lock or socket, events through an observer, and the host's own stop.
    let (events_tx, mut events) = tokio::sync::mpsc::channel(EMBEDDED_EVENT_CAPACITY);
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut observer = EmbeddedObserver {
        events: events_tx,
        dropped: dropped.clone(),
    };
    let (stop, mut stop_source) = StopChannel::new();
    let options = SupervisorOptions {
        config: profile.config.clone(),
        reconnect: true,
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
        offline_stop: OfflineStop::Ordered,
        owner_busy_startup_grace: true,
        reconnect_now: ReconnectNow::default(),
        resilience: Resilience::Unattended,
    };
    let mut task =
        tokio::spawn(
            async move { supervisor::run(options, &mut stop_source, &mut observer).await },
        );

    let scenario = async {
        let (first_session_id, initial_generation) = loop {
            match next_embedded(&mut events, started + STARTUP_TIMEOUT, "ready session").await? {
                EmbeddedEvent::Ready {
                    session_id,
                    generation,
                } => break (session_id, generation),
                EmbeddedEvent::Status { .. } | EmbeddedEvent::Backoff { .. } | EmbeddedEvent::Other => {}
                other => {
                    return Err(refused(scope, format!("unexpected {other:?} before ready")));
                }
            }
        };
        let owner = cluster
            .catalog
            .current_owner(device.tenant_id, device.id, Utc::now())
            .await
            .map_err(|error| HarnessError::Redis(format!("E1-33 embedded owner read: {error}")))?
            .ok_or_else(|| refused(scope, "the owner claim is missing"))?;
        if owner.token.node_id != OWNER_NODE || owner.token.session_id != first_session_id {
            return Err(refused(
                scope,
                format!("the session is owned by {}", owner.token.node_id),
            ));
        }
        let owner_device_addr = cluster
            .relay(OWNER_NODE)?
            .running
            .as_ref()
            .map(|running| running.device_addr)
            .ok_or_else(|| refused(scope, "the owner has no device listener"))?;
        let routes = cluster.device_fanout.diagnostics();
        let data_route_through_non_owner = routes.accepted == 2
            && routes
                .open
                .iter()
                .any(|route| route.index == 0 && route.target == owner_device_addr)
            && routes
                .open
                .iter()
                .any(|route| route.index == 1 && route.target != owner_device_addr);
        if !data_route_through_non_owner {
            return Err(refused(
                scope,
                "the device is not attached as control-on-owner, data-through-ingress",
            ));
        }
        let mut stream = open_stream_until(
            &reopen,
            device.id,
            started + STARTUP_TIMEOUT,
            scope,
            "before the fault",
        )
        .await?;
        send_record(&mut stream, 0, canary.as_bytes(), deadline).await?;
        let mut records_acknowledged = 1_u64;
        let dispatches_before = dispatches_over_all_relays(cluster, deadline).await?;

        cluster.resign_membership_now().await?;
        cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;
        cluster.set_peer_path_drop(OWNER_NODE, true)?;
        let cut_at = Instant::now();
        let release_after = if held {
            u64::from(MAX_RECOVERY_ATTEMPTS)
        } else {
            2
        };

        let mut evidence = HeldCutEmbeddedEvidence {
            scope,
            data_route_through_non_owner,
            first_session_id: first_session_id.clone(),
            initial_generation,
            attempts: Vec::new(),
            cut_released_after_attempt: release_after,
            outcome: "undetermined",
            recovered_generation: None,
            reset_reason: None,
            disconnected_events: 0,
            disconnected_code: None,
            disconnected_first_session: None,
            end_after_first_attempt_ms: None,
            supervisor_running_after_end: None,
            reconnected_session_id: None,
            candidate_sockets: 0,
            candidate_sockets_routed_to_owner: 0,
            records_acknowledged,
            dispatches_before,
            dispatches_after: dispatches_before,
            stopped_in_order: false,
            events_dropped: 0,
            elapsed_ms: 0,
        };
        let mut first_attempt_at = None;
        let mut released = false;
        let episode_bound = cut_at + DETECTION_BOUND + OUTCOME_BOUND;
        // The episode itself, read off the host's events.
        loop {
            match next_embedded(&mut events, episode_bound, "recovery outcome").await? {
                EmbeddedEvent::Status {
                    phase,
                    generation,
                    recovery_attempt,
                    reset_reason,
                } => {
                    if let Some(attempt) = recovery_attempt
                        && phase == "recovering"
                        && evidence.attempts.last() != Some(&attempt)
                    {
                        evidence.attempts.push(attempt);
                        first_attempt_at.get_or_insert_with(Instant::now);
                        if !held && attempt == release_after && !released {
                            cluster.set_peer_path_drop(OWNER_NODE, false)?;
                            released = true;
                        }
                    }
                    if held
                        && phase == "active"
                        && generation.is_some_and(|generation| generation > initial_generation)
                    {
                        // Named, so that it is not a timeout: nothing can
                        // reach the owner across a held cut.
                        return Err(refused(
                            scope,
                            format!(
                                "the session recovered while the cut was held; the fanout routed {} candidate sockets to the owner's own listener",
                                candidate_sockets_routed_to_owner(cluster)?
                            ),
                        ));
                    }
                    if !held
                        && released
                        && phase == "active"
                        && generation.is_some_and(|generation| generation > initial_generation)
                    {
                        evidence.outcome = "recovered_same_session";
                        evidence.recovered_generation = generation;
                        evidence.reset_reason = reset_reason;
                        break;
                    }
                }
                EmbeddedEvent::Disconnected { session_id, code } => {
                    evidence.disconnected_events += 1;
                    evidence.disconnected_code = Some(code);
                    evidence.disconnected_first_session =
                        Some(session_id.as_deref() == Some(first_session_id.as_str()));
                    evidence.end_after_first_attempt_ms = first_attempt_at
                        .map(|at| u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX));
                    evidence.supervisor_running_after_end = Some(!task.is_finished());
                    if !held {
                        return Err(refused(
                            scope,
                            format!("the session ended ({code}) instead of recovering"),
                        ));
                    }
                    break;
                }
                EmbeddedEvent::Backoff { .. } | EmbeddedEvent::Other => {}
                other => {
                    return Err(refused(
                        scope,
                        format!("unexpected {other:?} inside the recovery episode"),
                    ));
                }
            }
        }
        // The candidates' sockets, before a reconnect adds its own.
        evidence.candidate_sockets = cluster
            .device_fanout
            .diagnostics()
            .accepted
            .saturating_sub(2);
        evidence.candidate_sockets_routed_to_owner = candidate_sockets_routed_to_owner(cluster)?;
        if held {
            // The budget is spent and the session has ended retryable.  An
            // unattended host is not told to give up: release the path and
            // the same supervisor must come back with a fresh session.
            cluster.set_peer_path_drop(OWNER_NODE, false)?;
            let reconnect_bound = Instant::now() + STARTUP_TIMEOUT * 3;
            let reconnected = loop {
                match next_embedded(&mut events, reconnect_bound, "reconnected session").await? {
                    EmbeddedEvent::Reconnected { session_id } => break session_id,
                    EmbeddedEvent::Disconnected { .. } => evidence.disconnected_events += 1,
                    EmbeddedEvent::Stopped => {
                        return Err(refused(scope, "the supervisor stopped by itself"));
                    }
                    _ => {}
                }
            };
            evidence.reconnected_session_id = reconnected;
            evidence.outcome = "reconnected_new_session";
            cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;
            let mut fresh = open_stream_until(
                &reopen,
                device.id,
                Instant::now() + STARTUP_TIMEOUT,
                scope,
                "after the reconnect",
            )
            .await?;
            let sent = send_record(&mut fresh, 1, canary.as_bytes(), deadline).await;
            let _ = timeout(CLEANUP_TIMEOUT, fresh.close()).await;
            sent?;
        } else {
            send_record(&mut stream, 1, canary.as_bytes(), deadline).await?;
        }
        records_acknowledged += 1;
        evidence.records_acknowledged = records_acknowledged;
        evidence.dispatches_after = dispatches_over_all_relays(cluster, deadline).await?;
        let _ = timeout(CLEANUP_TIMEOUT, stream.close()).await;
        if task.is_finished() {
            return Err(refused(
                scope,
                "the supervisor returned before the host's stop",
            ));
        }
        Ok(evidence)
    }
    .await;
    let _ = cluster.set_peer_path_drop(OWNER_NODE, false);
    // The host's stop, whatever happened; an abandoned task is aborted.
    stop.request();
    let joined = timeout(CLEANUP_TIMEOUT, &mut task).await;
    if joined.is_err() {
        task.abort();
    }
    let mut evidence = scenario?;
    evidence.stopped_in_order = matches!(joined, Ok(Ok(Ok(()))));
    if !evidence.stopped_in_order {
        return Err(refused(
            scope,
            format!("the supervisor did not stop in order: {joined:?}"),
        ));
    }
    evidence.events_dropped = dropped.load(std::sync::atomic::Ordering::Relaxed);
    evidence.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(evidence)
}

async fn run_embedded_episode_on_fresh_cluster(held: bool) -> Result<HeldCutEmbeddedEvidence> {
    let options = HarnessOptions::from_env()?
        .rotation(EPISODE_ROTATION)
        .shared_device_uuid(true);
    let mut harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| HarnessError::Timeout("E1-33 embedded held-cut harness startup".into()))??;
    let mut cluster = match ProductionCluster::start(&mut harness).await {
        Ok(cluster) => cluster,
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
    };
    let episode = match cluster
        .rebind_device_fanout(&held_cut_fanout_schedule())
        .await
    {
        Ok(()) => run_embedded_episode(&mut cluster, &harness, held).await,
        Err(error) => Err(error),
    };
    let cleanup_deadline = Instant::now() + CLEANUP_TIMEOUT;
    let cluster_cleanup = shutdown_cluster(cluster, cleanup_deadline).await;
    let harness_cleanup = harness.shutdown().await;
    let evidence = episode?;
    cluster_cleanup?;
    harness_cleanup?;
    validate_held_cut_embedded_evidence(&evidence)?;
    Ok(evidence)
}

/// Run both held-cut outcomes through the embedded (`Unattended`) entry
/// point, each on a fresh cluster.
pub async fn verify_embedded() -> Result<[HeldCutEmbeddedEvidence; 2]> {
    let released = run_embedded_episode_on_fresh_cluster(false).await?;
    let held = run_embedded_episode_on_fresh_cluster(true).await?;
    Ok([released, held])
}

/// What `verify-e1-33-graceful-departure` measured: the order of a graceful
/// stop of the relay that owns a live session, and how its peers excuse it.
#[derive(Clone, Debug)]
pub struct GracefulDepartureEvidence {
    pub relays: usize,
    /// The stopped relay owned the device's session before the stop.
    pub owned_before_stop: bool,
    /// Sampled while the published departure was held, inside the stopping
    /// relay's `RunningRelay::shutdown`, between its marker and the stop of
    /// its peer listener (E1-39):
    pub marker_present_at_barrier: bool,
    pub beacon_absent_at_barrier: bool,
    /// the authority held no owner record naming the departed relay (the
    /// device may already be registered on a survivor),
    pub owner_absent_at_barrier: bool,
    /// the relay still supervised its peers' connections,
    pub peer_connections_at_barrier: usize,
    /// a survivor's fresh authenticated probe of it was answered,
    pub survivor_probe_answered_at_barrier: bool,
    /// and no survivor had excused it.
    pub excused_at_barrier: usize,
    /// After the stop: survivors that excused it by its departure.
    pub survivors: usize,
    pub excused_by_departure: usize,
    pub departures_observed: u64,
    pub departures_published: u64,
    pub excused_after_ms: u64,
    pub excuse_bound_ms: u64,
    /// After the departure: the departed relay's route is `absent` (required,
    /// excused, not routable) on every survivor,
    pub departed_route_absent: usize,
    /// every survivor reported ready with it excused,
    pub survivors_ready_after_departure: usize,
    /// the device attached a fresh session by itself, owned by a survivor,
    pub reattached_to_survivor: bool,
    pub reattach_ms: u64,
    /// and a record completed on that session through a survivor.
    pub record_after_reattach: bool,
    /// Survivor readiness, sampled every 5 ms on every survivor from before
    /// the stop until after the release window.  Sampling instants before
    /// the stop was requested and after the window (the controls),
    pub readiness_samples_before_stop: u64,
    pub readiness_samples_after_release_window: u64,
    /// runs of unready samples that began before the stop (must be 0),
    pub unready_before_stop: u64,
    /// runs begun between the stop request and one presence-read deadline
    /// (2 s) after the marker was readable, and over within the window
    /// (must be 0 since E1-39: the stopping relay answers its probes until
    /// its marker is written, so no survivor reads a live beacon beside an
    /// unanswered probe; before that order this was the known gap),
    pub unready_in_release_window: u64,
    /// every other run of unready samples (must be 0),
    pub unready_unexplained: u64,
    /// the longest run on one survivor, and the window it is bounded by
    /// (stop request to marker, plus the fixture's refresh period, the
    /// probe deadline, the presence-read deadline and one second).
    pub longest_unready_ms: u64,
    pub release_window_ms: u64,
    /// Then one survivor is killed (no ordered shutdown, no departure).
    /// While its beacon was present the last relay: was observed unready,
    pub killed_unready_while_beacon_present: bool,
    /// refused a consumer `503 CLUSTER_UNREADY not_dispatched`,
    pub killed_cluster_unready_refusal: bool,
    /// was ready again after having been unready (must be 0),
    pub killed_ready_again_while_beacon_present: u64,
    /// excused the killed relay (must be 0),
    pub killed_excused_while_beacon_present: u64,
    /// and a departure marker was read for the killed relay (must be 0).
    pub killed_marker_observations: u64,
    /// Once the beacon lapsed: excused by confirmations, not departure,
    pub killed_excused_by_confirmations: bool,
    pub killed_unready_after_ms: u64,
    pub killed_beacon_lapsed_after_ms: u64,
    /// measured from the lapse, against `killed_excuse_bound_ms`,
    pub killed_excused_after_lapse_ms: u64,
    pub killed_excuse_bound_ms: u64,
    /// and a record completed on the device's session afterwards.
    pub record_after_kill_excuse: bool,
    pub elapsed_ms: u64,
}

impl GracefulDepartureEvidence {
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "relays={} owned_before_stop={} marker_present_at_barrier={} beacon_absent_at_barrier={} owner_absent_at_barrier={} peer_connections_at_barrier={} survivor_probe_answered_at_barrier={} excused_at_barrier={} survivors={} excused_by_departure={} departures_observed={} departures_published={} excused_after_ms={} excuse_bound_ms={} departed_route_absent={} survivors_ready_after_departure={} reattached_to_survivor={} reattach_ms={} record_after_reattach={} readiness_samples_before_stop={} readiness_samples_after_release_window={} unready_before_stop={} unready_in_release_window={} unready_unexplained={} longest_unready_ms={} release_window_ms={} killed_unready_while_beacon_present={} killed_cluster_unready_refusal={} killed_ready_again_while_beacon_present={} killed_excused_while_beacon_present={} killed_marker_observations={} killed_excused_by_confirmations={} killed_unready_after_ms={} killed_beacon_lapsed_after_ms={} killed_excused_after_lapse_ms={} killed_excuse_bound_ms={} record_after_kill_excuse={} elapsed_ms={}",
            self.relays,
            self.owned_before_stop,
            self.marker_present_at_barrier,
            self.beacon_absent_at_barrier,
            self.owner_absent_at_barrier,
            self.peer_connections_at_barrier,
            self.survivor_probe_answered_at_barrier,
            self.excused_at_barrier,
            self.survivors,
            self.excused_by_departure,
            self.departures_observed,
            self.departures_published,
            self.excused_after_ms,
            self.excuse_bound_ms,
            self.departed_route_absent,
            self.survivors_ready_after_departure,
            self.reattached_to_survivor,
            self.reattach_ms,
            self.record_after_reattach,
            self.readiness_samples_before_stop,
            self.readiness_samples_after_release_window,
            self.unready_before_stop,
            self.unready_in_release_window,
            self.unready_unexplained,
            self.longest_unready_ms,
            self.release_window_ms,
            self.killed_unready_while_beacon_present,
            self.killed_cluster_unready_refusal,
            self.killed_ready_again_while_beacon_present,
            self.killed_excused_while_beacon_present,
            self.killed_marker_observations,
            self.killed_excused_by_confirmations,
            self.killed_unready_after_ms,
            self.killed_beacon_lapsed_after_ms,
            self.killed_excused_after_lapse_ms,
            self.killed_excuse_bound_ms,
            self.record_after_kill_excuse,
            self.elapsed_ms,
        )
    }
}

/// Reported, not asserted: how long the survivors took.  One refresh pass
/// reads the marker, but only after its probe of the stopped relay has
/// failed, and a probe that gets no refusal runs into its 5 s deadline (in
/// this fixture every peer path is a UDP proxy that outlives its relay, so
/// every such probe does).  The survivors are ready for all of that time.
const DEPARTURE_EXCUSE_BOUND: Duration = Duration::from_millis(4_500);

// E1-39: the order is asserted.  At the barrier (marker stored, the relay
// held before it stops its peer listener) the stopping relay must still
// supervise its peers' connections, a survivor's fresh probe must be
// answered, and no survivor may have excused it; across the whole stop no
// survivor may be unready on any 5 ms sample.  Before E1-39 these read 0,
// false and 1 on every run: the peer listener stopped with the relay's
// shared shutdown token, which the actor's `close_all` cancels before it
// closes sessions and releases owners, so the marker followed the listener
// close by the duration of `close_all`.

pub fn validate_graceful_departure_evidence(evidence: &GracefulDepartureEvidence) -> Result<()> {
    let checks = [
        ("three relays", evidence.relays == 3),
        (
            "the stopped relay owned a session",
            evidence.owned_before_stop,
        ),
        (
            "the marker was readable while the stopping relay was held at it",
            evidence.marker_present_at_barrier,
        ),
        (
            "the beacon was deleted with the marker",
            evidence.beacon_absent_at_barrier,
        ),
        (
            "nothing was owned when the marker was written",
            evidence.owner_absent_at_barrier,
        ),
        (
            "E1-39: the stopping relay still supervised its peers' connections when its marker was readable",
            evidence.peer_connections_at_barrier >= 1,
        ),
        (
            "E1-39: a survivor's fresh probe was answered when the marker was readable",
            evidence.survivor_probe_answered_at_barrier,
        ),
        (
            "E1-39: no survivor had excused a relay that still answered",
            evidence.excused_at_barrier == 0,
        ),
        (
            "every survivor excused it by its departure",
            evidence.survivors == 2 && evidence.excused_by_departure == evidence.survivors,
        ),
        (
            "every survivor observed the departure",
            evidence.departures_observed >= evidence.survivors as u64,
        ),
        (
            "one departure was published",
            evidence.departures_published == 1,
        ),
        (
            "the departed relay's route was absent, not routable, on every survivor",
            evidence.departed_route_absent == evidence.survivors,
        ),
        (
            "every survivor was ready with the departed relay excused",
            evidence.survivors_ready_after_departure == evidence.survivors,
        ),
        (
            "the device re-attached to a survivor by itself",
            evidence.reattached_to_survivor,
        ),
        (
            "a record completed on the re-attached session",
            evidence.record_after_reattach,
        ),
        (
            "control: the survivors' readiness was sampled before the stop and after the window",
            evidence.readiness_samples_before_stop >= 10
                && evidence.readiness_samples_after_release_window >= 10,
        ),
        (
            "every survivor was ready on every sample before the stop",
            evidence.unready_before_stop == 0,
        ),
        (
            "E1-39: no survivor was unready on any sample across the graceful stop",
            evidence.unready_in_release_window == 0 && evidence.unready_unexplained == 0,
        ),
        (
            "a killed relay left the last relay unready while its beacon was present",
            evidence.killed_unready_while_beacon_present,
        ),
        (
            "the unready relay refused a consumer CLUSTER_UNREADY not_dispatched",
            evidence.killed_cluster_unready_refusal,
        ),
        (
            "the last relay stayed unready for as long as the killed relay's beacon was present",
            evidence.killed_ready_again_while_beacon_present == 0,
        ),
        (
            "a killed relay was never excused while its beacon was present",
            evidence.killed_excused_while_beacon_present == 0,
        ),
        (
            "a killed relay left no departure marker",
            evidence.killed_marker_observations == 0,
        ),
        (
            "the killed relay was excused by confirmations once its beacon lapsed",
            evidence.killed_excused_by_confirmations
                && evidence.killed_excused_after_lapse_ms <= evidence.killed_excuse_bound_ms,
        ),
        (
            "a record completed after the killed relay was excused",
            evidence.record_after_kill_excuse,
        ),
    ];
    for (what, held) in checks {
        if !held {
            return Err(refused("graceful_departure", what));
        }
    }
    Ok(())
}

/// How often a gate samples every survivor's readiness across a stop.
const READINESS_SAMPLE_PERIOD: Duration = Duration::from_millis(5);

/// How long after the departure marker is readable a gate goes on sampling
/// survivor readiness: one more refresh pass (the fixture's refresh period,
/// then a probe that runs into its deadline, then the presence read), which
/// is when every survivor has read the marker.  Derived from the relay's
/// own constants, plus one second.  Before E1-39 a survivor refused in the
/// ordering gap could be unready for this long; no run is allowed now.
pub(super) const RELEASE_WINDOW_TAIL: Duration = Duration::from_secs(
    super::FIXTURE_PEER_REFRESH_INTERVAL.as_secs()
        + tunnel_relay::PEER_PROBE_TIMEOUT.as_secs()
        + tunnel_relay::relay_beacon::RELAY_BEACON_OPERATION_DEADLINE.as_secs()
        + 1,
);

/// What a readiness sampler saw: every sampling instant, and every run of
/// consecutive unready samples on one survivor (first and last instant).
/// Bounded by the sampled interval (a few thousand instants).
pub(super) struct ReadinessSamples {
    instants: Vec<Instant>,
    unready_runs: Vec<(Instant, Instant)>,
}

/// Survivor readiness across one graceful stop, classified.
#[derive(Clone, Copy, Debug)]
pub(super) struct ReadinessAcrossStop {
    /// Sampling instants before the stop was requested, and after the
    /// release window: the controls that both ends were sampled.
    pub(super) samples_before_stop: u64,
    pub(super) samples_after_window: u64,
    /// Unready runs that began before the stop was requested.
    pub(super) unready_before_stop: u64,
    /// Unready runs inside the release window: begun between the stop
    /// request and one presence-read deadline after the marker was
    /// readable, and over within [`RELEASE_WINDOW_TAIL`] of the marker.
    /// Since E1-39 the gates allow none; the class is kept apart so a
    /// failure says which side of the window it fell on.
    pub(super) unready_in_release_window: u64,
    /// Every other unready run.
    pub(super) unready_unexplained: u64,
    pub(super) longest_unready_ms: u64,
}

impl ReadinessSamples {
    /// Classify against a stop requested at `stop_requested_at` whose marker
    /// was readable no later than `marker_by`.
    pub(super) fn across_stop(
        &self,
        stop_requested_at: Instant,
        marker_by: Instant,
    ) -> ReadinessAcrossStop {
        let window_end = marker_by + RELEASE_WINDOW_TAIL;
        let may_begin_until =
            marker_by + tunnel_relay::relay_beacon::RELAY_BEACON_OPERATION_DEADLINE;
        let mut across = ReadinessAcrossStop {
            samples_before_stop: self
                .instants
                .iter()
                .filter(|at| **at < stop_requested_at)
                .count() as u64,
            samples_after_window: self.instants.iter().filter(|at| **at > window_end).count()
                as u64,
            unready_before_stop: 0,
            unready_in_release_window: 0,
            unready_unexplained: 0,
            longest_unready_ms: 0,
        };
        for (first, last) in &self.unready_runs {
            let length = u64::try_from((*last - *first).as_millis()).unwrap_or(u64::MAX);
            across.longest_unready_ms = across.longest_unready_ms.max(length);
            if *first < stop_requested_at {
                across.unready_before_stop += 1;
            } else if *first <= may_begin_until && *last <= window_end {
                across.unready_in_release_window += 1;
            } else {
                across.unready_unexplained += 1;
            }
        }
        across
    }
}

/// Sample every survivor's readiness (the peer runtime's own decision, which
/// is what `/readyz` and public admission read) until `stop` is cancelled.
pub(super) async fn sample_survivor_readiness(
    runtimes: Vec<std::sync::Arc<tunnel_relay::PeerRuntime>>,
    stop: tokio_util::sync::CancellationToken,
) -> ReadinessSamples {
    let mut instants = Vec::new();
    let mut unready_runs = Vec::new();
    let mut open: Vec<Option<(Instant, Instant)>> = vec![None; runtimes.len()];
    loop {
        let now = Instant::now();
        for (runtime, run) in runtimes.iter().zip(open.iter_mut()) {
            if runtime.is_ready() {
                unready_runs.extend(run.take());
            } else {
                let first = run.map_or(now, |(first, _)| first);
                *run = Some((first, now));
            }
        }
        instants.push(now);
        tokio::select! {
            () = stop.cancelled() => break,
            () = sleep(READINESS_SAMPLE_PERIOD) => {}
        }
    }
    unready_runs.extend(open.into_iter().flatten());
    ReadinessSamples {
        instants,
        unready_runs,
    }
}

/// What the departure gate's device appends to every echoed record.
const DEPARTURE_CANARY: &str = "e1-33-graceful-departure";

// Send both initial data sockets through B, including the one lost at
// the hard stop. After that only C is listening. The default cyclic
// schedule never offers C twice in a row, so a surviving control socket
// could recover its data path but a fresh session could never attach.
const DEPARTURE_KEEPER: &str = "relay-c";
const DEPARTURE_VICTIM: &str = "relay-b";
// Room for two initial pairs, a full retained recovery (39 candidates)
// and 42 more control/data pairs. Reject evidence if the schedule wraps.
const DEPARTURE_FANOUT: [&str; 128] = {
    let mut targets = [DEPARTURE_KEEPER; 128];
    targets[0] = OWNER_NODE;
    targets[1] = DEPARTURE_VICTIM;
    targets[3] = DEPARTURE_VICTIM;
    targets
};

/// The last few accepted routes, even if they closed out of order. Never
/// report socket addresses, session identifiers or supervisor messages.
fn departure_route_tail(
    targets: &[std::net::SocketAddr],
    view: &crate::FanoutProxyDiagnostics,
) -> Vec<(u64, &'static str)> {
    let mut tail: Vec<_> = view
        .open
        .iter()
        .chain(&view.closed)
        .filter(|route| route.index >= view.accepted.saturating_sub(8))
        .map(|route| {
            let node = targets
                .iter()
                .position(|target| *target == route.target)
                .and_then(|idx| DEPARTURE_FANOUT.get(idx))
                .copied()
                .unwrap_or("other");
            (route.index, node)
        })
        .collect();
    tail.sort_unstable();
    tail
}

async fn run_graceful_departure(
    cluster: &mut ProductionCluster,
    harness: &RunningHarness,
) -> Result<GracefulDepartureEvidence> {
    use tunnel_exit_node::supervisor::{
        self, OfflineStop, ReconnectNow, Resilience, StopChannel, SupervisorIpcMode,
        SupervisorOptions,
    };
    let scope = "graceful_departure";
    if !cfg!(debug_assertions) {
        // The relay compiles its departure hold only into a debug build.
        return Err(refused(
            scope,
            "this gate needs a debug build: a release relay has no departure hold",
        ));
    }
    cluster.rebind_device_fanout(&DEPARTURE_FANOUT).await?;
    let started = Instant::now();
    // The fixture signs 60 second membership records once.  This gate now
    // outlives them (a beacon lifetime after the kill), so sign fresh ones
    // first; a relay whose own membership lapses can excuse no one.
    cluster.resign_membership_now().await?;
    cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;
    let device =
        harness.topology.devices_a.first().ok_or_else(|| {
            HarnessError::InvalidInput("E1-33 departure device is missing".into())
        })?;
    let service_id = *harness
        .topology
        .service_ids
        .get(&device.id)
        .ok_or_else(|| HarnessError::InvalidInput("E1-33 departure service is missing".into()))?;
    let profile_root = tempdir().map_err(HarnessError::Io)?;
    let mut profile = super::write_device_profile(
        profile_root.path(),
        device.id,
        service_id,
        DEPARTURE_CANARY,
        cluster.device_fanout.local_addr(),
        &device.certificate.certificate_pem,
        &device.certificate.private_key_pem,
        &harness.pki.server_ca.certificate_pem,
    )?;
    profile.config.rotation = EPISODE_ROTATION;
    let (events_tx, mut events) = tokio::sync::mpsc::channel(EMBEDDED_EVENT_CAPACITY);
    let mut observer = EmbeddedObserver {
        events: events_tx,
        dropped: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
    };
    let (stop, mut stop_source) = StopChannel::new();
    let options = SupervisorOptions {
        config: profile.config.clone(),
        reconnect: true,
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
        offline_stop: OfflineStop::Ordered,
        owner_busy_startup_grace: true,
        reconnect_now: ReconnectNow::default(),
        resilience: Resilience::Unattended,
    };
    let mut task =
        tokio::spawn(
            async move { supervisor::run(options, &mut stop_source, &mut observer).await },
        );

    let scenario = async {
        loop {
            match next_embedded(&mut events, started + STARTUP_TIMEOUT, "ready session").await? {
                EmbeddedEvent::Ready { .. } => break,
                EmbeddedEvent::Status { .. }
                | EmbeddedEvent::Backoff { .. }
                | EmbeddedEvent::Other => {}
                other => {
                    return Err(refused(scope, format!("unexpected {other:?} before ready")));
                }
            }
        }
        let catalog = cluster.catalog.clone();
        let incarnation = cluster.fixture.deployment_incarnation.clone();
        let owner = catalog
            .current_owner(device.tenant_id, device.id, Utc::now())
            .await
            .map_err(|error| HarnessError::Redis(format!("E1-33 departure owner read: {error}")))?;
        let owned_before_stop = owner.is_some_and(|owner| owner.token.node_id == OWNER_NODE);
        let relays = cluster.relays.len();

        // Everything the witness needs, taken before the stop borrows the
        // cluster: the stopping relay's barrier and peer-server view, and
        // one survivor's runtime and routes.
        let stopping = cluster.relay(OWNER_NODE)?;
        let barrier = std::sync::Arc::clone(&stopping.departure_barrier);
        let stopping_liveness = std::sync::Arc::clone(&stopping.liveness);
        let peer_server = stopping
            .running
            .as_ref()
            .and_then(tunnel_relay::RunningRelay::peer_server_diagnostics)
            .ok_or_else(|| refused(scope, "the stopping relay has no peer listener"))?;
        let survivors: Vec<_> = cluster
            .relays
            .iter()
            .filter(|relay| relay.node_id != OWNER_NODE)
            .map(|relay| {
                (
                    std::sync::Arc::clone(&relay.peer_runtime),
                    std::sync::Arc::clone(&relay.membership),
                    relay.node_id.clone(),
                )
            })
            .collect();
        let (tenant_id, device_id) = (device.tenant_id, device.id);
        // Sample every survivor's readiness from here until every survivor
        // has excused the departed relay (stopped below).
        let sampler_stop = tokio_util::sync::CancellationToken::new();
        let sampler = tokio::spawn(sample_survivor_readiness(
            survivors
                .iter()
                .map(|(runtime, _, _)| std::sync::Arc::clone(runtime))
                .collect(),
            sampler_stop.clone(),
        ));
        sleep(READINESS_SAMPLE_PERIOD * 40).await;
        barrier.arm();
        let stop_requested_at = Instant::now();
        let witness = async {
            timeout(STARTUP_TIMEOUT, barrier.reached())
                .await
                .map_err(|_| refused(scope, "the stop published no departure"))?;
            let marker_at = Instant::now();
            // The relay is held between its marker and its listener close.
            let presence = catalog
                .read_relay_presence(&incarnation, OWNER_NODE)
                .await
                .map_err(|error| HarnessError::Redis(format!("E1-33 presence read: {error}")))?;
            let owner = catalog
                .current_owner(tenant_id, device_id, Utc::now())
                .await
                .map_err(|error| HarnessError::Redis(format!("E1-33 owner read: {error}")))?;
            let connections = peer_server.snapshot().connections.len();
            let (runtime, membership, node_id) = &survivors[0];
            let probe = runtime
                .refresh_required_routes(super::required_peer_routes(membership, node_id))
                .await;
            let excused = survivors
                .iter()
                .filter(|(runtime, _, _)| {
                    runtime
                        .peer_readiness()
                        .is_some_and(|readiness| readiness.snapshot().excused_routes != 0)
                })
                .count();
            barrier.release();
            // "The departed relay owns nothing", not "nobody owns it": the
            // supervisor reconnects, so the device may already be registered
            // on a survivor when this read runs.  A record naming a survivor
            // is the property holding, not a failure of it.
            let owned_by_departed = owner.is_some_and(|owner| owner.token.node_id == OWNER_NODE);
            Ok::<_, HarnessError>((
                presence,
                !owned_by_departed,
                connections,
                probe.is_ok(),
                excused,
                marker_at,
            ))
        };
        let (stopped, witnessed) = tokio::join!(cluster.shutdown_node(OWNER_NODE), async {
            let result = witness.await;
            barrier.release();
            result
        });
        let stopped_at = Instant::now();
        if stopped.is_err() || witnessed.is_err() {
            sampler_stop.cancel();
        }
        stopped?;
        let (presence, owner_absent, connections, probe_answered, excused_at_barrier, marker_at) =
            witnessed?;
        cluster.relays.retain(|relay| relay.node_id != OWNER_NODE);

        // Every survivor excuses it, and by its departure.
        let bound = stopped_at + DEPARTURE_EXCUSE_BOUND + Duration::from_secs(10);
        let (excused_by_departure, excused_after) = loop {
            let by_departure = survivors
                .iter()
                .filter(|(runtime, _, _)| {
                    runtime.is_ready()
                        && runtime.peer_readiness().is_some_and(|readiness| {
                            let snapshot = readiness.snapshot();
                            snapshot.excused_routes == 1
                                && snapshot.excused_by_departure_routes == 1
                        })
                })
                .count();
            if by_departure == survivors.len() {
                break (by_departure, stopped_at.elapsed());
            }
            if Instant::now() >= bound {
                return Err(HarnessError::Timeout(format!(
                    "E1-33 {scope}: {by_departure}/{} survivors excused the departed relay",
                    survivors.len()
                )));
            }
            sleep(POLL).await;
        };
        // Sample past the end of the release window, then read the samples.
        tokio::time::sleep_until(
            (marker_at + RELEASE_WINDOW_TAIL + READINESS_SAMPLE_PERIOD * 40).into(),
        )
        .await;
        sampler_stop.cancel();
        let readiness = sampler
            .await
            .map_err(|error| HarnessError::Process(format!("readiness sampler: {error}")))?
            .across_stop(stop_requested_at, marker_at);
        let departures_observed = survivors
            .iter()
            .filter_map(|(runtime, _, _)| runtime.relay_liveness())
            .map(|liveness| liveness.diagnostics().peer_departures_observed)
            .sum();
        let route_state = |runtime: &tunnel_relay::PeerRuntime, node: &str| {
            runtime
                .peer_readiness()
                .and_then(|readiness| readiness.route_readiness(node))
                .map(|route| route.state)
        };
        let departed_route_absent = survivors
            .iter()
            .filter(|(runtime, _, _)| {
                route_state(runtime, OWNER_NODE) == Some(tunnel_relay::PeerProbeState::Absent)
            })
            .count();
        let survivors_ready_after_departure = survivors
            .iter()
            .filter(|(runtime, _, _)| runtime.is_ready())
            .count();

        // The device that the departed relay owned attaches a fresh session
        // by itself, on a survivor, and serves a record there.
        let reattach_deadline = stopped_at + STARTUP_TIMEOUT;
        loop {
            match next_embedded(
                &mut events,
                reattach_deadline,
                "fresh session after the departure",
            )
            .await?
            {
                EmbeddedEvent::Ready { .. } | EmbeddedEvent::Reconnected { .. } => break,
                EmbeddedEvent::Stopped => {
                    return Err(refused(scope, "the supervisor stopped after the departure"));
                }
                _ => {}
            }
        }
        let new_owner = loop {
            let owner = catalog
                .current_owner(tenant_id, device_id, Utc::now())
                .await
                .map_err(|error| HarnessError::Redis(format!("E1-33 re-attach owner: {error}")))?;
            if let Some(owner) = owner {
                break owner.token.node_id;
            }
            if Instant::now() >= reattach_deadline {
                return Err(refused(
                    scope,
                    "no owner for the device after the departure",
                ));
            }
            sleep(POLL).await;
        };
        let reattach_ms = u64::try_from(stopped_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let reattached_to_survivor =
            new_owner != OWNER_NODE && survivors.iter().any(|(_, _, node)| *node == new_owner);
        if !reattached_to_survivor {
            return Err(refused(
                scope,
                format!("the device re-attached to {new_owner}, not a survivor"),
            ));
        }
        let token = harness.oidc.issue_with(
            &harness.topology.consumers_a[0].name,
            OidcTokenOptions {
                expires_in: Duration::from_secs(300),
                ..OidcTokenOptions::default()
            },
        )?;
        let keeper_addr = cluster.relay(&new_owner)?.consumer_addr()?;
        let reopen = Reopen {
            consumer_addr: keeper_addr,
            server_ca_der: &harness.pki.server_ca.certificate_der,
            token: &token,
            service_id,
        };
        let mut stream = open_stream_until(
            &reopen,
            device_id,
            Instant::now() + STARTUP_TIMEOUT,
            scope,
            "after the re-attach",
        )
        .await?;
        stream
            .round_trip(b"e1-33-after-departure", DEPARTURE_CANARY.as_bytes())
            .await?;
        let _ = stream.close().await;
        let record_after_reattach = true;

        // The fail-closed property, where it still applies: the other
        // survivor is killed.  Nothing is announced, so the last relay must
        // be unready for as long as the killed relay's beacon is present,
        // refuse consumers `CLUSTER_UNREADY not_dispatched`, never excuse it
        // in that time, and excuse it only after the beacon has lapsed and
        // two passes have confirmed it -- by confirmations, not departure.
        let victim = survivors
            .iter()
            .map(|(_, _, node)| node.clone())
            .find(|node| *node != new_owner)
            .ok_or_else(|| refused(scope, "no second survivor to kill"))?;
        let keeper = survivors
            .iter()
            .find(|(_, _, node)| *node == new_owner)
            .map(|(runtime, _, _)| std::sync::Arc::clone(runtime))
            .ok_or_else(|| refused(scope, "the new owner is not a survivor"))?;
        let victim_index = cluster
            .relays
            .iter()
            .position(|relay| relay.node_id == victim)
            .ok_or_else(|| refused(scope, "the relay to kill is not running"))?;
        // Keep the fault real. A successful run must actually lose a
        // forwarded socket on the second relay when it is killed.
        let victim_sockets = cluster.relays[victim_index]
            .running
            .as_ref()
            .map(|process| {
                cluster
                    .device_fanout
                    .diagnostics()
                    .open
                    .iter()
                    .filter(|connection| connection.target == process.device_addr)
                    .count()
            });
        if new_owner != DEPARTURE_KEEPER || victim != DEPARTURE_VICTIM || victim_sockets != Some(1)
        {
            return Err(refused(
                scope,
                format!(
                    "expected one forwarded socket before kill, victim_sockets={victim_sockets:?}"
                ),
            ));
        }
        let killed = cluster.relays.swap_remove(victim_index);
        killed.kill().await;
        let killed_at = Instant::now();
        let killed_excuse_bound = super::ABSENT_PEER_EXCUSE_BOUND;
        let lapse_bound =
            killed_at + tunnel_relay::DEFAULT_RELAY_BEACON_TTL + Duration::from_secs(5);
        let mut killed_unready_after = None;
        let mut killed_cluster_unready_refusal = false;
        let mut killed_ready_again_while_beacon_present = 0_u64;
        let mut killed_excused_while_beacon_present = 0_u64;
        let mut killed_marker_observations = 0_u64;
        let lapsed_at = loop {
            let killed_presence = catalog
                .read_relay_presence(&incarnation, &victim)
                .await
                .map_err(|error| HarnessError::Redis(format!("E1-33 killed presence: {error}")))?;
            if killed_presence.departed.is_some() {
                killed_marker_observations += 1;
            }
            if killed_presence.beacon.is_none() {
                break Instant::now();
            }
            let ready = keeper.is_ready();
            if route_state(&keeper, &victim) == Some(tunnel_relay::PeerProbeState::Absent) {
                killed_excused_while_beacon_present += 1;
            }
            match (ready, killed_unready_after) {
                (false, None) => {
                    killed_unready_after = Some(killed_at.elapsed());
                    // The safety side of the unready window: nothing is
                    // admitted through this relay.
                    match super::open_consumer_stream(
                        keeper_addr,
                        &harness.pki.server_ca.certificate_der,
                        &token,
                        device_id,
                        service_id,
                    )
                    .await
                    {
                        Err(super::StreamConnectFailure::Status { status, body }) => {
                            let fields = super::typed_error_fields(body.as_deref());
                            killed_cluster_unready_refusal = status == 503
                                && fields.contains("CLUSTER_UNREADY")
                                && fields.contains("not_dispatched");
                            if !killed_cluster_unready_refusal {
                                return Err(refused(
                                    scope,
                                    format!("the unready relay answered {status}: {fields}"),
                                ));
                            }
                        }
                        Err(super::StreamConnectFailure::Harness(error)) => return Err(error),
                        Ok(mut stream) => {
                            let _ = stream.close().await;
                            return Err(refused(scope, "the unready relay admitted a consumer"));
                        }
                    }
                }
                (true, Some(_)) => killed_ready_again_while_beacon_present += 1,
                _ => {}
            }
            if Instant::now() >= lapse_bound {
                return Err(refused(scope, "the killed relay's beacon did not lapse"));
            }
            sleep(POLL).await;
        };
        let killed_excused_after_lapse = loop {
            let excused = keeper.is_ready()
                && route_state(&keeper, &victim) == Some(tunnel_relay::PeerProbeState::Absent);
            if excused {
                break lapsed_at.elapsed();
            }
            if lapsed_at.elapsed() > killed_excuse_bound + Duration::from_secs(5) {
                return Err(refused(
                    scope,
                    "the killed relay was not excused after its beacon lapsed",
                ));
            }
            sleep(POLL).await;
        };
        let killed_excused_by_confirmations = keeper.peer_readiness().is_some_and(|readiness| {
            let snapshot = readiness.snapshot();
            // Two excused routes now: the departed relay's, by departure,
            // and the killed relay's, by confirmations.
            snapshot.excused_routes == 2 && snapshot.excused_by_departure_routes == 1
        });
        let killed_presence = catalog
            .read_relay_presence(&incarnation, &victim)
            .await
            .map_err(|error| HarnessError::Redis(format!("E1-33 killed presence: {error}")))?;
        if killed_presence.departed.is_some() {
            killed_marker_observations += 1;
        }
        let mut stream = match open_stream_until(
            &reopen,
            device_id,
            Instant::now() + STARTUP_TIMEOUT,
            scope,
            "after the killed relay was excused",
        )
        .await
        {
            Ok(stream) => stream,
            Err(HarnessError::Timeout(message)) => {
                // Sample only after the bounded retry has failed. A separate
                // diagnostic read cannot delay a successful re-open.
                let ready = keeper.is_ready();
                let victim_route = route_state(&keeper, &victim);
                let routes = keeper.peer_readiness().map(|view| {
                    let s = view.snapshot();
                    (
                        s.required_routes,
                        s.reachable_routes,
                        s.excused_routes,
                        s.excused_by_departure_routes,
                    )
                });
                let mut disconnects = 0;
                let mut reconnects = 0;
                let mut last_backoff = None;
                for _ in 0..EMBEDDED_EVENT_CAPACITY {
                    match events.try_recv() {
                        Ok(EmbeddedEvent::Disconnected { .. }) => disconnects += 1,
                        // Reconnected and Ready describe the same successful attempt.
                        Ok(EmbeddedEvent::Reconnected { .. }) => reconnects += 1,
                        Ok(EmbeddedEvent::Backoff {
                            attempt,
                            delay_ms,
                            code,
                        }) => {
                            last_backoff = Some((attempt, delay_ms, code));
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                let view = cluster.device_fanout.diagnostics();
                let sockets = view.open_count();
                let accepted = view.accepted;
                let tail = departure_route_tail(cluster.device_fanout.targets(), &view);
                let owner = match timeout(
                    Duration::from_secs(1),
                    catalog.current_owner(tenant_id, device_id, Utc::now()),
                )
                .await
                {
                    Ok(Ok(Some(owner))) if owner.token.node_id == new_owner => "keeper",
                    Ok(Ok(Some(_))) => "other",
                    Ok(Ok(None)) => "absent",
                    Ok(Err(_)) => "read_failed",
                    Err(_) => "read_timeout",
                };
                return Err(HarnessError::Timeout(format!(
                    "{message} ready={ready} victim_route={victim_route:?} \
                     routes(required,reachable,excused,departed)={routes:?} owner={owner} \
                     victim_sockets_before={victim_sockets:?} live_sockets={sockets} \
                     disconnects={disconnects} reconnects={reconnects} \
                     last_backoff(attempt,delay_ms,code)={last_backoff:?} \
                     accepted={accepted} routes_tail={tail:?}"
                )));
            }
            Err(error) => return Err(error),
        };
        stream
            .round_trip(b"e1-33-after-kill-excuse", DEPARTURE_CANARY.as_bytes())
            .await?;
        let _ = stream.close().await;
        let millis = |duration: Duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        if cluster.device_fanout.diagnostics().accepted > DEPARTURE_FANOUT.len() as u64 {
            return Err(refused(scope, "device fanout wrapped after the kill"));
        }
        Ok(GracefulDepartureEvidence {
            departed_route_absent,
            survivors_ready_after_departure,
            reattached_to_survivor,
            reattach_ms,
            record_after_reattach,
            killed_unready_while_beacon_present: killed_unready_after.is_some(),
            killed_cluster_unready_refusal,
            killed_ready_again_while_beacon_present,
            killed_excused_while_beacon_present,
            killed_marker_observations,
            killed_excused_by_confirmations,
            killed_unready_after_ms: killed_unready_after.map_or(0, millis),
            killed_beacon_lapsed_after_ms: millis(lapsed_at.duration_since(killed_at)),
            killed_excused_after_lapse_ms: millis(killed_excused_after_lapse),
            killed_excuse_bound_ms: millis(killed_excuse_bound),
            record_after_kill_excuse: true,
            relays,
            owned_before_stop,
            marker_present_at_barrier: presence.departed.is_some(),
            beacon_absent_at_barrier: presence.beacon.is_none(),
            owner_absent_at_barrier: owner_absent,
            readiness_samples_before_stop: readiness.samples_before_stop,
            readiness_samples_after_release_window: readiness.samples_after_window,
            unready_before_stop: readiness.unready_before_stop,
            unready_in_release_window: readiness.unready_in_release_window,
            unready_unexplained: readiness.unready_unexplained,
            longest_unready_ms: readiness.longest_unready_ms,
            release_window_ms: u64::try_from(
                (marker_at - stop_requested_at + RELEASE_WINDOW_TAIL).as_millis(),
            )
            .unwrap_or(u64::MAX),
            peer_connections_at_barrier: connections,
            survivor_probe_answered_at_barrier: probe_answered,
            excused_at_barrier,
            survivors: survivors.len(),
            excused_by_departure,
            departures_observed,
            departures_published: stopping_liveness.diagnostics().departures_published,
            excused_after_ms: u64::try_from(excused_after.as_millis()).unwrap_or(u64::MAX),
            excuse_bound_ms: u64::try_from(DEPARTURE_EXCUSE_BOUND.as_millis()).unwrap_or(u64::MAX),
            elapsed_ms: 0,
        })
    }
    .await;
    stop.request();
    if timeout(CLEANUP_TIMEOUT, &mut task).await.is_err() {
        task.abort();
    }
    let mut evidence = scenario?;
    evidence.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(evidence)
}

/// E1-33: stop the relay that owns a live session gracefully and measure
/// the order of its departure and how its peers excuse it.
pub async fn verify_graceful_departure() -> Result<GracefulDepartureEvidence> {
    let options = HarnessOptions::from_env()?
        .rotation(EPISODE_ROTATION)
        .shared_device_uuid(true);
    let mut harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| HarnessError::Timeout("E1-33 graceful departure harness startup".into()))??;
    let mut cluster = match ProductionCluster::start(&mut harness).await {
        Ok(cluster) => cluster,
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
    };
    let episode = run_graceful_departure(&mut cluster, &harness).await;
    let cleanup_deadline = Instant::now() + CLEANUP_TIMEOUT;
    let cluster_cleanup = shutdown_cluster(cluster, cleanup_deadline).await;
    let harness_cleanup = harness.shutdown().await;
    let evidence = episode?;
    cluster_cleanup?;
    harness_cleanup?;
    if let Err(error) = validate_graceful_departure_evidence(&evidence) {
        eprintln!(
            "E1-33 graceful departure refused evidence: {}",
            evidence.summary()
        );
        return Err(error);
    }
    Ok(evidence)
}

async fn run_episode_on_fresh_cluster(mode: Mode) -> Result<HeldCutEpisodeEvidence> {
    let options = HarnessOptions::from_env()?
        .rotation(EPISODE_ROTATION)
        .shared_device_uuid(true);
    let mut harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| {
            HarnessError::Timeout(format!("E1-33 held-cut {} harness startup", mode.scope()))
        })??;
    let mut cluster = match ProductionCluster::start(&mut harness).await {
        Ok(cluster) => cluster,
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
    };
    let episode = match cluster
        .rebind_device_fanout(&held_cut_fanout_schedule())
        .await
    {
        Ok(()) => run_episode(&mut cluster, &harness, mode).await,
        Err(error) => Err(error),
    };
    let cleanup_deadline = Instant::now() + CLEANUP_TIMEOUT;
    let cluster_cleanup = shutdown_cluster(cluster, cleanup_deadline).await;
    let harness_cleanup = harness.shutdown().await;
    let evidence = episode?;
    cluster_cleanup?;
    harness_cleanup?;
    if let Err(error) = validate_held_cut_episode_evidence(&evidence) {
        eprintln!("E1-33 held-cut refused evidence: {}", evidence.summary());
        return Err(error);
    }
    Ok(evidence)
}

/// Run both held-cut episodes on fresh clusters.
pub async fn verify() -> Result<HeldCutRecoveryEvidence> {
    let started = Instant::now();
    let released = run_episode_on_fresh_cluster(Mode::ReleasedMidEpisode).await?;
    let released_through_ingress =
        run_episode_on_fresh_cluster(Mode::ReleasedThroughIngress).await?;
    let held = run_episode_on_fresh_cluster(Mode::HeldPastBudget).await?;
    let evidence = HeldCutRecoveryEvidence {
        released,
        released_through_ingress,
        held,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    };
    validate_held_cut_recovery_evidence(&evidence)?;
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cursors(value: u64) -> HeldCutCursors {
        HeldCutCursors {
            last_emitted_relay_to_connector: value,
            peer_acked_relay_to_connector: value,
            recv_contiguous_connector_to_relay: value,
            delivered_contiguous_connector_to_relay: value,
        }
    }

    fn released() -> HeldCutEpisodeEvidence {
        HeldCutEpisodeEvidence {
            scope: "released_mid_episode",
            relay_count: 3,
            data_route_through_non_owner: true,
            consumer_through_ingress: false,
            cut_stream_ended_explicitly: None,
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            fault_generation: 1,
            detection_ms: 10_000,
            cut_held_ms: 20_100,
            cut_released: true,
            attempts: vec![1, 2, 3],
            attempt_starts_ms: vec![100_000, 110_050, 120_100],
            attempt_deadlines_ms: vec![102_000, 112_050, 122_100],
            episode_deadline_ms: Some(130_000),
            unattached_window_ms: 10_000,
            failed_candidates_never_attached: true,
            outcome: "recovered_same_session",
            recovered_attempt: Some(3),
            recovered_generation: Some(4),
            reset_reason: Some("fenced_successor_activated"),
            same_control_socket: true,
            stream_survived: true,
            cursors_before: cursors(1),
            cursors_after: Some(cursors(2)),
            exit_code: None,
            failure_code: None,
            failure_retryable: None,
            failure_detail: None,
            exit_after_first_attempt_ms: None,
            owner_terminal_reason: None,
            catalog_owner_released: false,
            in_flight_record_failed_explicitly: None,
            across_cut_record_unacked_at_loss: Some(true),
            across_cut_record_completed: Some(true),
            across_cut_cursors_after: Some(cursors(2)),
            pre_fault_dispatches: 1,
            post_fault_dispatches: 4,
            records_acknowledged: 4,
            fanout_accepted: 5,
            fanout_accepted_after_quiet_window: 5,
            candidate_sockets_routed_to_owner: 0,
            cli_pid_stable: true,
            cleanup_joined: true,
            elapsed_ms: 40_000,
        }
    }

    fn through_ingress() -> HeldCutEpisodeEvidence {
        HeldCutEpisodeEvidence {
            scope: "released_through_ingress",
            across_cut_record_unacked_at_loss: None,
            across_cut_record_completed: None,
            across_cut_cursors_after: None,
            post_fault_dispatches: 2,
            records_acknowledged: 2,
            consumer_through_ingress: true,
            cut_stream_ended_explicitly: Some(true),
            stream_survived: false,
            cursors_after: None,
            ..released()
        }
    }

    fn held() -> HeldCutEpisodeEvidence {
        HeldCutEpisodeEvidence {
            scope: "held_past_budget",
            across_cut_record_unacked_at_loss: None,
            across_cut_record_completed: None,
            across_cut_cursors_after: None,
            cut_held_ms: 32_000,
            cut_released: false,
            outcome: "retryable_exit",
            recovered_attempt: None,
            recovered_generation: None,
            reset_reason: None,
            same_control_socket: false,
            stream_survived: false,
            cursors_after: None,
            exit_code: Some(RETRYABLE_EXIT_CODE),
            failure_code: Some("TRANSPORT_ERROR".to_owned()),
            failure_retryable: Some(true),
            failure_detail: Some(
                "retained recovery failed: control socket closed during retained recovery; recovery_trigger=data_reader_closed; recovery_role=active; recovery_generation=1; recovery_attempt=3"
                    .to_owned(),
            ),
            exit_after_first_attempt_ms: Some(22_400),
            owner_terminal_reason: Some("ROTATION_DEADLINE_EXPIRED".to_owned()),
            catalog_owner_released: true,
            in_flight_record_failed_explicitly: Some(true),
            post_fault_dispatches: 1,
            records_acknowledged: 1,
            ..released()
        }
    }

    fn refusal(evidence: &HeldCutEpisodeEvidence) -> String {
        validate_held_cut_episode_evidence(evidence)
            .expect_err("the mutated evidence must be refused")
            .to_string()
    }

    #[test]
    fn complete_evidence_is_accepted() {
        validate_held_cut_episode_evidence(&released()).expect("released episode");
        validate_held_cut_episode_evidence(&through_ingress()).expect("ingress episode");
        validate_held_cut_episode_evidence(&held()).expect("held episode");
        validate_held_cut_recovery_evidence(&HeldCutRecoveryEvidence {
            released: released(),
            released_through_ingress: through_ingress(),
            held: held(),
            elapsed_ms: 1,
        })
        .expect("both episodes");
    }

    /// The observed defect, exactly: the episode ended on attempt 1.
    #[test]
    fn an_episode_that_ended_on_attempt_one_is_refused() {
        for mut evidence in [released(), held()] {
            evidence.attempts = vec![1];
            evidence.attempt_starts_ms.truncate(1);
            evidence.attempt_deadlines_ms.truncate(1);
            evidence.fanout_accepted = 3;
            evidence.fanout_accepted_after_quiet_window = 3;
            assert!(refusal(&evidence).contains("ended without a further attempt"));
        }
    }

    #[test]
    fn attempts_without_the_window_between_them_are_refused() {
        let mut early = released();
        early.attempt_starts_ms = vec![100_000, 100_100, 100_300];
        early.attempt_deadlines_ms = vec![102_000, 102_100, 102_300];
        assert!(refusal(&early).contains("the window is 10000 ms"));
        let mut late = released();
        late.attempt_starts_ms[2] = 124_000;
        late.attempt_deadlines_ms[2] = 126_000;
        assert!(refusal(&late).contains("the window is 10000 ms"));
        let mut moved = released();
        moved.attempt_deadlines_ms[2] = 130_001;
        assert!(refusal(&moved).contains("outside the episode"));
    }

    #[test]
    fn a_released_cut_must_recover_the_same_session_exactly_once() {
        type Mutation = fn(&mut HeldCutEpisodeEvidence);
        let cases: [(Mutation, &str); 11] = [
            (|evidence| evidence.exit_code = Some(4), "no exit"),
            (
                |evidence| evidence.same_control_socket = false,
                "same control socket",
            ),
            (
                |evidence| evidence.stream_survived = false,
                "stream survived",
            ),
            (
                |evidence| evidence.post_fault_dispatches = 3,
                "one dispatch per record",
            ),
            (
                |evidence| evidence.across_cut_record_unacked_at_loss = Some(false),
                "across the cut",
            ),
            (
                |evidence| evidence.across_cut_record_completed = None,
                "across the cut",
            ),
            (
                |evidence| evidence.across_cut_cursors_after = Some(cursors(3)),
                "across the cut",
            ),
            (
                |evidence| evidence.post_fault_dispatches = 1,
                "one dispatch per record",
            ),
            (
                |evidence| evidence.cursors_after = Some(cursors(0)),
                "exact cursors",
            ),
            (
                |evidence| evidence.recovered_generation = Some(1),
                "fenced successor",
            ),
            (
                |evidence| evidence.cut_held_ms = 11_000,
                "whole first attempt",
            ),
        ];
        for (mutate, expected) in cases {
            let mut evidence = released();
            mutate(&mut evidence);
            let message = refusal(&evidence);
            assert!(message.contains(expected), "{message} lacks {expected}");
        }
    }

    #[test]
    fn a_stream_that_crossed_the_cut_must_end_explicitly_and_the_session_recover() {
        type Mutation = fn(&mut HeldCutEpisodeEvidence);
        let cases: [(Mutation, &str); 6] = [
            (
                |evidence| evidence.cut_stream_ended_explicitly = Some(false),
                "ended explicitly",
            ),
            (
                |evidence| evidence.cut_stream_ended_explicitly = None,
                "ended explicitly",
            ),
            (
                |evidence| evidence.consumer_through_ingress = false,
                "consumer route",
            ),
            (|evidence| evidence.exit_code = Some(4), "no exit"),
            (
                |evidence| evidence.owner_terminal_reason = Some("TERMINAL_FIN_TIMEOUT".to_owned()),
                "no exit",
            ),
            (
                |evidence| evidence.post_fault_dispatches = 1,
                "one dispatch per record",
            ),
        ];
        for (mutate, expected) in cases {
            let mut evidence = through_ingress();
            mutate(&mut evidence);
            let message = refusal(&evidence);
            assert!(message.contains(expected), "{message} lacks {expected}");
        }
        let mut wrong_route = released();
        wrong_route.consumer_through_ingress = true;
        assert!(refusal(&wrong_route).contains("consumer route"));
    }

    #[test]
    fn a_held_cut_must_exhaust_the_budget_and_exit_retryable() {
        type Mutation = fn(&mut HeldCutEpisodeEvidence);
        let cases: [(Mutation, &str); 9] = [
            (|evidence| evidence.exit_code = Some(3), "exit status"),
            (
                |evidence| evidence.failure_retryable = Some(false),
                "retryable code",
            ),
            (
                |evidence| evidence.failure_code = Some("CREDENTIAL_ERROR".to_owned()),
                "retryable code",
            ),
            (
                |evidence| evidence.exit_after_first_attempt_ms = Some(2_000),
                "budget used",
            ),
            (
                |evidence| evidence.exit_after_first_attempt_ms = Some(40_000),
                "budget used",
            ),
            (
                |evidence| evidence.in_flight_record_failed_explicitly = Some(false),
                "in-flight record",
            ),
            (
                |evidence| evidence.post_fault_dispatches = 2,
                "nothing dispatched",
            ),
            (
                |evidence| evidence.catalog_owner_released = false,
                "owner released",
            ),
            (
                |evidence| evidence.owner_terminal_reason = Some("PROTOCOL_ERROR".to_owned()),
                "typed reason",
            ),
        ];
        for (mutate, expected) in cases {
            let mut evidence = held();
            mutate(&mut evidence);
            let message = refusal(&evidence);
            assert!(message.contains(expected), "{message} lacks {expected}");
        }
        let mut two = held();
        two.attempts = vec![1, 2];
        two.attempt_starts_ms.truncate(2);
        two.attempt_deadlines_ms.truncate(2);
        two.fanout_accepted = 4;
        two.fanout_accepted_after_quiet_window = 4;
        assert!(refusal(&two).contains("all three attempts"));
    }

    fn embedded_released() -> HeldCutEmbeddedEvidence {
        HeldCutEmbeddedEvidence {
            scope: "embedded_released_mid_episode",
            data_route_through_non_owner: true,
            first_session_id: "first".to_owned(),
            initial_generation: 1,
            attempts: vec![1, 2, 3],
            cut_released_after_attempt: 2,
            outcome: "recovered_same_session",
            recovered_generation: Some(4),
            reset_reason: Some("fenced_successor_activated"),
            disconnected_events: 0,
            disconnected_code: None,
            disconnected_first_session: None,
            end_after_first_attempt_ms: None,
            supervisor_running_after_end: None,
            reconnected_session_id: None,
            candidate_sockets: 4,
            candidate_sockets_routed_to_owner: 0,
            records_acknowledged: 2,
            dispatches_before: 1,
            dispatches_after: 2,
            stopped_in_order: true,
            events_dropped: 0,
            elapsed_ms: 40_000,
        }
    }

    fn embedded_held() -> HeldCutEmbeddedEvidence {
        HeldCutEmbeddedEvidence {
            scope: "embedded_held_past_budget",
            cut_released_after_attempt: 3,
            outcome: "reconnected_new_session",
            recovered_generation: None,
            reset_reason: None,
            disconnected_events: 1,
            disconnected_code: Some("TRANSPORT_ERROR"),
            disconnected_first_session: Some(true),
            end_after_first_attempt_ms: Some(22_400),
            supervisor_running_after_end: Some(true),
            reconnected_session_id: Some("second".to_owned()),
            ..embedded_released()
        }
    }

    #[test]
    fn embedded_evidence_is_strict() {
        validate_held_cut_embedded_evidence(&embedded_released()).expect("released");
        validate_held_cut_embedded_evidence(&embedded_held()).expect("held");
        type Mutation = fn(&mut HeldCutEmbeddedEvidence);
        let released_cases: [(Mutation, &str); 5] = [
            (|evidence| evidence.attempts = vec![1], "further attempt"),
            (|evidence| evidence.disconnected_events = 1, "no disconnect"),
            (
                |evidence| evidence.recovered_generation = Some(1),
                "fenced successor",
            ),
            (
                |evidence| evidence.dispatches_after = 3,
                "exactly one dispatch",
            ),
            (|evidence| evidence.stopped_in_order = false, "stop ended"),
        ];
        for (mutate, expected) in released_cases {
            let mut evidence = embedded_released();
            mutate(&mut evidence);
            let message = validate_held_cut_embedded_evidence(&evidence)
                .expect_err("refused")
                .to_string();
            assert!(message.contains(expected), "{message} lacks {expected}");
        }
        let held_cases: [(Mutation, &str); 6] = [
            (
                |evidence| evidence.attempts = vec![1, 2],
                "all three attempts",
            ),
            (
                |evidence| evidence.disconnected_code = Some("CREDENTIAL_ERROR"),
                "retryable end",
            ),
            (
                |evidence| evidence.end_after_first_attempt_ms = Some(2_000),
                "budget used",
            ),
            (
                |evidence| evidence.supervisor_running_after_end = Some(false),
                "kept running",
            ),
            (
                |evidence| evidence.reconnected_session_id = Some("first".to_owned()),
                "fresh session",
            ),
            (|evidence| evidence.events_dropped = 1, "event dropped"),
        ];
        for (mutate, expected) in held_cases {
            let mut evidence = embedded_held();
            mutate(&mut evidence);
            let message = validate_held_cut_embedded_evidence(&evidence)
                .expect_err("refused")
                .to_string();
            assert!(message.contains(expected), "{message} lacks {expected}");
        }
    }

    #[test]
    fn an_extra_carrier_or_an_attached_candidate_is_refused() {
        let mut storm = held();
        storm.fanout_accepted_after_quiet_window = 6;
        assert!(refusal(&storm).contains("the fanout accepted"));
        let mut attached = released();
        attached.failed_candidates_never_attached = false;
        assert!(refusal(&attached).contains("never attached"));
    }

    /// E1-34 made one attempt one or more sockets: a candidate refused
    /// `503` before the upgrade is dialled again inside its attempt.  The
    /// socket count is still bounded on both sides -- by one dial for each
    /// attempt, and by the redials each attempt's own deadline allows --
    /// nothing may follow the outcome, and no candidate may have been routed
    /// to the owner's own listener.
    #[test]
    fn the_socket_count_is_bounded_by_each_attempts_redials() {
        // The fixtures' attempt deadlines are 2 s (start to deadline).
        let per_attempt = attempt_dial_bound(100_000, 102_000);
        assert_eq!(per_attempt, 7, "the bound under a two-second deadline");
        assert_eq!(attempt_dial_ceiling(), 13);
        for base in [released(), held()] {
            let attempts = base.attempts.len() as u64;
            for accepted in [2 + attempts, 2 + attempts + 4, 2 + attempts * per_attempt] {
                let mut evidence = base.clone();
                evidence.fanout_accepted = accepted;
                evidence.fanout_accepted_after_quiet_window = accepted;
                validate_held_cut_episode_evidence(&evidence).expect("inside the bound");
            }
            for accepted in [2, 2 + attempts - 1, 2 + attempts * per_attempt + 1, 100] {
                let mut evidence = base.clone();
                evidence.fanout_accepted = accepted;
                evidence.fanout_accepted_after_quiet_window = accepted;
                assert!(
                    refusal(&evidence).contains("the fanout accepted"),
                    "{accepted} sockets for {attempts} attempts"
                );
            }
            // A socket after the outcome is a reconnect, inside the bound or not.
            let mut late = base.clone();
            late.fanout_accepted = 2 + attempts + 1;
            late.fanout_accepted_after_quiet_window = 2 + attempts + 2;
            assert!(refusal(&late).contains("the fanout accepted"));
            // A shorter attempt deadline allows fewer.
            let mut short = base.clone();
            for (start, deadline) in short
                .attempt_starts_ms
                .iter()
                .zip(short.attempt_deadlines_ms.iter_mut())
            {
                *deadline = start + 300;
            }
            short.fanout_accepted = 2 + attempts * 2 + 1;
            short.fanout_accepted_after_quiet_window = short.fanout_accepted;
            assert!(refusal(&short).contains("the fanout accepted"));
            let mut to_owner = base.clone();
            to_owner.candidate_sockets_routed_to_owner = 1;
            assert!(refusal(&to_owner).contains("owner's own listener"));
        }
        for base in [embedded_released(), embedded_held()] {
            let attempts = base.attempts.len() as u64;
            for (sockets, to_owner, expected) in [
                (attempts - 1, 0, "candidate socket per attempt"),
                (attempts * 13 + 1, 0, "candidate socket per attempt"),
                (attempts, 1, "owner's own listener"),
            ] {
                let mut evidence = base.clone();
                evidence.candidate_sockets = sockets;
                evidence.candidate_sockets_routed_to_owner = to_owner;
                let refused = validate_held_cut_embedded_evidence(&evidence)
                    .expect_err("outside the bound")
                    .to_string();
                assert!(refused.contains(expected), "{refused}");
            }
            let mut most = base.clone();
            most.candidate_sockets = attempts * 13;
            validate_held_cut_embedded_evidence(&most).expect("at the bound");
        }
    }

    /// The held episode's exit names what began the episode -- a data
    /// carrier event, or the owner's RECOVERY_BEGIN when that reached the
    /// connector first -- for the active carrier, on the final attempt.  The
    /// opaque fallback a hosted Linux run produced, a missing cause, another
    /// role and an earlier attempt are all refused.
    #[test]
    fn the_held_exit_must_name_what_began_the_episode() {
        const EXPECTED: &str = "naming what began the episode";
        let with = |detail: &str| {
            let mut evidence = held();
            evidence.failure_detail = Some(detail.to_owned());
            evidence
        };
        for accepted in [
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=data_reader_closed; recovery_role=active; recovery_generation=1; recovery_attempt=3",
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=data_writer_failed; recovery_role=active; recovery_generation=1; recovery_attempt=3",
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=owner_recovery_begin; recovery_role=active; recovery_generation=1; recovery_attempt=3",
        ] {
            validate_held_cut_episode_evidence(&with(accepted)).expect(accepted);
        }
        for refused in [
            "retained recovery failed: bounded rotation state failure",
            "retained recovery failed: control socket closed during retained recovery; recovery_attempt=3",
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=owner_recovery_begin; recovery_role=candidate; recovery_generation=1; recovery_attempt=3",
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=owner_recovery_begin; recovery_role=active; recovery_generation=1; recovery_attempt=2",
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=unknown; recovery_role=active; recovery_generation=1; recovery_attempt=3",
            "control read failed; recovery_trigger=data_reader_closed; recovery_role=active; recovery_generation=1; recovery_attempt=3",
        ] {
            let message = refusal(&with(refused));
            assert!(message.contains(EXPECTED), "{refused}: {message}");
        }
    }

    #[test]
    fn departure_preserves_the_forwarded_fault_and_allows_fresh_pairs_after_any_redial() {
        let schedule = DEPARTURE_FANOUT;
        assert_eq!(&schedule[..4], ["relay-a", "relay-b", "relay-c", "relay-b"]);
        let candidates = u64::from(MAX_RECOVERY_ATTEMPTS) * attempt_dial_ceiling();
        assert!(schedule.len() as u64 >= 4 + candidates + 2);
        for pair in schedule[4..].windows(2) {
            assert_eq!(pair, ["relay-c", "relay-c"]);
        }
    }

    #[test]
    fn departure_reports_only_the_eight_latest_route_indices_and_node_labels() {
        let endpoint = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let targets = [endpoint(1), endpoint(2), endpoint(3)];
        let mut view = crate::FanoutProxyDiagnostics {
            accepted: 13,
            ..Default::default()
        };
        for index in (0..13).rev() {
            let target = if index == 12 {
                endpoint(4)
            } else {
                targets[index as usize % 3]
            };
            let route = crate::FanoutConnection { index, target };
            if index == 9 {
                view.open.push(route);
            } else {
                view.closed.push(route);
            }
        }
        assert_eq!(
            departure_route_tail(&targets, &view),
            [
                (5, "relay-c"),
                (6, "relay-a"),
                (7, "relay-b"),
                (8, "relay-c"),
                (9, "relay-a"),
                (10, "relay-b"),
                (11, "relay-c"),
                (12, "other")
            ]
        );
    }

    /// The schedule the held-cut gates bind: the owner takes the control
    /// socket and nothing else for more sockets than an episode can dial.
    #[test]
    fn the_held_cut_schedule_keeps_every_candidate_off_the_owner() {
        let schedule = held_cut_fanout_schedule();
        assert_eq!(schedule[0], OWNER_NODE);
        assert!(schedule[1..].iter().all(|node| *node != OWNER_NODE));
        // Control, data, and three attempts at the protocol's dial bound.
        assert_eq!(schedule.len(), 2 + 3 * 13);
        assert!(schedule[1..].contains(&"relay-b") && schedule[1..].contains(&"relay-c"));
    }
}

#[cfg(test)]
mod readiness_across_stop_tests {
    use super::*;

    /// The classifier the two gates assert on can refuse: a run before the
    /// stop, a run that begins too long after the marker and a run that
    /// outlasts the window are not explained; a run inside the window is.
    #[test]
    fn e1_33_unready_runs_are_explained_only_inside_the_release_window() {
        let origin = Instant::now();
        let at = |millis: u64| origin + Duration::from_millis(millis);
        let (stop, marker) = (at(1_000), at(1_200));
        let begin_limit = 1_200
            + u64::try_from(
                tunnel_relay::relay_beacon::RELAY_BEACON_OPERATION_DEADLINE.as_millis(),
            )
            .expect("deadline");
        let window_end = 1_200 + u64::try_from(RELEASE_WINDOW_TAIL.as_millis()).expect("tail");
        let classify = |first: u64, last: u64| {
            ReadinessSamples {
                instants: vec![at(0), at(window_end + 1)],
                unready_runs: vec![(at(first), at(last))],
            }
            .across_stop(stop, marker)
        };
        let before = classify(900, 950);
        assert_eq!(
            (
                before.unready_before_stop,
                before.unready_in_release_window,
                before.unready_unexplained
            ),
            (1, 0, 0)
        );
        let inside = classify(1_100, window_end);
        assert_eq!(
            (
                inside.unready_before_stop,
                inside.unready_in_release_window,
                inside.unready_unexplained
            ),
            (0, 1, 0)
        );
        assert_eq!(inside.longest_unready_ms, window_end - 1_100);
        let begun_late = classify(begin_limit + 1, begin_limit + 2);
        assert_eq!(
            (
                begun_late.unready_in_release_window,
                begun_late.unready_unexplained
            ),
            (0, 1)
        );
        let outlasts = classify(1_100, window_end + 1);
        assert_eq!(
            (
                outlasts.unready_in_release_window,
                outlasts.unready_unexplained
            ),
            (0, 1)
        );
        assert_eq!(
            (inside.samples_before_stop, inside.samples_after_window),
            (1, 1)
        );
    }
}

#[cfg(test)]
mod stream_open_diagnostic_tests {
    use super::{super::StreamConnectFailure, HarnessError, stream_open_summary};

    #[test]
    fn connection_diagnostics_allow_only_known_labels() {
        let status = |body: &[u8]| {
            stream_open_summary(StreamConnectFailure::Status {
                status: 503,
                body: Some(body.to_vec()),
            })
        };
        assert_eq!(
            status(
                br#"{"code":"CLUSTER_UNREADY","execution":"not_dispatched","message":"private"}"#
            ),
            "status=503 code=CLUSTER_UNREADY execution=not_dispatched"
        );
        for body in [
            b"malformed".as_slice(),
            br#"{"code":"private","execution":"private"}"#,
        ] {
            assert_eq!(status(body), "status=503 code=other execution=other");
        }
        for (error, label) in [
            (HarnessError::Http("private".into()), "handshake_failed"),
            (HarnessError::Timeout("private".into()), "handshake_timeout"),
        ] {
            assert_eq!(
                stream_open_summary(StreamConnectFailure::Harness(error)),
                label
            );
        }
    }
}
