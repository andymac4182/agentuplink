//! E1-63 (items 1 and 4): a rotation candidate closed after its WebSocket
//! upgrade, and the late `DATA_READY` that can follow one, over real sockets.
//!
//! One real three-relay cluster and one real `tunnel-client connect
//! --no-reconnect` process per episode, as in the E1-33 held-cut gates whose
//! fixture this reuses.  The device's control socket is on the owner
//! (`relay-a`), its data socket rides `relay-c`, and the first scheduled
//! rotation's candidate is routed to `relay-b`.  The fanout parks that dial
//! at accept ([`FanoutRouteFault::HoldAcceptedUntilReleased`]), which gives
//! the fixture a point between "the connector dialled" and "a relay saw the
//! dial" that is a state and not a race.
//!
//! Two episodes, each on a fresh cluster:
//!
//! * `ingress_cannot_route` (item 1).  While the dial is parked the fixture
//!   drops every packet `relay-b` sends to the owner's peer endpoint, then
//!   releases the dial.  `relay-b` has not noticed yet, so it is still
//!   ready: it answers the upgrade `101`, and only then tries to carry the
//!   socket to the owner, which it cannot reach.  When its peer open gives
//!   up it closes the upgraded socket without a frame.  Nothing reached the
//!   owner for that candidate.  The connector, which negotiated
//!   `rotate-candidate-failed-v1`, must notice the close on its deadline
//!   poll and report it; the owner must count the report as *accepted* and
//!   send `ROTATE_ABORT` on it, far inside the handshake window; the session,
//!   its stream and its active generation must be unchanged; and the next
//!   scheduled rotation must complete.
//! * `late_data_ready` (item 4).  The candidate reaches the owner through a
//!   healthy `relay-b`, so the owner queues `DATA_READY` on the control
//!   socket and attaches the candidate.  The fixture withholds the
//!   owner-to-connector direction of the control socket first, so that
//!   `DATA_READY` is in flight and not delivered, then closes the candidate.
//!   The connector notices the close and reports it (the owner counts that
//!   report as *ignored*: it holds the candidate, or has already aborted on
//!   losing it), and only then does the fixture let the control socket's
//!   bytes through.  The connector therefore reads a `DATA_READY` for a
//!   candidate it has already closed.  Before `8ba8d2af` that ended the
//!   session with a protocol error; it must now be ignored, the abort must
//!   complete, and the session must go on to rotate.
//!
//! **What "frozen" means here.**  The connector freezes admission when it
//! notices the close and thaws when the abort exchange completes.  Neither
//! instant is published, so the gate measures an interval that contains the
//! freeze: from the fanout observing the relay end the candidate socket to
//! the connector reporting `active` again.  That interval also contains up
//! to one 100 ms deadline poll before the freeze begins and the fixture's
//! own polling, so it is an upper bound on the freeze, not the freeze.
//! Without the report the same interval is the rest of the handshake window.
//!
//! Every wait is bounded by a named constant and ends on an observed
//! condition, with one exception that is named where it is used.

use chrono::Utc;
use std::{
    fs,
    time::{Duration, Instant},
};
use tempfile::tempdir;
use tokio::time::{sleep, timeout, timeout_at};
use tunnel_core::RotationConfig;
use tunnel_relay::RelaySessionSnapshot;

use crate::{
    FanoutRouteFault, Harness, HarnessError, HarnessOptions, ManagedProcess, OidcTokenOptions,
    Result, RunningHarness,
};

use super::{
    CLEANUP_TIMEOUT, ConsumerStream, ProductionCluster, STARTUP_TIMEOUT,
    m7_i08_rotation_faults::{
        CliStatus, parse_statuses_from, relay_snapshot_until, send_record, session_for_status,
        shutdown_cli, shutdown_cluster, wait_for_status,
    },
    start_cli_smoke,
};

const OWNER_NODE: &str = "relay-a";
/// The non-owner relay the device's data socket and every later candidate
/// ride.  Its peer path is never touched.
const DATA_INGRESS_NODE: &str = "relay-c";
/// The non-owner relay the first rotation's candidate is routed to.
const CANDIDATE_INGRESS_NODE: &str = "relay-b";
/// Accept indices on the device fanout: control, data, then candidates.
const CONTROL_ROUTE: u64 = 0;
const CANDIDATE_ROUTE: u64 = 2;

/// `ingress_cannot_route`: the handshake window has to outlast the time a
/// relay spends finding out that it cannot reach the owner, which is the
/// peer transport's liveness bound (10 s in this fixture; the relay held
/// the socket 10.0 s in every run), so that the close comes from the relay
/// and not from the connector's own deadline, and so that about half the
/// window is still ahead when it does.
const CANNOT_ROUTE_ROTATION: RotationConfig = RotationConfig {
    interval_seconds: 30,
    handshake_timeout_seconds: 20,
    overlap_seconds: 25,
};
/// `late_data_ready`: nothing waits on a peer timeout, so the windows are
/// short.  The handshake window still has to outlast the fixture's holds.
const LATE_READY_ROTATION: RotationConfig = RotationConfig {
    interval_seconds: 8,
    handshake_timeout_seconds: 4,
    overlap_seconds: 6,
};

/// Slack on a wait for the policy timer: the owner starts a due rotation on
/// its maintenance tick and may hold it back for readiness (E1-34).
const ROTATION_START_SLACK: Duration = Duration::from_secs(8);
/// From the release of the parked dial until the relay closes the candidate
/// it cannot route.  Must be inside the handshake window, with room for the
/// report to be seen to beat the deadline.
const CANNOT_ROUTE_CLOSE_BOUND: Duration = Duration::from_secs(15);
/// From the relay closing the candidate until the owner has accepted the
/// connector's report: at most one 100 ms deadline poll, one control message
/// and this fixture's 5 ms sampling.  Measured well under 150 ms (the runs
/// are in docs/m7-verification.md); the bound leaves a loaded machine a
/// second, and is a tenth of what the deadline would take.
const REPORT_BOUND: Duration = Duration::from_millis(1_000);
/// From the relay closing the candidate until the connector reports `active`
/// again: the interval that contains the admission freeze.  Measured well
/// under 150 ms with the report and 9 977 ms without it (a connector changed
/// not to send it: the rest of the 20 s handshake window).
const FREEZE_BOUND: Duration = Duration::from_millis(1_500);
/// `late_data_ready`: from the release of the parked dial until the owner
/// holds the candidate.
const ATTACH_BOUND: Duration = Duration::from_secs(3);
/// `late_data_ready`: the one wait that is not an observed condition.  The
/// fanout can see that the relay answered the upgrade and that the answer
/// was forwarded, not that the connector has finished reading it; this
/// pause lets the connector's dial task complete, so that the close which
/// follows is a close after the upgrade.  If it is too short the connector
/// sees a failed dial after a redeemed ticket instead, which takes the same
/// late-`DATA_READY` path and is reported the same way.
const UPGRADE_SETTLE: Duration = Duration::from_millis(300);
/// Bound on the session being whole again after the abort.
const SETTLE_BOUND: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(5);

/// The owner's `candidate_failure_reports` counters at one sample.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CandidateFailureReports {
    pub accepted: u64,
    pub ignored: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    IngressCannotRoute,
    LateDataReady,
}

impl Mode {
    const fn scope(self) -> &'static str {
        match self {
            Self::IngressCannotRoute => "ingress_cannot_route",
            Self::LateDataReady => "late_data_ready",
        }
    }

    const fn rotation(self) -> RotationConfig {
        match self {
            Self::IngressCannotRoute => CANNOT_ROUTE_ROTATION,
            Self::LateDataReady => LATE_READY_ROTATION,
        }
    }

    fn handshake_window(self) -> Duration {
        Duration::from_secs(self.rotation().handshake_timeout_seconds)
    }

    fn interval(self) -> Duration {
        Duration::from_secs(self.rotation().interval_seconds)
    }
}

/// Payload-free evidence for one candidate-close episode.
#[derive(Clone, Debug)]
pub struct CandidateCloseEpisodeEvidence {
    pub scope: &'static str,
    pub relay_count: usize,
    pub data_route_through_non_owner: bool,
    pub candidate_route_through_non_owner: bool,
    pub handshake_window_ms: u64,
    /// The relay answered the candidate's upgrade request: the route carried
    /// at least two bursts in each direction (the TLS flights, then the
    /// request and its answer).
    pub candidate_upgrade_answered: bool,
    /// The relay ended the candidate socket while the connector still held
    /// it (`ingress_cannot_route`), as opposed to the fixture or the
    /// connector ending it.
    pub candidate_closed_by_relay: bool,
    /// The fixture closed the candidate (`late_data_ready`).
    pub candidate_closed_by_fixture: bool,
    /// From the release of the parked dial to the candidate's close: in
    /// `ingress_cannot_route`, how long the relay held the upgraded socket
    /// before closing it.
    pub relay_held_candidate_ms: u64,
    /// Sockets the fanout accepted from the start of the attempt until the
    /// abort completed, beyond control and data: one, the candidate.  A
    /// refusal before the upgrade would have been redialled.
    pub candidate_sockets: u64,
    pub reports_before: CandidateFailureReports,
    pub reports_after_abort: CandidateFailureReports,
    pub reports_final: CandidateFailureReports,
    /// From the candidate's close to the owner counting the report.
    pub close_to_report_ms: u64,
    /// From the candidate's close to the connector reporting `active`: the
    /// interval that contains the admission freeze.
    pub close_to_active_ms: u64,
    /// From the candidate's close to the end of the handshake window, as the
    /// owner's snapshot gave it: what the abort would have waited for.
    pub close_to_deadline_ms: u64,
    /// The owner held the candidate before the fixture closed it
    /// (`late_data_ready`).
    pub owner_held_candidate: bool,
    /// The connector reported the close while the owner's `DATA_READY` was
    /// still withheld on the control socket (`late_data_ready`).
    pub ready_withheld_until_reported: bool,
    pub connector_phases: Vec<String>,
    pub session_unchanged: bool,
    pub generation_unchanged: bool,
    pub cli_running: bool,
    pub stream_survived: bool,
    pub records_acknowledged: u64,
    pub dispatches: u64,
    pub next_rotation_completed: bool,
    /// The connector's own count of late `DATA_READY` messages it ignored,
    /// from its last `connect-status` after the next rotation
    /// (`late_candidate_readiness_ignored`; task row E1-63, item 5).
    pub connector_late_readiness_ignored: u64,
    pub owner_sockets_after: u8,
    pub cleanup_joined: bool,
    pub elapsed_ms: u64,
}

impl CandidateCloseEpisodeEvidence {
    pub fn summary(&self) -> String {
        format!(
            "scope={} relays={} data_via_non_owner={} candidate_via_non_owner={} handshake_window_ms={} upgrade_answered={} closed_by_relay={} closed_by_fixture={} relay_held_candidate_ms={} candidate_sockets={} reports_before={}/{} reports_after_abort={}/{} reports_final={}/{} close_to_report_ms={} close_to_active_ms={} close_to_deadline_ms={} owner_held_candidate={} ready_withheld_until_reported={} connector_phases={:?} session_unchanged={} generation_unchanged={} cli_running={} stream_survived={} records={} dispatches={} next_rotation_completed={} connector_late_readiness_ignored={} owner_sockets_after={} cleanup_joined={} elapsed_ms={}",
            self.scope,
            self.relay_count,
            self.data_route_through_non_owner,
            self.candidate_route_through_non_owner,
            self.handshake_window_ms,
            self.candidate_upgrade_answered,
            self.candidate_closed_by_relay,
            self.candidate_closed_by_fixture,
            self.relay_held_candidate_ms,
            self.candidate_sockets,
            self.reports_before.accepted,
            self.reports_before.ignored,
            self.reports_after_abort.accepted,
            self.reports_after_abort.ignored,
            self.reports_final.accepted,
            self.reports_final.ignored,
            self.close_to_report_ms,
            self.close_to_active_ms,
            self.close_to_deadline_ms,
            self.owner_held_candidate,
            self.ready_withheld_until_reported,
            self.connector_phases,
            self.session_unchanged,
            self.generation_unchanged,
            self.cli_running,
            self.stream_survived,
            self.records_acknowledged,
            self.dispatches,
            self.next_rotation_completed,
            self.connector_late_readiness_ignored,
            self.owner_sockets_after,
            self.cleanup_joined,
            self.elapsed_ms,
        )
    }
}

/// Both episodes.
#[derive(Clone, Debug)]
pub struct CandidateCloseEvidence {
    pub ingress_cannot_route: CandidateCloseEpisodeEvidence,
    pub late_data_ready: CandidateCloseEpisodeEvidence,
    pub elapsed_ms: u64,
}

fn refused(scope: &str, what: impl std::fmt::Display) -> HarnessError {
    HarnessError::Process(format!("E1-63 candidate close {scope}: {what}"))
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Refuse evidence that does not prove its episode.
pub fn validate_candidate_close_episode_evidence(
    evidence: &CandidateCloseEpisodeEvidence,
) -> Result<()> {
    let mode = match evidence.scope {
        "ingress_cannot_route" => Mode::IngressCannotRoute,
        "late_data_ready" => Mode::LateDataReady,
        other => {
            return Err(HarnessError::Process(format!(
                "E1-63 candidate close: unknown scope {other}"
            )));
        }
    };
    let before = evidence.reports_before;
    let common = [
        ("three relays", evidence.relay_count == 3),
        (
            "data through a non-owner ingress",
            evidence.data_route_through_non_owner,
        ),
        (
            "candidate through a non-owner ingress",
            evidence.candidate_route_through_non_owner,
        ),
        (
            "the relay answered the candidate's upgrade",
            evidence.candidate_upgrade_answered,
        ),
        (
            "exactly one candidate socket: no redial",
            evidence.candidate_sockets == 1,
        ),
        (
            "the connector reported preparing",
            evidence
                .connector_phases
                .iter()
                .any(|phase| phase == "preparing"),
        ),
        (
            "the connector ended active",
            evidence.connector_phases.last().map(String::as_str) == Some("active"),
        ),
        (
            "the connector never left the abort path",
            evidence
                .connector_phases
                .iter()
                .all(|phase| matches!(phase.as_str(), "active" | "preparing" | "aborting")),
        ),
        ("same session and epoch", evidence.session_unchanged),
        (
            "active generation unchanged by the aborted attempt",
            evidence.generation_unchanged,
        ),
        ("the CLI is still running", evidence.cli_running),
        ("the stream survived", evidence.stream_survived),
        (
            "three records, each dispatched once",
            evidence.records_acknowledged == 3 && evidence.dispatches == 3,
        ),
        (
            "the next scheduled rotation completed",
            evidence.next_rotation_completed,
        ),
        (
            "two sockets at the owner afterwards",
            evidence.owner_sockets_after == 2,
        ),
        (
            "no further report after the abort",
            evidence.reports_final == evidence.reports_after_abort,
        ),
        (
            "the candidate closed inside the handshake window, with room to tell a report from the deadline",
            evidence.close_to_deadline_ms > millis(FREEZE_BOUND) * 2,
        ),
        (
            "the connector was active again within the freeze bound",
            evidence.close_to_active_ms <= millis(FREEZE_BOUND),
        ),
        ("cleanup joined", evidence.cleanup_joined),
    ];
    let specific: Vec<(&str, bool)> = match mode {
        Mode::IngressCannotRoute => vec![
            (
                "the relay closed the candidate, not the fixture",
                evidence.candidate_closed_by_relay && !evidence.candidate_closed_by_fixture,
            ),
            (
                "the owner accepted exactly one report and ignored none",
                evidence.reports_after_abort.accepted == before.accepted + 1
                    && evidence.reports_after_abort.ignored == before.ignored,
            ),
            (
                "the report was accepted within its bound of the close",
                evidence.close_to_report_ms <= millis(REPORT_BOUND),
            ),
            (
                "the connector counted no late DATA_READY: the owner never attached the candidate",
                evidence.connector_late_readiness_ignored == 0,
            ),
            (
                "the owner never held the candidate",
                !evidence.owner_held_candidate,
            ),
        ],
        Mode::LateDataReady => vec![
            (
                "the fixture closed the candidate after the owner held it",
                evidence.candidate_closed_by_fixture && evidence.owner_held_candidate,
            ),
            (
                "the owner ignored exactly one report and accepted none",
                evidence.reports_after_abort.accepted == before.accepted
                    && evidence.reports_after_abort.ignored == before.ignored + 1,
            ),
            (
                "the connector reported the close before DATA_READY was delivered",
                evidence.ready_withheld_until_reported,
            ),
            (
                "the connector counted exactly one ignored late DATA_READY",
                evidence.connector_late_readiness_ignored == 1,
            ),
        ],
    };
    for (what, held) in common.into_iter().chain(specific) {
        if !held {
            return Err(refused(evidence.scope, format!("not proven: {what}")));
        }
    }
    Ok(())
}

pub fn validate_candidate_close_evidence(evidence: &CandidateCloseEvidence) -> Result<()> {
    validate_candidate_close_episode_evidence(&evidence.ingress_cannot_route)?;
    validate_candidate_close_episode_evidence(&evidence.late_data_ready)?;
    if evidence.ingress_cannot_route.scope != "ingress_cannot_route"
        || evidence.late_data_ready.scope != "late_data_ready"
    {
        return Err(HarnessError::Process(
            "E1-63 candidate close: episodes are not the two this gate runs".into(),
        ));
    }
    Ok(())
}

/// Control on the owner, data on `relay-c`, the first candidate on
/// `relay-b`, and every later socket on `relay-c`.  The schedule is long
/// enough that it never repeats inside an episode.
fn fanout_schedule() -> Vec<&'static str> {
    let mut schedule = vec![OWNER_NODE, DATA_INGRESS_NODE, CANDIDATE_INGRESS_NODE];
    schedule.extend(std::iter::repeat_n(DATA_INGRESS_NODE, 29));
    schedule
}

fn cli_failure(process: &ManagedProcess) -> Option<String> {
    let stdout = process.stdout();
    let mut found = None;
    for line in stdout.split(|byte| *byte == b'\n') {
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
        found = Some(format!(
            "{} {}",
            error
                .get("code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default(),
            error
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .chars()
                .filter(|character| character.is_ascii_graphic() || *character == ' ')
                .take(256)
                .collect::<String>()
        ));
    }
    found
}

fn cli_context(process: &ManagedProcess) -> String {
    let phases = parse_statuses_from(process, 0)
        .map(|statuses| {
            statuses
                .into_iter()
                .map(|status| format!("{}@{}", status.phase, status.generation))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    format!(
        "cli_failure=[{}] cli_statuses={phases:?}",
        cli_failure(process).unwrap_or_else(|| "none".to_owned()),
    )
}

/// The connector must stay up for the whole episode; a published failure or
/// an exit is the red outcome of both episodes and is reported as such.
/// `late_candidate_readiness_ignored` of the connector's last
/// `connect-status` event.  The field is required: a connector that stopped
/// printing it is refused, not read as zero.
fn connector_late_readiness_ignored(scope: &str, process: &ManagedProcess) -> Result<u64> {
    late_readiness_ignored_in(&process.stdout()).ok_or_else(|| {
        refused(
            scope,
            "the connector's last status carries no late_candidate_readiness_ignored count",
        )
    })
}

/// The count in the last `connect-status` line of a CLI's `--json` output.
fn late_readiness_ignored_in(stdout: &[u8]) -> Option<u64> {
    stdout
        .split(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .rfind(|value| {
            value.get("command").and_then(serde_json::Value::as_str) == Some("connect-status")
        })?
        .get("result")?
        .get("late_candidate_readiness_ignored")?
        .as_u64()
}

fn require_cli_running(scope: &str, process: &mut ManagedProcess) -> Result<()> {
    if let Some(failure) = cli_failure(process) {
        return Err(refused(scope, format!("the connector failed: {failure}")));
    }
    if let Some(exit) = process.try_wait()? {
        return Err(refused(scope, format!("the connector exited: {exit}")));
    }
    Ok(())
}

/// Whether the owner has attached the attempt's candidate socket: it
/// records the candidate ready when it redeems the ticket, queues
/// `DATA_READY` and attaches the socket.
fn candidate_ready(session: &RelaySessionSnapshot) -> bool {
    session
        .rotation_diagnostics
        .as_ref()
        .is_some_and(|rotation| rotation.attempt_active && rotation.candidate_ready)
}

async fn owner_session(
    cluster: &ProductionCluster,
    initial: &CliStatus,
    device_id: uuid::Uuid,
    deadline: Instant,
) -> Result<(RelaySessionSnapshot, CandidateFailureReports, u64)> {
    let snapshot = relay_snapshot_until(cluster, OWNER_NODE, deadline).await?;
    let reports = CandidateFailureReports {
        accepted: snapshot.candidate_failure_reports.accepted,
        ignored: snapshot.candidate_failure_reports.ignored,
    };
    let dispatches = snapshot.lifetime_application_dispatches;
    Ok((
        session_for_status(snapshot, initial, device_id)?,
        reports,
        dispatches,
    ))
}

struct DriveContext<'a> {
    cluster: &'a mut ProductionCluster,
    process: &'a mut ManagedProcess,
    stream: &'a mut ConsumerStream,
    mode: Mode,
    tenant_id: uuid::Uuid,
    device_id: uuid::Uuid,
    canary: &'a str,
    deadline: Instant,
}

async fn run_episode(
    cluster: &mut ProductionCluster,
    harness: &RunningHarness,
    mode: Mode,
) -> Result<CandidateCloseEpisodeEvidence> {
    let scope = mode.scope();
    let started = Instant::now();
    // Startup is separate.  Two rotation intervals, the handshake window and
    // the observations around them.
    let deadline =
        started + mode.interval() * 2 + mode.handshake_window() + Duration::from_secs(60);
    if cluster.relays.len() != 3 {
        return Err(refused(scope, "the fixture requires three relays"));
    }
    cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;
    let device = harness
        .topology
        .devices_a
        .first()
        .ok_or_else(|| HarnessError::InvalidInput("E1-63 device is missing".into()))?;
    let service_id = *harness
        .topology
        .service_ids
        .get(&device.id)
        .ok_or_else(|| HarnessError::InvalidInput("E1-63 service is missing".into()))?;
    let canary = format!("e1-63-candidate-close:{scope}:{}", device.id);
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
    let rotation = mode.rotation();
    profile.config.rotation = mode.rotation();
    profile
        .config
        .validate()
        .map_err(|error| HarnessError::InvalidInput(format!("E1-63 profile: {error}")))?;
    let mut config_text = fs::read_to_string(&profile.config_path).map_err(HarnessError::Io)?;
    config_text.push_str(&format!(
        "\n[rotation]\ninterval_seconds = {}\nhandshake_timeout_seconds = {}\noverlap_seconds = {}\n",
        rotation.interval_seconds, rotation.handshake_timeout_seconds, rotation.overlap_seconds
    ));
    fs::write(&profile.config_path, config_text).map_err(HarnessError::Io)?;
    let token = harness.oidc.issue_with(
        &harness.topology.consumers_a[0].name,
        OidcTokenOptions {
            expires_in: Duration::from_secs(240),
            ..OidcTokenOptions::default()
        },
    )?;
    // The consumer connects to the owner itself, so its stream crosses no
    // peer path and can be followed through the whole episode.
    let consumer_addr = cluster.relay(OWNER_NODE)?.consumer_addr()?;
    // Park the first candidate before any socket exists, so the fault is
    // armed however soon the rotation is due.
    cluster
        .device_fanout
        .set_route_fault(CANDIDATE_ROUTE, FanoutRouteFault::HoldAcceptedUntilReleased)?;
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
    let scenario = drive_episode(DriveContext {
        cluster,
        process: &mut process,
        stream: &mut stream,
        mode,
        tenant_id: device.tenant_id,
        device_id: device.id,
        canary: &canary,
        deadline,
    })
    .await
    .map_err(|error| HarnessError::Process(format!("{error}; {}", cli_context(&process))));
    // Restore everything the episode may have left held, whatever happened,
    // so cleanup runs on a whole cluster.
    let _ = cluster.set_peer_path_drop_from(OWNER_NODE, CANDIDATE_INGRESS_NODE, false);
    let _ = cluster
        .device_fanout
        .withhold_target_to_client(CONTROL_ROUTE, false);
    let _ = cluster.device_fanout.release_route(CANDIDATE_ROUTE);
    let cleanup_deadline = Instant::now() + CLEANUP_TIMEOUT;
    let stream_cleanup = timeout_at(
        tokio::time::Instant::from_std(cleanup_deadline),
        stream.close(),
    )
    .await;
    let process_cleanup = shutdown_cli(process, cleanup_deadline).await;
    let mut evidence = scenario?;
    if stream_cleanup.is_err() {
        return Err(refused(scope, "consumer stream cleanup timed out"));
    }
    process_cleanup.map_err(|error| refused(scope, format!("CLI cleanup failed: {error}")))?;
    evidence.cleanup_joined = true;
    evidence.elapsed_ms = millis(started.elapsed());
    Ok(evidence)
}

async fn drive_episode(context: DriveContext<'_>) -> Result<CandidateCloseEpisodeEvidence> {
    let DriveContext {
        cluster,
        process,
        stream,
        mode,
        tenant_id,
        device_id,
        canary,
        deadline,
    } = context;
    let scope = mode.scope();
    let initial = wait_for_status(process, deadline).await?;
    if initial.phase != "active" || initial.rotations_completed != 0 || initial.generation == 0 {
        return Err(refused(scope, "the CLI did not start active and unrotated"));
    }
    let owner = cluster
        .catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .map_err(|error| HarnessError::Redis(format!("E1-63 owner read: {error}")))?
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
    let candidate_route_through_non_owner = cluster
        .device_fanout
        .target_for_accept_index(CANDIDATE_ROUTE)
        != owner_device_addr;

    // One ordered record before the fault.
    send_record(stream, 0, canary.as_bytes(), deadline).await?;
    let (before_session, reports_before, dispatches_before) =
        owner_session(cluster, &initial, device_id, deadline).await?;
    let live_streams = before_session
        .streams
        .iter()
        .filter(|stream| !stream.terminal)
        .map(|stream| stream.stream_id)
        .collect::<Vec<_>>();
    let [stream_id] = live_streams[..] else {
        return Err(refused(scope, "expected exactly one admitted stream"));
    };
    // The fixture's membership records live 60 seconds and no re-signer runs
    // here; refresh them so a lapsing membership cannot decide the episode.
    cluster.resign_membership_now().await?;
    cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;

    // The first scheduled rotation: its candidate dial is parked at accept.
    let parked_by = deadline.min(Instant::now() + mode.interval() + ROTATION_START_SLACK);
    let mut resigned_at = Instant::now();
    loop {
        if cluster
            .device_fanout
            .route_flow(CANDIDATE_ROUTE)
            .is_some_and(|flow| flow.awaiting_release)
        {
            break;
        }
        require_cli_running(scope, process)?;
        if Instant::now() >= parked_by {
            return Err(refused(
                scope,
                "the connector dialled no rotation candidate within one interval",
            ));
        }
        // Keep the membership fresh across a long interval.
        if resigned_at.elapsed() >= Duration::from_secs(20) {
            cluster.resign_membership_now().await?;
            resigned_at = Instant::now();
        }
        sleep(POLL).await;
    }
    let parked_at = Instant::now();
    let (preparing, _, _) = owner_session(cluster, &initial, device_id, deadline).await?;
    if preparing.phase != "preparing" || candidate_ready(&preparing) {
        return Err(refused(
            scope,
            format!(
                "the owner is not preparing without a candidate while the dial is parked: phase={} candidate_ready={}",
                preparing.phase,
                candidate_ready(&preparing)
            ),
        ));
    }

    let mut owner_held_candidate = false;
    let mut ready_withheld_until_reported = false;
    let released_at;
    let closed_at;
    match mode {
        Mode::IngressCannotRoute => {
            // Cut `relay-b` off from the owner, then let it see the dial.  It
            // is still ready: nothing has told it otherwise yet.
            cluster.set_peer_path_drop_from(OWNER_NODE, CANDIDATE_INGRESS_NODE, true)?;
            cluster.device_fanout.release_route(CANDIDATE_ROUTE)?;
            released_at = Instant::now();
            let close_by = deadline.min(released_at + CANNOT_ROUTE_CLOSE_BOUND);
            loop {
                let flow = cluster
                    .device_fanout
                    .route_flow(CANDIDATE_ROUTE)
                    .ok_or_else(|| refused(scope, "the candidate route has no flow record"))?;
                if flow.target_closed {
                    break;
                }
                require_cli_running(scope, process)?;
                let (session, reports, _) =
                    owner_session(cluster, &initial, device_id, deadline).await?;
                owner_held_candidate |= candidate_ready(&session);
                if session.phase != "preparing" || reports != reports_before {
                    return Err(refused(
                        scope,
                        format!(
                            "the attempt ended before the relay closed the candidate: phase={} reports={reports:?} flow={flow:?}",
                            session.phase
                        ),
                    ));
                }
                if Instant::now() >= close_by {
                    return Err(refused(
                        scope,
                        format!(
                            "the relay did not close the candidate it could not route within {CANNOT_ROUTE_CLOSE_BOUND:?}: flow={flow:?}"
                        ),
                    ));
                }
                sleep(POLL).await;
            }
            closed_at = Instant::now();
        }
        Mode::LateDataReady => {
            // Withhold the owner's control messages first, so that the
            // `DATA_READY` it queues when the candidate arrives is in flight
            // and not delivered.
            if !cluster
                .device_fanout
                .withhold_target_to_client(CONTROL_ROUTE, true)?
            {
                return Err(refused(scope, "the control route is not open"));
            }
            cluster.device_fanout.release_route(CANDIDATE_ROUTE)?;
            released_at = Instant::now();
            let attach_by = deadline.min(released_at + ATTACH_BOUND);
            loop {
                let (session, _, _) = owner_session(cluster, &initial, device_id, deadline).await?;
                let flow = cluster.device_fanout.route_flow(CANDIDATE_ROUTE);
                if candidate_ready(&session)
                    && flow.is_some_and(|flow| flow.client_bursts >= 2 && flow.target_bursts >= 2)
                {
                    owner_held_candidate = true;
                    break;
                }
                require_cli_running(scope, process)?;
                if Instant::now() >= attach_by {
                    return Err(refused(
                        scope,
                        format!(
                            "the owner did not hold the candidate within {ATTACH_BOUND:?}: phase={} candidate_ready={} flow={flow:?}",
                            session.phase,
                            candidate_ready(&session)
                        ),
                    ));
                }
                sleep(POLL).await;
            }
            // The one timed wait: see `UPGRADE_SETTLE`.
            sleep(UPGRADE_SETTLE).await;
            if !cluster.device_fanout.close_route(CANDIDATE_ROUTE)? {
                return Err(refused(scope, "the candidate route was already closed"));
            }
            closed_at = Instant::now();
        }
    }
    let flow_at_close = cluster
        .device_fanout
        .route_flow(CANDIDATE_ROUTE)
        .ok_or_else(|| refused(scope, "the candidate route has no flow record"))?;
    let candidate_upgrade_answered =
        flow_at_close.client_bursts >= 2 && flow_at_close.target_bursts >= 2;

    // The owner counts the connector's report.
    let report_by = deadline.min(closed_at + REPORT_BOUND);
    let reports_after_report = loop {
        let (session, reports, _) = owner_session(cluster, &initial, device_id, deadline).await?;
        if mode == Mode::IngressCannotRoute {
            owner_held_candidate |= candidate_ready(&session);
        }
        if reports != reports_before {
            break reports;
        }
        require_cli_running(scope, process)?;
        if Instant::now() >= report_by {
            return Err(refused(
                scope,
                format!(
                    "the owner counted no candidate-failure report within {REPORT_BOUND:?} of the candidate's close: reports={reports:?} owner_phase={} owner_sockets={}",
                    session.phase, session.sockets
                ),
            ));
        }
        sleep(POLL).await;
    };
    let close_to_report_ms = millis(closed_at.elapsed());
    if mode == Mode::LateDataReady {
        // The report was counted while the control socket's owner-to-connector
        // direction was still withheld: the connector closed and reported the
        // candidate without having read its `DATA_READY`.
        let phases = parse_statuses_from(process, 0)?
            .into_iter()
            .map(|status| status.phase)
            .collect::<Vec<_>>();
        ready_withheld_until_reported = phases.last().map(String::as_str) == Some("preparing");
        if !cluster
            .device_fanout
            .withhold_target_to_client(CONTROL_ROUTE, false)?
        {
            return Err(refused(scope, "the control route closed while withheld"));
        }
    }

    // The connector is active again on the generation it had.
    let active_by = deadline.min(closed_at + FREEZE_BOUND + SETTLE_BOUND);
    let close_to_active_ms = loop {
        let statuses = parse_statuses_from(process, 0)?;
        if let Some(last) = statuses.last()
            && last.phase == "active"
            && statuses.iter().any(|status| status.phase == "preparing")
        {
            break millis(closed_at.elapsed());
        }
        require_cli_running(scope, process)?;
        if Instant::now() >= active_by {
            return Err(refused(
                scope,
                "the connector did not return to active after the candidate's close",
            ));
        }
        sleep(POLL).await;
    };
    require_cli_running(scope, process)?;
    let statuses = parse_statuses_from(process, 0)?;
    let connector_phases = statuses
        .iter()
        .map(|status| status.phase.clone())
        .collect::<Vec<_>>();
    let after_abort_status = statuses
        .last()
        .cloned()
        .ok_or_else(|| refused(scope, "the connector published no status"))?;
    let session_unchanged = statuses.iter().all(|status| {
        status.session_id == initial.session_id
            && status.epoch == initial.epoch
            && status.control_local_addr == initial.control_local_addr
    });
    let generation_unchanged = after_abort_status.generation == initial.generation
        && after_abort_status.active_connection_id == initial.active_connection_id
        && after_abort_status.rotations_completed == 0;

    // The owner agrees, and holds two sockets again.
    let settle_by = deadline.min(Instant::now() + SETTLE_BOUND);
    let (reports_after_abort, owner_sockets_after) = loop {
        let (session, reports, _) = owner_session(cluster, &initial, device_id, deadline).await?;
        if session.phase == "active"
            && session.candidate_generation.is_none()
            && session.sockets == 2
            && session.active_generation == initial.generation
        {
            break (reports, session.sockets);
        }
        if Instant::now() >= settle_by {
            return Err(refused(
                scope,
                format!(
                    "the owner did not settle after the abort: phase={} sockets={} candidate={:?}",
                    session.phase, session.sockets, session.candidate_generation
                ),
            ));
        }
        sleep(POLL).await;
    };
    if reports_after_abort != reports_after_report {
        return Err(refused(
            scope,
            format!(
                "the report counters moved again after the first report: {reports_after_report:?} then {reports_after_abort:?}"
            ),
        ));
    }
    let candidate_sockets = cluster
        .device_fanout
        .diagnostics()
        .accepted
        .saturating_sub(CANDIDATE_ROUTE);
    let flow_final = cluster
        .device_fanout
        .route_flow(CANDIDATE_ROUTE)
        .ok_or_else(|| refused(scope, "the candidate route has no flow record"))?;
    // The owner prepared the attempt no later than the dial was parked, and
    // the fixture released the dial within one poll of seeing it parked, so
    // the handshake window had at most this long left when the candidate
    // closed.
    let close_to_deadline_ms =
        millis(mode.handshake_window()).saturating_sub(millis(closed_at - parked_at));

    // Restore the cut path before anything else needs the whole cluster.
    if mode == Mode::IngressCannotRoute {
        cluster.set_peer_path_drop_from(OWNER_NODE, CANDIDATE_INGRESS_NODE, false)?;
    }
    cluster.resign_membership_now().await?;
    cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;

    // The same stream carries the next record.
    send_record(stream, 1, canary.as_bytes(), deadline).await?;
    let (session, _, _) = owner_session(cluster, &initial, device_id, deadline).await?;
    let stream_survived = session
        .streams
        .iter()
        .any(|stream| stream.stream_id == stream_id && !stream.terminal);

    // The next scheduled rotation completes: the abort left the session able
    // to rotate.  Its candidate rides `relay-c`.
    let rotated_by = deadline.min(Instant::now() + mode.interval() + ROTATION_START_SLACK * 2);
    let mut resigned_at = Instant::now();
    let rotated = loop {
        let statuses = parse_statuses_from(process, 0)?;
        if let Some(last) = statuses.last()
            && last.phase == "active"
            && last.rotations_completed >= 1
            && last.generation > initial.generation
        {
            break last.clone();
        }
        require_cli_running(scope, process)?;
        if Instant::now() >= rotated_by {
            return Err(refused(
                scope,
                "the next scheduled rotation did not complete within one interval",
            ));
        }
        if resigned_at.elapsed() >= Duration::from_secs(20) {
            cluster.resign_membership_now().await?;
            resigned_at = Instant::now();
        }
        sleep(POLL).await;
    };
    let next_rotation_completed = rotated.session_id == initial.session_id
        && rotated.epoch == initial.epoch
        && rotated.rotations_completed == 1;
    send_record(stream, 2, canary.as_bytes(), deadline).await?;
    let (final_session, reports_final, dispatches_after) =
        owner_session(cluster, &rotated, device_id, deadline).await?;
    let stream_survived = stream_survived
        && final_session
            .streams
            .iter()
            .any(|stream| stream.stream_id == stream_id && !stream.terminal);
    require_cli_running(scope, process)?;
    let connector_late_readiness_ignored = connector_late_readiness_ignored(scope, process)?;

    Ok(CandidateCloseEpisodeEvidence {
        scope,
        relay_count: cluster.relays.len(),
        data_route_through_non_owner,
        candidate_route_through_non_owner,
        handshake_window_ms: millis(mode.handshake_window()),
        candidate_upgrade_answered,
        candidate_closed_by_relay: flow_at_close.target_closed,
        candidate_closed_by_fixture: flow_final.closed_by_fixture,
        relay_held_candidate_ms: millis(closed_at - released_at),
        candidate_sockets,
        reports_before,
        reports_after_abort,
        reports_final,
        close_to_report_ms,
        close_to_active_ms,
        close_to_deadline_ms,
        owner_held_candidate,
        ready_withheld_until_reported,
        connector_phases,
        session_unchanged,
        generation_unchanged,
        cli_running: true,
        stream_survived,
        records_acknowledged: 3,
        dispatches: dispatches_after.saturating_sub(dispatches_before) + 1,
        next_rotation_completed,
        connector_late_readiness_ignored,
        owner_sockets_after,
        cleanup_joined: false,
        elapsed_ms: 0,
    })
}

async fn run_episode_on_fresh_cluster(mode: Mode) -> Result<CandidateCloseEpisodeEvidence> {
    let options = HarnessOptions::from_env()?
        .rotation(mode.rotation())
        .shared_device_uuid(true);
    let mut harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| {
            HarnessError::Timeout(format!(
                "E1-63 candidate close {} harness startup",
                mode.scope()
            ))
        })??;
    let mut cluster = match ProductionCluster::start(&mut harness).await {
        Ok(cluster) => cluster,
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
    };
    let episode = match cluster.rebind_device_fanout(&fanout_schedule()).await {
        Ok(()) => run_episode(&mut cluster, &harness, mode).await,
        Err(error) => Err(error),
    };
    let cleanup_deadline = Instant::now() + CLEANUP_TIMEOUT;
    let cluster_cleanup = shutdown_cluster(cluster, cleanup_deadline).await;
    let harness_cleanup = harness.shutdown().await;
    let evidence = episode?;
    cluster_cleanup?;
    harness_cleanup?;
    if let Err(error) = validate_candidate_close_episode_evidence(&evidence) {
        eprintln!(
            "E1-63 candidate close refused evidence: {}",
            evidence.summary()
        );
        return Err(error);
    }
    Ok(evidence)
}

/// Run both episodes on fresh clusters.
pub async fn verify() -> Result<CandidateCloseEvidence> {
    let started = Instant::now();
    let ingress_cannot_route = run_episode_on_fresh_cluster(Mode::IngressCannotRoute).await?;
    let late_data_ready = run_episode_on_fresh_cluster(Mode::LateDataReady).await?;
    let evidence = CandidateCloseEvidence {
        ingress_cannot_route,
        late_data_ready,
        elapsed_ms: millis(started.elapsed()),
    };
    validate_candidate_close_evidence(&evidence)?;
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::late_readiness_ignored_in;

    #[test]
    fn the_late_readiness_count_is_read_from_the_last_status_and_is_required() {
        let output = concat!(
            r#"{"schema_version":1,"command":"connect-status","ok":true,"result":{"phase":"preparing","late_candidate_readiness_ignored":0}}"#,
            "\n",
            r#"{"schema_version":1,"command":"connect","ok":true,"result":{"state":"ready","late_candidate_readiness_ignored":9}}"#,
            "\n",
            r#"{"schema_version":1,"command":"connect-status","ok":true,"result":{"phase":"active","late_candidate_readiness_ignored":1}}"#,
            "\nnot json\n",
        );
        assert_eq!(late_readiness_ignored_in(output.as_bytes()), Some(1));
        // A connector from before the counter prints no such field: refused.
        let older = r#"{"schema_version":1,"command":"connect-status","ok":true,"result":{"phase":"active"}}"#;
        assert_eq!(late_readiness_ignored_in(older.as_bytes()), None);
        assert_eq!(late_readiness_ignored_in(b""), None);
    }
}
