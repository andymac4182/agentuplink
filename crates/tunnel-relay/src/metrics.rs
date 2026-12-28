//! A private, payload-free metrics listener (task row M6-C24).
//!
//! `serve` opens it only when `metrics_bind` is configured, and only on a
//! loopback or private address: it is plain HTTP with no authentication, so
//! its protection is where it listens.  It serves one route, `GET /metrics`,
//! in the Prometheus text format (version 0.0.4); everything else is `404`.
//! It is never merged into the public consumer or device routers, so
//! `/metrics` stays off the public surface (M7-I04 asserts that).
//!
//! **What a scrape can contain.** Every series is an aggregate: a count, a
//! gauge or a byte total.  Every label value is a fixed word from a closed
//! set in this crate (a route, a refusal stage, a peer-fault stage or cause,
//! an authority failure class) or the crate version.  No tenant, device,
//! session, connection, stream or operation identifier, subject, issuer,
//! token, URL, path, endpoint, error text or payload byte is ever rendered;
//! the actor counts sessions locally and returns only aggregate counters.
//! `metrics_tests.rs` seeds canaries into every identifier field to prove it.
//!
//! **Bounds.** One scrape at a time (a concurrent one gets `503`); the actor
//! snapshot is bounded by [`SNAPSHOT_DEADLINE`]; the body's size is bounded by
//! the closed label sets.  The listener itself ([`serve_bounded`]) holds at
//! most [`MAX_CONNECTIONS`] connections, closing any beyond that at accept;
//! each must send its request head within [`HEADER_TIMEOUT`], serves one
//! request (no keep-alive) and is closed after [`CONNECTION_TIMEOUT`] however
//! far it got, so an idle or slow client cannot hold a connection open
//! (PR #158 review).

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

use axum::{
    Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use tokio::sync::Semaphore;
use tunnel_tcp_start::TcpStart;

use crate::{
    RelayHandle,
    body_zstd::{HopOutcome, SessionOutcome, StreamOutcome},
    health::ReadinessChecks,
    http::{
        call_line::{LineOutcome, LineTotals},
        exit_wait::{ExitWaitTotals, WaitOutcome},
    },
    peer_runtime::PeerRuntime,
    peer_transport_diagnostics::cells::{LabelTable, bump, read},
};

/// The longest a scrape waits for the relay actor's snapshot.
pub(crate) const SNAPSHOT_DEADLINE: Duration = Duration::from_secs(2);

/// Connections the metrics listener holds at once; one beyond this is
/// closed as soon as it is accepted.
pub(crate) const MAX_CONNECTIONS: usize = 4;

/// The longest a connection may take to send its request head.
pub(crate) const HEADER_TIMEOUT: Duration = Duration::from_secs(2);

/// The longest any metrics connection stays open, request and response
/// included.  Longer than one scrape's snapshot deadline plus the head.
pub(crate) const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve `router` on `listener` until `cancel`, with the bounds above.
///
/// Plain HTTP/1.1 through hyper, one request per connection.  A connection
/// over [`MAX_CONNECTIONS`] is dropped at accept, which closes it; the
/// request-head deadline is hyper's `header_read_timeout`; the whole
/// connection runs under [`CONNECTION_TIMEOUT`] and stops at `cancel`.
/// Accept errors (for example a descriptor limit) are retried after a short
/// pause rather than ending the listener.
pub(crate) async fn serve_bounded(
    listener: tokio::net::TcpListener,
    router: Router,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<(), std::io::Error> {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let accepted = tokio::select! {
            () = cancel.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let router = router.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(
                move |request: axum::http::Request<hyper::body::Incoming>| {
                    let router = router.clone();
                    async move {
                        tower::ServiceExt::oneshot(router, request.map(axum::body::Body::new)).await
                    }
                },
            );
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .keep_alive(false);
            let connection =
                builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            tokio::select! {
                () = cancel.cancelled() => {}
                _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection) => {}
            }
        });
    }
}

const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Distinct route labels counted apart; the public routes are a closed set
/// well below this.
const REFUSAL_ROUTES: usize = 15;
/// Distinct stage labels counted apart (M6-C52's vocabulary is closed and
/// well below this).
const REFUSAL_STAGES: usize = 31;

static REFUSAL_ROUTE_LABELS: LabelTable<REFUSAL_ROUTES> = LabelTable::new();
static REFUSAL_STAGE_LABELS: LabelTable<REFUSAL_STAGES> = LabelTable::new();

/// Consumer refusals by `(route, stage)`, both fixed labels (M6-C52's
/// vocabulary): one counter per pair, indexed by the two labels' table
/// positions, so a count is exact and never waits on another.  A label
/// beyond a table's capacity is counted under `other` rather than lost.
/// Counted before the log rate limit, so suppressed lines are still
/// counted.  Process-wide, like the log limiter it sits beside.
static CONSUMER_REFUSALS: [AtomicU64; (REFUSAL_ROUTES + 1) * (REFUSAL_STAGES + 1)] =
    [const { AtomicU64::new(0) }; (REFUSAL_ROUTES + 1) * (REFUSAL_STAGES + 1)];

/// Count one refused consumer request.
pub(crate) fn count_consumer_refusal(route: &'static str, stage: &'static str) {
    let route = REFUSAL_ROUTE_LABELS.index(route);
    let stage = REFUSAL_STAGE_LABELS.index(stage);
    let index = route * REFUSAL_STAGE_LABELS.indices() as u64 + stage;
    if let Some(count) = usize::try_from(index)
        .ok()
        .and_then(|index| CONSUMER_REFUSALS.get(index))
    {
        bump(count);
    }
}

/// Count one consumer request this relay, as the device's owner, refused
/// `ROTATION_FREEZE` itself (stage `rotation_freeze`).  These refusals reach
/// the consumer through the local admission answers, not through
/// `log_consumer_refusal`, and are counted without a log line: the hold's own
/// counters say why.  A freeze refusal for a request that arrived through a
/// peer hop is not counted here; it is a peer fault with cause
/// `rotation_freeze`.
pub(crate) fn count_local_rotation_freeze(route: &'static str) {
    count_consumer_refusal(route, "rotation_freeze");
}

/// The route label for a grant refusal, from the closed set of public
/// routes.  A service type the relay does not name is `other`.
pub(crate) fn route_label(route: &str) -> &'static str {
    match route {
        "devices" => "devices",
        "services" => "services",
        "echo" => "echo",
        "stream" => "stream",
        "http-forward" => "http-forward",
        "fs" => "fs",
        _ => "other",
    }
}

pub(crate) fn consumer_refusals() -> BTreeMap<(&'static str, &'static str), u64> {
    let stages = REFUSAL_STAGE_LABELS.indices();
    let mut refusals = BTreeMap::new();
    for (index, count) in CONSUMER_REFUSALS.iter().enumerate() {
        let count = read(count);
        if count == 0 {
            continue;
        }
        let route = REFUSAL_ROUTE_LABELS.label((index / stages) as u64);
        let stage = REFUSAL_STAGE_LABELS.label((index % stages) as u64);
        if let (Some(route), Some(stage)) = (route, stage) {
            // A table's overflow index shares the label `other` with a pair
            // counted under that name, so the two are reported together.
            let total: &mut u64 = refusals.entry((route, stage)).or_insert(0);
            *total = total.saturating_add(count);
        }
    }
    refusals
}

#[cfg(feature = "public")]
fn managed_devices() -> Vec<(&'static str, u64)> {
    tunnel_public::managed::outcomes().to_vec()
}

#[cfg(not(feature = "public"))]
fn managed_devices() -> Vec<(&'static str, u64)> {
    Vec::new()
}

#[cfg(feature = "public")]
fn public_edge() -> Vec<(&'static str, u64)> {
    tunnel_public::edge::outcomes().to_vec()
}

#[cfg(not(feature = "public"))]
fn public_edge() -> Vec<(&'static str, u64)> {
    Vec::new()
}

#[cfg(feature = "public")]
fn public_refusals() -> Vec<(&'static str, &'static str, u64)> {
    tunnel_public::refusals::counts()
}

#[cfg(not(feature = "public"))]
fn public_refusals() -> Vec<(&'static str, &'static str, u64)> {
    Vec::new()
}

pub(crate) struct SessionSockets {
    pub(crate) attached: u8,
    pub(crate) slots: u8,
}

/// Fixed-size counts only. Scraping never builds or sorts per-session
/// diagnostics, and never clones stream, session or connection names.
#[derive(Default, Debug, Eq, PartialEq)]
pub(crate) struct SessionTotals {
    count: u64,
    #[cfg(feature = "test-hooks")]
    pub(crate) shard_ready: Option<u64>,
    pub(crate) sockets: u64,
    pub(crate) socket_slots: u64,
    streams: u64,
    rotating: u64,
    phases: [u64; ROTATION_PHASES.len()],
    unknown: u64,
    queued: u64,
    replay: u64,
}

impl SessionTotals {
    pub(crate) fn record(
        &mut self,
        phase: &str,
        sockets: SessionSockets,
        streams: usize,
        unknown: bool,
        queued: usize,
        replay: usize,
    ) {
        self.count += 1;
        self.sockets += u64::from(sockets.attached);
        self.socket_slots += u64::from(sockets.slots);
        self.streams += usize_u64(streams);
        self.rotating += u64::from(phase != "active");
        if let Some(index) = ROTATION_PHASES.iter().position(|p| *p == phase) {
            self.phases[index] += 1;
        }
        self.unknown += u64::from(unknown);
        self.queued = self.queued.saturating_add(usize_u64(queued));
        self.replay = self.replay.saturating_add(usize_u64(replay));
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ActorMetrics {
    pub(crate) sessions: SessionTotals,
    pub(crate) lifetime_application_dispatches: u64,
    pub(crate) control_registration_conflicts: u64,
    pub(crate) consumer_write_timeouts: u64,
    pub(crate) http_writer_parks: u64,
    pub(crate) http_writer_reparks: u64,
    pub(crate) http_cancel_refusals: [u64; 4],
    pub(crate) http_initial_response_windows: [u64; 4],
    pub(crate) http_openings: [u64; 3],
    pub(crate) http_open_refusals: [u64; 5],
    pub(crate) http_reclamation: [u64; 3],
    pub(crate) http_delayed_credit_bytes: [u64; 3],
    pub(crate) rotation_freeze_hold: crate::RotationFreezeHoldSnapshot,
    pub(crate) warm_candidates: crate::actor::WarmCandidateCounters,
    pub(crate) rotation_freeze_times: crate::actor::RotationFreezeTimes,
    pub(crate) stage_counts: BTreeMap<&'static str, u64>,
    pub(crate) cause_counts: BTreeMap<&'static str, u64>,
}

#[cfg(test)]
impl From<&crate::RelaySnapshot> for ActorMetrics {
    fn from(full: &crate::RelaySnapshot) -> Self {
        let mut sessions = SessionTotals::default();
        for session in &full.sessions {
            sessions.record(
                &session.phase,
                SessionSockets {
                    attached: session.attached_sockets,
                    slots: session.sockets,
                },
                session.streams.len(),
                session.owner_write_unknown.is_some(),
                session.queue_bytes,
                session.replay_bytes,
            );
        }
        Self {
            sessions,
            lifetime_application_dispatches: full.lifetime_application_dispatches,
            control_registration_conflicts: full.control_registration_conflicts,
            consumer_write_timeouts: full.consumer_write_diagnostics.timeout_count,
            http_writer_parks: full.http_writer_parks,
            http_writer_reparks: full.http_writer_reparks,
            http_cancel_refusals: full.http_cancel_refusals,
            http_initial_response_windows: full.http_initial_response_windows,
            http_openings: full.http_openings,
            http_open_refusals: full.http_open_refusals,
            http_reclamation: full.http_reclamation,
            http_delayed_credit_bytes: full.http_delayed_credit_bytes,
            rotation_freeze_hold: full.rotation_freeze_hold,
            warm_candidates: full.warm_candidates,
            rotation_freeze_times: full.rotation_freeze_times,
            stage_counts: full.peer_fault_diagnostics.stage_counts.clone(),
            cause_counts: full.peer_fault_diagnostics.cause_counts.clone(),
        }
    }
}

/// Everything one scrape renders.
pub(crate) struct MetricsInput<'a> {
    pub(crate) ready: bool,
    /// `None` on a relay without a Redis authority check (a cluster relay).
    pub(crate) authority: Option<AuthorityMetrics>,
    /// `None` on a relay without the clock-offset check (a library relay).
    pub(crate) clock: Option<ClockOffsetMetrics>,
    /// `None` on a relay that does not take its node's boot fence (a
    /// library relay); task row M6-C40.
    pub(crate) node_fence: Option<crate::node_fence::NodeFenceDiagnostics>,
    /// The signed-membership readiness of a cluster relay (task row M0-03);
    /// `None` on a relay without membership.
    pub(crate) membership: Option<crate::MembershipReadiness>,
    pub(crate) snapshot: &'a ActorMetrics,
    pub(crate) local_proxy: crate::http_forward_diagnostics::LocalProxyTotals,
    /// RESETs acknowledged for exit nodes from before task row T3C-40.
    pub(crate) late_resets: u64,
    /// Proxy calls that found their exit full (M6-C829).
    pub(crate) exit_waits: ExitWaitTotals,
    /// Calls that found the relay full (M6-C942).
    pub(crate) call_waits: LineTotals,
    /// Process-wide body compression work.
    pub(crate) body_zstd: tunnel_http_bridge::BodyZstdTotals,
    /// Why sessions, streams and relay hops use it or not.
    pub(crate) body_zstd_outcomes: crate::body_zstd::OutcomeTotals,
    pub(crate) consumer_refusals: BTreeMap<(&'static str, &'static str), u64>,
    #[cfg(feature = "tls-refusal-diagnostics")]
    pub(crate) tls_refusals: Vec<(&'static str, &'static str, u64)>,
    /// What came of checks for managed devices, by outcome.
    pub(crate) managed_devices: Vec<(&'static str, u64)>,
    pub(crate) public_edge: Vec<(&'static str, u64)>,
    /// Refused sign-ins and joins, by step and reason.
    pub(crate) public_refusals: Vec<(&'static str, &'static str, u64)>,
    /// The single relay actor's load (M6-C182, M6-C183).
    pub(crate) actor_load: crate::actor::ActorLoadSnapshot,
    /// The public listeners' pressure and turnover (M6-C193).
    pub(crate) listeners: Vec<tunnel_transport::ListenerFairnessSnapshot>,
    /// `None` unless `device_tcp_slow_start = "until-loss"`.
    pub(crate) tcp_start: Option<tunnel_tcp_start::Snapshot>,
    /// A cluster relay's required peer routes and liveness beacon counters
    /// (task row E1-14); `None` on a relay without peer readiness.
    pub(crate) peer_routes: Option<PeerRouteMetrics>,
}

/// Required peer route counts and relay liveness beacon counters (E1-14).
/// Counts only: no node identifier, endpoint, key or boot identifier.
pub(crate) struct PeerRouteMetrics {
    pub(crate) required: usize,
    pub(crate) reachable: usize,
    /// Routes excused as absent: probe unanswered and liveness beacon
    /// confirmed absent, observation fresh.
    pub(crate) excused: usize,
    /// Of `excused`, routes excused by the peer's graceful-departure marker.
    pub(crate) excused_by_departure: usize,
    /// `None` on a cluster relay without relay liveness installed.
    pub(crate) liveness: Option<crate::RelayLivenessDiagnostics>,
    /// Open connections to other relays over each listed transport (M7-C239).
    pub(crate) connections: Vec<(&'static str, usize)>,
}

/// The fixed `listener` label for a named public listener, or `None` for a
/// name outside the closed set (a fixture's own name is never rendered).
fn listener_label(name: &str) -> Option<&'static str> {
    match name {
        "consumer" => Some("consumer"),
        "device" => Some("device"),
        _ => None,
    }
}

/// One listener series: name, type, help, and its value from a snapshot.
type ListenerFamily = (
    &'static str,
    &'static str,
    &'static str,
    fn(&tunnel_transport::ListenerFairnessSnapshot) -> u64,
);

/// Public listener pressure and connection turnover (task row M6-C193), one
/// sample per listener in the closed set `consumer`, `device`.
fn render_listener_fairness(
    out: &mut Writer,
    listeners: &[tunnel_transport::ListenerFairnessSnapshot],
) {
    let labelled: Vec<_> = listeners
        .iter()
        .filter_map(|listener| listener_label(listener.listener).map(|label| (label, listener)))
        .collect();
    let families: [ListenerFamily; 7] = [
        (
            "tunnel_relay_listener_under_pressure",
            "gauge",
            "1 while a connection reached the public listener with every permit held within the last second, else 0.",
            |listener| u64::from(listener.under_pressure),
        ),
        (
            "tunnel_relay_listener_pressure_episodes_total",
            "counter",
            "Pressure episodes begun on the public listener: a connection over the limit after at least one second without one.",
            |listener| listener.pressure_episodes,
        ),
        (
            "tunnel_relay_listener_capacity_refusals_total",
            "counter",
            "Connections the public listener answered 503 CONNECTION_LIMIT (M6-C153).",
            |listener| listener.capacity_refusals,
        ),
        (
            "tunnel_relay_listener_fairness_handoffs_total",
            "counter",
            "Connections over the public listener's limit served with a permit freed while they waited (M6-C193).",
            |listener| listener.handoffs,
        ),
        (
            "tunnel_relay_listener_fairness_recycled_total",
            "counter",
            "Served keep-alive connections closed after a response to turn their permit over while the listener was under pressure (M6-C193).",
            |listener| listener.recycled,
        ),
        (
            "tunnel_relay_listener_made_room_total",
            "counter",
            "Connections closed for a new one on a full public listener before they had shown who they are from (M6-C946).",
            |listener| listener.made_room,
        ),
        (
            "tunnel_relay_listener_untaken_answers_total",
            "counter",
            "Connections closed on the full public listener with an answer that the client had stopped taking, such as a paused download (M6-C946).",
            |listener| listener.untaken_answers,
        ),
    ];
    for (name, kind, help, value) in families {
        out.family(name, kind, help);
        for (label, listener) in &labelled {
            out.sample(name, &[("listener", label)], value(listener));
        }
    }
}

/// The clock-offset check's state and counters (M7-C175).
pub(crate) struct ClockOffsetMetrics {
    pub(crate) ready: bool,
    /// Local minus Redis, in milliseconds; `None` before the first
    /// measurement.
    pub(crate) offset_ms: Option<i64>,
    pub(crate) measurements: u64,
    pub(crate) failures: u64,
}

/// The authority check's state and counters (M6-C67).
pub(crate) struct AuthorityMetrics {
    pub(crate) ready: bool,
    pub(crate) checks: u64,
    pub(crate) failures: BTreeMap<&'static str, u64>,
}

struct Writer(String);

impl Writer {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &'static str)], value: u64) {
        self.0.push_str(name);
        if !labels.is_empty() {
            self.0.push('{');
            for (index, (key, label)) in labels.iter().enumerate() {
                if index > 0 {
                    self.0.push(',');
                }
                let _ = write!(self.0, "{key}=\"{label}\"");
            }
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {value}");
    }
}

fn gauge(out: &mut Writer, name: &str, help: &str, value: u64) {
    out.family(name, "gauge", help);
    out.sample(name, &[], value);
}

fn counter(out: &mut Writer, name: &str, help: &str, value: u64) {
    out.family(name, "counter", help);
    out.sample(name, &[], value);
}

/// Every label `runtime::phase_name` can produce, in protocol order.
const ROTATION_PHASES: [&str; 9] = [
    "active",
    "preparing",
    "quiescing",
    "draining",
    "committing",
    "retiring",
    "aborting",
    "recovering",
    "closed",
];

fn usize_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// The owner's admission hold across a data-rotation freeze (task row M3-15),
/// from [`crate::RotationFreezeHoldSnapshot`].  Every held OPEN leaves the
/// hold through exactly one `released_total{outcome}`, `refused_total{reason=
/// "after_bound"}` or `cancelled_total` sample, so an operator can check
/// `held_total == current + released + refused(after_bound) + cancelled`.
/// Every label value is a fixed word; the snapshot carries no identifier.
fn render_rotation_freeze_hold(out: &mut Writer, hold: &crate::RotationFreezeHoldSnapshot) {
    counter(
        out,
        "tunnel_relay_rotation_freeze_hold_held_total",
        "New consumer OPENs held at the owner across a data-rotation freeze.",
        hold.held,
    );
    gauge(
        out,
        "tunnel_relay_rotation_freeze_hold_current",
        "OPENs in the rotation-freeze hold now.",
        hold.currently_held,
    );
    counter(
        out,
        "tunnel_relay_rotation_freeze_hold_admitted_total",
        "Held OPENs admitted once the hold ended.",
        hold.admitted_after_hold,
    );
    out.family(
        "tunnel_relay_rotation_freeze_hold_released_total",
        "counter",
        "Held OPENs released, by what ended the hold.",
    );
    for (outcome, count) in [
        ("commit", hold.released_on_commit),
        ("abort", hold.released_on_abort),
        ("recovery", hold.released_on_recovery),
        ("session_loss", hold.released_on_session_loss),
    ] {
        out.sample(
            "tunnel_relay_rotation_freeze_hold_released_total",
            &[("outcome", outcome)],
            count,
        );
    }
    counter(
        out,
        "tunnel_relay_rotation_freeze_hold_released_with_deferred_writes_total",
        "Hold releases that found deferred writes still queued on the session.",
        hold.released_with_deferred_writes,
    );
    out.family(
        "tunnel_relay_rotation_freeze_hold_refused_total",
        "counter",
        "OPENs the hold refused, not_dispatched: ROTATION_FREEZE when held past its bound or never held because the hold was full; revocation when the consumer's grant was revoked while held.",
    );
    for (reason, count) in [
        ("after_bound", hold.refused_after_bound),
        ("hold_full", hold.refused_hold_full),
        ("revocation", hold.refused_on_revocation),
    ] {
        out.sample(
            "tunnel_relay_rotation_freeze_hold_refused_total",
            &[("reason", reason)],
            count,
        );
    }
    counter(
        out,
        "tunnel_relay_rotation_freeze_hold_cancelled_total",
        "Held OPENs whose consumer went away during the hold.",
        hold.cancelled,
    );
    gauge(
        out,
        "tunnel_relay_rotation_freeze_hold_max_wait_ms",
        "The longest any OPEN spent in the rotation-freeze hold, in milliseconds.",
        hold.max_hold_wait_ms,
    );
}

/// When each certificate this process serves stops being valid
/// (`crate::certificate_expiry`).  Only certificates it loaded appear, so a
/// relay without `[cluster]` has no `peer` series.
fn render_certificates(out: &mut Writer) {
    let observed: Vec<_> = crate::certificate_expiry::ServingCertificate::ALL
        .into_iter()
        .filter_map(|certificate| Some((certificate.name(), certificate.not_after()?)))
        .collect();
    if observed.is_empty() {
        return;
    }
    out.family(
        "tunnel_relay_certificate_not_after_seconds",
        "gauge",
        "When a certificate this relay serves stops being valid, in seconds since the Unix epoch. Clients refuse new handshakes after it; the relay keeps running.",
    );
    for (name, not_after) in observed {
        out.sample(
            "tunnel_relay_certificate_not_after_seconds",
            &[("certificate", name)],
            u64::try_from(not_after).unwrap_or(0),
        );
    }
}

/// Calls that found the relay full.  Each ends with one `outcome`.
fn render_call_waits(out: &mut Writer, waits: &LineTotals) {
    gauge(
        out,
        "tunnel_relay_call_wait_current",
        "Calls waiting for one of this relay's places now.",
        waits.current,
    );
    out.family(
        "tunnel_relay_call_wait_total",
        "counter",
        "Calls that found this relay full, by how the wait ended.",
    );
    for (outcome, total) in LineOutcome::ALL.into_iter().zip(waits.outcomes) {
        out.sample(
            "tunnel_relay_call_wait_total",
            &[("outcome", outcome.label())],
            total,
        );
    }
}

/// Proxy calls that found their exit full.  Each ends with one `outcome`.
/// The histogram leaves out calls that were refused without a wait.
fn render_exit_waits(out: &mut Writer, waits: &ExitWaitTotals) {
    gauge(
        out,
        "tunnel_relay_exit_wait_current",
        "HTTP proxy calls waiting for a full exit now.",
        waits.current,
    );
    out.family(
        "tunnel_relay_exit_wait_total",
        "counter",
        "HTTP proxy calls that found their exit full, by how the wait ended.",
    );
    for (outcome, total) in WaitOutcome::ALL.into_iter().zip(waits.outcomes) {
        out.sample(
            "tunnel_relay_exit_wait_total",
            &[("outcome", outcome.label())],
            total,
        );
    }
    out.family(
        "tunnel_relay_exit_wait_milliseconds",
        "histogram",
        "How long HTTP proxy calls waited for a full exit, without calls refused at once.",
    );
    let mut count = 0;
    for (bound, total) in waits.histogram() {
        out.sample(
            "tunnel_relay_exit_wait_milliseconds_bucket",
            &[("le", bound)],
            total,
        );
        count = total;
    }
    out.sample(
        "tunnel_relay_exit_wait_milliseconds_sum",
        &[],
        waits.microseconds / 1_000,
    );
    out.sample("tunnel_relay_exit_wait_milliseconds_count", &[], count);
}

/// Replacement data connections that the owner warmed or did not warm.
fn render_warm_candidates(out: &mut Writer, warm: &crate::actor::WarmCandidateCounters) {
    counter(
        out,
        "tunnel_relay_warm_candidates_started_total",
        "Replacement data connections this relay began to warm.",
        warm.started,
    );
    out.family(
        "tunnel_relay_warm_candidates_ended_total",
        "counter",
        "Warmed replacement data connections, by what ended the warming.",
    );
    for (outcome, total) in [
        ("both_done", warm.both_done),
        ("bound_expired", warm.bound_expired),
        ("ended_early", warm.ended_early),
    ] {
        out.sample(
            "tunnel_relay_warm_candidates_ended_total",
            &[("outcome", outcome)],
            total,
        );
    }
    out.family(
        "tunnel_relay_warm_candidates_skipped_total",
        "counter",
        "Replacement data connections this relay did not warm, by reason.",
    );
    for (reason, total) in [
        ("not_negotiated", warm.skipped_not_negotiated),
        ("forwarded", warm.skipped_forwarded),
        ("carrier", warm.skipped_carrier),
        ("sample", warm.skipped_sample),
        ("quiet", warm.skipped_quiet),
        ("time", warm.skipped_time),
        ("permits", warm.skipped_permits),
        ("control_queue", warm.skipped_control_queue),
    ] {
        out.sample(
            "tunnel_relay_warm_candidates_skipped_total",
            &[("reason", reason)],
            total,
        );
    }
    counter(
        out,
        "tunnel_relay_warm_candidates_slow_ramps_total",
        "Relay-to-exit warming ramps that stopped short because rounds were slow.",
        warm.slow_ramps,
    );
    out.family(
        "tunnel_relay_warm_candidates_filler_bytes_total",
        "counter",
        "Filler bytes on replacement data connections. They carry no request data.",
    );
    for (direction, total) in [
        ("sent", warm.filler_bytes_sent),
        ("received", warm.filler_bytes_received),
    ] {
        out.sample(
            "tunnel_relay_warm_candidates_filler_bytes_total",
            &[("direction", direction)],
            total,
        );
    }
}

/// How long the parts of a rotation freeze took. A sum and a count for each,
/// so a rate over them is an average.
fn render_rotation_freeze_times(out: &mut Writer, times: &crate::actor::RotationFreezeTimes) {
    let parts = [
        ("fence", times.fence),
        ("drain", times.drain),
        ("commit", times.commit),
        ("first_reply", times.first_reply),
    ];
    out.family(
        "tunnel_relay_rotation_freeze_ms_total",
        "counter",
        "Milliseconds that rotations spent in each part of the write freeze, and from the switch to the first reply.",
    );
    for (part, total) in parts {
        out.sample(
            "tunnel_relay_rotation_freeze_ms_total",
            &[("part", part)],
            total.ms,
        );
    }
    out.family(
        "tunnel_relay_rotation_freeze_parts_total",
        "counter",
        "Rotations counted in tunnel_relay_rotation_freeze_ms_total, by part.",
    );
    for (part, total) in parts {
        out.sample(
            "tunnel_relay_rotation_freeze_parts_total",
            &[("part", part)],
            total.count,
        );
    }
    let unfinished = [
        ("aborted", times.aborted),
        ("recovery", times.recovery),
        ("session_ended", times.session_ended),
    ];
    out.family(
        "tunnel_relay_rotation_freeze_unfinished_ms_total",
        "counter",
        "Milliseconds that rotations held writes before they ended without a switch, by outcome.",
    );
    for (outcome, total) in unfinished {
        out.sample(
            "tunnel_relay_rotation_freeze_unfinished_ms_total",
            &[("outcome", outcome)],
            total.ms,
        );
    }
    out.family(
        "tunnel_relay_rotation_freeze_unfinished_total",
        "counter",
        "Rotations that held writes and ended without a switch, by outcome.",
    );
    for (outcome, total) in unfinished {
        out.sample(
            "tunnel_relay_rotation_freeze_unfinished_total",
            &[("outcome", outcome)],
            total.count,
        );
    }
}

/// What `device_tcp_slow_start = "until-loss"` did to accepted device sockets.
fn render_tcp_start(out: &mut Writer, counts: &tunnel_tcp_start::Snapshot) {
    let name = "tunnel_relay_tcp_start_total";
    out.family(
        name,
        "counter",
        "New TCP device sockets by what the slow start check decided: reno, or why the socket was left alone.",
    );
    for (result, count) in counts.results {
        out.sample(name, &[("result", result)], count);
    }
    let name = "tunnel_relay_tcp_start_handover_total";
    out.family(
        name,
        "counter",
        "TCP device sockets that went from Reno back to CUBIC, by reason.",
    );
    for (reason, count) in counts.handovers {
        out.sample(name, &[("reason", reason)], count);
    }
    counter(
        out,
        "tunnel_relay_tcp_start_undo_total",
        "Losses that the kernel took back while a TCP device socket was on Reno.",
        counts.undos,
    );
    gauge(
        out,
        "tunnel_relay_tcp_start_active",
        "TCP device sockets on Reno now.",
        counts.active,
    );
    counter(
        out,
        "tunnel_relay_tcp_start_lookup_failed_total",
        "Failed reads of a TCP device socket's state.",
        counts.lookups_failed,
    );
    counter(
        out,
        "tunnel_relay_tcp_start_set_failed_total",
        "Failed changes of a TCP device socket's algorithm.",
        counts.sets_failed,
    );
}

/// Body compression. Byte totals are for the whole process only: a pair for
/// one stream or tenant would show how well its content compressed.
fn render_body_zstd(
    out: &mut Writer,
    totals: &tunnel_http_bridge::BodyZstdTotals,
    outcomes: &crate::body_zstd::OutcomeTotals,
) {
    for (name, help, compress, expand) in [
        (
            "tunnel_relay_http_body_zstd_raw_bytes_total",
            "Original HTTP body bytes in BODY_ZSTD records. In a relay, compress is the request direction and expand the response. A process that also hosts an exit reports both together.",
            totals.compress_raw_bytes,
            totals.expand_raw_bytes,
        ),
        (
            "tunnel_relay_http_body_zstd_wire_bytes_total",
            "Bytes the same BODY_ZSTD records took on the wire: payload plus 8 bytes each.",
            totals.compress_wire_bytes,
            totals.expand_wire_bytes,
        ),
        (
            "tunnel_relay_http_body_zstd_records_total",
            "BODY_ZSTD records made or expanded.",
            totals.compress_records,
            totals.expand_records,
        ),
    ] {
        out.family(name, "counter", help);
        out.sample(name, &[("direction", "compress")], compress);
        out.sample(name, &[("direction", "expand")], expand);
    }
    let untried = [
        ("short_body", totals.untried_short_bodies),
        ("compressed_type", totals.untried_compressed_types),
        ("short_chunk", totals.untried_short_chunks),
        ("private", totals.untried_private_bodies),
    ];
    let misses = [
        ("little_saving", totals.misses_little_saving),
        ("over_ratio", totals.misses_over_ratio),
        ("compressor_failed", totals.misses_compressor_failed),
        ("unexpected_frame", totals.misses_unexpected_frame),
    ];
    let failures = [
        ("corrupt", totals.corrupt_failures),
        ("local", totals.local_failures),
        ("header", totals.header_failures),
        ("not_negotiated", totals.not_negotiated_failures),
    ];
    for (name, help, reasons) in [
        (
            "tunnel_relay_http_body_zstd_untried_total",
            "What was sent plain without trying it, on streams that agreed to BODY_ZSTD: bodies that declare under 512 bytes (short_body) or a compressed format (compressed_type), and chunks under 512 bytes (short_chunk).",
            untried.as_slice(),
        ),
        (
            "tunnel_relay_http_body_zstd_misses_total",
            "Pieces of an HTTP body that were tried and sent plain: they saved under a sixteenth (little_saving), shrank beyond the 32:1 limit (over_ratio), zstd failed here, usually for lack of memory (compressor_failed), or it wrote a frame the receiver would refuse (unexpected_frame).",
            &misses,
        ),
        (
            "tunnel_relay_http_body_zstd_failures_total",
            "Received BODY_ZSTD records that ended their call: a bad payload (corrupt), no decompressor in this process (local), a header that breaks a size or ratio limit (header), or a stream that did not agree to them (not_negotiated).",
            &failures,
        ),
    ] {
        out.family(name, "counter", help);
        for (reason, total) in reasons {
            out.sample(name, &[("reason", reason)], *total);
        }
    }
    out.family(
        "tunnel_relay_http_body_zstd_sessions_total",
        "counter",
        "Device sessions admitted, by whether BODY_ZSTD was selected or why not.",
    );
    for (outcome, total) in SessionOutcome::ALL.into_iter().zip(outcomes.sessions) {
        out.sample(
            "tunnel_relay_http_body_zstd_sessions_total",
            &[("outcome", outcome.label())],
            total,
        );
    }
    out.family(
        "tunnel_relay_http_body_zstd_streams_total",
        "counter",
        "HTTP OPENs queued, by whether BODY_ZSTD was selected or why not.",
    );
    for (outcome, total) in StreamOutcome::ALL.into_iter().zip(outcomes.streams) {
        out.sample(
            "tunnel_relay_http_body_zstd_streams_total",
            &[("outcome", outcome.label())],
            total,
        );
    }
    out.family(
        "tunnel_relay_http_body_zstd_hops_total",
        "counter",
        "HTTP streams forwarded between relays, by this relay's role and whether BODY_ZSTD was selected or why not.",
    );
    for (outcome, total) in HopOutcome::ALL.into_iter().zip(outcomes.hops) {
        let (role, label) = outcome.labels();
        out.sample(
            "tunnel_relay_http_body_zstd_hops_total",
            &[("role", role), ("outcome", label)],
            total,
        );
    }
}

/// Render one scrape.  Pure apart from the build and the certificate ends,
/// which are fixed once the process has started: identifiers in `input` are
/// only counted.
pub(crate) fn render(input: &MetricsInput<'_>) -> String {
    let mut out = Writer(String::with_capacity(4096));
    let snapshot = input.snapshot;

    out.family(
        "tunnel_relay_build_info",
        "gauge",
        "The relay build; always 1.",
    );
    out.sample(
        "tunnel_relay_build_info",
        &[
            ("version", crate::build_identity::VERSION),
            ("commit", crate::build_identity::COMMIT),
        ],
        1,
    );
    render_certificates(&mut out);
    gauge(
        &mut out,
        "tunnel_relay_ready",
        "1 while /readyz answers ready, else 0.",
        u64::from(input.ready),
    );
    if let Some(membership) = &input.membership {
        // M0-03: the post-bootstrap cause `/readyz` deliberately does not
        // carry. Every fixed code, zeros included, so the series never vary.
        out.family(
            "tunnel_relay_membership_readiness",
            "gauge",
            "1 for the cluster relay's current signed-membership readiness state, else 0.",
        );
        let current = membership.code();
        for code in crate::MembershipReadiness::CODES {
            out.sample(
                "tunnel_relay_membership_readiness",
                &[("state", code)],
                u64::from(code == current),
            );
        }
    }
    if let Some(authority) = &input.authority {
        gauge(
            &mut out,
            "tunnel_relay_authority_ready",
            "1 while the last bounded Redis authority check succeeded recently (single relay).",
            u64::from(authority.ready),
        );
        counter(
            &mut out,
            "tunnel_relay_authority_checks_total",
            "Redis authority checks run (single relay).",
            authority.checks,
        );
        out.family(
            "tunnel_relay_authority_check_failures_total",
            "counter",
            "Failed Redis authority checks by fixed failure class (single relay).",
        );
        for (class, count) in &authority.failures {
            out.sample(
                "tunnel_relay_authority_check_failures_total",
                &[("class", class)],
                *count,
            );
        }
    }

    if let Some(clock) = &input.clock {
        gauge(
            &mut out,
            "tunnel_relay_clock_offset_ready",
            "1 while the last measured clock offset from Redis is within the cluster clock-skew bound.",
            u64::from(clock.ready),
        );
        if let Some(offset_ms) = clock.offset_ms {
            out.family(
                "tunnel_relay_clock_offset_milliseconds",
                "gauge",
                "This relay's wall clock minus the Redis server clock at the last measurement.",
            );
            let _ = writeln!(out.0, "tunnel_relay_clock_offset_milliseconds {offset_ms}");
        }
        counter(
            &mut out,
            "tunnel_relay_clock_offset_measurements_total",
            "Clock offset measurements against the Redis server clock.",
            clock.measurements,
        );
        counter(
            &mut out,
            "tunnel_relay_clock_offset_measurement_failures_total",
            "Clock offset reads that failed or exceeded their deadline.",
            clock.failures,
        );
    }

    if let Some(fence) = &input.node_fence {
        gauge(
            &mut out,
            "tunnel_relay_node_fenced",
            "1 while another relay process of this node holds the node boot fence: this process has ended its sessions and is not ready.",
            u64::from(fence.phase == crate::node_fence::NodeFencePhase::Fenced),
        );
        counter(
            &mut out,
            "tunnel_relay_node_fence_refreshes_total",
            "Node boot fence refreshes the authority answered as still held.",
            fence.refreshes,
        );
        counter(
            &mut out,
            "tunnel_relay_node_fence_refresh_failures_total",
            "Node boot fence refreshes that failed or exceeded their deadline.",
            fence.refresh_failures,
        );
        counter(
            &mut out,
            "tunnel_relay_node_fence_recoveries_total",
            "Times this process served again after the fence that fenced it was gone.",
            fence.recoveries,
        );
    }

    if let Some(routes) = &input.peer_routes {
        out.family(
            "tunnel_relay_peer_connections",
            "gauge",
            "Connections to other relays that take new requests, by what they run over.",
        );
        for (transport, connections) in &routes.connections {
            out.sample(
                "tunnel_relay_peer_connections",
                &[("transport", transport)],
                *connections as u64,
            );
        }
        gauge(
            &mut out,
            "tunnel_relay_peer_routes_required",
            "Peer routes the current signed membership requires for readiness.",
            routes.required as u64,
        );
        gauge(
            &mut out,
            "tunnel_relay_peer_routes_reachable",
            "Required peer routes whose last authenticated probe succeeded.",
            routes.reachable as u64,
        );
        gauge(
            &mut out,
            "tunnel_relay_peer_routes_excused",
            "Required peer routes excused from readiness as absent: probe unanswered and the peer's liveness beacon confirmed absent. Excused routes are never routable.",
            routes.excused as u64,
        );
        gauge(
            &mut out,
            "tunnel_relay_peer_routes_excused_by_departure",
            "Of the excused required peer routes, those excused at once by the peer's graceful-departure marker instead of by absence confirmations.",
            routes.excused_by_departure as u64,
        );
        if let Some(liveness) = &routes.liveness {
            counter(
                &mut out,
                "tunnel_relay_beacon_writes_total",
                "Relay liveness beacon writes acknowledged by Redis.",
                liveness.beacon_writes,
            );
            counter(
                &mut out,
                "tunnel_relay_beacon_write_failures_total",
                "Relay liveness beacon writes that failed or exceeded their deadline; retried on the next period.",
                liveness.beacon_write_failures,
            );
            counter(
                &mut out,
                "tunnel_relay_beacon_read_failures_total",
                "Reads of a peer's liveness beacon that failed or exceeded their deadline; a failed read never excuses a peer.",
                liveness.beacon_read_failures,
            );
            counter(
                &mut out,
                "tunnel_relay_departures_published_total",
                "Graceful departures this relay process published once it owned nothing.",
                liveness.departures_published,
            );
            counter(
                &mut out,
                "tunnel_relay_departure_failures_total",
                "Graceful departure publications that failed or exceeded their deadline; peers fall back to absence confirmations.",
                liveness.departure_failures,
            );
            counter(
                &mut out,
                "tunnel_relay_peer_departures_observed_total",
                "Refresh passes on which a peer's graceful-departure marker excused its route at once.",
                liveness.peer_departures_observed,
            );
        }
    }

    let load = input.actor_load;
    counter(
        &mut out,
        "tunnel_relay_actor_commands_total",
        "Commands the relay actor has handled (every device and tenant share one actor).",
        load.commands,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_busy_microseconds_total",
        "Wall time the relay actor spent handling commands, in microseconds; its rate is a lower bound on the actor's busy fraction (only the command branch is timed).",
        load.busy_nanos / 1_000,
    );
    gauge(
        &mut out,
        "tunnel_relay_actor_queue_depth",
        "Commands waiting in the relay actor's bounded queue now.",
        load.queue_depth,
    );
    gauge(
        &mut out,
        "tunnel_relay_actor_queue_capacity",
        "The relay actor command queue's bound.",
        load.queue_capacity,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_policy_ticks_total",
        "Completed relay actor policy/maintenance ticks.",
        load.policy_ticks,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_policy_tick_microseconds_total",
        "Total wall time spent in completed relay actor policy/maintenance ticks, in microseconds.",
        load.policy_tick_nanos / 1_000,
    );
    gauge(
        &mut out,
        "tunnel_relay_actor_policy_tick_max_microseconds",
        "Maximum wall time of a completed relay actor policy/maintenance tick, in microseconds.",
        load.policy_tick_max_nanos / 1_000,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_maintenance_due_dispatches_total",
        "Authority maintenance dispatches that renew an owner lease or read back an uncertain owner write.",
        load.maintenance_due_dispatches,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_maintenance_identity_rechecks_total",
        "Authority maintenance dispatches that perform only an ordinary device identity recheck.",
        load.maintenance_identity_rechecks,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_maintenance_identity_lookup_errors_total",
        "Maintenance resolve_device lookups that returned an authority error.",
        load.maintenance_identity_lookup_errors,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_maintenance_identity_timeouts_total",
        "Maintenance resolve_device lookups that exceeded the authority deadline; included in identity lookup errors.",
        load.maintenance_identity_timeouts,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_maintenance_renew_errors_total",
        "Maintenance owner renewals that returned an authority error other than an unknown write outcome.",
        load.maintenance_renew_errors,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_maintenance_unknown_owner_writes_total",
        "Maintenance owner renewals whose write outcome was unknown.",
        load.maintenance_unknown_owner_writes,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_maintenance_unknown_owner_readbacks_total",
        "Successful authoritative owner readbacks that resolved an uncertain maintenance renewal.",
        load.maintenance_unknown_owner_readbacks,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_maintenance_authority_session_closures_total",
        "Live sessions closed from a maintenance authority result.",
        load.maintenance_authority_session_closures,
    );
    gauge(
        &mut out,
        "tunnel_relay_actor_maintenance_oldest_confirmed_lease_age_milliseconds",
        "Oldest confirmed owner lease age observed during the last policy tick, in milliseconds; unknown outcomes are excluded.",
        load.maintenance_oldest_confirmed_lease_age_millis,
    );
    gauge(
        &mut out,
        "tunnel_relay_actor_maintenance_queued",
        "Authority maintenance entries currently queued in the actor-owned backlog.",
        load.maintenance_queued,
    );
    gauge(
        &mut out,
        "tunnel_relay_actor_maintenance_in_flight",
        "Authority maintenance rounds currently in flight.",
        load.maintenance_in_flight,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_pauses_total",
        "Policy/maintenance ticks that came at least 5 s late, because the relay or its computer stood still.",
        load.pauses,
    );
    gauge(
        &mut out,
        "tunnel_relay_actor_longest_pause_milliseconds",
        "The longest such delay since the relay started, in milliseconds.",
        load.longest_pause_millis,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_stream_renewals_unanswered_total",
        "Renewals of an open stream's permission whose first read got no answer from the authority.",
        load.renewals_unanswered,
    );
    counter(
        &mut out,
        "tunnel_relay_actor_stream_renewals_answered_late_total",
        "Unanswered renewals for which a repeated read got the grant or a refusal in time; the others ended their stream for want of an answer.",
        load.renewals_answered_late,
    );

    render_listener_fairness(&mut out, &input.listeners);

    let sessions = &snapshot.sessions;
    gauge(
        &mut out,
        "tunnel_relay_device_sessions",
        "Live device sessions this relay owns.",
        sessions.count,
    );
    #[cfg(feature = "test-hooks")]
    if let Some(ready) = sessions.shard_ready {
        gauge(
            &mut out,
            "tunnel_relay_shard_admission_ready_sessions",
            "Nonrotating sessions eligible for a new OPEN before request and queue checks.",
            ready,
        );
    }
    gauge(
        &mut out,
        "tunnel_relay_device_sockets",
        "Control and data carriers attached to live sessions owned by this relay.",
        sessions.sockets,
    );
    gauge(
        &mut out,
        "tunnel_relay_device_socket_slots",
        "Live or reserved protocol slots on owned sessions, including pending preparation and retirement.",
        sessions.socket_slots,
    );
    gauge(
        &mut out,
        "tunnel_relay_device_ingress_permits_in_use",
        "Authenticated device socket permits held on local ingress across admission profiles.",
        load.device_ingress_permits,
    );
    gauge(
        &mut out,
        "tunnel_relay_device_ingress_permits_high_water",
        "Highest simultaneous local device ingress permit count since this relay handle started.",
        load.device_ingress_permits_high_water,
    );
    gauge(
        &mut out,
        "tunnel_relay_streams",
        "Logical streams on live sessions.",
        sessions.streams,
    );
    gauge(
        &mut out,
        "tunnel_relay_sessions_rotating",
        "Live sessions whose data socket is in a rotation phase other than active.",
        sessions.rotating,
    );
    // M6-06: which phase, not only "not active". Nine fixed labels, every
    // one always present, so a scrape can watch a session enter and leave a
    // phase and the series set never depends on state.
    out.family(
        "tunnel_relay_sessions_by_rotation_phase",
        "gauge",
        "Live sessions by data-socket rotation phase.",
    );
    for (phase, number) in ROTATION_PHASES.into_iter().zip(sessions.phases) {
        out.sample(
            "tunnel_relay_sessions_by_rotation_phase",
            &[("phase", phase)],
            number,
        );
    }
    gauge(
        &mut out,
        "tunnel_relay_sessions_owner_write_unknown",
        "Live sessions whose last owner-lease renewal has an unknown outcome.",
        sessions.unknown,
    );
    gauge(
        &mut out,
        "tunnel_relay_queue_bytes",
        "Bytes queued on live sessions.",
        sessions.queued,
    );
    gauge(
        &mut out,
        "tunnel_relay_replay_bytes",
        "Bytes retained for replay on live sessions.",
        sessions.replay,
    );
    counter(
        &mut out,
        "tunnel_relay_application_dispatches_total",
        "Application records accepted for dispatch to a device.",
        snapshot.lifetime_application_dispatches,
    );
    counter(
        &mut out,
        "tunnel_relay_control_registration_conflicts_total",
        "Device control sessions refused because the device already had an owner (owner_busy).",
        snapshot.control_registration_conflicts,
    );
    counter(
        &mut out,
        "tunnel_relay_consumer_write_timeouts_total",
        "Public response writes that timed out.",
        snapshot.consumer_write_timeouts,
    );
    counter(
        &mut out,
        "tunnel_relay_http_writer_parks_total",
        "HTTP-forward and filesystem stream chunks parked because the device writer queue was momentarily full (each chunk once).",
        snapshot.http_writer_parks,
    );
    counter(
        &mut out,
        "tunnel_relay_http_writer_reparks_total",
        "Retries that popped a parked chunk, found the device writer queue still full and parked it again.",
        snapshot.http_writer_reparks,
    );

    out.family(
        "tunnel_relay_http_cancel_refusals_total",
        "counter",
        "Required HTTP CANCELs refused before the control writer accepted them.",
    );
    for (reason, total) in crate::runtime::HTTP_CANCEL_REFUSALS
        .into_iter()
        .zip(snapshot.http_cancel_refusals)
    {
        out.sample(
            "tunnel_relay_http_cancel_refusals_total",
            &[("reason", reason)],
            total,
        );
    }
    out.family(
        "tunnel_relay_http_openings_total",
        "counter",
        "Queued HTTP OPENs by mode. Early data counts the reserved subset sending DATA before OPENED.",
    );
    for (mode, total) in ["ordinary", "reserved", "early_data"]
        .into_iter()
        .zip(snapshot.http_openings)
    {
        out.sample("tunnel_relay_http_openings_total", &[("mode", mode)], total);
    }
    out.family(
        "tunnel_relay_http_open_refusals_total",
        "counter",
        "Matched HTTP-forward OPEN refusals by fixed protocol refusal class.",
    );
    for (reason, total) in crate::runtime::HTTP_OPEN_REFUSALS
        .into_iter()
        .zip(snapshot.http_open_refusals)
    {
        out.sample(
            "tunnel_relay_http_open_refusals_total",
            &[("reason", reason)],
            total,
        );
    }
    out.family(
        "tunnel_relay_http_reclamation_total",
        "counter",
        "HTTP journal slots released by exits, matched batches and waits including repeat checks at capacity.",
    );
    for (event, total) in ["released", "batches", "waits"]
        .into_iter()
        .zip(snapshot.http_reclamation)
    {
        out.sample(
            "tunnel_relay_http_reclamation_total",
            &[("event", event)],
            total,
        );
    }
    out.family(
        "tunnel_relay_http_initial_response_windows_total",
        "counter",
        "HTTP OPENs queued by initial response window in KiB (le128 includes all smaller grants).",
    );
    for (size, total) in ["le128", "256", "512", "1024"]
        .into_iter()
        .zip(snapshot.http_initial_response_windows)
    {
        out.sample(
            "tunnel_relay_http_initial_response_windows_total",
            &[("window_kib", size)],
            total,
        );
    }
    out.family(
        "tunnel_relay_http_delayed_credit_bytes_total",
        "counter",
        "Previously delayed HTTP and 9P response bytes newly credited by a later read, a command retry or a maintenance or activation sweep.",
    );
    for (trigger, total) in ["read", "command", "sweep"]
        .into_iter()
        .zip(snapshot.http_delayed_credit_bytes)
    {
        out.sample(
            "tunnel_relay_http_delayed_credit_bytes_total",
            &[("trigger", trigger)],
            total,
        );
    }
    counter(
        &mut out,
        "tunnel_relay_http_proxy_local_heads_total",
        "HTTP proxy response heads received from an exit owned by this relay.",
        input.local_proxy.heads,
    );
    out.family(
        "tunnel_relay_http_proxy_local_stage_microseconds_total",
        "counter",
        "Cumulative microseconds by stage for local HTTP proxy response heads.",
    );
    for (stage, total) in crate::http_forward_diagnostics::HTTP_PROXY_LOCAL_STAGES
        .into_iter()
        .zip(input.local_proxy.stage_microseconds)
    {
        out.sample(
            "tunnel_relay_http_proxy_local_stage_microseconds_total",
            &[("stage", stage)],
            total,
        );
    }

    render_exit_waits(&mut out, &input.exit_waits);
    render_call_waits(&mut out, &input.call_waits);
    if let Some(tcp_start) = &input.tcp_start {
        render_tcp_start(&mut out, tcp_start);
    }
    render_body_zstd(&mut out, &input.body_zstd, &input.body_zstd_outcomes);
    render_rotation_freeze_hold(&mut out, &snapshot.rotation_freeze_hold);
    render_warm_candidates(&mut out, &snapshot.warm_candidates);
    render_rotation_freeze_times(&mut out, &snapshot.rotation_freeze_times);

    out.family(
        "tunnel_relay_consumer_refusals_total",
        "counter",
        "Refused consumer requests by fixed route and stage (process-wide).",
    );
    for ((route, stage), count) in &input.consumer_refusals {
        out.sample(
            "tunnel_relay_consumer_refusals_total",
            &[("route", route), ("stage", stage)],
            *count,
        );
    }

    #[cfg(feature = "tls-refusal-diagnostics")]
    {
        out.family(
            "tunnel_relay_tls_handshakes_refused_total",
            "counter",
            "Classified TLS handshake refusals on public listeners, including suppressed log lines (process-wide).",
        );
        for &(listener, reason, count) in &input.tls_refusals {
            if let Some(listener) = listener_label(listener) {
                out.sample(
                    "tunnel_relay_tls_handshakes_refused_total",
                    &[("listener", listener), ("reason", reason)],
                    count,
                );
            }
        }
    }

    out.family(
        "tunnel_relay_late_resets_total",
        "counter",
        "RESETs acknowledged for a stream that was already reclaimed; only an exit node from before T3C-40 sends them.",
    );
    out.sample("tunnel_relay_late_resets_total", &[], input.late_resets);

    if !input.public_edge.is_empty() {
        out.family(
            "tunnel_relay_public_edge_total",
            "counter",
            "Requests to public addresses that the relay answered itself, by the agent-uplink-error it gave, or sent to the service again (process-wide).",
        );
        for (outcome, count) in &input.public_edge {
            out.sample(
                "tunnel_relay_public_edge_total",
                &[("outcome", outcome)],
                *count,
            );
        }
    }

    if !input.public_refusals.is_empty() {
        out.family(
            "tunnel_relay_public_refusals_total",
            "counter",
            "Refused steps of signing in and joining at public tenants, by fixed step and reason (process-wide).",
        );
        for (step, reason, count) in &input.public_refusals {
            out.sample(
                "tunnel_relay_public_refusals_total",
                &[("step", step), ("reason", reason)],
                *count,
            );
        }
    }

    if !input.managed_devices.is_empty() {
        out.family(
            "tunnel_relay_public_managed_devices_total",
            "counter",
            "Managed device checks of public tenants by fixed outcome (process-wide).",
        );
        for (outcome, count) in &input.managed_devices {
            out.sample(
                "tunnel_relay_public_managed_devices_total",
                &[("outcome", outcome)],
                *count,
            );
        }
    }

    out.family(
        "tunnel_relay_peer_faults_total",
        "counter",
        "Peer faults this relay observed, by fixed dispatch stage.",
    );
    for (stage, count) in &snapshot.stage_counts {
        out.sample(
            "tunnel_relay_peer_faults_total",
            &[("stage", stage)],
            *count,
        );
    }
    out.family(
        "tunnel_relay_peer_fault_causes_total",
        "counter",
        "Peer faults this relay observed, by fixed cause.",
    );
    for (cause, count) in &snapshot.cause_counts {
        out.sample(
            "tunnel_relay_peer_fault_causes_total",
            &[("cause", cause)],
            *count,
        );
    }
    out.0
}

#[derive(Clone)]
struct MetricsState {
    handle: RelayHandle,
    peer: Option<Arc<PeerRuntime>>,
    checks: ReadinessChecks,
    tcp_start: TcpStart,
    scrape: Arc<Semaphore>,
}

/// The private metrics router: `GET /metrics` only.
pub(crate) fn router(
    handle: RelayHandle,
    peer: Option<Arc<PeerRuntime>>,
    checks: ReadinessChecks,
    tcp_start: TcpStart,
) -> Router {
    Router::new()
        .route("/metrics", get(scrape))
        .with_state(MetricsState {
            handle,
            peer,
            checks,
            tcp_start,
            scrape: Arc::new(Semaphore::new(1)),
        })
}

async fn scrape(State(state): State<MetricsState>) -> Response {
    let Ok(_permit) = state.scrape.try_acquire() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "scrape in progress\n").into_response();
    };
    let Ok(Ok(snapshot)) =
        tokio::time::timeout(SNAPSHOT_DEADLINE, state.handle.metrics_snapshot()).await
    else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "relay snapshot unavailable\n",
        )
            .into_response();
    };
    let ready = crate::health::relay_ready(state.peer.as_ref(), &state.checks);
    let clock = state.checks.clock.as_ref().map(|clock| ClockOffsetMetrics {
        ready: clock.is_ready(),
        offset_ms: clock.offset_ms(),
        measurements: clock.measurements(),
        failures: clock.failures(),
    });
    let authority = state
        .checks
        .authority
        .as_ref()
        .map(|authority| AuthorityMetrics {
            ready: authority.is_ready(),
            checks: authority.checks(),
            failures: authority.failures(),
        });
    let membership = state
        .peer
        .as_ref()
        .and_then(|peer| peer.membership_readiness());
    let connections = match &state.peer {
        Some(peer) => peer.connections_by_transport().await,
        None => Vec::new(),
    };
    let peer_routes = state.peer.as_ref().and_then(|peer| {
        let readiness = peer.peer_readiness()?.snapshot();
        Some(PeerRouteMetrics {
            connections,
            required: readiness.required_routes,
            reachable: readiness.reachable_routes,
            excused: readiness.excused_routes,
            excused_by_departure: readiness.excused_by_departure_routes,
            liveness: peer.relay_liveness().map(|liveness| liveness.diagnostics()),
        })
    });
    #[cfg_attr(not(feature = "t3-connect"), expect(unused_mut))]
    let mut body = render(&MetricsInput {
        ready,
        authority,
        clock,
        node_fence: state
            .checks
            .node_fence
            .as_ref()
            .map(|fence| fence.diagnostics()),
        membership,
        snapshot: &snapshot,
        local_proxy: state.handle.http_forward_diagnostics().local_proxy_totals(),
        late_resets: state.handle.http_forward_diagnostics().late_resets(),
        call_waits: state
            .handle
            .http_forward_diagnostics()
            .call_waits()
            .totals(),
        exit_waits: state
            .handle
            .http_forward_diagnostics()
            .exit_waits()
            .totals(),
        body_zstd: tunnel_http_bridge::body_zstd_totals(),
        body_zstd_outcomes: state.handle.http_forward_diagnostics().body_zstd().totals(),
        consumer_refusals: consumer_refusals(),
        #[cfg(feature = "tls-refusal-diagnostics")]
        tls_refusals: tunnel_transport::tls_refusals(),
        managed_devices: managed_devices(),
        public_edge: public_edge(),
        public_refusals: public_refusals(),
        actor_load: state.handle.actor_load(),
        listeners: tunnel_transport::listener_fairness(),
        tcp_start: state
            .tcp_start
            .is_configured()
            .then(|| state.tcp_start.snapshot()),
        peer_routes,
    });
    #[cfg(feature = "t3-connect")]
    body.push_str(&render_sealed_push(&t3_connect::sealed_push_metrics()));
    ([(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response()
}

/// Encrypted alerts that T3 Connect passed on (task row T3C-23), for all
/// tenants together.  Every label is a fixed word or a bucket's bound.
#[cfg(feature = "t3-connect")]
fn render_sealed_push(metrics: &t3_connect::SealedPushMetrics) -> String {
    const OUTCOMES: &str = "tunnel_relay_t3_connect_sealed_push_total";
    let mut out = Writer(String::new());
    out.family(
        OUTCOMES,
        "counter",
        "Encrypted phone alerts from linked machines, by what became of them.",
    );
    for (outcome, count) in &metrics.outcomes {
        out.sample(OUTCOMES, &[("outcome", outcome)], *count);
    }
    out.family(
        "tunnel_relay_t3_connect_push_gateway_milliseconds",
        "histogram",
        "How long push gateways took to answer.",
    );
    for (bound, count) in &metrics.gateway_calls {
        out.sample(
            "tunnel_relay_t3_connect_push_gateway_milliseconds_bucket",
            &[("le", bound)],
            *count,
        );
    }
    out.sample(
        "tunnel_relay_t3_connect_push_gateway_milliseconds_sum",
        &[],
        metrics.gateway_milliseconds,
    );
    out.sample(
        "tunnel_relay_t3_connect_push_gateway_milliseconds_count",
        &[],
        metrics.gateway_calls.last().map_or(0, |(_, count)| *count),
    );
    out.0
}

#[cfg(test)]
#[path = "metrics_tests.rs"]
mod tests;
