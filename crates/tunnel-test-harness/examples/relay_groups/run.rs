use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

use serde_json::json;
use tokio::{sync::mpsc, task::JoinHandle, time::sleep};
use tokio_util::sync::CancellationToken;
use tunnel_test_harness::{FixturePki, OidcFixture};

use super::{
    exits::{self, Exit, Placement, Targets},
    group::{Group, Shared, metrics, private_directory, value},
    hold::{Holder, Plan},
    load::{self, Caller, Sample},
    machines,
    script::{self, Witness},
    streams::{self, Front, Users},
};

pub type Outcome<T = ()> = Result<T, String>;

const USAGE: &str = "relay_groups [--groups 1] [--relays 3] [--exits 100 (in each group)] \
[--rps 0 (in all)] [--seconds 60 (at least 2)] [--transport websocket|masque|masque-h2] \
[--placement any|same|fixed|direct (with processes)] [--stop none|term|kill|roll|redis|pause:MILLISECONDS|script (steps on stdin)] [--connect-rate 100] \
[--processes 0 (that hold the exits; 0 is this one)] [--shares 1,1,1 (of the exits, for each relay)] \
[--patience 15 (seconds until a caller leaves)] [--samples FILE] [--witness FILE] [--held 0 (exits that connect only by a step)] [--redis-ports 0,0,0 (a way to Redis for each relay)] \
[--peer-network loopback|linked (over scripts/relay-link.c)] [--relay-settings TOML] [--cluster-settings TOML] [--ready-seconds 90] \
[--binaries target/release] [--directory NEW_DIRECTORY] \
[--t3 0 (machines in each group, held by a process)] [--users 0 (of uploads, downloads and calls each, and four times \
as many WebSockets, to exits and to machines)] [--first-binaries DIRECTORY (what runs before `--stop roll`)] \
[--holder PROGRAM (this one of another version, for the processes)] [--between 10 (seconds after each relay)] \
[--websockets no|yes (through exits, which older versions refuse)]";

pub struct Options {
    pub groups: usize,
    pub relays: usize,
    pub exits: usize,
    pub rps: usize,
    pub seconds: u64,
    pub transport: String,
    pub placement: Placement,
    pub stop: String,
    pub connect_rate: usize,
    pub processes: usize,
    pub shares: Vec<u32>,
    pub relay_settings: String,
    pub cluster_settings: String,
    pub patience: u64,
    pub samples: String,
    /// Where to write who owned each exit, where its sessions went and what
    /// its origin served.
    pub witness: String,
    /// How many exits only connect when a step says so.
    pub held: usize,
    pub redis_ports: Vec<u16>,
    pub linked: bool,
    pub ready_seconds: u64,
    pub binaries: PathBuf,
    pub first_binaries: PathBuf,
    pub holder: Option<PathBuf>,
    pub machines: usize,
    pub users: usize,
    pub between: u64,
    pub websockets: bool,
    pub directory: Option<PathBuf>,
}

impl Options {
    fn read() -> Outcome<Self> {
        let mut given = BTreeMap::new();
        let mut arguments = std::env::args().skip(1);
        while let Some(flag) = arguments.next() {
            let value = arguments.next().ok_or(USAGE)?;
            given.insert(flag, value);
        }
        let mut take =
            |flag: &str, usual: &str| given.remove(flag).unwrap_or_else(|| usual.to_owned());
        let number = |text: String| text.parse::<usize>().map_err(|_| USAGE.to_owned());
        let relays = number(take("--relays", "3"))?;
        let shares = take("--shares", &vec!["1"; relays].join(","));
        let shares = shares.split(',').map(|it| it.parse().map_err(|_| USAGE));
        let redis_ports = take("--redis-ports", &vec!["0"; relays].join(","));
        let redis_ports = redis_ports
            .split(',')
            .map(|it| it.parse().map_err(|_| USAGE));
        let binaries = take("--binaries", "target/release");
        let options = Self {
            groups: number(take("--groups", "1"))?,
            relays,
            processes: number(take("--processes", "0"))?,
            shares: shares.collect::<Result<_, _>>()?,
            exits: number(take("--exits", "100"))?,
            rps: number(take("--rps", "0"))?,
            seconds: number(take("--seconds", "60"))? as u64,
            transport: take("--transport", "websocket"),
            placement: match take("--placement", "any").as_str() {
                "any" => Placement::Any,
                "same" => Placement::Same,
                "fixed" => Placement::Fixed,
                "direct" => Placement::Direct,
                _ => return Err(USAGE.to_owned()),
            },
            stop: take("--stop", "none"),
            connect_rate: number(take("--connect-rate", "100"))?.max(1),
            relay_settings: take("--relay-settings", ""),
            cluster_settings: take("--cluster-settings", ""),
            patience: number(take("--patience", "15"))? as u64,
            samples: take("--samples", ""),
            witness: take("--witness", ""),
            held: take("--held", "0").parse().map_err(|_| USAGE)?,
            redis_ports: redis_ports.collect::<Result<_, _>>()?,
            linked: take("--peer-network", "loopback") == "linked",
            ready_seconds: number(take("--ready-seconds", "90"))? as u64,
            first_binaries: take("--first-binaries", &binaries).into(),
            binaries: binaries.into(),
            holder: Some(take("--holder", ""))
                .filter(|it| !it.is_empty())
                .map(PathBuf::from),
            machines: number(take("--t3", "0"))?,
            users: number(take("--users", "0"))?,
            websockets: match take("--websockets", "no").as_str() {
                "yes" => true,
                "no" => false,
                _ => return Err(USAGE.to_owned()),
            },
            between: number(take("--between", "10"))? as u64,
            directory: Some(take("--directory", ""))
                .filter(|it| !it.is_empty())
                .map(PathBuf::from),
        };
        if options.stop == "roll"
            && (options.exits == 0 || (options.rps == 0 && options.users == 0))
        {
            return Err("--stop roll requires exits and positive --rps or --users".to_owned());
        }
        if given.is_empty()
            && options.groups > 0
            && options.held <= options.exits
            && options.relays > 0
            && options.shares.len() == options.relays
            && options.redis_ports.len() == options.relays
            // Half of the time comes before the stop, and is divided by.
            && options.seconds >= 2
            && (options.placement != Placement::Direct || options.processes > 0)
        {
            Ok(options)
        } else {
            Err(USAGE.to_owned())
        }
    }
}

fn jwks(oidc: &OidcFixture) -> String {
    let encode = |bytes: &[u8]| {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        URL_SAFE_NO_PAD.encode(bytes)
    };
    json!({"keys": [{"kid": oidc.key_id, "kty": "RSA", "alg": "RS256",
        "n": encode(oidc.public_modulus()), "e": encode(oidc.public_exponent())}]})
    .to_string()
}

fn say(event: &str, facts: serde_json::Value) {
    println!("{}", json!({"event": event, "facts": facts}));
}

fn shared(directory: PathBuf) -> Outcome<Shared> {
    let text = |error: tunnel_test_harness::HarnessError| error.to_string();
    private_directory(&directory)?;
    let shared = Shared {
        pki: FixturePki::new().map_err(text)?,
        classical: FixturePki::new_classical().map_err(text)?,
        oidc: OidcFixture::new("https://relay-groups.invalid", "agent-tunnel").map_err(text)?,
        directory: directory
            .canonicalize()
            .map_err(|error| error.to_string())?,
    };
    let server = shared.pki.issue_server("relay-groups").map_err(text)?;
    let redis = shared
        .classical
        .issue_server("relay-groups-redis")
        .map_err(text)?;
    for (name, content) in [
        ("server-ca.pem", &shared.pki.server_ca.certificate_pem),
        ("device-ca.pem", &shared.pki.device_ca.certificate_pem),
        ("peer-ca.pem", &shared.pki.peer_ca.certificate_pem),
        ("server.pem", &server.certificate_pem),
        ("server.key", &server.private_key_pem),
        ("redis-ca.pem", &shared.classical.server_ca.certificate_pem),
        ("redis.pem", &redis.certificate_pem),
        ("redis.key", &redis.private_key_pem),
        ("jwks.json", &jwks(&shared.oidc)),
    ] {
        shared.write(name, content.as_bytes())?;
    }
    Ok(shared)
}

/// How many relays of each group say that they are ready.
async fn ready_relays(groups: &[Group]) -> Vec<usize> {
    let mut ready = Vec::new();
    for group in groups {
        let answers = group.relays.iter().map(metrics);
        let answers = futures_util::future::join_all(answers).await;
        let is_ready = |answer: &Option<Vec<(String, f64)>>| {
            answer
                .as_ref()
                .is_some_and(|it| value(it, "tunnel_relay_ready") >= 1.0)
        };
        ready.push(answers.iter().filter(|answer| is_ready(answer)).count());
    }
    ready
}

/// Of each group's relays, sums of the series that say how the load spreads.
async fn spread(group: &Group) -> serde_json::Value {
    let answers = group.relays.iter().map(metrics);
    let answers = futures_util::future::join_all(answers).await;
    let each = |name: &str| -> Vec<u64> {
        let values = answers.iter().flatten().map(|answer| value(answer, name));
        values.map(|it| it as u64).collect()
    };
    json!({
        "sessions": each("tunnel_relay_device_sessions"),
        "peer_routes_reachable": each("tunnel_relay_peer_routes_reachable"),
    })
}

fn up(exits: &[Vec<Arc<Exit>>]) -> Vec<usize> {
    let ready = |group: &Vec<Arc<Exit>>| group.iter().filter(|it| it.ready.load(Relaxed)).count();
    exits.iter().map(ready).collect()
}

/// How many ports the load balancer has.
fn slots(options: &Options) -> usize {
    match options.placement {
        // More than one, because the kernel drops what a busy port's small
        // buffer has no room for, and QUIC pays for that.
        Placement::Any => (options.exits / 100).clamp(1, 64),
        // Enough that the exits of one relay spread over all others.
        Placement::Direct | Placement::Fixed => 1,
        Placement::Same => (options.relays * 32).min(options.exits),
    }
}

fn part(sorted: &[u64], percent: usize) -> f64 {
    let index = (sorted.len() * percent).div_ceil(100).saturating_sub(1);
    sorted.get(index).map_or(0.0, |it| *it as f64 / 1_000.0)
}

/// What came of the requests that ended in a span, beside how many were due in
/// it.  When answers come late the two differ, and what ended says little
/// about what was asked.
fn summary(samples: &[Sample], from: u64, to: u64, group: Option<usize>) -> serde_json::Value {
    let of_group = |it: &&Sample| group.is_none_or(|group| it.group == group);
    let span = from..to;
    let offered = samples.iter().filter(of_group);
    let offered = offered.filter(|it| span.contains(&it.offered_at)).count();
    let chosen: Vec<_> = samples
        .iter()
        .filter(of_group)
        .filter(|it| span.contains(&it.at))
        .collect();
    let mut micros: Vec<_> = chosen
        .iter()
        .filter(|it| it.status == 200)
        .map(|it| it.micros)
        .collect();
    micros.sort_unstable();
    let mut waits: Vec<_> = chosen
        .iter()
        .filter(|it| it.status != 200)
        .map(|it| it.micros)
        .collect();
    waits.sort_unstable();
    let mut failed = BTreeMap::new();
    for sample in chosen.iter().filter(|it| it.status != 200) {
        *failed
            .entry(format!("{} {}", sample.status, sample.refusal))
            .or_insert(0) += 1;
    }
    let seconds = (to.saturating_sub(from)) as f64 / 1_000.0;
    json!({
        "seconds": seconds, "offered": offered, "ended": chosen.len(), "answered": micros.len(),
        "per_second": (micros.len() as f64 / seconds.max(0.001)).round(),
        "p50_ms": part(&micros, 50), "p95_ms": part(&micros, 95), "p99_ms": part(&micros, 99),
        "failed": failed,
        "failed_after_ms_p50_p95_max": [part(&waits, 50), part(&waits, 95), part(&waits, 100)],
    })
}

/// Whom the loss of the first relay of the first group reached: requests for
/// the exits it had, those for others that a caller sent to it, and the rest.
fn by_whom(samples: &[Sample], exits: &[Arc<Exit>], from: u64, to: u64) -> serde_json::Value {
    let lost: Vec<_> = exits.iter().map(|it| lost_its_session(it, from)).collect();
    let whose = |it: &Sample| match lost.get(it.exit) {
        Some(true) => 0,
        _ if it.relay == 0 => 1,
        _ => 2,
    };
    let of = |who: usize| {
        let theirs = samples
            .iter()
            .filter(|it| it.group == 0 && whose(it) == who);
        let theirs: Vec<_> = theirs.cloned().collect();
        let mut failed = BTreeMap::new();
        for it in &theirs {
            if it.status != 200 && (from..to).contains(&it.at) {
                let second = format!("{:03}", (it.at - from) / 1_000);
                *failed.entry(second).or_insert(0) += 1;
            }
        }
        json!({"failed_by_second": failed, "all": summary(&theirs, from, to, None)})
    };
    json!({
        "exits_of_the_lost_relay": of(0),
        "other_exits_asked_at_the_lost_relay": of(1),
        "other_exits_asked_elsewhere": of(2),
    })
}

/// Over TCP some notice before the end of the process is seen here.
fn lost_its_session(exit: &Exit, stopped: u64) -> bool {
    let lost = exit.lost_at.load(Relaxed);
    lost > 0 && lost + 1_000 >= stopped
}

/// What the way back of each exit that lost its session was made of: until it
/// noticed, while the lost relay's claim still refused it, and from then on.
fn way_back(exits: &[Arc<Exit>], stopped: u64) -> serde_json::Value {
    let moved: Vec<_> = exits
        .iter()
        .filter(|it| {
            lost_its_session(it, stopped) && it.ready_at.load(Relaxed) > it.lost_at.load(Relaxed)
        })
        .collect();
    let spread = |of: &dyn Fn(&Exit) -> u64| {
        let mut all: Vec<_> = moved.iter().map(|it| of(it) * 1_000).collect();
        all.sort_unstable();
        [5, 50, 95, 100].map(|percent| part(&all, percent))
    };
    let refused = |it: &Exit| it.refused_for.load(Relaxed);
    json!({
        "exits": moved.len(),
        "ms_until_it_noticed_p5_p50_p95_max": spread(&|it| it.lost_at.load(Relaxed).saturating_sub(stopped)),
        "ms_refused_by_the_old_claim": spread(&refused),
        "ms_from_then_on": spread(&|it| {
            let away = it.ready_at.load(Relaxed).saturating_sub(it.lost_at.load(Relaxed));
            away.saturating_sub(refused(it))
        }),
        "tries": spread(&|it| it.tries.load(Relaxed)),
    })
}

/// Of those that lost a session: how often, and for how long in all and at
/// most.
fn away(exits: &[Arc<Exit>]) -> serde_json::Value {
    let lost = || exits.iter().filter(|it| it.losses.load(Relaxed) > 0);
    let spread = |of: &dyn Fn(&Exit) -> u64| {
        let mut all: Vec<_> = lost().map(|it| of(it) * 1_000).collect();
        all.sort_unstable();
        [50, 95, 100].map(|percent| part(&all, percent))
    };
    json!({"of": exits.len(), "lost_a_session": lost().count(),
        "losses": lost().map(|it| it.losses.load(Relaxed)).sum::<u64>(),
        "longest_ms_p50_p95_max": spread(&|it| it.longest_away.load(Relaxed)),
        "in_all_ms_p50_p95_max": spread(&|it| it.away.load(Relaxed))})
}

/// Whatever stands in for a load balancer in front of a group.
struct Balancers<'a> {
    exits: Arc<Targets>,
    public: Option<Arc<Targets>>,
    holders: Vec<&'a mut Holder>,
}

impl Balancers<'_> {
    async fn set(&mut self, relay: usize, up: bool) -> Outcome {
        self.exits.set(relay, up);
        if let Some(public) = &self.public {
            public.set(relay, up);
        }
        for holder in &mut self.holders {
            holder.set(relay, up).await?;
        }
        Ok(())
    }
}

/// When a relay left the load balancer, ended, and was ready as another one.
struct Mark {
    relay: usize,
    out: u64,
    signaled: u64,
    ended: u64,
    ready: u64,
    missing_digest_passes: Option<u32>,
}

/// Record readiness before the holder pipe can fail. Keep the log read
/// after reattachment so it cannot delay the relay's return to service.
async fn record_ready(
    marks: &mut Vec<Mark>,
    mark: Mark,
    reattach: impl Future<Output = Outcome>,
    read_passes: impl FnOnce() -> Option<u32>,
) -> Outcome {
    let index = marks.len();
    marks.push(mark);
    let result = reattach.await;
    marks[index].missing_digest_passes = read_passes();
    result
}

fn restart_failure(
    relay: usize,
    cause: &'static str,
    missing_digest_passes: Option<u32>,
    report: impl FnOnce(&str, serde_json::Value),
) -> String {
    report(
        "restart_failure",
        json!({
            "relay": relay, "cause": cause, "count": 1,
            "missing_digest_passes": missing_digest_passes,
        }),
    );
    format!("relay {relay} failed replacement ({cause})")
}

/// The rolling path launches each child once and never replaces it again.
/// A dead child stays observable even if every request went to its siblings.
fn rolling_verdict(
    marks: &[Mark],
    mut failures: Vec<String>,
    mut running: impl FnMut(usize) -> bool,
    mut report: impl FnMut(&str, serde_json::Value),
) -> Outcome {
    for mark in marks {
        if !running(mark.relay) {
            failures.push(restart_failure(
                mark.relay,
                "exited_after_ready",
                mark.missing_digest_passes,
                &mut report,
            ));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "rolling verification failed: {}",
            failures.join(", ")
        ))
    }
}

/// As a deploy does it: out of the load balancer, asked to stop, started from
/// the other program, and back in once it says that it is ready.
async fn update(
    group: &mut Group,
    relay: usize,
    options: &Options,
    front: &mut Balancers<'_>,
    start: Instant,
    marks: &mut Vec<Mark>,
) -> Outcome {
    let now = || u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
    let out = now();
    front.set(relay, false).await?;
    sleep(Duration::from_secs(1)).await;
    group.signal_relay(relay, "TERM")?;
    let signaled = now();
    let limit = now() + 90_000;
    while group.is_running(relay) {
        if now() > limit {
            return Err(format!("relay {relay} did not end"));
        }
        sleep(Duration::from_millis(50)).await;
    }
    let status = group.relay_exit(relay)?;
    if !status.success() {
        return Err(format!("relay {relay} failed orderly shutdown ({status})"));
    }
    let ended = now();
    group.relays[relay].binaries.clone_from(&options.binaries);
    group
        .start_relay(relay)
        .map_err(|cause| restart_failure(relay, cause, None, say))?;
    let until = tokio::time::Instant::now() + Duration::from_secs(options.ready_seconds);
    group
        .await_replacement(relay, until)
        .await
        .map_err(|cause| {
            restart_failure(
                relay,
                cause,
                group.bootstrap_report(relay).missing_digest_passes,
                say,
            )
        })?;
    record_ready(
        marks,
        Mark {
            relay,
            out,
            signaled,
            ended,
            ready: now(),
            missing_digest_passes: None,
        },
        front.set(relay, true),
        || group.bootstrap_report(relay).missing_digest_passes,
    )
    .await
}

/// Answered, failed and the median, every five seconds after the stop.
fn course(samples: &[Sample], from: u64, to: u64) -> Vec<serde_json::Value> {
    (from..to)
        .step_by(1_000)
        .map(|at| {
            let span = summary(samples, at, (at + 1_000).min(to), None);
            let count = |name: &str| span[name].as_u64().unwrap_or(0);
            let answered = count("answered");
            json!([
                (at - from) / 1_000,
                answered,
                count("ended") - answered,
                span["p50_ms"],
                span["p95_ms"],
                span["failed"]
            ])
        })
        .collect()
}

/// In a rolling trial a stop tells callers to finish their last requests.
/// The in-process connectors must still be serving those requests, just
/// like the exits in independent holder processes.
struct ExitTasks {
    stop: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl ExitTasks {
    fn new(traffic: &CancellationToken, rolling: bool) -> Self {
        Self {
            stop: if rolling {
                CancellationToken::new()
            } else {
                traffic.clone()
            },
            tasks: Vec::new(),
        }
    }

    async fn drain(mut self, mut traffic: Vec<JoinHandle<()>>) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let callers = join_until(deadline, &mut traffic).await;
        self.stop.cancel();
        let exits = join_until(deadline, &mut self.tasks).await;
        callers && exits
    }
}

async fn join_until(deadline: tokio::time::Instant, tasks: &mut [JoinHandle<()>]) -> bool {
    match tokio::time::timeout_at(deadline, futures_util::future::join_all(tasks.iter_mut())).await
    {
        Ok(jobs) => jobs.iter().all(Result::is_ok),
        Err(_) => {
            for task in tasks {
                task.abort();
            }
            false
        }
    }
}

/// Keep the samples on the links' wall clock. A rolling run still needs
/// its final process verdict when the clock or the output file fails.
fn save_samples(
    path: &str,
    start: Instant,
    samples: &[Sample],
    roll_failures: Option<&mut Vec<String>>,
) -> Outcome {
    if path.is_empty() {
        return Ok(());
    }
    let write = || {
        let began = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs_f64()
            - start.elapsed().as_secs_f64();
        let line = |it: &Sample| {
            let wall = |at: u64| began + at as f64 / 1_000.0;
            json!([
                wall(it.offered_at),
                wall(it.at),
                it.relay,
                it.exit,
                it.status,
                it.refusal,
                it.path
            ])
            .to_string()
        };
        let lines: Vec<_> = samples.iter().map(line).collect();
        std::fs::write(path, lines.join("\n")).map_err(|error| error.to_string())
    };
    match (write(), roll_failures) {
        (Err(error), Some(failures)) => {
            failures.push(format!("samples output failed ({error})"));
            Ok(())
        }
        (result, _) => result,
    }
}

#[allow(clippy::too_many_lines)]
pub async fn run() -> Outcome {
    let options = Options::read()?;
    let temporary = tempfile::tempdir().map_err(|error| error.to_string())?;
    let directory = options
        .directory
        .clone()
        .unwrap_or_else(|| temporary.path().join("fleet"));
    let shared = shared(directory)?;
    if options.machines > 0 {
        machines::write_certificate(&shared)?;
    }
    let start = Instant::now();
    let now = || u64::try_from(start.elapsed().as_millis()).unwrap_or(0);

    let mut groups = Vec::new();
    for index in 0..options.groups {
        groups.push(Group::prepare(&shared, &options, index).await?);
    }
    for group in &mut groups {
        for relay in 0..options.relays {
            // Provision once. All subsequent launches must open this fence.
            group
                .run_relay(relay, &["initialize"])
                .map_err(|_| format!("relay {relay} initialization failed"))?;
            group.start_relay(relay)?;
        }
    }
    let mut initial_failures = BTreeMap::<&'static str, usize>::new();
    let began = now();
    let limit = began + options.ready_seconds * 1_000;
    let ready = loop {
        let ready = ready_relays(&groups).await;
        if ready.iter().all(|it| *it == options.relays) || now() > limit {
            break ready;
        }
        // The authority publishes every 20 seconds; a relay that found
        // nothing yet has ended.
        for group in &mut groups {
            for relay in 0..options.relays {
                if !group.is_running(relay) {
                    let status = group.relay_exit(relay)?;
                    if options.stop == "roll" {
                        let report = group.bootstrap_report(relay);
                        let cause = report.exit_cause();
                        let count = initial_failures.entry(cause).or_default();
                        *count += 1;
                        if !report.retry_before_first_publication(status.code()) {
                            say(
                                "initial_failure",
                                json!({"group": group.index, "relay": relay, "cause": cause, "count": *count}),
                            );
                            return Err(format!("relay {relay} failed initial start ({cause})"));
                        }
                    }
                    group.start_relay(relay)?;
                }
            }
        }
        sleep(Duration::from_millis(500)).await;
    };
    say(
        "relays",
        json!({"groups": options.groups, "relays_each": options.relays, "ready": ready,
            "initial_bootstrap_failures": initial_failures,
            "after_seconds": (now() - began) as f64 / 1_000.0,
            "memory_mib_redis_authority_relays": groups.iter().map(Group::memory).collect::<Vec<_>>()}),
    );
    if ready.iter().any(|it| *it < options.relays) {
        if options.stop == "roll" {
            return Err("initial relay readiness timed out".to_owned());
        }
        let group = &groups[0];
        say("spread", spread(group).await);
        return Err(format!(
            "not every relay became ready:\n{}",
            group.log_of(0)
        ));
    }
    if options.exits == 0 {
        // What the relays cost each other with nothing to do.
        let before: Vec<_> = groups.iter().map(Group::cpu).collect();
        sleep(Duration::from_secs(options.seconds)).await;
        let cores: Vec<Vec<f64>> = groups
            .iter()
            .zip(before)
            .map(|(group, before)| {
                let used = group
                    .cpu()
                    .into_iter()
                    .zip(before)
                    .map(|(now, then)| now - then);
                used.map(|it| (it / options.seconds as f64 * 1_000.0).round() / 1_000.0)
                    .collect()
            })
            .collect();
        say(
            "idle",
            json!({"cores_redis_authority_relays": cores, "ready": ready_relays(&groups).await}),
        );
        return Ok(());
    }

    let served = Arc::default();
    let witness = Witness::to(&options.witness)?;
    let (seen, mut all_seen) = mpsc::unbounded_channel();
    let origin = if options.users > 0 {
        streams::origin(seen).await?
    } else {
        load::origin(served, witness.clone(), 0).await?
    };
    let mut all_targets = Vec::new();
    let mut all_exits = Vec::new();
    for group in &groups {
        let devices = group.relays.iter().map(|relay| relay.device).collect();
        let targets = Targets::new(devices, options.shares.clone(), witness.clone());
        let ports = if options.processes == 0 {
            exits::balancers(
                &targets,
                &options.transport,
                options.placement,
                slots(&options),
            )
            .await?
        } else {
            // Those processes have load balancers of their own.
            vec![0]
        };
        all_exits
            .push(exits::register(&shared, group, &options, origin, &ports, options.exits).await?);
        all_targets.push(targets);
    }
    say(
        "registered",
        json!({"exits_each": options.exits, "at_seconds": now() / 1_000}),
    );

    let stop = CancellationToken::new();
    let mut exit_tasks = ExitTasks::new(&stop, options.stop == "roll");
    let ramp = now();
    let pause = Duration::from_secs_f64(1.0 / options.connect_rate as f64);
    let mut running = Vec::new();
    let mut holders = Vec::new();
    if options.processes > 0 {
        for (index, (group, exits)) in groups.iter().zip(&all_exits).enumerate() {
            let mut of_group = Vec::new();
            for part in exits.chunks(options.exits.div_ceil(options.processes)) {
                let plan = Plan {
                    relays: group.relays.iter().map(|relay| relay.device).collect(),
                    shares: options.shares.clone(),
                    transport: options.transport.clone(),
                    placement: options.placement,
                    slots: slots(&options),
                    origin,
                    service: group.service,
                    ca: shared.path("server-ca.pem"),
                    directory: shared.path(&format!("g{index}/exits")),
                    devices: part.iter().map(|exit| exit.device).collect(),
                    per_second: options.connect_rate as f64
                        / (options.processes * options.groups) as f64,
                    websockets: options.websockets,
                    machines: Vec::new(),
                    public_ca: PathBuf::new(),
                };
                let holder = options.holder.as_deref();
                of_group.push(Holder::start(holder, &plan, part.to_vec(), start).await?);
            }
            holders.push(of_group);
        }
    }
    let mut all_public = Vec::new();
    let mut all_machines = Vec::new();
    let mut machine_names = Vec::new();
    let mut machine_holders = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        if options.machines == 0 {
            break;
        }
        let registered = machines::register(&shared, group, options.machines, origin).await?;
        let public = group.relays.iter().map(|relay| relay.public).collect();
        let public = Targets::new(public, options.shares.clone(), witness.clone());
        exits::balancer_at(public.clone(), None, group.public_port).await?;
        let (names, tokens): (Vec<_>, Vec<_>) = registered.into_iter().unzip();
        let mirrors: Vec<_> = names
            .iter()
            .map(|_| Arc::new(Exit::new(uuid::Uuid::nil(), Default::default(), None)))
            .collect();
        let directory = shared.path(&format!("g{index}/machines"));
        private_directory(&directory)?;
        let plan = Plan {
            relays: Vec::new(),
            shares: Vec::new(),
            transport: options.transport.clone(),
            placement: Placement::Any,
            slots: 0,
            origin,
            service: group.service,
            ca: PathBuf::new(),
            directory,
            devices: Vec::new(),
            per_second: 100.0,
            websockets: false,
            machines: tokens,
            public_ca: shared.path("public-ca.pem"),
        };
        let holder = options.holder.as_deref();
        machine_holders.push(Holder::start(holder, &plan, mirrors.clone(), start).await?);
        all_public.push(public);
        all_machines.push(mirrors);
        machine_names.push(names);
    }
    for n in options.held..options.exits {
        if options.processes > 0 {
            break;
        }
        for group in &all_exits {
            exit_tasks.tasks.push(tokio::spawn(
                group[n].clone().run(start, exit_tasks.stop.clone()),
            ));
            sleep(pause).await;
        }
    }
    let total = options.exits * options.groups;
    let starting = if options.processes > 0 {
        (total * 1_000 / options.connect_rate) as u64
    } else {
        0
    };
    let until = now() + starting + options.ready_seconds * 1_000;
    let machines_wanted = options.machines * options.groups;
    while (up(&all_exits).iter().sum::<usize>() < total - options.held
        || up(&all_machines).iter().sum::<usize>() < machines_wanted)
        && now() < until
    {
        sleep(Duration::from_millis(250)).await;
    }
    let errors: u64 = all_exits
        .iter()
        .flatten()
        .map(|it| it.errors.load(Relaxed))
        .sum();
    let carried = || {
        let sum = |way: usize| {
            let of =
                |it: &Arc<Targets>| (it.carried[way].load(Relaxed), it.reads[way].load(Relaxed));
            let each = all_targets.iter().map(of);
            each.fold((0, 0), |sum, it| (sum.0 + it.0, sum.1 + it.1))
        };
        [sum(0), sum(1)]
    };
    say(
        "exits",
        json!({"up": up(&all_exits), "of_each": options.exits, "machines_up": up(&all_machines),
            "ramp_seconds": (now() - ramp) as f64 / 1_000.0, "failed_attempts": errors,
            "each_exit_sent_and_received_bytes_to_connect": carried().map(|it| it.0 / total as u64),
            "memory_mib_redis_authority_relays": groups.iter().map(Group::memory).collect::<Vec<_>>(),
            "spread": spread(&groups[0]).await}),
    );

    let (sender, mut receiver) = mpsc::unbounded_channel();
    let tls = tunnel_transport::load_server_auth_client_config_from_pem_with_alpn(
        shared.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| error.to_string())?;
    let callers = if options.rps == 0 {
        0
    } else {
        (options.rps / 10).max(options.groups * options.relays)
    };
    let waiting: Arc<load::Waiting> = Arc::default();
    for n in 0..callers {
        let index = n % options.groups;
        let group = &groups[index];
        let caller = Caller {
            group: index,
            relay: (n / options.groups) % options.relays,
            consumers: group.relays.iter().map(|relay| relay.consumer).collect(),
            targets: all_targets[index].clone(),
            exits: all_exits[index].clone(),
            service: group.service.to_string(),
            token: group.token.clone(),
            tls: tls.clone(),
            interval: Duration::from_secs_f64(callers as f64 / options.rps as f64),
            start,
            stays: options.stop == "script",
            patience: Duration::from_secs(options.patience),
            samples: sender.clone(),
            waiting: waiting.clone(),
        };
        running.push(tokio::spawn(caller.run(stop.clone())));
    }
    // Keep the rolling group's completions separate until coverage is checked.
    let (first, mut first_done) = mpsc::unbounded_channel();
    let (others, mut other_done) = mpsc::unbounded_channel();
    if options.users > 0 {
        let public = fs::read(shared.path("public-ca.pem")).unwrap_or_default();
        for (index, group) in groups.iter().enumerate() {
            let done = if index == 0 {
                first.clone()
            } else {
                others.clone()
            };
            let users = Arc::new(Users { start, done });
            let mut fronts = vec![Front::Exits {
                relays: group.relays.iter().map(|relay| relay.consumer).collect(),
                targets: all_targets[index].clone(),
                exits: all_exits[index].clone(),
                service: group.service.to_string(),
                token: group.token.clone(),
                tls: tls.clone(),
            }];
            if options.machines > 0 {
                let tls = tunnel_transport::load_server_auth_client_config_from_pem_with_alpn(
                    &public,
                    &[b"http/1.1"],
                );
                fronts.push(Front::Machines {
                    port: group.public_port,
                    names: machine_names[index].clone(),
                    tls: tls.map_err(|error| error.to_string())?,
                });
            }
            for front in fronts {
                for which in 0..options.users {
                    for kind in ["upload", "download", "call"] {
                        let users = users.clone();
                        let user = users.repeat(front.clone(), which, kind, stop.clone());
                        running.push(tokio::spawn(user));
                    }
                }
                if matches!(front, Front::Exits { .. }) && !options.websockets {
                    continue;
                }
                for which in 0..options.users * 4 {
                    let user = users.clone().socket(front.clone(), which, stop.clone());
                    running.push(tokio::spawn(user));
                }
            }
        }
    }
    sleep(Duration::from_secs(3)).await;
    let steady = now();
    let before: Vec<_> = groups.iter().map(Group::cpu).collect();
    let carried_before = carried();
    let half = Duration::from_secs(options.seconds / 2);
    sleep(half).await;
    let per_exit: Vec<_> = carried()
        .iter()
        .zip(carried_before)
        .map(|(now, then)| {
            let each = |count: u64| {
                (count as f64 / total as f64 / half.as_secs_f64() * 100.0).round() / 100.0
            };
            [each(now.0 - then.0), each(now.1 - then.1)]
        })
        .collect();
    let stopped = now();
    let cores: Vec<Vec<f64>> = groups
        .iter()
        .zip(before)
        .map(|(group, before)| {
            let used = group
                .cpu()
                .into_iter()
                .zip(before)
                .map(|(now, then)| now - then);
            used.map(|it| (it / half.as_secs_f64() * 100.0).round() / 100.0)
                .collect()
        })
        .collect();
    say(
        "steady",
        json!({"up": up(&all_exits), "cores_redis_authority_relays": cores,
            "each_exit_sent_and_received_bytes_and_reads_a_second": per_exit}),
    );

    let mut unnoticed = None;
    let mut back = None;
    let mut least = up(&all_exits);
    let mut unready_ms = 0;
    let mut stop_ms = None;
    let paused = match options.stop.strip_prefix("pause:") {
        Some(ms) => Some(ms.parse::<u64>().map_err(|error| error.to_string())?),
        None => None,
    };
    let mut marks = Vec::new();
    let mut failures = Vec::new();
    if options.stop == "script" {
        let watched = script::watch_owners(&groups[0], &all_exits[0], &witness);
        script::play(
            &mut groups[0],
            &shared,
            &options,
            &all_targets[0],
            &all_exits[0],
            &witness,
        )
        .await?;
        watched.abort();
    } else if options.stop == "roll" {
        let mut front = Balancers {
            exits: all_targets[0].clone(),
            public: all_public.first().cloned(),
            holders: holders.iter_mut().take(1).flatten().collect(),
        };
        for relay in 0..options.relays {
            let group = &mut groups[0];
            if let Err(error) = update(group, relay, &options, &mut front, start, &mut marks).await
            {
                // Keep the failure and collect the last in-flight outcomes.
                failures.push(error);
                break;
            }
            sleep(Duration::from_secs(options.between)).await;
            // Stop removing healthy relays if any earlier replacement died.
            // Report every exit once at the verdict, after the final drain.
            if marks.iter().any(|mark| !group.is_running(mark.relay)) {
                break;
            }
        }
    } else if options.stop != "none" {
        match options.stop.as_str() {
            "redis" => groups[0].kill_redis(),
            // Held up, as by a full machine or a snapshot, and then goes on.
            _ if paused.is_some() => {
                groups[0].signal_relay(0, "STOP")?;
                sleep(Duration::from_millis(paused.unwrap_or(0))).await;
                groups[0].signal_relay(0, "CONT")?;
            }
            how => {
                if how == "term" {
                    // As a deploy does: out of the load balancer first.
                    all_targets[0].set(0, false);
                    for holder in holders.iter_mut().take(1).flatten() {
                        holder.set(0, false).await?;
                    }
                    sleep(Duration::from_secs(1)).await;
                }
                groups[0].signal_relay(0, if how == "kill" { "KILL" } else { "TERM" })?;
                if how == "kill" {
                    // What a health check needs to notice.
                    let targets = all_targets[0].clone();
                    let (noticed, notice) = tokio::sync::oneshot::channel::<()>();
                    tokio::spawn(async move {
                        sleep(Duration::from_secs(5)).await;
                        targets.set(0, false);
                        let _ = noticed.send(());
                    });
                    unnoticed = Some(notice);
                }
            }
        }
        let end = now() + 1_000 * options.seconds;
        let expected = options.relays - usize::from(options.stop != "redis" && paused.is_none());
        let mut last = now();
        while now() < end {
            if unnoticed.as_mut().is_some_and(|it| it.try_recv().is_ok()) {
                for holder in holders.iter_mut().take(1).flatten() {
                    holder.set(0, false).await?;
                }
                unnoticed = None;
            }
            let online = up(&all_exits);
            for (least, online) in least.iter_mut().zip(&online) {
                *least = (*least).min(*online);
            }
            if stop_ms.is_none() && options.stop != "redis" && !groups[0].is_running(0) {
                stop_ms = Some(now() - stopped);
            }
            if online[0] < options.exits {
                back = None;
            } else if back.is_none() {
                back = Some(now() - stopped);
            }
            let ready = ready_relays(&groups[..1]).await[0];
            if ready < expected {
                unready_ms += now() - last;
            }
            last = now();
            sleep(Duration::from_millis(200)).await;
        }
    } else {
        sleep(half).await;
    }
    let ended = now();
    let online = up(&all_exits);
    let moved = all_exits[0]
        .iter()
        .filter(|it| it.sessions.load(Relaxed) > 1)
        .count();
    let mut arrivals: Vec<_> = all_exits[0]
        .iter()
        .filter(|it| it.sessions.load(Relaxed) > 1 && it.ready.load(Relaxed))
        .map(|it| it.ready_at.load(Relaxed).saturating_sub(stopped) * 1_000)
        .collect();
    arrivals.sort_unstable();
    let last = spread(&groups[0]).await;
    stop.cancel();
    drop(sender);
    let drained = exit_tasks.drain(running).await;
    let mut samples = Vec::new();
    while let Ok(sample) = receiver.try_recv() {
        samples.push(sample);
    }
    save_samples(
        &options.samples,
        start,
        &samples,
        (options.stop == "roll").then_some(&mut failures),
    )?;
    let mut done = Vec::new();
    while let Ok(one) = first_done.try_recv() {
        done.push(one);
    }
    let first_count = done.len();
    while let Ok(one) = other_done.try_recv() {
        done.push(one);
    }
    if options.stop == "roll" {
        if !drained {
            failures.push("traffic tasks timed out or failed".to_owned());
        }
        if let Some(error) = waiting.task_failure() {
            failures.push(error);
        }
        // Include late outcomes of calls offered during the run.
        let failed = samples
            .iter()
            .filter(|it| it.offered_at < ended && it.at >= steady && it.status != 200)
            .count();
        if failed > 0 {
            failures.push(format!("{failed} forward calls failed"));
        }
        let users = streams::summary(&done, steady, u64::MAX);
        if users
            .as_object()
            .is_some_and(|kinds| kinds.values().any(|kind| kind["well"] != kind["all"]))
        {
            failures.push("user traffic failed".to_owned());
        }
        if options.users > 0 {
            say("user_outcomes_including_drain", users);
        }
        let ends = marks.iter().skip(1).map(|it| it.out).chain([ended]);
        for (mark, end) in marks.iter().zip(ends) {
            // Traffic between updates cannot establish coverage during a restart.
            let calls = samples
                .iter()
                .filter(|it| it.group == 0 && (mark.signaled..mark.ready).contains(&it.offered_at))
                .count();
            let users = streams::summary(&done[..first_count], mark.signaled, mark.ready);
            let user_calls = users["exit call"]["well"].as_u64().unwrap_or(0);
            if (options.rps > 0 && calls == 0) || (options.users > 0 && user_calls == 0) {
                failures.push(format!(
                    "missing forward traffic during relay {}",
                    mark.relay
                ));
            }
            say(
                "updated",
                json!({"relay": mark.relay, "ms_to_end": mark.ended - mark.out,
                    "ms_to_ready": mark.ready - mark.ended,
                    "restart_retries": 0,
                    "missing_digest_passes": mark.missing_digest_passes,
                    "term_at_ms": mark.signaled,
                    "ms_from_term_to_ready": mark.ready - mark.signaled,
                    "first_group_calls_offered_until_ready": calls,
                    "user_exit_calls_answered_until_ready": user_calls,
                    "calls": summary(&samples, mark.out, end, None),
                    "users": streams::summary(&done, mark.out, end)}),
            );
        }
    }
    if options.users > 0 {
        let service = streams::twice(&mut all_seen);
        if options.stop == "roll" && service["seen_twice"] != json!({}) {
            failures.push("service received duplicate requests".to_owned());
        }
        say(
            "users",
            json!({"before": streams::summary(&done, steady, stopped),
                "after": streams::summary(&done, stopped, ended),
                "service": service,
                "exits_away": away(&all_exits[0]),
                "machines_away": away(all_machines.first().map_or(&[], Vec::as_slice)),
                "machines_up_at_the_end": up(&all_machines)}),
        );
    }
    let result = json!({
        "before": summary(&samples, steady, stopped, None),
        "after": summary(&samples, stopped, ended, None),
        "after_in_the_first_group": summary(&samples, stopped, ended, Some(0)),
        "after_in_the_others": summary(&samples, stopped, ended, Some(1)),
        "after_by_whom": by_whom(&samples, &all_exits[0], stopped, ended),
        "last_10_seconds": summary(&samples, ended.saturating_sub(10_000), ended, None),
        "every_second_answered_failed_p50_p95_why": course(&samples, stopped, ended),
        "most_waiting_at_once": waiting.most.load(Relaxed),
        "stop": options.stop, "process_ended_after_ms": stop_ms,
        "exits_up_at_the_least": least, "exits_up_at_the_end": online,
        "exits_with_a_second_session": moved,
        "all_back_after_ms": back,
        "back_ms_p50_p95_max": [part(&arrivals, 50), part(&arrivals, 95), part(&arrivals, 100)],
        "way_back": way_back(&all_exits[0], stopped),
        "survivors_not_ready_ms": (options.stop != "roll").then_some(unready_ms),
        "spread": last,
    });
    say("result", result);
    rolling_verdict(&marks, failures, |relay| groups[0].is_running(relay), say)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn holder_and_samples_failures_preserve_the_late_exit_report() {
        let mut marks = Vec::new();
        let attempted = std::cell::Cell::new(false);
        let error = record_ready(
            &mut marks,
            Mark {
                relay: 1,
                out: 0,
                signaled: 1_000,
                ended: 2_000,
                ready: 3_000,
                missing_digest_passes: None,
            },
            async {
                attempted.set(true);
                Err("holder pipe closed".to_owned())
            },
            || {
                assert!(attempted.get(), "log read delayed reattachment");
                Some(4)
            },
        )
        .await
        .unwrap_err();
        let mut failures = vec![error];
        // A directory cannot be overwritten with the samples file.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().to_str().unwrap();
        assert!(save_samples(path, Instant::now(), &[], None).is_err());
        save_samples(path, Instant::now(), &[], Some(&mut failures)).unwrap();
        let mut events = Vec::new();
        let verdict = rolling_verdict(
            &marks,
            failures,
            |relay| relay != 1,
            |event, facts| events.push((event.to_owned(), facts)),
        )
        .unwrap_err();
        for cause in [
            "holder pipe closed",
            "samples output failed",
            "exited_after_ready",
        ] {
            assert!(verdict.contains(cause), "{verdict}");
        }
        assert_eq!(
            events,
            vec![(
                "restart_failure".to_owned(),
                json!({
                    "relay": 1, "cause": "exited_after_ready", "count": 1,
                    "missing_digest_passes": 4,
                })
            )]
        );
    }

    #[test]
    fn replacement_exit_after_ready_fails_even_with_successful_sibling_traffic() {
        let marks = [0, 1, 2].map(|relay| {
            let out = relay as u64 * 5_000;
            Mark {
                relay,
                out,
                signaled: out + 1_000,
                ended: out + 2_000,
                ready: out + 3_000,
                missing_digest_passes: Some(2),
            }
        });
        let samples = marks.each_ref().map(|mark| Sample {
            group: 0,
            relay: if mark.relay == 1 { 2 } else { 1 },
            exit: 0,
            offered_at: mark.signaled + 1,
            at: mark.ready + 3_000,
            micros: 4_999_000,
            status: 200,
            refusal: String::new(),
            path: String::new(),
        });
        let traffic = summary(&samples, 0, 16_001, Some(0));
        assert_eq!(traffic["answered"], json!(3));
        assert_eq!(traffic["failed"], json!({}));
        assert!(
            rolling_verdict(
                &marks,
                Vec::new(),
                |_| true,
                |_, _| panic!("unexpected report")
            )
            .is_ok()
        );
        for died in [0, 2] {
            // The final --between ends at 15 s. The last call completes
            // during drain at 16 s. A child can exit on either side.
            for exit_at in [14_000, 15_500] {
                let running_at = |relay, now| relay != died || now < exit_at;
                assert!(marks.iter().all(|mark| running_at(mark.relay, mark.ready)));
                let mut events = Vec::new();
                let error = rolling_verdict(
                    &marks,
                    Vec::new(),
                    |relay| running_at(relay, 16_001),
                    |event, facts| events.push((event.to_owned(), facts)),
                )
                .unwrap_err();
                assert!(error.contains("exited_after_ready"));
                assert_eq!(
                    events,
                    vec![(
                        "restart_failure".to_owned(),
                        json!({
                            "relay": died, "cause": "exited_after_ready", "count": 1,
                            "missing_digest_passes": 2,
                        })
                    )]
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rolling_keeps_exits_serving_through_the_final_traffic_outcome() {
        let stop = CancellationToken::new();
        let mut exits = ExitTasks::new(&stop, true);
        let connector = exits.stop.clone();
        let check = connector.clone();
        exits.tasks.push(tokio::spawn(connector.cancelled_owned()));
        let last = tokio::spawn(async move {
            sleep(Duration::from_secs(2)).await;
            assert!(!check.is_cancelled());
        });
        stop.cancel();
        assert!(exits.drain(vec![last]).await);
        assert!(ExitTasks::new(&stop, false).stop.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn rolling_shares_one_deadline_and_reports_failed_joins() {
        let stop = CancellationToken::new();
        let mut exits = ExitTasks::new(&stop, true);
        let connector = exits.stop.clone();
        exits.tasks.push(tokio::spawn(async move {
            connector.cancelled().await;
            sleep(Duration::from_secs(2)).await;
        }));
        let last = tokio::spawn(sleep(Duration::from_secs(19)));
        stop.cancel();
        let began = tokio::time::Instant::now();
        assert!(!exits.drain(vec![last]).await);
        assert!((Duration::from_secs(20)..Duration::from_secs(21)).contains(&began.elapsed()));

        let failed = tokio::spawn(std::future::pending::<()>());
        failed.abort();
        let exits = ExitTasks::new(&stop, true);
        let check = exits.stop.clone();
        assert!(!exits.drain(vec![failed]).await);
        assert!(check.is_cancelled());
    }
}
