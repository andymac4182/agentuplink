use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

use chrono::Utc;
use serde_json::json;
use tokio::{sync::mpsc, task::JoinHandle, time::sleep};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::Catalog;
use tunnel_test_harness::{FixturePki, OidcFixture};

use super::{
    exits::{self, Exit, Placement, Targets},
    group::{Group, Shared, metrics, private_directory, value},
    hold::{Holder, Plan},
    load::{self, Caller, Sample},
    machines,
    script::{self, WitnessLog},
    streams::{self, Front, Users},
};

pub type Outcome<T = ()> = Result<T, String>;

#[path = "shard.rs"]
pub(super) mod shard;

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
[--websockets no|yes (through exits, which older versions refuse)] \
[--roll-count N (relays replaced by --stop roll)] [--mixed-version-acceptance true (default, both opt-in lanes, denial, off and teardown)] \
[--shard-samples true --seconds N --target-exits-per-host 20000 --target-rps-per-host 1000]";

pub struct Options {
    pub groups: usize,
    pub relays: usize,
    pub exits: usize,
    pub rps: usize,
    pub seconds: u64,
    pub transport: String,
    pub placement: Placement,
    pub stop: String,
    pub roll_count: usize,
    pub mixed_version_acceptance: bool,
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
    shard: Option<shard::Config>,
}

impl Options {
    pub(super) fn shard_samples(&self) -> bool {
        self.shard.is_some()
    }

    fn read() -> Outcome<Self> {
        Self::parse(std::env::args().skip(1))
    }

    fn parse(mut arguments: impl Iterator<Item = String>) -> Outcome<Self> {
        let mut given = BTreeMap::new();
        while let Some(flag) = arguments.next() {
            let value = arguments.next().ok_or(USAGE)?;
            given.insert(flag, value);
        }
        let shard = shard::Config::take(&mut given)?;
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
        let roll_count = number(take("--roll-count", &relays.to_string()))?;
        let mixed_version_acceptance = match take("--mixed-version-acceptance", "false").as_str() {
            "true" => true,
            "false" => false,
            _ => return Err(USAGE.to_owned()),
        };
        let options = Self {
            shard,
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
            roll_count,
            mixed_version_acceptance,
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
        if options.mixed_version_acceptance
            && (options.stop != "roll"
                || options.groups != 1
                || options.relays < 2
                || options.roll_count == 0
                || options.roll_count >= options.relays)
        {
            return Err(
                "mixed-version acceptance requires one rolling group and leaves both versions running"
                    .to_owned(),
            );
        }
        if options.mixed_version_acceptance
            && options
                .relay_settings
                .lines()
                .any(|line| line.trim_start().starts_with("redis_transport ="))
        {
            return Err(
                "mixed-version acceptance controls redis_transport; omit it from --relay-settings"
                    .to_owned(),
            );
        }
        if given.is_empty()
            && options.groups > 0
            && options.held <= options.exits
            && options.relays > 0
            && options.shares.len() == options.relays
            && options.redis_ports.len() == options.relays
            && options.roll_count <= options.relays
            // Half of the time comes before the stop, and is divided by.
            && options.seconds >= 2
            && (options.placement != Placement::Direct || options.processes > 0)
        {
            if let Some(config) = &options.shard {
                config.validate(&options)?;
            }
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

// The final metrics read can take place while callers are still offering work.
// Verify every result from steady state through the end of the caller drain.
fn rolling_forward_outcomes(
    samples: &[Sample],
    steady: u64,
    failures: &mut Vec<String>,
) -> serde_json::Value {
    let mut answered = 0_usize;
    let mut failed = 0_usize;
    for sample in samples.iter().filter(|it| it.at >= steady) {
        if sample.status == 200 {
            answered += 1;
        } else {
            failed += 1;
        }
    }
    if failed > 0 {
        failures.push(format!("{failed} forward calls failed"));
    } else if answered == 0 {
        failures.push("missing forward calls".to_owned());
    }
    json!({"all": answered + failed, "answered": answered, "failed": failed})
}

fn rolling_user_coverage(first_group: &serde_json::Value, failures: &mut Vec<String>) {
    // The other groups can keep serving even when the rolling group is silent.
    for kind in ["exit call", "exit upload", "exit download"] {
        if first_group[kind]["all"].as_u64().unwrap_or(0) == 0 {
            failures.push(format!("missing {kind} outcomes in the rolling group"));
        }
    }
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
    async fn withdraw(&mut self, relay: usize, out: u64) -> Outcome {
        // Use the same elapsed milliseconds as the caller's verified
        // answer. Wall time can step between withdrawal and sample export.
        self.exits
            .witness
            .say(|| json!(["withdrawing", relay, out]));
        self.set(relay, false).await
    }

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
    retries: usize,
}

/// As a deploy does it: out of the load balancer, asked to stop, started from
/// the other program, and back in once it says that it is ready.
async fn update(
    group: &mut Group,
    relay: usize,
    options: &Options,
    front: &mut Balancers<'_>,
    start: Instant,
) -> Outcome<Mark> {
    let now = || u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
    let out = now();
    front.withdraw(relay, out).await?;
    sleep(Duration::from_secs(1)).await;
    group.signal_relay(relay, "TERM")?;
    let signaled = now();
    let limit = now() + 90_000;
    while group.is_running(relay) {
        if now() > limit {
            return Err(format!(
                "relay {relay} did not end:\n{}",
                group.log_of(relay)
            ));
        }
        sleep(Duration::from_millis(50)).await;
    }
    let status = group.relay_exit(relay)?;
    if !status.success() {
        return Err(format!(
            "relay {relay} failed orderly shutdown ({status}):\n{}",
            group.log_of(relay)
        ));
    }
    let mut retries = 0;
    let ended = now();
    group.relays[relay].binaries.clone_from(&options.binaries);
    group.start_relay(relay)?;
    let limit = now() + options.ready_seconds * 1_000;
    loop {
        let answer = metrics(&group.relays[relay]).await;
        if answer.is_some_and(|it| value(&it, "tunnel_relay_ready") >= 1.0) {
            break;
        }
        if now() > limit {
            return Err(format!(
                "relay {relay} is not ready:\n{}",
                group.log_of(relay)
            ));
        }
        if !group.is_running(relay) {
            let status = group.relay_exit(relay)?;
            retries += 1;
            say(
                "restart_retry",
                json!({"relay": relay, "retry": retries, "exit": status.to_string()}),
            );
            group.start_relay(relay)?;
        }
        sleep(Duration::from_millis(100)).await;
    }
    let ready = now();
    front.set(relay, true).await?;
    Ok(Mark {
        relay,
        out,
        signaled,
        ended,
        ready,
        retries,
    })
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

    async fn drain(
        mut self,
        mut traffic: Vec<JoinHandle<()>>,
        deadline: tokio::time::Instant,
    ) -> bool {
        let callers = join_until(deadline, &mut traffic).await;
        self.stop.cancel();
        let exits = join_until(deadline, &mut self.tasks).await;
        callers && exits
    }
}

fn drain_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(20)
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

struct MixedProbe {
    phase: &'static str,
    ingress: usize,
    owner: usize,
    cross_version: bool,
    exit: usize,
    denied_status: u16,
}

async fn mixed_probe(
    phase: &'static str,
    group: &Group,
    targets: &Arc<Targets>,
    exits: &[Arc<Exit>],
    tls: &Arc<rustls::ClientConfig>,
    candidate_binaries: &PathBuf,
    candidate_count: usize,
) -> Outcome<MixedProbe> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        for (exit_index, exit) in exits.iter().enumerate() {
            let claim = group
                .catalog
                .current_owner(group.tenant, exit.device, Utc::now())
                .await
                .map_err(|error| format!("reading owner for mixed-version probe: {error}"))?;
            let Some(claim) = claim else { continue };
            let Some(owner_index) = group
                .relays
                .iter()
                .position(|relay| relay.name == claim.token.node_id)
            else {
                continue;
            };
            let ingress_index = if candidate_count == 0 {
                (owner_index + 1) % group.relays.len()
            } else if group.relays[owner_index].binaries.as_path() == candidate_binaries.as_path() {
                group
                    .relays
                    .iter()
                    .position(|relay| relay.binaries.as_path() != candidate_binaries.as_path())
                    .ok_or("mixed-version probe has no prior relay")?
            } else {
                group
                    .relays
                    .iter()
                    .position(|relay| relay.binaries.as_path() == candidate_binaries.as_path())
                    .ok_or("mixed-version probe has no candidate relay")?
            };
            if ingress_index == owner_index {
                return Err("mixed-version probe selected an owner-local ingress".to_owned());
            }
            let cross_version =
                group.relays[ingress_index].binaries != group.relays[owner_index].binaries;
            if candidate_count > 0 && !cross_version {
                return Err("mixed-version probe did not cross the version boundary".to_owned());
            }
            let front = Front::Exits {
                relays: group.relays.iter().map(|relay| relay.consumer).collect(),
                targets: targets.clone(),
                exits: exits.to_vec(),
                service: group.service.to_string(),
                token: group.token.clone(),
                tls: tls.clone(),
            };
            streams::probe_admitted(&front, ingress_index, exit_index).await?;
            let denied_status =
                streams::probe_denied(&front, ingress_index, exit_index, &group.ungranted_token)
                    .await?;
            return Ok(MixedProbe {
                phase,
                ingress: ingress_index,
                owner: owner_index,
                cross_version,
                exit: exit_index,
                denied_status,
            });
        }
        if Instant::now() >= deadline {
            return Err("no live exit owner for mixed-version probe".to_owned());
        }
        sleep(Duration::from_millis(100)).await;
    }
}

fn mixed_probe_json(probe: &MixedProbe) -> serde_json::Value {
    json!({
        "phase": probe.phase,
        "ingress_relay": probe.ingress,
        "owner_relay": probe.owner,
        "exit": probe.exit,
        "cross_relay": probe.ingress != probe.owner,
        "cross_version": probe.cross_version,
        "denied_status": probe.denied_status,
    })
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
            group.start_relay(relay)?;
        }
    }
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
                    group.wait_relay(relay);
                    group.start_relay(relay)?;
                }
            }
        }
        sleep(Duration::from_millis(500)).await;
    };
    say(
        "relays",
        json!({"groups": options.groups, "relays_each": options.relays, "ready": ready,
            "after_seconds": (now() - began) as f64 / 1_000.0,
            "memory_mib_redis_authority_relays": groups.iter().map(Group::memory).collect::<Vec<_>>()}),
    );
    if ready.iter().any(|it| *it < options.relays) {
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
    let mut log = WitnessLog::to(
        &options.witness,
        options.stop == "roll" || options.users > 0,
    )?;
    let witness = log.witness.clone();
    let rolling = options.stop == "roll";
    let (origin, recorder) = if let Some(config) = options.shard {
        shard::require_observer(&groups[0]).await?;
        let (port, listener) = shard::Origin::bind().await?;
        (port, Some((config, listener)))
    } else {
        let origin = log.observe(if options.users > 0 {
            streams::origin(witness.clone(), rolling).await?
        } else {
            load::origin(served, witness.clone(), 0, rolling).await?
        });
        (origin, None)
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
            let size = options.exits.div_ceil(options.processes);
            for (chunk, part) in exits.chunks(size).enumerate() {
                let mut relays: Vec<_> = group.relays.iter().map(|relay| relay.device).collect();
                if recorder.is_some() && options.placement == Placement::Fixed {
                    shard::fixed_ports(&mut relays, chunk * size);
                }
                let plan = Plan {
                    relays,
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
    let caller_exits: Vec<Arc<[Arc<Exit>]>> = all_exits
        .iter()
        .map(|exits| Arc::from(exits.as_slice()))
        .collect();
    let recorder =
        recorder.map(|(config, origin)| (config.trial(&options, start, &all_exits[0]), origin));
    let waiting = Arc::new(load::Waiting::new(
        recorder.as_ref().map(|(trial, _)| trial.clone()),
    ));
    if let Some((trial, _)) = &recorder {
        trial.begin(&options, callers, &all_exits[0])?;
    }
    let exits_running = running.len();
    for n in 0..callers {
        let index = n % options.groups;
        let group = &groups[index];
        let caller = Caller {
            group: index,
            relay: (n / options.groups) % options.relays,
            consumers: group.relays.iter().map(|relay| relay.consumer).collect(),
            targets: all_targets[index].clone(),
            exits: caller_exits[index].clone(),
            service: group.service.to_string(),
            token: group.token.clone(),
            tls: tls.clone(),
            interval: Duration::from_secs_f64(callers as f64 / options.rps as f64),
            start,
            stays: options.stop == "script",
            record_answers: options.stop == "roll" && !options.witness.is_empty(),
            patience: Duration::from_secs(options.patience),
            samples: sender.clone(),
            waiting: waiting.clone(),
        };
        running.push(tokio::spawn(caller.run(stop.clone())));
    }
    if let Some((trial, origin)) = recorder {
        drop(waiting);
        let callers = running.split_off(exits_running);
        // Stop the exits only after every caller has drained. No origin
        // receipt writer may remain when the ledger is read.
        let stop_exits = async move {
            stop.cancel();
            let limit = Duration::from_secs(20);
            let local = shard::drain(running, limit).await;
            let held = holders.into_iter().flatten().map(Holder::finish_joined);
            let children = tokio::time::timeout(limit, futures_util::future::join_all(held)).await;
            local && children.is_ok_and(|results| results.into_iter().all(|ok| ok))
        };
        return shard::measure(
            &options,
            &groups[0],
            &all_exits[0],
            trial,
            callers,
            origin,
            stop_exits,
        )
        .await;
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
            &mut log,
        )
        .await?;
        watched.abort();
        let _ = watched.await;
    } else if options.stop == "roll" {
        let mut front = Balancers {
            exits: all_targets[0].clone(),
            public: all_public.first().cloned(),
            holders: holders.iter_mut().take(1).flatten().collect(),
        };
        let mut mixed_probes = Vec::new();
        if options.mixed_version_acceptance {
            mixed_probes.push(
                mixed_probe(
                    "default_before_roll",
                    &groups[0],
                    &all_targets[0],
                    &all_exits[0],
                    &tls,
                    &options.binaries,
                    0,
                )
                .await?,
            );
        }
        for relay in 0..options.roll_count {
            let group = &mut groups[0];
            match update(group, relay, &options, &mut front, start).await {
                Ok(mark) => marks.push(mark),
                Err(error) => {
                    // Keep the failure and collect the last in-flight outcomes.
                    failures.push(error);
                    break;
                }
            }
            sleep(Duration::from_secs(options.between)).await;
        }
        if options.mixed_version_acceptance {
            let group = &mut groups[0];
            let candidate_count = group
                .relays
                .iter()
                .filter(|relay| relay.binaries.as_path() == options.binaries.as_path())
                .count();
            if candidate_count != options.roll_count {
                return Err(format!(
                    "expected {} candidate relays after the partial roll, found {candidate_count}",
                    options.roll_count
                ));
            }
            let prior_count = group.relays.len() - candidate_count;
            mixed_probes.push(
                mixed_probe(
                    "default_mixed_versions",
                    group,
                    &all_targets[0],
                    &all_exits[0],
                    &tls,
                    &options.binaries,
                    candidate_count,
                )
                .await?,
            );
            for mode in ["maintenance", "authorization"] {
                group.set_all_redis_transport(Some(mode)).await?;
                if mode == "maintenance" {
                    // Device checks and owner renewals run on a 500 ms
                    // maintenance tick; keep that lane selected for a tick.
                    sleep(Duration::from_secs(1)).await;
                }
                mixed_probes.push(
                    mixed_probe(
                        mode,
                        group,
                        &all_targets[0],
                        &all_exits[0],
                        &tls,
                        &options.binaries,
                        candidate_count,
                    )
                    .await?,
                );
            }
            group.set_all_redis_transport(None).await?;
            mixed_probes.push(
                mixed_probe(
                    "returned_to_default_off",
                    group,
                    &all_targets[0],
                    &all_exits[0],
                    &tls,
                    &options.binaries,
                    candidate_count,
                )
                .await?,
            );
            group.assert_redis_transport_logs_clean()?;
            say(
                "mixed_version_acceptance",
                json!({
                    "same_disposable_redis": true,
                    "prior_relays": prior_count,
                    "candidate_relays": candidate_count,
                    "relays": group.relays.len(),
                    "lanes": mixed_probes.iter().map(mixed_probe_json).collect::<Vec<_>>(),
                    "return_to_off_confirmed_for_every_relay": true,
                }),
            );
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
    let deadline = drain_deadline();
    let drained = exit_tasks.drain(running, deadline).await;
    let machines_online = up(&all_machines);
    if rolling {
        if all_exits
            .iter()
            .flatten()
            .any(|exit| exit.stop_timed_out.load(Relaxed))
        {
            failures.push("exit session stop timed out".to_owned());
        }
        let stops = holders
            .into_iter()
            .flatten()
            .chain(machine_holders)
            .map(|holder| holder.finish(deadline));
        let results = futures_util::future::join_all(stops).await;
        failures.extend(results.into_iter().filter_map(Result::err));
    }
    let (receipts, result) = log.finish(deadline).await;
    if let Err(error) = result {
        if options.stop != "roll" {
            return Err(error);
        }
        failures.push(error);
    }
    let mut samples = Vec::new();
    while let Ok(sample) = receiver.try_recv() {
        samples.push(sample);
    }
    if !options.samples.is_empty() {
        // One line for each request, with the time on the clock that the
        // links' own log uses.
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
        std::fs::write(&options.samples, lines.join("\n")).map_err(|error| error.to_string())?;
    }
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
        if options.rps > 0 {
            say(
                "forward_outcomes_including_drain",
                rolling_forward_outcomes(&samples, steady, &mut failures),
            );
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
                    "restart_retries": mark.retries,
                    "term_at_ms": mark.signaled,
                    "ms_from_term_to_ready": mark.ready - mark.signaled,
                    "first_group_calls_offered_until_ready": calls,
                    "user_exit_calls_answered_until_ready": user_calls,
                    "calls": summary(&samples, mark.out, end, None),
                    "users": streams::summary(&done, mark.out, end)}),
            );
        }
    }
    let service = streams::service_receipts(
        receipts,
        &samples,
        &done,
        (options.stop == "roll").then_some(&mut failures),
    );
    if options.stop == "roll" {
        say("service_receipts", service.clone());
    }
    if options.users > 0 {
        if options.stop == "roll" {
            let first_group = streams::summary(&done[..first_count], steady, u64::MAX);
            rolling_user_coverage(&first_group, &mut failures);
        }
        say(
            "users",
            json!({"before": streams::summary(&done, steady, stopped),
                "after": streams::summary(&done, stopped, ended),
                "service": service,
                "exits_away": away(&all_exits[0]),
                "machines_away": away(all_machines.first().map_or(&[], Vec::as_slice)),
                "machines_up_at_the_end": machines_online}),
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
    if !failures.is_empty() {
        return Err(format!(
            "rolling verification failed: {}",
            failures.join(", ")
        ));
    }
    if options.mixed_version_acceptance {
        for group in &mut groups {
            group.stop();
            group.assert_stopped()?;
        }
        say(
            "mixed_version_teardown",
            json!({
                "relay_children_reaped": options.relays,
                "authority_reaped": true,
                "disposable_redis_reaped": true,
            }),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(exits.drain(vec![last], drain_deadline()).await);
        assert!(ExitTasks::new(&stop, false).stop.is_cancelled());
    }

    #[tokio::test]
    async fn rolling_witness_marks_withdrawal_between_verified_answers_despite_a_clock_step() {
        let folder = tempfile::tempdir().expect("private witness folder");
        let path = folder.path().join("mixed.witness");
        let log = WitnessLog::to(path.to_str().expect("test path"), true).expect("open witness");
        let witness = log.witness.clone();
        let mut front = Balancers {
            exits: Targets::new(vec![([127, 0, 0, 1], 1).into()], vec![1], witness.clone()),
            public: None,
            holders: Vec::new(),
        };
        witness.served("/before", 0);
        witness.answered("/before", 999);
        witness.served("/crossing", 0);
        front.withdraw(0, 1_000).await.expect("withdraw");
        assert!(!front.exits.is_up(0));
        witness.answered("/crossing", 1_001);
        front.set(0, true).await.expect("restore");
        log.finish(drain_deadline()).await.1.expect("finish");
        let lines = fs::read_to_string(path).expect("complete file");
        let events: Vec<serde_json::Value> = lines
            .lines()
            .map(|line| serde_json::from_str(line).expect("record"))
            .collect();
        assert_eq!(events.len(), 5);
        for (event, expected) in events.iter().zip([
            json!(["served", "/before", 0]),
            json!(["answered", "/before", 999]),
            json!(["served", "/crossing", 0]),
            json!(["withdrawing", 0, 1_000]),
            json!(["answered", "/crossing", 1_001]),
        ]) {
            assert!(event[0].is_number());
            assert_eq!(
                &event.as_array().expect("fields")[1..],
                expected.as_array().expect("event").as_slice()
            );
        }
        // A backwards step of one second before the sample export would
        // put the crossing answer before withdrawal on the wall clock.
        let withdrawal_wall = events[3][0].as_f64().expect("wall");
        let tick = |i: usize| events[i][3].as_u64().expect("elapsed milliseconds");
        let stepped_start = withdrawal_wall - tick(3) as f64 / 1_000.0 - 1.0;
        assert!(stepped_start + tick(4) as f64 / 1_000.0 < withdrawal_wall);
        assert!(tick(1) < tick(3));
        assert!(tick(4) > tick(3));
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
        assert!(!exits.drain(vec![last], drain_deadline()).await);
        assert!((Duration::from_secs(20)..Duration::from_secs(21)).contains(&began.elapsed()));

        let failed = tokio::spawn(std::future::pending::<()>());
        failed.abort();
        let exits = ExitTasks::new(&stop, true);
        let check = exits.stop.clone();
        assert!(!exits.drain(vec![failed], drain_deadline()).await);
        assert!(check.is_cancelled());
    }

    #[test]
    fn rolling_counts_forward_failures_during_the_final_metrics_read_and_drain() {
        let sample = |group, offered_at, at, status| Sample {
            group,
            relay: 0,
            exit: 0,
            offered_at,
            at,
            micros: 0,
            status,
            refusal: String::new(),
            path: String::new(),
        };
        let steady = 10;
        let ended = 20;
        let calls = [
            sample(0, 1, steady - 1, 503),
            sample(0, 2, steady, 200),
            sample(0, ended - 1, ended + 3, 502),
            sample(0, ended, ended + 1, 503),
            sample(1, ended + 1, ended + 2, 0),
        ];
        let mut failures = Vec::new();
        let counts = rolling_forward_outcomes(&calls[..2], steady, &mut failures);
        assert_eq!(counts, json!({"all": 1, "answered": 1, "failed": 0}));
        assert!(failures.is_empty());
        let counts = rolling_forward_outcomes(&calls, steady, &mut failures);
        assert_eq!(counts, json!({"all": 4, "answered": 1, "failed": 3}));
        assert_eq!(failures, ["3 forward calls failed"]);
        failures.clear();
        let counts = rolling_forward_outcomes(&calls[..1], steady, &mut failures);
        assert_eq!(counts["all"], 0);
        assert_eq!(failures, ["missing forward calls"]);
    }

    #[test]
    fn rolling_users_need_all_three_exit_kinds() {
        let mut failures = Vec::new();
        let calls = json!({"exit call": {"all": 1}});
        rolling_user_coverage(&calls, &mut failures);
        assert_eq!(
            failures,
            [
                "missing exit upload outcomes in the rolling group",
                "missing exit download outcomes in the rolling group",
            ]
        );
        failures.clear();
        let complete = json!({
            "exit call": {"all": 1},
            "exit upload": {"all": 1},
            "exit download": {"all": 1},
        });
        rolling_user_coverage(&complete, &mut failures);
        assert!(failures.is_empty());
    }
}
