use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

use serde_json::json;
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{sleep, sleep_until, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_test_harness::{FixturePki, OidcFixture};

use super::{
    exits::{self, Exit, Placement, Targets},
    group::{Group, Shared, metrics, private_directory, value},
    hold::{Holder, Plan},
    load::{self, Caller, Sample},
    script::{self, Witness},
};

pub type Outcome<T = ()> = Result<T, String>;

const USAGE: &str = "relay_groups [--groups 1] [--relays 3] [--exits 100 (in each group)] \
[--rps 0 (in all)] [--answer-bytes 0] [--caller-relay INDEX] [--load-seed N] [--seconds 60 (at least 2)] [--transport websocket|masque|masque-h2] \
[--placement any|same|fixed|direct (with processes)] [--stop none|term|kill|redis|pause:MILLISECONDS|script (steps on stdin)] [--connect-rate 100] \
[--processes 0 (that hold the exits; 0 is this one)] [--shares 1,1,1 (of the exits, for each relay)] \
[--patience 15 (seconds until a caller leaves)] [--samples FILE] [--witness FILE] [--held 0 (exits that connect only by a step)] [--redis-ports 0,0,0 (a way to Redis for each relay)] \
[--peer-network loopback|linked (over scripts/relay-link.c)] [--relay-settings TOML] [--cluster-settings TOML] [--ready-seconds 90] \
[--binaries target/release] [--directory NEW_DIRECTORY]";

pub struct Options {
    pub groups: usize,
    pub relays: usize,
    pub exits: usize,
    pub rps: usize,
    pub answer_bytes: usize,
    pub caller_relay: Option<usize>,
    pub load_seed: Option<u64>,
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
        let options = Self {
            groups: number(take("--groups", "1"))?,
            relays,
            processes: number(take("--processes", "0"))?,
            shares: shares.collect::<Result<_, _>>()?,
            exits: number(take("--exits", "100"))?,
            rps: number(take("--rps", "0"))?,
            answer_bytes: number(take("--answer-bytes", "0"))?,
            caller_relay: Some(take("--caller-relay", ""))
                .filter(|v| !v.is_empty())
                .map(number)
                .transpose()?,
            load_seed: Some(take("--load-seed", ""))
                .filter(|v| !v.is_empty())
                .map(|v| v.parse::<u64>().map_err(|_| USAGE))
                .transpose()?,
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
            binaries: take("--binaries", "target/release").into(),
            directory: Some(take("--directory", ""))
                .filter(|it| !it.is_empty())
                .map(PathBuf::from),
        };
        if given.is_empty()
            && options.groups > 0
            && options.relays > 0
            && options.answer_bytes <= 16 * 1024 * 1024
            && options.caller_relay.is_none_or(|relay| relay < options.relays)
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

/// Reject an incomplete measurement even if the only unfinished request
/// would have landed above the reported percentile.
async fn drain(mut jobs: Vec<JoinHandle<()>>, budget: Duration) -> Outcome {
    let result = timeout(budget, futures_util::future::try_join_all(&mut jobs)).await;
    if matches!(result, Ok(Ok(_))) {
        return Ok(());
    }
    for job in jobs {
        job.abort();
    }
    Err(format!("incomplete measurement drain: {result:?}"))
}

/// Both sides count a forwarded HTTP stream, including uncompressed hops.
/// Require every relay's counters so a missing scrape cannot resemble zero.
async fn forwarding(group: &Group) -> Outcome<serde_json::Value> {
    let answers = futures_util::future::join_all(group.relays.iter().map(metrics)).await;
    let mut rows = Vec::new();
    for answer in answers {
        let series = answer.ok_or("missing relay metrics")?;
        let hops = |role: &str| -> Outcome<u64> {
            let label = format!("role=\"{role}\"");
            let mut values = series
                .iter()
                .filter(|(key, _)| {
                    key.starts_with("tunnel_relay_http_body_zstd_hops_total{")
                        && key.contains(&label)
                })
                .map(|(_, n)| *n as u64);
            let first = values.next().ok_or("missing peer hop counter")?;
            Ok(first + values.sum::<u64>())
        };
        let sessions = series
            .iter()
            .find(|(name, _)| name == "tunnel_relay_device_sessions")
            .ok_or("missing session count")?
            .1 as u64;
        rows.push(json!({
            "sessions": sessions,
            "ingress": hops("ingress")?, "owner": hops("owner")?,
        }));
    }
    Ok(json!(rows))
}

/// Match each sample to an independently counted offer. Include late
/// completions by offer time, unlike the legacy completion-time summaries.
fn measured(
    samples: &[Sample],
    offered: usize,
    span: std::ops::Range<u64>,
    before: &[(f64, u64)],
    after: &[(f64, u64)],
) -> Outcome<serde_json::Value> {
    if samples.len() != offered {
        return Err(format!(
            "incomplete measurement: {offered} offers, {} samples",
            samples.len()
        ));
    }
    if before.is_empty()
        || before.len() != after.len()
        || before
            .iter()
            .zip(after)
            .any(|(a, b)| a.1 == 0 || b.1 == 0 || b.0 < a.0)
    {
        return Err("missing or inconsistent relay usage".to_owned());
    }
    let mut seen = vec![false; offered];
    let mut asked = vec![0_u64; before.len()];
    let mut latencies = Vec::new();
    let mut failures = 0_u64;
    for sample in samples {
        let done = seen
            .get_mut(sample.offer)
            .ok_or("sample for unknown offer")?;
        if std::mem::replace(done, true) {
            return Err("duplicate sample for one offer".to_owned());
        }
        if sample.group == 0 && span.contains(&sample.offered_at) {
            *asked
                .get_mut(sample.relay)
                .ok_or("sample for unknown relay")? += 1;
            if sample.status == 200 {
                latencies.push(sample.micros);
            } else {
                failures += 1;
            }
        }
    }
    if failures > 0 {
        return Err(format!("{failures} failed offers in measurement interval"));
    }
    if latencies.is_empty() {
        return Err("no successful offers in measurement interval".to_owned());
    }
    latencies.sort_unstable();
    let cpu: Vec<_> = after.iter().zip(before).map(|(a, b)| a.0 - b.0).collect();
    let rss = |usage: &[(f64, u64)]| usage.iter().map(|row| row.1).collect::<Vec<_>>();
    Ok(json!({
        "offered_all": offered, "asked": asked, "cpu_seconds": cpu,
        "rss_kib_start": rss(before), "rss_kib_end": rss(after),
        "answered": latencies.len(), "failed": failures, "p50_ms": part(&latencies, 50),
        "p95_ms": part(&latencies, 95), "p99_ms": part(&latencies, 99),
    }))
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
    let witness = Witness::to(&options.witness)?;
    let padding = load::padding(options.answer_bytes);
    let origin = load::origin(served, witness.clone(), 0, padding.clone()).await?;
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
                };
                of_group.push(Holder::start(&plan, part.to_vec(), start).await?);
            }
            holders.push(of_group);
        }
    }
    for n in options.held..options.exits {
        if options.processes > 0 {
            break;
        }
        for group in &all_exits {
            running.push(tokio::spawn(group[n].clone().run(start, stop.clone())));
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
    while up(&all_exits).iter().sum::<usize>() < total - options.held && now() < until {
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
        json!({"up": up(&all_exits), "of_each": options.exits,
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
    let measure = options.answer_bytes > 0 || options.caller_relay.is_some();
    let observe_hops = measure && options.stop == "none";
    let mut hops = Vec::new();
    let offers = Arc::<std::sync::atomic::AtomicUsize>::default();
    let load_start = Instant::now() + Duration::from_millis(200);
    let stop_callers = CancellationToken::new();
    let mut caller_jobs = Vec::new();
    let waiting: Arc<load::Waiting> = Arc::default();
    for n in 0..callers {
        let index = n % options.groups;
        let group = &groups[index];
        let caller = Caller {
            measurement: measure.then(|| load::Measurement {
                first: load_start + Duration::from_secs_f64((n as f64 + 0.5) / options.rps as f64),
                offers: offers.clone(),
            }),
            group: index,
            relay: options
                .caller_relay
                .unwrap_or((n / options.groups) % options.relays),
            consumers: group.relays.iter().map(|relay| relay.consumer).collect(),
            targets: all_targets[index].clone(),
            exits: all_exits[index].clone(),
            service: group.service.to_string(),
            token: group.token.clone(),
            padding: padding.clone(),
            seed: options
                .load_seed
                .map(|seed| seed.wrapping_add((n as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))),
            tls: tls.clone(),
            interval: Duration::from_secs_f64(callers as f64 / options.rps as f64),
            start,
            stays: options.stop == "script",
            patience: Duration::from_secs(options.patience),
            samples: sender.clone(),
            waiting: waiting.clone(),
        };
        if measure {
            caller_jobs.push(tokio::spawn(caller.run(stop_callers.clone())));
        } else {
            running.push(tokio::spawn(caller.run(stop.clone())));
        }
    }
    let warmed = load_start + Duration::from_secs(3);
    if measure {
        sleep_until((warmed - Duration::from_millis(50)).into()).await;
        if observe_hops {
            hops.push(forwarding(&groups[0]).await?);
        }
        sleep_until(warmed.into()).await;
    } else {
        sleep(Duration::from_secs(3)).await;
    }
    let steady = now();
    let before: Vec<_> = groups.iter().map(Group::cpu).collect();
    let relays_before = measure.then(|| groups[0].relay_usage()).transpose()?;
    let carried_before = carried();
    let half = Duration::from_secs(options.seconds / 2);
    if measure {
        if observe_hops {
            sleep_until((warmed + half / 2).into()).await;
            hops.push(forwarding(&groups[0]).await?);
        }
        sleep_until((warmed + half).into()).await;
    } else {
        sleep(half).await;
    }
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
    let relays_after = measure.then(|| groups[0].relay_usage()).transpose()?;
    if observe_hops {
        hops.push(forwarding(&groups[0]).await?);
    }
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
                        holder.take_out(0).await?;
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
                    holder.take_out(0).await?;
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
    if measure {
        // Keep exits alive until all offers have outcomes.
        stop_callers.cancel();
        drain(caller_jobs, Duration::from_secs(20)).await?;
        if observe_hops {
            hops.push(forwarding(&groups[0]).await?);
        }
    }
    let last = spread(&groups[0]).await;
    stop.cancel();
    drop(sender);
    if measure {
        drain(running, Duration::from_secs(20)).await?;
        if !receiver.is_closed() {
            return Err("sample writer still active after drain".to_owned());
        }
    } else {
        let _ = timeout(
            Duration::from_secs(20),
            futures_util::future::join_all(running),
        )
        .await;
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
            let mut row = vec![
                json!(wall(it.offered_at)),
                json!(wall(it.at)),
                json!(it.relay),
                json!(it.exit),
                json!(it.status),
                json!(it.refusal),
                json!(it.path),
            ];
            if measure {
                row.push(json!(
                    it.group == 0 && (steady..stopped).contains(&it.offered_at)
                ));
                row.push(json!(it.micros));
                row.push(json!(it.scheduling_micros));
            }
            json!(row).to_string()
        };
        let lines: Vec<_> = samples.iter().map(line).collect();
        std::fs::write(&options.samples, lines.join("\n")).map_err(|error| error.to_string())?;
    }
    let mut result = json!({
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
        "survivors_not_ready_ms": unready_ms,
        "spread": last,
    });
    if let (Some(before), Some(after)) = (relays_before, relays_after) {
        result["before_by_relay"] = measured(
            &samples,
            offers.load(Relaxed),
            steady..stopped,
            &before,
            &after,
        )?;
        if observe_hops {
            result["peer_hops_before_mid_after_drained"] = json!(hops);
        }
    }
    say("result", result);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(id: usize) -> Sample {
        Sample {
            offer: id,
            group: 0,
            relay: 0,
            exit: 1,
            offered_at: 150,
            at: 230,
            micros: 80_000,
            scheduling_micros: 0,
            status: 200,
            refusal: String::new(),
            path: format!("/{id}"),
        }
    }

    #[test]
    fn measured_population_requires_exactly_one_outcome_per_offer() {
        let usage = [(1.0, 1_000)];
        let check = |samples: &[Sample]| measured(samples, 2, 100..200, &usage, &usage);
        assert!(check(&[offer(0)]).is_err());
        assert!(check(&[offer(0), offer(0)]).is_err());
        assert!(check(&[offer(0), offer(2)]).is_err());
        let mut early = offer(1);
        early.offered_at = 99;
        let row = check(&[early, offer(0)]).expect("late completion stays in the offer interval");
        assert_eq!(row["asked"], json!([1]));
        assert_eq!(row["offered_all"], 2);
        assert_eq!(row["p99_ms"], 80.0);
    }

    #[test]
    fn empty_or_unmeasured_population_cannot_report_fast_tail_latency() {
        let usage = [(1.0, 1_000)];
        assert!(measured(&[], 0, 100..200, &usage, &usage).is_err());
        assert!(measured(&[offer(0)], 1, 10..50, &usage, &usage).is_err());
        assert!(measured(&[offer(0)], 1, 100..200, &usage, &[]).is_err());
        let mut failed = offer(0);
        failed.status = 0;
        assert!(measured(std::slice::from_ref(&failed), 1, 100..200, &usage, &usage).is_err());
        assert!(measured(&[failed, offer(1)], 2, 100..200, &usage, &usage).is_err());
    }

    #[tokio::test]
    async fn incomplete_drain_invalidates_measurement() {
        let stuck = tokio::spawn(std::future::pending::<()>());
        assert!(drain(vec![stuck], Duration::from_millis(10)).await.is_err());
        let cancelled = tokio::spawn(std::future::pending::<()>());
        cancelled.abort();
        assert!(
            drain(vec![cancelled], Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            drain(vec![tokio::spawn(async {})], Duration::from_secs(1))
                .await
                .is_ok()
        );
    }
}
