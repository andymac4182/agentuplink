use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tokio::{sync::mpsc, time::sleep};
use tokio_util::sync::CancellationToken;
use tunnel_test_harness::{FixturePki, OidcFixture};
use uuid::Uuid;

use super::{
    delay,
    exits::{self, Exit},
    group::{Group, Shared, metrics, private_directory, value},
    load::{Ask, Callers, Sample, To, exits_up},
    origin::{Fault, Manner, Origin, arrived},
};

pub type Outcome<T = ()> = Result<T, String>;

const USAGE: &str = "exit_groups [--relays 3] [--exits 3 (the nth at relay n mod relays)] \
[--transport websocket|masque|masque-h2] [--peer-delay-us 0] [--redis-delay-us 0] (each one way) \
[--relay-settings TOML] [--cluster-settings TOML] [--websockets 1] [--services 1] \
[--binaries target/release] \
[--old 0 --old-binaries target/release] (the first relays, without those settings) \
[--directory NEW_DIRECTORY] --cases \"CASE;CASE\"

A case is name=value pairs with commas between them:
  to=group|local|remote|any   what a call names
  entry=1:1:1                 how the calls spread over the relays
  rate=300                    calls a second in all, at random moments, or
  width=32                    callers at each relay that ask again at once
  up=0 down=256               bytes of the bodies
  seconds=5
  ms=5 or ms=5:5:50           what each exit's service works on a call
  other=50                    the same for the exits' other service, which every
                              second call is to, with --services 2
  places=0 or places=8:8:8    how many calls it works on at once, 0 for any
  other_places=0              the same for the exits' other service, else as places
  fault=-:error:closes:silent how it fails
  patience=20                 seconds that a caller waits for an answer
  sockets=0                   WebSockets to the group beside the calls
  renew=0                     lease renewals a second beside them, in bursts
                              of a tenth, which wait for Redis as calls do
  lose=exit0|relay0|pause0|silent0|error0|again0
                              what ends halfway, or how an exit's service then is
  back=3000                   ms after which a paused relay goes on";

pub struct Options {
    pub relays: usize,
    pub exits: usize,
    pub transport: String,
    pub relay_settings: String,
    pub cluster_settings: String,
    pub binaries: PathBuf,
    old: usize,
    old_binaries: PathBuf,
    directory: Option<PathBuf>,
    peer_delay: Duration,
    redis_delay: Duration,
    websockets: bool,
    services: usize,
    group: Uuid,
    cases: Vec<BTreeMap<String, String>>,
}

/// Where the stand-ins for a longer way listen.
const LONGER: u16 = 100;

impl Options {
    fn read() -> Outcome<Self> {
        let mut given = BTreeMap::new();
        let mut arguments = std::env::args().skip(1);
        while let Some(flag) = arguments.next() {
            given.insert(flag, arguments.next().ok_or(USAGE)?);
        }
        let mut take =
            |flag: &str, usual: &str| given.remove(flag).unwrap_or_else(|| usual.to_owned());
        let number = |text: String| text.parse::<usize>().map_err(|_| USAGE.to_owned());
        let cases = take("--cases", "");
        let cases = cases.split(';').map(str::trim).filter(|it| !it.is_empty());
        let cases = cases.map(|case| {
            case.split(',')
                .map(|pair| {
                    let (name, value) = pair.trim().split_once('=').ok_or(USAGE)?;
                    Ok((name.to_owned(), value.to_owned()))
                })
                .collect::<Outcome<_>>()
        });
        let options = Self {
            cases: cases.collect::<Outcome<_>>()?,
            relays: number(take("--relays", "3"))?,
            exits: number(take("--exits", "3"))?,
            transport: take("--transport", "websocket"),
            relay_settings: take("--relay-settings", ""),
            // Follows `profiles` in the relay's file, which has the cluster next.
            cluster_settings: take("--cluster-settings", ""),
            binaries: take("--binaries", "target/release").into(),
            old: number(take("--old", "0"))?,
            old_binaries: take("--old-binaries", "target/release").into(),
            directory: Some(take("--directory", ""))
                .filter(|it| !it.is_empty())
                .map(PathBuf::from),
            peer_delay: Duration::from_micros(number(take("--peer-delay-us", "0"))? as u64),
            redis_delay: Duration::from_micros(number(take("--redis-delay-us", "0"))? as u64),
            websockets: take("--websockets", "0") != "0",
            services: if take("--services", "1") == "2" { 2 } else { 1 },
            group: Uuid::new_v4(),
        };
        if given.is_empty() && options.relays > 0 && options.exits > 0 && !options.cases.is_empty()
        {
            Ok(options)
        } else {
            Err(USAGE.to_owned())
        }
    }

    pub fn capabilities(&self) -> Value {
        let mut capabilities = json!({
            "operations": [tunnel_relay::HTTP_FORWARD_OPERATION],
            "http_forward_profile": "http-proxy-v1",
            "exit_node_group_id": self.group.to_string(),
        });
        if self.websockets {
            capabilities["proxy_options"] = json!({"websockets": true});
        }
        capabilities
    }

    pub fn proxy_options(&self) -> tunnel_http_forward::proxy::Options {
        tunnel_http_forward::proxy::Options {
            websockets: self.websockets,
            ..Default::default()
        }
    }

    pub fn redis_port(&self, own: u16) -> u16 {
        own + if self.redis_delay.is_zero() {
            0
        } else {
            LONGER
        }
    }

    /// Its program, and its settings beside those of every relay.
    pub fn binaries_of(&self, relay: usize) -> &std::path::Path {
        if relay < self.old {
            &self.old_binaries
        } else {
            &self.binaries
        }
    }

    pub fn settings_of(&self, relay: usize) -> &str {
        if relay < self.old {
            ""
        } else {
            &self.relay_settings
        }
    }

    pub fn peer_port(&self, own: u16) -> u16 {
        own + if self.peer_delay.is_zero() { 0 } else { LONGER }
    }
}

fn say(event: &str, facts: Value) {
    println!("{}", json!({"event": event, "facts": facts}));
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

fn shared(directory: PathBuf) -> Outcome<Shared> {
    let text = |error: tunnel_test_harness::HarnessError| error.to_string();
    private_directory(&directory)?;
    let shared = Shared {
        pki: FixturePki::new().map_err(text)?,
        classical: FixturePki::new_classical().map_err(text)?,
        oidc: OidcFixture::new("https://exit-groups.invalid", "agent-tunnel").map_err(text)?,
        directory: directory
            .canonicalize()
            .map_err(|error| error.to_string())?,
    };
    let server = shared.pki.issue_server("exit-groups").map_err(text)?;
    let redis = shared
        .classical
        .issue_server("exit-groups-redis")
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

async fn until_ready(group: &mut Group, relays: usize) -> Outcome {
    let limit = Instant::now() + Duration::from_secs(90);
    loop {
        let answers = futures_util::future::join_all(group.relays.iter().map(metrics)).await;
        let ready = answers
            .iter()
            .flatten()
            .filter(|it| value(it, "tunnel_relay_ready") >= 1.0)
            .count();
        if ready == relays {
            return Ok(());
        }
        if Instant::now() > limit {
            return Err(format!("{ready} relays ready:\n{}", group.log_of(0)));
        }
        for relay in 0..relays {
            if !group.is_running(relay) {
                group.wait_relay(relay);
                group.start_relay(relay)?;
            }
        }
        sleep(Duration::from_millis(500)).await;
    }
}

pub async fn run() -> Outcome {
    let options = Options::read()?;
    let temporary = tempfile::tempdir().map_err(|error| error.to_string())?;
    let directory = options
        .directory
        .clone()
        .unwrap_or_else(|| temporary.path().join("groups"));
    let shared = shared(directory)?;
    let start = Instant::now();
    let mut group = Group::prepare(&shared, &options, 0).await?;
    if !options.redis_delay.is_zero() {
        let own = group.redis_address();
        let mut at = own;
        at.set_port(options.redis_port(own.port()));
        delay::connections(at, own, options.redis_delay)?;
    }
    if !options.peer_delay.is_zero() {
        for relay in &group.relays {
            let own = relay.peer();
            let mut at = own;
            at.set_port(options.peer_port(own.port()));
            delay::datagrams(at, own, options.peer_delay)?;
        }
    }
    for relay in 0..options.relays {
        group.start_relay(relay)?;
    }
    until_ready(&mut group, options.relays).await?;

    let mut origins = Vec::new();
    for number in 0..options.exits {
        origins.push(Origin::start(number).await?);
    }
    let mut others = Vec::new();
    for number in 0..if options.services > 1 {
        options.exits
    } else {
        0
    } {
        others.push(Origin::start(number).await?);
    }
    let ports: Vec<_> = origins.iter().map(|it| it.port).collect();
    let more: Vec<_> = others.iter().map(|it| it.port).collect();
    // The nth exit connects straight to relay n mod relays, and stays there.
    let devices: Vec<_> = group.relays.iter().map(|it| it.device.port()).collect();
    let exits = exits::register(
        &shared,
        &group,
        &options,
        &ports,
        &more,
        &devices,
        options.exits,
    )
    .await?;
    let stops: Vec<_> = exits.iter().map(|_| CancellationToken::new()).collect();
    for (exit, stop) in exits.iter().zip(&stops) {
        tokio::spawn(Arc::clone(exit).run(start, stop.clone()));
    }
    let limit = Instant::now() + Duration::from_secs(60);
    while exits_up(&exits) < options.exits {
        if Instant::now() > limit {
            return Err(format!("{} exits up", exits_up(&exits)));
        }
        sleep(Duration::from_millis(100)).await;
    }
    sleep(Duration::from_secs(2)).await;
    let tls = tunnel_transport::load_server_auth_client_config_from_pem_with_alpn(
        shared.pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )
    .map_err(|error| error.to_string())?;
    for case in &options.cases {
        let run = Case {
            options: &options,
            case,
            origins: &origins,
            others: &others,
            exits: &exits,
            stops: &stops,
            tls: tls.clone(),
        };
        let result = run.run(&mut group).await?;
        say("case", result);
        // A lost one stays lost for the cases that follow.
        sleep(Duration::from_millis(500)).await;
    }
    for stop in stops {
        stop.cancel();
    }
    Ok(())
}

/// Renew the leases of these exits, as their relays do, and give the delay of
/// each renewal and how many were refused.
async fn renew(
    catalog: Arc<tunnel_catalog::RedisCatalog>,
    exits: Vec<(Uuid, Uuid)>,
    rate: usize,
    from: Instant,
    until: Instant,
) -> Outcome<(Vec<u64>, usize)> {
    use tunnel_catalog::Catalog;
    let mut owners = Vec::new();
    for (tenant, exit) in exits {
        let owner = catalog
            .current_owner(tenant, exit, chrono::Utc::now())
            .await
            .map_err(|error| error.to_string())?;
        owners.extend(owner.map(|owner| owner.token));
    }
    let (mut running, mut next) = (tokio::task::JoinSet::new(), 0);
    let mut every = tokio::time::interval(Duration::from_millis(100));
    sleep(from.saturating_duration_since(Instant::now())).await;
    while Instant::now() < until && !owners.is_empty() {
        every.tick().await;
        for _ in 0..rate.div_ceil(10) {
            let (catalog, owner) = (Arc::clone(&catalog), owners[next % owners.len()].clone());
            next += 1;
            running.spawn(async move {
                let began = Instant::now();
                let lease = chrono::Utc::now() + chrono::Duration::seconds(28);
                let renewed = catalog.renew_owner(&owner, lease).await;
                (began.elapsed(), matches!(renewed, Ok(true)))
            });
        }
    }
    let all = running.join_all().await;
    let failed = all.iter().filter(|(_, renewed)| !renewed).count();
    let delays = all.iter().map(|(took, _)| took.as_micros() as u64);
    Ok((delays.collect(), failed))
}

struct Case<'a> {
    options: &'a Options,
    case: &'a BTreeMap<String, String>,
    origins: &'a [Arc<Origin>],
    others: &'a [Arc<Origin>],
    exits: &'a [Arc<Exit>],
    stops: &'a [CancellationToken],
    tls: Arc<rustls::ClientConfig>,
}

struct Usage {
    relays: Vec<f64>,
    redis: f64,
    commands: BTreeMap<String, (u64, u64)>,
}

fn usage(group: &Group) -> Usage {
    Usage {
        relays: group.relay_cpu(),
        redis: group.cpu()[0],
        commands: group.redis_commands(),
    }
}

fn round(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// The delays of some calls, in milliseconds.
fn spread(mut micros: Vec<u64>) -> Value {
    micros.sort_unstable();
    let part = |share: f64| {
        let index = (micros.len() as f64 * share).ceil() as usize;
        micros
            .get(index.saturating_sub(1))
            .map_or(0.0, |it| *it as f64 / 1_000.0)
    };
    let slowest = &micros[micros.len() - micros.len().div_ceil(100)..];
    let mean = |of: &[u64]| of.iter().sum::<u64>() as f64 / of.len().max(1) as f64 / 1_000.0;
    json!({"p50": part(0.5), "p95": part(0.95), "p99": part(0.99),
        "mean_of_slowest_1pc": round(mean(slowest)), "max": part(1.0), "mean": round(mean(&micros))})
}

impl Case<'_> {
    fn get<'a>(&'a self, name: &str, usual: &'a str) -> &'a str {
        self.case.get(name).map_or(usual, String::as_str)
    }

    fn number(&self, name: &str, usual: &str) -> Outcome<usize> {
        let text = self.get(name, usual);
        text.parse().map_err(|_| format!("{name}={text}\n{USAGE}"))
    }

    /// One value for each of `count`, or one for all.
    fn each(&self, name: &str, usual: &str, count: usize) -> Vec<String> {
        let given: Vec<_> = self.get(name, usual).split(':').collect();
        (0..count)
            .map(|n| given[n % given.len()].to_owned())
            .collect()
    }

    #[allow(clippy::too_many_lines)]
    async fn run(&self, group: &mut Group) -> Outcome<Value> {
        let bad = |what: &str| format!("{what}\n{USAGE}");
        let count = self.origins.len();
        let (ms, places) = (self.each("ms", "0", count), self.each("places", "0", count));
        let faults = self.each("fault", "-", count);
        for (n, origin) in self.origins.iter().enumerate() {
            let ms: f64 = ms[n].parse().map_err(|_| bad("ms"))?;
            origin.behave(Manner {
                micros: (ms * 1_000.0) as u64,
                width: places[n].parse().map_err(|_| bad("places"))?,
                fault: match faults[n].as_str() {
                    "error" => Fault::Error,
                    "closes" => Fault::Closes,
                    "silent" => Fault::Silent,
                    _ => Fault::None,
                },
            });
            origin.most.store(0, Relaxed);
        }
        for (n, (origin, ms)) in self
            .others
            .iter()
            .zip(self.each("other", "0", count))
            .enumerate()
        {
            let ms: f64 = ms.parse().map_err(|_| bad("other"))?;
            let places = self.get("other_places", &places[n]);
            origin.behave(Manner {
                micros: (ms * 1_000.0) as u64,
                width: places.parse().map_err(|_| bad("other_places"))?,
                fault: Fault::None,
            });
        }
        let ask = Ask {
            to: match self.get("to", "group") {
                "group" => To::Group,
                "local" => To::Local,
                "remote" => To::Remote,
                "any" => To::Any,
                _ => return Err(bad("to")),
            },
            up: self.number("up", "0")?,
            down: self.number("down", "256")?,
            patience: Duration::from_secs(self.number("patience", "20")? as u64),
        };
        let shares = self.each("entry", "1", self.options.relays);
        let shares: Vec<f64> = shares
            .iter()
            .map(|it| it.parse().map_err(|_| bad("entry")))
            .collect::<Outcome<_>>()?;
        let all: f64 = shares.iter().sum();
        let seconds = self.number("seconds", "5")? as u64;
        let (rate, width) = (self.number("rate", "0")?, self.number("width", "0")?);
        let (samples, mut received) = mpsc::unbounded_channel();
        let callers = Arc::new(Callers {
            consumers: group.relays.iter().map(|it| it.consumer).collect(),
            exits: self.exits.to_vec(),
            relays: self.options.relays,
            group: self.options.group,
            service: group.service,
            other: (!self.others.is_empty()).then_some(group.other),
            token: group.token.clone(),
            tls: self.tls.clone(),
            samples,
        });

        let closed = CancellationToken::new();
        let (delays, mut messages) = mpsc::unbounded_channel();
        let mut sockets = Vec::new();
        let mut socket_exits = vec![0; count];
        for n in 0..self.number("sockets", "0")? {
            let entry = n % self.options.relays;
            let every = Duration::from_millis(100);
            let (exit, running) = Arc::clone(&callers)
                .socket(entry, every, closed.clone(), delays.clone())
                .await?;
            if let Some(exit) = exit {
                socket_exits[exit] += 1;
            }
            sockets.push(running);
        }
        drop(delays);

        // A second first, so that connections and caches are warm.
        let began = Instant::now();
        let measured = began + Duration::from_secs(1);
        let until = measured + Duration::from_secs(seconds);
        let mut running = Vec::new();
        for (entry, share) in shares.iter().enumerate().filter(|(_, share)| **share > 0.0) {
            let callers = Arc::clone(&callers);
            running.push(if width > 0 {
                let width = (width as f64 * share).ceil() as usize;
                tokio::spawn(callers.refill(entry, ask, width, until))
            } else {
                let rate = rate as f64 * share / all;
                tokio::spawn(callers.offer(entry, ask, rate, until))
            });
        }
        drop(callers);
        let renewals = match self.number("renew", "0")? {
            0 => None,
            rate => Some(tokio::spawn(renew(
                Arc::clone(&group.catalog),
                self.exits
                    .iter()
                    .map(|exit| (group.tenant, exit.device))
                    .collect(),
                rate,
                measured,
                until,
            ))),
        };
        sleep(measured.saturating_duration_since(Instant::now())).await;
        let before = usage(group);
        let lose = self.get("lose", "").to_owned();
        let middle = measured + Duration::from_secs(seconds) / 2;
        if !lose.is_empty() {
            sleep(middle.saturating_duration_since(Instant::now())).await;
            if let Some(exit) = lose.strip_prefix("exit") {
                self.stops[exit.parse::<usize>().map_err(|_| bad("lose"))?].cancel();
            } else if let Some(relay) = lose.strip_prefix("relay") {
                group.signal_relay(relay.parse().map_err(|_| bad("lose"))?, "KILL")?;
            } else if let Some(relay) = lose.strip_prefix("pause") {
                // What was on its way to it arrives late, but it arrives.
                let relay = relay.parse().map_err(|_| bad("lose"))?;
                let back = Duration::from_millis(self.number("back", "3000")? as u64);
                group.signal_relay(relay, "STOP")?;
                sleep(back).await;
                group.signal_relay(relay, "CONT")?;
            } else {
                let (name, exit) = lose.split_at(lose.len() - 1);
                let origin = exit.parse::<usize>().ok().and_then(|n| self.origins.get(n));
                let fault = match name {
                    "silent" => Fault::Silent,
                    "error" => Fault::Error,
                    "again" => Fault::None,
                    _ => return Err(bad("lose")),
                };
                origin.ok_or_else(|| bad("lose"))?.now_fails(fault);
            }
        }
        sleep(until.saturating_duration_since(Instant::now())).await;
        let after = usage(group);
        for task in running {
            task.await.map_err(|error| error.to_string())?;
        }
        closed.cancel();
        let mut kept = 0;
        for socket in sockets {
            kept += usize::from(socket.await.unwrap_or(false));
        }
        let mut echoes = Vec::new();
        while let Ok(delay) = messages.try_recv() {
            echoes.push(delay);
        }
        // Whatever is still on its way to a service arrives before the count.
        sleep(Duration::from_secs(1)).await;
        let mut calls = Vec::new();
        while let Ok(sample) = received.try_recv() {
            if sample.offered >= measured {
                calls.push(sample);
            }
        }
        let mut result = self.summary(&calls, seconds, &before, &after);
        // Shows a moment in which everything stood still.
        let mut slowest = vec![0; seconds as usize * 4];
        for call in &calls {
            let part = call.offered.duration_since(measured).as_millis() / 250;
            if let Some(slowest) = slowest.get_mut(part as usize) {
                *slowest = call.micros.div_ceil(1_000).max(*slowest);
            }
        }
        result["slowest_ms_each_quarter_second"] = json!(slowest);
        if let Some(renewals) = renewals {
            let (delays, failed) = renewals.await.map_err(|error| error.to_string())??;
            result["renewals"] =
                json!({"count": delays.len(), "failed": failed, "ms": spread(delays)});
        }
        if !echoes.is_empty() {
            result["sockets"] =
                json!({"at_exits": socket_exits, "kept": kept, "echo_ms": spread(echoes)});
        }
        if !lose.is_empty() {
            let failed = |from: Instant, to: Instant| {
                let of = calls.iter().filter(|it| it.status != 200);
                of.filter(|it| it.offered >= from && it.offered < to)
                    .count()
            };
            let step = Duration::from_millis(500);
            let steps = (until - middle).as_millis() / step.as_millis();
            result["failed_before_the_loss"] = json!(failed(measured, middle));
            result["failed_each_half_second_after"] = (0..steps as u32)
                .map(|n| failed(middle + step * n, middle + step * (n + 1)))
                .collect();
        }
        Ok(result)
    }

    fn summary(&self, calls: &[Sample], seconds: u64, before: &Usage, after: &Usage) -> Value {
        let relays = self.options.relays;
        let good: Vec<_> = calls.iter().filter(|it| it.status == 200).collect();
        let mut at_exits = vec![0_u64; self.origins.len()];
        let mut crossed = Vec::new();
        let mut stayed = Vec::new();
        for call in &good {
            if let Some(exit) = call.exit {
                at_exits[exit] += 1;
                if exit % relays == call.entry {
                    stayed.push(call.micros);
                } else {
                    crossed.push(call.micros);
                }
            }
        }
        let mut failed: BTreeMap<String, u64> = BTreeMap::new();
        for call in calls.iter().filter(|it| it.status != 200) {
            *failed
                .entry(format!("{} {}", call.status, call.refusal))
                .or_default() += 1;
        }
        let units = calls.len().max(1) as f64;
        let relay_us: Vec<_> = after
            .relays
            .iter()
            .zip(&before.relays)
            .map(|(now, then)| round((now - then) * 1e6 / units))
            .collect();
        let more = |name: &str, part: fn(&(u64, u64)) -> u64| {
            let of = |usage: &Usage| usage.commands.get(name).map_or(0, part);
            (of(after) - of(before)) as f64 / units
        };
        // Each kind of command: how many, and Redis's microseconds for them.
        let commands: BTreeMap<_, _> = after
            .commands
            .keys()
            .map(|name| {
                (
                    name,
                    [more(name, |it| it.0), more(name, |it| it.1)].map(round),
                )
            })
            .filter(|(_, [count, _])| *count > 0.0)
            .collect();
        let scripts = more("evalsha", |it| it.0) + more("eval", |it| it.0);
        let script_us = more("evalsha", |it| it.1) + more("eval", |it| it.1);
        json!({
            "case": self.case,
            "calls": calls.len(), "good": good.len(), "failed": failed,
            // Never more than 0. A caller that heard of a failure may ask
            // again, which is safe only for those that never arrived.
            "arrived_twice": calls.iter().filter(|it| arrived(it.call) > 1).count(),
            "failed_after_arriving": calls
                .iter()
                .filter(|it| it.status != 200 && arrived(it.call) > 0)
                .count(),
            "per_second": round(good.len() as f64 / seconds as f64),
            "ms": spread(good.iter().map(|it| it.micros).collect()),
            "ms_of_other": spread(
                good.iter().filter(|it| it.other).map(|it| it.micros).collect(),
            ),
            "ms_of_first": spread(
                good.iter().filter(|it| !it.other).map(|it| it.micros).collect(),
            ),
            "crossed": round(crossed.len() as f64 / (crossed.len() + stayed.len()).max(1) as f64),
            "ms_stayed": spread(stayed), "ms_crossed": spread(crossed),
            "at_exits": at_exits,
            "most_at_once": self.origins.iter().map(|it| it.most.load(Relaxed)).collect::<Vec<_>>(),
            "relay_us_each_call": relay_us,
            "relays_us": round(relay_us.iter().sum::<f64>()),
            "redis_us": round((after.redis - before.redis) * 1e6 / units),
            "commands": commands, "scripts": round(scripts), "script_us": round(script_us),
        })
    }
}
