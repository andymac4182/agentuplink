use std::{
    collections::BTreeMap,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::json;
use tokio::time::sleep;
use tunnel_test_harness::{FixturePki, OidcFixture};

use super::{
    group::{Group, Shared, private_directory},
    network::{Leg, Network, Used, cpu_seconds},
    transfer::{Caller, SmallCalls, within},
};

pub type Outcome<T = ()> = Result<T, String>;

const USAGE: &str = "relay_path --tag NAMESPACES --directory NEW_DIRECTORY [--far caller,relay,exit] \
[--through other|same] [--transport websocket|masque|masque-h2] [--http 1|2] \
[--runs down|up|both|stall:BYTES:AT_ONCE,calls:BYTES:AT_ONCE,speak:PIECES:AT_ONCE,idle:SECONDS:1] [--rounds 3] [--relay-settings TOML] \
[--customers 1] [--exits 1] [--second-host COMMAND --link-addresses RELAY,RELAY] [--cluster-settings TOML] [--exit-settings TOML] [--binaries target/release[,SECOND_RELAY[,EXIT]]]; a line === in relay or cluster settings begins those of the second relay";

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Down,
    Up,
    /// Every other one goes up.
    Both,
    /// Start downloads, read 1 MB of each and leave them so until the end of
    /// the round.
    Stall,
    /// Nothing but small calls.
    Idle,
    /// Calls of so many bytes one after another on each connection.
    Calls,
    /// Streamed answers of so many small pieces, one every 5 ms.
    Speak,
}

struct Work {
    way: Way,
    /// Bytes, or seconds of `Idle`.
    amount: usize,
    at_once: usize,
}

pub struct Options {
    pub network: Network,
    pub same: bool,
    pub transport: String,
    http2: bool,
    runs: Vec<Work>,
    rounds: usize,
    pub relay_settings: String,
    pub cluster_settings: String,
    pub exit_settings: String,
    /// For the first relay and everything else, and for the second relay.
    pub binaries: Vec<PathBuf>,
    pub customers: usize,
    /// Of each customer. The first one of all makes the transfers, and all
    /// take turns at stopping.
    exits: usize,
    directory: PathBuf,
}

impl Options {
    fn read() -> Outcome<Self> {
        let mut given = BTreeMap::new();
        let mut arguments = std::env::args().skip(1);
        while let Some(flag) = arguments.next() {
            given.insert(flag, arguments.next().ok_or(USAGE)?);
        }
        let mut take =
            |flag: &str, usual: &str| given.remove(flag).unwrap_or_else(|| usual.to_owned());
        let far = take("--far", "");
        let legs = far.split(',').filter(|leg| !leg.is_empty());
        let legs = legs.map(|leg| match leg {
            "caller" => Ok(Leg::Caller),
            "relay" => Ok(Leg::Relay),
            "exit" => Ok(Leg::Exit),
            _ => Err(USAGE.to_owned()),
        });
        let runs = take("--runs", "down:50000000:1,up:50000000:1");
        let runs = runs.split(',').map(|run| {
            let parts: Vec<_> = run.split(':').collect();
            let [way, bytes, at_once] = parts[..] else {
                return Err(USAGE.to_owned());
            };
            let way = match way {
                "down" => Way::Down,
                "up" => Way::Up,
                "both" => Way::Both,
                "stall" => Way::Stall,
                "idle" => Way::Idle,
                "calls" => Way::Calls,
                "speak" => Way::Speak,
                _ => return Err(USAGE.to_owned()),
            };
            let number = |text: &str| text.parse::<usize>().map_err(|_| USAGE.to_owned());
            Ok(Work {
                way,
                amount: number(bytes)?,
                at_once: number(at_once)?,
            })
        });
        let options = Self {
            network: Network {
                tag: take("--tag", ""),
                far: legs.collect::<Outcome<_>>()?,
                link: take("--link-addresses", "")
                    .split(',')
                    .filter(|address| !address.is_empty())
                    .map(|address| address.parse().map_err(|_| USAGE.to_owned()))
                    .collect::<Outcome<_>>()?,
                second_host: take("--second-host", "")
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect(),
            },
            same: take("--through", "other") == "same",
            transport: take("--transport", "websocket"),
            http2: take("--http", "1") == "2",
            runs: runs.collect::<Outcome<_>>()?,
            rounds: take("--rounds", "3").parse().map_err(|_| USAGE)?,
            relay_settings: take("--relay-settings", ""),
            cluster_settings: take("--cluster-settings", ""),
            exit_settings: take("--exit-settings", ""),
            binaries: take("--binaries", "target/release")
                .split(',')
                .map(PathBuf::from)
                .collect(),
            customers: take("--customers", "1").parse().map_err(|_| USAGE)?,
            exits: take("--exits", "1").parse().map_err(|_| USAGE)?,
            directory: take("--directory", "").into(),
        };
        if given.is_empty() && !options.network.tag.is_empty() {
            Ok(options)
        } else {
            Err(USAGE.to_owned())
        }
    }
}

fn shared(directory: &std::path::Path) -> Outcome<Shared> {
    let text = |error: tunnel_test_harness::HarnessError| error.to_string();
    private_directory(directory)?;
    let shared = Shared {
        pki: FixturePki::new().map_err(text)?,
        classical: FixturePki::new_classical().map_err(text)?,
        oidc: OidcFixture::new("https://relay-path.invalid", "agent-tunnel").map_err(text)?,
        directory: directory
            .canonicalize()
            .map_err(|error| error.to_string())?,
    };
    let server = shared.pki.issue_server("relay-path").map_err(text)?;
    let redis = shared
        .classical
        .issue_server("relay-path-redis")
        .map_err(text)?;
    let encode = |bytes: &[u8]| {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        URL_SAFE_NO_PAD.encode(bytes)
    };
    let jwks = json!({"keys": [{"kid": shared.oidc.key_id, "kty": "RSA", "alg": "RS256",
        "n": encode(shared.oidc.public_modulus()), "e": encode(shared.oidc.public_exponent())}]});
    for (name, content) in [
        ("server-ca.pem", &shared.pki.server_ca.certificate_pem),
        ("device-ca.pem", &shared.pki.device_ca.certificate_pem),
        ("peer-ca.pem", &shared.pki.peer_ca.certificate_pem),
        ("server.pem", &server.certificate_pem),
        ("server.key", &server.private_key_pem),
        ("redis-ca.pem", &shared.classical.server_ca.certificate_pem),
        ("redis.pem", &redis.certificate_pem),
        ("redis.key", &redis.private_key_pem),
        ("jwks.json", &jwks.to_string()),
    ] {
        shared.write(name, content.as_bytes())?;
    }
    Ok(shared)
}

/// The settings of one relay, when the two differ.
pub fn of_relay(settings: &str, index: usize) -> &str {
    let mut parts = settings.split("===\n");
    let first = parts.next().unwrap_or_default();
    if index == 0 {
        first
    } else {
        parts.next().unwrap_or(first)
    }
}

fn say(event: &str, facts: serde_json::Value) {
    println!("{}", json!({"event": event, "facts": facts}));
}

/// Stops with the run, whatever ends it.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(mut command: Command, log: &std::path::Path) -> Outcome<Running> {
    let text = |error: std::io::Error| error.to_string();
    let file = std::fs::File::create(log).map_err(text)?;
    let child = command
        .stdout(Stdio::from(file.try_clone().map_err(text)?))
        .stderr(Stdio::from(file))
        .spawn()
        .map_err(text)?;
    Ok(Running(child))
}

/// What the relays, the exit nodes and this caller use.
fn used(network: &Network) -> [Used; 4] {
    let own = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let own = Used {
        cpu_seconds: cpu_seconds(&own),
        mib: 0,
    };
    [
        network.used(2, "tunnel-relay"),
        network.used(3, "tunnel-relay"),
        network.used(4, "tunnel-exit-node"),
        own,
    ]
}

/// Of the relays and all exit nodes together, in MiB.
fn memory(used: &[Used; 4]) -> [u64; 3] {
    [used[0].mib, used[1].mib, used[2].mib]
}

/// `at_once` connections that each make call after call for some seconds, or
/// each listen to a streamed answer, and what one call or piece cost.
async fn repeat(
    options: &Options,
    callers: &[Caller],
    way: Way,
    amount: usize,
    at_once: usize,
) -> Outcome<serde_json::Value> {
    use futures_util::{StreamExt as _, TryStreamExt as _};
    const LASTING: Duration = Duration::from_secs(4);
    let limit = Duration::from_secs(60);
    let callers = callers.iter().cycle().take(at_once);
    let mut ready: Vec<_> = futures_util::stream::iter(callers)
        .map(|caller| async move {
            let mut connection = caller.connect().await?;
            within(limit, caller.transfer(&mut connection, false, 100)).await?;
            Outcome::Ok((caller, connection))
        })
        .buffer_unordered(8)
        .try_collect()
        .await?;
    let before = used(&options.network);
    let began = Instant::now();
    let end = began + LASTING;
    let work = ready.iter_mut().map(|(caller, connection)| {
        within(limit, async move {
            if way == Way::Calls {
                caller.calls(connection, amount, end).await
            } else {
                caller.listen(connection, amount).await
            }
        })
    });
    let took = futures_util::future::join_all(work).await;
    let seconds = began.elapsed().as_secs_f64();
    let after = used(&options.network);
    let failed: Vec<_> = took.iter().filter_map(|took| took.as_ref().err()).collect();
    let failed = json!({"count": failed.len(), "first": failed.first()});
    let mut took: Vec<f64> = took.into_iter().flatten().flatten().collect();
    took.sort_by(f64::total_cmp);
    let round = |value: f64| (value * 1_000.0).round() / 1_000.0;
    let at = |part: f64| {
        let index = ((took.len() as f64 * part) as usize).min(took.len().saturating_sub(1));
        took.get(index).map(|value| round(*value))
    };
    let each: Vec<_> = before
        .iter()
        .zip(&after)
        .map(|(before, after)| {
            round((after.cpu_seconds - before.cpu_seconds) * 1e6 / took.len().max(1) as f64)
        })
        .collect();
    Ok(
        json!({"amount": amount, "at_once": at_once, "failed": failed, "count": took.len(),
        "per_second": round(took.len() as f64 / seconds), "p50_ms": at(0.5), "p90_ms": at(0.9),
        "p99_ms": at(0.99), "cpu_us_relay0_relay1_exit_caller": each,
        "memory_mib_relay0_relay1_exit": memory(&after)}),
    )
}

pub async fn run() -> Outcome {
    let options = Options::read()?;
    let shared = shared(&options.directory)?;
    let network = &options.network;
    let mut group = Group::prepare(&shared, &options).await?;
    let service = PathBuf::from(std::env::args().next().ok_or("no name")?);
    let service = service.canonicalize().map_err(|error| error.to_string())?;
    let mut command = options.network.command(4, &service);
    command.arg("origin");
    let _service = start(command, &shared.path("origin.log"))?;
    // An address in the exit's hosts file leads its `localhost` to its relay.
    let mut devices = Vec::new();
    for number in 0..options.customers * options.exits {
        devices.push(group.register_exit(&shared, &options, number).await?);
    }
    network.share(&shared.directory)?;
    for relay in 0..2 {
        group.start_relay(relay)?;
    }

    let tls = tunnel_transport::load_server_auth_client_config_from_pem_with_alpn(
        shared.pki.server_ca.certificate_pem.as_bytes(),
        &[if options.http2 {
            b"h2".as_slice()
        } else {
            b"http/1.1"
        }],
    )
    .map_err(|error| error.to_string())?;
    let callers = group.customers.iter().cycle().zip(&devices);
    let callers = callers.map(|(customer, (device, service))| Caller {
        // The exit is on the second relay.
        relay: group.relays[usize::from(options.same)].consumer,
        tls: tls.clone(),
        http2: options.http2,
        token: customer.token.clone(),
        service: service.to_string(),
        device: device.to_string(),
    });
    let callers: Vec<_> = callers.collect();
    let caller = &callers[0];
    let began = Instant::now();
    let limit = Duration::from_secs(60);
    let start_exit = |number: usize| {
        let binaries = &options.binaries;
        let program = binaries.get(2).unwrap_or(&binaries[0]);
        let program = program.join("tunnel-exit-node");
        let mut command = options.network.command(4, &program);
        command
            .args(["connect", "--config"])
            .arg(shared.path(&format!("exit-{number}/exit.toml")));
        start(command, &shared.path(&format!("exit-{number}.log")))
    };
    let mut exits = Vec::new();
    for number in 0..devices.len() {
        exits.push(start_exit(number)?);
    }
    // The authority publishes every 20 seconds, and a relay that finds nothing
    // yet ends.
    loop {
        for relay in 0..2 {
            if !group.is_running(relay) {
                group.start_relay(relay)?;
            }
        }
        for (number, exit) in exits.iter_mut().enumerate() {
            if !matches!(exit.0.try_wait(), Ok(None)) {
                *exit = start_exit(number)?;
            }
        }
        let ask = futures_util::future::try_join_all(callers.iter().map(|caller| async {
            let mut connection = caller.connect().await?;
            caller.transfer(&mut connection, false, 1_000).await
        }));
        match within(Duration::from_secs(5), ask).await {
            Ok(_) => break,
            Err(error) if began.elapsed() > limit => {
                let exit = std::fs::read_to_string(shared.path("exit-0.log")).unwrap_or_default();
                return Err(format!(
                    "nothing answered: {error}\nrelay 0: {}\nrelay 1: {}\nexit: {}",
                    group.log_of(0),
                    group.log_of(1),
                    &exit[exit.len().saturating_sub(800)..]
                ));
            }
            Err(_) => sleep(Duration::from_millis(500)).await,
        }
    }
    say("ready", json!({"after_seconds": began.elapsed().as_secs()}));

    for round in 0..options.rounds {
        let mut stalled = Vec::new();
        for &Work {
            way,
            amount: length,
            at_once,
        } in &options.runs
        {
            if way == Way::Stall {
                use futures_util::{StreamExt as _, TryStreamExt as _};
                let readers = callers.iter().cycle().take(at_once);
                let readers = futures_util::stream::iter(readers).map(|caller| async move {
                    let mut connection = caller.connect_with(Some(256 << 10)).await?;
                    let reading = caller.stall(&mut connection, length, 1_000_000);
                    Outcome::Ok((within(limit, reading).await?, connection))
                });
                let readers = readers.buffer_unordered(10).try_collect::<Vec<_>>();
                stalled.extend(readers.await?);
                // Twice, to see that the senders have stopped as well.
                let mut held = Vec::new();
                for _ in 0..2 {
                    sleep(Duration::from_secs(2)).await;
                    held.push(memory(&used(network)));
                }
                say(
                    "stalled",
                    json!({"round": round, "bytes": length, "readers": stalled.len(),
                        "memory_mib_relay0_relay1_exit": held}),
                );
                continue;
            }
            if way == Way::Calls || way == Way::Speak {
                let facts = repeat(&options, &callers, way, length, at_once).await?;
                say(if way == Way::Calls { "calls" } else { "speak" }, facts);
                continue;
            }
            let up = way == Way::Up;
            let small = SmallCalls::prepare(caller).await?;
            if way == Way::Idle {
                let small = small.start();
                sleep(Duration::from_secs(length as u64)).await;
                say(
                    "idle",
                    json!({"round": round, "small_calls_ms": small.stop().await?}),
                );
                continue;
            }
            let mut connections = Vec::new();
            for _ in 0..at_once {
                connections.push(caller.connect().await?);
            }
            // One small call, so that every connection is open.
            for connection in &mut connections {
                within(limit, caller.transfer(connection, false, 1_000)).await?;
            }
            let small = small.start();
            let before = used(network);
            let began = Instant::now();
            let transfers = connections.iter_mut().enumerate().map(|(n, connection)| {
                let up = up || (way == Way::Both && n % 2 == 1);
                within(limit, caller.transfer(connection, up, length))
            });
            let done = futures_util::future::join_all(transfers).await;
            let seconds = began.elapsed().as_secs_f64();
            let after = used(network);
            let small = small.stop().await?;
            // A transfer that failed moved fewer bytes than it was asked to, so
            // there is no speed to tell.
            let failed = done.iter().filter(|done| done.is_err()).count();
            let rate = (failed == 0).then(|| ((length * at_once) as f64 / 1e6 / seconds).round());
            let per_gb = |n: usize| {
                let bytes = (length * at_once) as f64 / 1e9;
                (failed == 0).then(|| {
                    ((after[n].cpu_seconds - before[n].cpu_seconds) / bytes * 100.0).round() / 100.0
                })
            };
            let facts: Vec<_> = done
                .iter()
                .map(|done| match done {
                    Ok(done) => done.facts(length),
                    Err(error) => json!({ "error": error }),
                })
                .collect();
            say(
                "transfer",
                json!({"round": round, "up": up, "both": way == Way::Both,
                    "small_calls_ms": small, "stalled": stalled.len(), "bytes": length, "at_once": at_once,
                    "failed": failed, "mb_s": rate, "each": facts,
                    "cpu_s_per_gb_relay0_relay1_exit_caller": [per_gb(0), per_gb(1), per_gb(2), per_gb(3)],
                    "memory_mib_relay0_relay1_exit": memory(&after)}),
            );
        }
    }
    drop(exits);
    group.stop();
    Ok(())
}
