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
    group::{Group, Shared, cpu_seconds, private_directory, resident},
    network::{Leg, Network},
    transfer::{Caller, SmallCalls, within},
};

pub type Outcome<T = ()> = Result<T, String>;

const USAGE: &str = "relay_path --tag NAMESPACES --directory NEW_DIRECTORY [--far caller,relay,exit] \
[--through other|same] [--transport websocket|masque|masque-h2] [--http 1|2] \
[--runs down|up|both|stall:BYTES:AT_ONCE,idle:SECONDS:1] [--rounds 3] [--relay-settings TOML] \
[--cluster-settings TOML] [--exit-settings TOML] [--binaries target/release[,SECOND_RELAY[,EXIT]]]; a line === in relay or cluster settings begins those of the second relay";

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
    exit_settings: String,
    /// For the first relay and everything else, and for the second relay.
    pub binaries: Vec<PathBuf>,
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

/// What the relays, the exit node and this caller have used: seconds of
/// processor time.
fn processor(group: &Group, exit: &Running) -> [f64; 4] {
    let relays: Vec<_> = group.processes().into_iter().map(cpu_seconds).collect();
    [
        relays[0],
        relays[1],
        cpu_seconds(exit.0.id()),
        cpu_seconds(std::process::id()),
    ]
}

pub async fn run() -> Outcome {
    let options = Options::read()?;
    let shared = shared(&options.directory)?;
    let mut group = Group::prepare(&shared, &options).await?;
    for relay in 0..2 {
        group.start_relay(relay)?;
    }
    let service = PathBuf::from(std::env::args().next().ok_or("no name")?);
    let service = service.canonicalize().map_err(|error| error.to_string())?;
    let mut command = options.network.command(4, &service);
    command.arg("origin");
    let _service = start(command, &shared.path("origin.log"))?;
    // An address in the exit's hosts file leads its `localhost` to its relay.
    let device = group
        .register_exit(&shared, &options, &options.exit_settings)
        .await?;
    let exit_config = shared.path("exit.toml");

    let tls = tunnel_transport::load_server_auth_client_config_from_pem_with_alpn(
        shared.pki.server_ca.certificate_pem.as_bytes(),
        &[if options.http2 {
            b"h2".as_slice()
        } else {
            b"http/1.1"
        }],
    )
    .map_err(|error| error.to_string())?;
    let caller = Caller {
        // The exit is on the second relay.
        relay: group.relays[usize::from(options.same)].consumer,
        tls,
        http2: options.http2,
        token: group.token.clone(),
        service: group.service.to_string(),
        device: device.to_string(),
    };
    let began = Instant::now();
    let limit = Duration::from_secs(60);
    let mut exit = None::<Running>;
    // The authority publishes every 20 seconds, and a relay that finds nothing
    // yet ends.
    loop {
        for relay in 0..2 {
            if !group.is_running(relay) {
                group.start_relay(relay)?;
            }
        }
        if exit
            .as_mut()
            .is_none_or(|it| !matches!(it.0.try_wait(), Ok(None)))
        {
            let mut command = options.network.command(
                4,
                &options
                    .binaries
                    .get(2)
                    .unwrap_or(&options.binaries[0])
                    .join("tunnel-exit-node"),
            );
            command.args(["connect", "--config"]).arg(&exit_config).env(
                "RUST_LOG",
                std::env::var("PATH_LOG").unwrap_or_else(|_| "warn".to_owned()),
            );
            exit = Some(start(command, &shared.path("exit.log"))?);
        }
        let ask = async {
            let mut connection = caller.connect().await?;
            caller.transfer(&mut connection, false, 1_000).await
        };
        match within(Duration::from_secs(5), ask).await {
            Ok(_) => break,
            Err(error) if began.elapsed() > limit => {
                let exit = std::fs::read_to_string(shared.path("exit.log")).unwrap_or_default();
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
    let exit = exit.ok_or("no exit")?;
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
                for _ in 0..at_once {
                    let mut connection = caller.connect().await?;
                    let reading = caller.stall(&mut connection, length, 1_000_000);
                    stalled.push((within(limit, reading).await?, connection));
                }
                sleep(Duration::from_secs(1)).await;
                let relays = group.processes();
                say(
                    "stalled",
                    json!({"round": round, "bytes": length, "readers": at_once,
                        "memory_mib_relay0_relay1_exit":
                            [resident(relays[0]), resident(relays[1]), resident(exit.0.id())]}),
                );
                continue;
            }
            let up = way == Way::Up;
            let small = SmallCalls::start(&caller).await?;
            if way == Way::Idle {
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
            let before = processor(&group, &exit);
            let began = Instant::now();
            let transfers = connections.iter_mut().enumerate().map(|(n, connection)| {
                let up = up || (way == Way::Both && n % 2 == 1);
                within(limit, caller.transfer(connection, up, length))
            });
            let done = futures_util::future::join_all(transfers).await;
            let seconds = began.elapsed().as_secs_f64();
            let after = processor(&group, &exit);
            let small = small.stop().await?;
            let per_gb = |n: usize| {
                let bytes = (length * at_once) as f64 / 1e9;
                ((after[n] - before[n]) / bytes * 100.0).round() / 100.0
            };
            let facts: Vec<_> = done
                .iter()
                .map(|done| match done {
                    Ok(done) => done.facts(length),
                    Err(error) => json!({ "error": error }),
                })
                .collect();
            let relays = group.processes();
            say(
                "transfer",
                json!({"round": round, "up": up, "both": way == Way::Both,
                    "small_calls_ms": small, "stalled": stalled.len(), "bytes": length, "at_once": at_once,
                    "mb_s": ((length * at_once) as f64 / 1e6 / seconds).round(), "each": facts,
                    "cpu_s_per_gb_relay0_relay1_exit_caller": [per_gb(0), per_gb(1), per_gb(2), per_gb(3)],
                    "memory_mib_relay0_relay1_exit":
                        [resident(relays[0]), resident(relays[1]), resident(exit.0.id())]}),
            );
        }
    }
    drop(exit);
    group.stop();
    Ok(())
}
