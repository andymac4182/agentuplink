//! Steps given on standard input while the group runs, and a record of who
//! owned each exit, where its sessions went and what its origin served.
//! `scripts/relay-owners.py` compares them.

use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use chrono::Utc;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    task::JoinHandle,
    time::{MissedTickBehavior, interval},
};
use tunnel_catalog::Catalog;

use super::{
    exits::{Exit, Placement, Targets},
    group::{Group, Shared},
    hold::{Holder, Plan},
    load,
    run::{Options, Outcome},
};

/// How often the owners are read.
const LOOK: Duration = Duration::from_millis(40);

/// Writes lines `[seconds, kind, ...]` to a file, or nothing.
#[derive(Clone, Default)]
pub struct Witness {
    lines: Option<mpsc::Sender<Value>>,
    receipts: Option<Arc<Mutex<HashMap<String, usize>>>>,
}

impl Witness {
    pub fn to(path: &str) -> Outcome<Self> {
        if path.is_empty() {
            return Ok(Self::default());
        }
        let mut file = std::fs::File::create(path).map_err(|error| error.to_string())?;
        let (sender, lines) = mpsc::channel::<Value>();
        std::thread::spawn(move || {
            for line in lines {
                let _ = writeln!(file, "{line}");
            }
        });
        Ok(Self {
            lines: Some(sender),
            ..Self::default()
        })
    }

    /// Count deliveries in memory even when no witness file was requested.
    pub fn track_service(&mut self) {
        self.receipts = Some(Arc::default());
    }

    /// Both origins record the request before answering it. A successful
    /// response therefore cannot race ahead of its receipt.
    pub fn served(&self, path: &str, name: u64) {
        if let Some(receipts) = &self.receipts {
            let mut counts = receipts.lock().expect("service receipts");
            *counts.entry(path.to_owned()).or_default() += 1;
        }
        self.say(|| json!(["served", path, name]));
    }

    pub fn take_receipts(&self) -> HashMap<String, usize> {
        self.receipts
            .as_ref()
            .map_or_else(HashMap::new, |receipts| {
                std::mem::take(&mut *receipts.lock().expect("service receipts"))
            })
    }

    /// Say what `line` answers, with the time in front.
    pub fn say(&self, line: impl FnOnce() -> Value) {
        if let Some(sender) = &self.lines
            && let Value::Array(mut line) = line()
        {
            let now = Utc::now().timestamp_micros() as f64 / 1e6;
            line.insert(0, json!(now));
            let _ = sender.send(Value::Array(line));
        }
    }
}

/// Say of each exit who owns it, whenever that changes, and when each round
/// of looking began and ended.
pub fn watch_owners(group: &Group, exits: &[Arc<Exit>], witness: &Witness) -> JoinHandle<()> {
    let (catalog, tenant) = (group.catalog.clone(), group.tenant);
    let devices: Vec<_> = exits.iter().map(|exit| exit.device).collect();
    let witness = witness.clone();
    tokio::spawn(async move {
        let mut known: HashMap<usize, Value> = HashMap::new();
        let mut looks = interval(LOOK);
        looks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            looks.tick().await;
            let owners = devices
                .iter()
                .map(|device| catalog.current_owner(tenant, *device, Utc::now()));
            let owners = futures_util::future::join_all(owners).await;
            for (exit, owner) in owners.into_iter().enumerate() {
                let owner = match owner {
                    Ok(Some(claim)) => json!([claim.token.node_id, claim.token.epoch]),
                    Ok(None) => Value::Null,
                    Err(error) => {
                        witness.say(|| json!(["unknown", exit, error.to_string()]));
                        continue;
                    }
                };
                if known.get(&exit) != Some(&owner) {
                    witness.say(|| json!(["owner", exit, owner]));
                    known.insert(exit, owner);
                }
            }
        }
    })
}

/// Take steps until `end` or the end of the input. A relay is counted from 0.
///
/// - `down N`, `up N`: the exits' load balancer leaves a relay out, or not.
/// - `copy E N`: a process of its own with the key of exit E, for relay N
///   alone. What it serves is said under the number of the process.
/// - `revoke E`: end the device of an exit in the catalog.
/// - `replace N [HOST]`: another relay in place of N, with a new key, and at
///   10.66.0.HOST if given.
pub async fn play(
    group: &mut Group,
    shared: &Shared,
    options: &Options,
    targets: &Targets,
    exits: &[Arc<Exit>],
    witness: &Witness,
) -> Outcome {
    let mut copies = Vec::new();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let words: Vec<&str> = line.split_whitespace().collect();
        let number = |place: usize| -> Outcome<usize> {
            let word = words.get(place).ok_or(format!("a number in {line:?}"))?;
            word.parse().map_err(|_| format!("a number in {line:?}"))
        };
        match words.first().copied() {
            Some("down") => targets.set(number(1)?, false),
            Some("up") => targets.set(number(1)?, true),
            Some("copy") => {
                let (exit, relay) = (number(1)?, number(2)?);
                let exit = exits.get(exit).ok_or("no such exit")?;
                let name = copies.len() as u64 + 1;
                let origin = load::origin(Arc::default(), witness.clone(), name).await?;
                let plan = Plan {
                    relays: vec![group.relays[relay].device],
                    shares: vec![1],
                    transport: options.transport.clone(),
                    placement: Placement::Fixed,
                    slots: 1,
                    origin,
                    service: group.service,
                    ca: shared.path("server-ca.pem"),
                    directory: shared.path(&format!("g{}/exits", group.index)),
                    devices: vec![exit.device],
                    per_second: 1.0,
                    websockets: options.websockets,
                    machines: Vec::new(),
                    public_ca: Default::default(),
                };
                let copy = Holder::start(
                    options.holder.as_deref(),
                    &plan,
                    vec![exit.clone()],
                    Instant::now(),
                )
                .await?;
                witness.say(|| json!(["copy", number(1).ok(), relay, name]));
                println!(
                    "{}",
                    json!({"event": "copy", "facts": {"name": name, "process": copy.id()}})
                );
                copies.push(copy);
            }
            Some("revoke") => {
                let exit = exits.get(number(1)?).ok_or("no such exit")?;
                group
                    .catalog
                    .revoke_device(group.tenant, exit.device, Utc::now())
                    .await
                    .map_err(|error| error.to_string())?;
                witness.say(|| json!(["revoked", number(1).ok()]));
            }
            Some("replace") => {
                let host = if words.len() > 2 {
                    Some(u8::try_from(number(2)?).map_err(|error| error.to_string())?)
                } else {
                    None
                };
                if host.is_some() && !options.linked {
                    return Err("another address needs --peer-network linked".to_owned());
                }
                group.replace_relay(shared, number(1)?, host).await?;
            }
            Some("end") | None => break,
            Some(_) => return Err(format!("no such step: {line:?}")),
        }
        println!("{}", json!({"event": "step", "facts": {"done": line}}));
    }
    Ok(())
}
