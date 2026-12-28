//! Steps given on standard input while the group runs, and a record of who
//! owned each exit, where its sessions went and what its origin served.
//! `scripts/relay-owners.py` compares them.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::Utc;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::mpsc,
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

// An overloaded witness must fail the trial without slowing down callers
// or holding an unbounded number of records in memory.
const QUEUED_LINES: usize = 8192;

struct WitnessWriter {
    sender: mpsc::Sender<Value>,
    task: JoinHandle<std::io::Result<()>>,
    lost: bool,
}

/// Writes lines `[seconds, kind, ...]` to a file, or nothing.
#[derive(Clone, Default)]
pub struct Witness {
    lines: Option<Arc<Mutex<Option<WitnessWriter>>>>,
    receipts: Option<Arc<Mutex<HashMap<String, usize>>>>,
}

impl Witness {
    pub fn to(path: &str) -> Outcome<Self> {
        if path.is_empty() {
            return Ok(Self::default());
        }
        let file = std::fs::File::create(path).map_err(|error| error.to_string())?;
        Ok(Self::writing(tokio::fs::File::from_std(file)))
    }

    fn writing(mut file: impl AsyncWrite + Unpin + Send + 'static) -> Self {
        let (sender, mut lines) = mpsc::channel::<Value>(QUEUED_LINES);
        let task = tokio::spawn(async move {
            while let Some(line) = lines.recv().await {
                file.write_all(format!("{line}\n").as_bytes()).await?;
            }
            file.flush().await
        });
        Self {
            lines: Some(Arc::new(Mutex::new(Some(WitnessWriter {
                sender,
                task,
                lost: false,
            })))),
            ..Self::default()
        }
    }

    /// Listener tasks can keep a Witness clone after traffic stops. Close
    /// the single sender under their lock, then wait for the last record.
    pub async fn finish(&self, deadline: tokio::time::Instant) -> Outcome {
        let Some(lines) = &self.lines else {
            return Ok(());
        };
        let mut writer = lines
            .lock()
            .expect("witness")
            .take()
            .ok_or("witness already closed")?;
        drop(writer.sender);
        match tokio::time::timeout_at(deadline, &mut writer.task).await {
            Ok(Ok(Ok(()))) if writer.lost => Err("witness queue lost records".to_owned()),
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(error))) => Err(format!("witness write failed: {error}")),
            Ok(Err(error)) => Err(format!("witness task failed: {error}")),
            Err(_) => {
                writer.task.abort();
                let _ = writer.task.await;
                Err("witness timed out during drain".to_owned())
            }
        }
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
        if let Some(lines) = &self.lines
            && let Value::Array(mut line) = line()
            && let Some(writer) = lines.lock().expect("witness").as_mut()
        {
            let now = Utc::now().timestamp_micros() as f64 / 1e6;
            line.insert(0, json!(now));
            if writer.sender.try_send(Value::Array(line)).is_err() {
                writer.lost = true;
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, BufWriter, duplex};
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn witness_waits_for_the_last_receipt_even_with_live_clones() {
        let (file, mut reader) = duplex(1);
        let witness = Witness::writing(file);
        let listener = witness.clone();
        listener.served("/final", 7);
        let finish = witness.finish(Instant::now() + Duration::from_secs(1));
        tokio::pin!(finish);
        let mut bytes = vec![reader.read_u8().await.expect("first byte")];
        assert!(futures_util::poll!(&mut finish).is_pending());
        let (result, read) = tokio::join!(finish, reader.read_to_end(&mut bytes));
        result.expect("witness joined");
        read.expect("last receipt");
        assert_eq!(bytes.last(), Some(&b'\n'));
        let record: Value = serde_json::from_slice(&bytes).expect("one complete record");
        assert!(record[0].is_number());
        assert_eq!(record, json!([record[0], "served", "/final", 7]));
        drop(listener);
    }

    #[tokio::test(start_paused = true)]
    async fn witness_reports_write_flush_and_queue_failures() {
        let (file, reader) = duplex(1);
        drop(reader);
        let (buffered, reader) = duplex(1);
        drop(reader);
        for witness in [
            Witness::writing(file),
            Witness::writing(BufWriter::new(buffered)),
        ] {
            witness.served("/final", 7);
            let error = witness
                .finish(Instant::now() + Duration::from_secs(1))
                .await
                .expect_err("broken writer");
            assert!(error.contains("witness write failed"), "{error}");
        }
        // No yield to the writer on this current-thread runtime.
        let witness = Witness::writing(tokio::io::sink());
        for _ in 0..=QUEUED_LINES {
            witness.served("/line", 7);
        }
        let error = witness
            .finish(Instant::now() + Duration::from_secs(1))
            .await
            .expect_err("overflow");
        assert!(error.contains("queue lost records"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn witness_stops_a_blocked_final_receipt_at_the_existing_deadline() {
        let (file, mut reader) = duplex(1);
        let witness = Witness::writing(file);
        witness.served("/final", 7);
        reader.read_u8().await.expect("writer started");
        let deadline = Instant::now() + Duration::from_millis(40);
        let error = witness.finish(deadline).await.expect_err("blocked writer");
        assert!(error.contains("timed out"), "{error}");
        assert!((deadline..deadline + Duration::from_millis(2)).contains(&Instant::now()));
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).await.expect("writer closed");
        assert!(tail.len() <= 1);
    }
}
