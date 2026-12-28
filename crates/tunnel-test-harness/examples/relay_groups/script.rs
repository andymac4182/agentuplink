//! Steps given on standard input while the group runs, and a record of who
//! owned each exit, where its sessions went and what its origin served.
//! `scripts/relay-owners.py` compares them.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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
use tokio_util::sync::CancellationToken;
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

struct Record {
    path: Option<String>,
    line: Option<Value>,
}

type Report = (HashMap<String, usize>, Outcome);

/// The only owner of the receipt map and the optional file is the collector.
/// Keep its join handle out of the senders held by listeners and callers.
pub struct WitnessLog {
    pub witness: Witness,
    origins: Vec<load::Origin>,
    stop: CancellationToken,
    task: Option<JoinHandle<Report>>,
}

impl WitnessLog {
    pub fn to(path: &str, count: bool) -> Outcome<Self> {
        let file = if path.is_empty() {
            None
        } else {
            let file = std::fs::File::create(path).map_err(|error| error.to_string())?;
            Some(tokio::fs::File::from_std(file))
        };
        Ok(Self::collect(file, count))
    }

    fn collect(mut file: Option<impl AsyncWrite + Unpin + Send + 'static>, count: bool) -> Self {
        let stop = CancellationToken::new();
        let write = file.is_some();
        if !count && !write {
            return Self {
                witness: Witness::default(),
                origins: Vec::new(),
                stop,
                task: None,
            };
        }
        let (sender, mut records) = mpsc::channel::<Record>(QUEUED_LINES);
        let seal = stop.clone();
        let task = tokio::spawn(async move {
            let mut counts = HashMap::new();
            let mut result = Ok(());
            let mut closed = false;
            loop {
                tokio::select! {
                    biased;
                    () = seal.cancelled(), if !closed => {
                        closed = true;
                        records.close();
                    }
                    item = records.recv() => {
                        let Some(record) = item else { break };
                        if let Some(path) = record.path {
                            *counts.entry(path).or_default() += 1;
                        }
                        // Keep counting receipts after a file error for diagnosis.
                        if result.is_ok()
                            && let (Some(file), Some(line)) = (&mut file, record.line)
                            && let Err(error) = file.write_all(format!("{line}\n").as_bytes()).await
                        {
                            result = Err(format!("witness write failed: {error}"));
                        }
                    }
                }
            }
            if result.is_ok()
                && let Some(mut file) = file
            {
                result = file
                    .flush()
                    .await
                    .map_err(|error| format!("witness write failed: {error}"));
            }
            (counts, result)
        });
        Self {
            witness: Witness {
                sender: Some(sender),
                count,
                write,
                ..Witness::default()
            },
            stop,
            task: Some(task),
            origins: Vec::new(),
        }
    }

    /// Keep the origin alive until all callers and connectors have stopped.
    pub fn observe(&mut self, origin: load::Origin) -> u16 {
        let port = origin.port;
        self.origins.push(origin);
        port
    }

    pub async fn finish(mut self, deadline: tokio::time::Instant) -> Report {
        let origins = self.origins.drain(..).map(|origin| origin.finish(deadline));
        let joined = futures_util::future::join_all(origins).await;
        let (counts, written) = self.seal(deadline).await;
        let errors: Vec<_> = joined
            .into_iter()
            .chain([written])
            .filter_map(Result::err)
            .collect();
        if errors.is_empty() {
            (counts, Ok(()))
        } else {
            (counts, Err(errors.join(", ")))
        }
    }

    /// Seal only after the producers have joined. Idle clones must not
    /// prevent draining queued records before the same deadline.
    async fn seal(&mut self, deadline: tokio::time::Instant) -> Report {
        let Some(task) = self.task.as_mut() else {
            return (HashMap::new(), Ok(()));
        };
        self.stop.cancel();
        match tokio::time::timeout_at(deadline, &mut *task).await {
            Ok(Ok((counts, Ok(())))) if self.witness.lost.load(Ordering::Acquire) => {
                (counts, Err("witness queue lost records".to_owned()))
            }
            Ok(Ok(report)) => report,
            Ok(Err(error)) => (HashMap::new(), Err(format!("witness task failed: {error}"))),
            Err(_) => {
                task.abort();
                let _ = task.await;
                (
                    HashMap::new(),
                    Err("witness timed out during drain".to_owned()),
                )
            }
        }
    }
}

impl Drop for WitnessLog {
    fn drop(&mut self) {
        // Setup failure or cancellation before normal drain.
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[derive(Clone, Default)]
pub struct Witness {
    sender: Option<mpsc::Sender<Record>>,
    count: bool,
    write: bool,
    lost: Arc<AtomicBool>,
}

impl Witness {
    /// Queue the receipt and its optional witness line together before
    /// answering the request, even if there is no witness file.
    pub fn served(&self, path: &str, name: u64) {
        self.record(self.count.then_some(path), || json!(["served", path, name]));
    }

    /// The caller verified the response body. Keep its original completion
    /// time in milliseconds from the run's monotonic start.
    pub fn answered(&self, path: &str, at: u64) {
        self.say(|| json!(["answered", path, at]));
    }

    pub fn say(&self, line: impl FnOnce() -> Value) {
        self.record(None, line);
    }

    fn record(&self, path: Option<&str>, line: impl FnOnce() -> Value) {
        let Some(sender) = &self.sender else { return };
        let line = if self.write {
            let Value::Array(mut fields) = line() else {
                self.lost.store(true, Ordering::Release);
                return;
            };
            fields.insert(0, json!(Utc::now().timestamp_micros() as f64 / 1e6));
            Some(Value::Array(fields))
        } else {
            None
        };
        if (line.is_some() || path.is_some())
            && sender
                .try_send(Record {
                    path: path.map(str::to_owned),
                    line,
                })
                .is_err()
        {
            self.lost.store(true, Ordering::Release);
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
    log: &mut WitnessLog,
) -> Outcome {
    let witness = log.witness.clone();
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
                let origin =
                    log.observe(load::origin(Arc::default(), witness.clone(), name, false).await?);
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
        let log = WitnessLog::collect(Some(file), true);
        let listener = log.witness.clone();
        listener.served("/final", 7);
        let finish = log.finish(Instant::now() + Duration::from_secs(1));
        tokio::pin!(finish);
        let mut bytes = vec![reader.read_u8().await.expect("first byte")];
        assert!(futures_util::poll!(&mut finish).is_pending());
        let ((counts, result), read) = tokio::join!(finish, reader.read_to_end(&mut bytes));
        assert_eq!(counts["/final"], 1);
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
        for log in [
            WitnessLog::collect(Some(file), true),
            WitnessLog::collect(Some(BufWriter::new(buffered)), true),
        ] {
            log.witness.served("/final", 7);
            let (counts, result) = log.finish(Instant::now() + Duration::from_secs(1)).await;
            assert_eq!(counts["/final"], 1);
            let error = result.expect_err("broken writer");
            assert!(error.contains("witness write failed"), "{error}");
        }
        // No yield to the writer on this current-thread runtime.
        let log = WitnessLog::collect(Some(tokio::io::sink()), true);
        for _ in 0..=QUEUED_LINES {
            log.witness.served("/line", 7);
        }
        let (counts, result) = log.finish(Instant::now() + Duration::from_secs(1)).await;
        assert_eq!(counts["/line"], QUEUED_LINES);
        let error = result.expect_err("overflow");
        assert!(error.contains("queue lost records"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn witness_stops_a_blocked_final_receipt_at_the_existing_deadline() {
        let (file, mut reader) = duplex(1);
        let log = WitnessLog::collect(Some(file), true);
        log.witness.served("/final", 7);
        reader.read_u8().await.expect("writer started");
        let deadline = Instant::now() + Duration::from_millis(40);
        let error = log.finish(deadline).await.1.expect_err("blocked writer");
        assert!(error.contains("timed out"), "{error}");
        assert!((deadline..deadline + Duration::from_millis(2)).contains(&Instant::now()));
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).await.expect("writer closed");
        assert!(tail.len() <= 1);
    }
}
