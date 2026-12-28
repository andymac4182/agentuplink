//! Exits in processes of their own, for more than one process may have open
//! files for.  Such a process reads its plan as the first line it is given and
//! then which relays stop, and prints every change of its exits.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter},
    process::{Child, ChildStdin, Command},
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    exits::{self, Exit, Placement, Targets},
    machines,
    run::Outcome,
    script::Witness,
};

/// The argument that makes this program hold exits for another one.
pub const HOLD: &str = "hold";

#[derive(Serialize, Deserialize)]
pub struct Plan {
    pub relays: Vec<SocketAddr>,
    pub shares: Vec<u32>,
    pub transport: String,
    pub placement: Placement,
    pub slots: usize,
    pub origin: u16,
    pub service: Uuid,
    pub ca: PathBuf,
    pub directory: PathBuf,
    pub devices: Vec<Uuid>,
    pub per_second: f64,
    #[serde(default)]
    pub websockets: bool,
    /// Tokens of machines with T3 Code, after the devices.
    #[serde(default)]
    pub machines: Vec<String>,
    #[serde(default)]
    pub public_ca: PathBuf,
}

pub struct Holder {
    commands: ChildStdin,
    process: Child,
    mirror_task: tokio::task::JoinHandle<bool>,
}

impl Holder {
    /// Start one and copy what it reports to `mirrors`, in the plan's order.
    /// `program` is this one, or the same of another version.
    pub async fn start(
        program: Option<&Path>,
        plan: &Plan,
        mirrors: Vec<Arc<Exit>>,
        start: Instant,
    ) -> Outcome<Self> {
        let program = match program {
            Some(program) => program.to_owned(),
            None => std::env::current_exe().map_err(|error| error.to_string())?,
        };
        let mut process = Command::new(program)
            .arg(HOLD)
            // Else glibc fills the large, unused part of each receive buffer.
            .env("MALLOC_MMAP_THRESHOLD_", "131072")
            .env("MALLOC_ARENA_MAX", "2")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| error.to_string())?;
        let commands = process.stdin.take().ok_or("no input")?;
        let mut reports = BufReader::new(process.stdout.take().ok_or("no output")?).lines();
        let mirror_task = tokio::spawn(async move {
            let mut valid = true;
            loop {
                let line = match reports.next_line().await {
                    Ok(Some(line)) => line,
                    Ok(None) => break,
                    Err(_) => {
                        valid = false;
                        break;
                    }
                };
                let numbers: Vec<u64> = line.split(' ').filter_map(|it| it.parse().ok()).collect();
                let [index, ready, sessions, errors, tries, refused_for] = numbers[..] else {
                    valid = false;
                    continue;
                };
                let Some(exit) = usize::try_from(index).ok().and_then(|n| mirrors.get(n)) else {
                    valid = false;
                    continue;
                };
                let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
                let previous = exit.sessions.swap(sessions, Relaxed);
                if previous != sessions {
                    if exit.ready.load(Relaxed) {
                        // It was away for less than the time between reports.
                        exit.went(now);
                    }
                    exit.came(now);
                }
                exit.errors.store(errors, Relaxed);
                exit.tries.store(tries, Relaxed);
                exit.refused_for.store(refused_for, Relaxed);
                let was_ready = exit.ready.swap(ready == 1, Relaxed);
                if was_ready && ready == 0 {
                    exit.went(now);
                }
                exit.shard_changes.observe_report(
                    now,
                    (was_ready, previous),
                    (ready == 1, sessions),
                );
            }
            let now = start.elapsed().as_millis() as u64;
            for exit in mirrors {
                if exit.ready.swap(false, Relaxed) {
                    exit.shard_changes.observe(now);
                }
            }
            valid
        });
        let mut holder = Self {
            commands,
            process,
            mirror_task,
        };
        let plan = serde_json::to_string(plan).map_err(|error| error.to_string())?;
        holder.say(&plan).await?;
        Ok(holder)
    }

    /// EOF ends the existing hold loop. Wait for all upstream sockets to
    /// close before the opt-in recorder drains its origin.
    pub async fn finish_joined(mut self) -> bool {
        drop(self.commands);
        let stopped = self
            .process
            .wait()
            .await
            .is_ok_and(|status| status.success());
        let mirrored = self.mirror_task.await;
        stopped && matches!(mirrored, Ok(true))
    }

    pub fn id(&self) -> Option<u32> {
        self.process.id()
    }

    /// EOF is the holder protocol's stop command. Wait for process exit
    /// before asking the origin to account for its last buffered requests.
    pub async fn finish(mut self, deadline: tokio::time::Instant) -> Outcome {
        drop(self.commands);
        let status = tokio::time::timeout_at(deadline, self.process.wait())
            .await
            .map_err(|_| "holder timed out during drain".to_owned())?
            .map_err(|error| format!("holder wait failed: {error}"))?;
        if !status.success() {
            return Err(format!("holder failed during drain: {status}"));
        }
        Ok(())
    }

    async fn say(&mut self, line: &str) -> Outcome {
        let line = format!("{line}\n");
        self.commands
            .write_all(line.as_bytes())
            .await
            .map_err(|error| error.to_string())
    }

    /// Take a relay out of this process's load balancer, or put it back.
    pub async fn set(&mut self, relay: usize, up: bool) -> Outcome {
        self.say(&format!("{}{relay}", if up { "+" } else { "" }))
            .await
    }
}

/// The other side: hold the exits of a plan until the input ends.
pub async fn hold() -> Outcome {
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let line = input.next_line().await.map_err(|error| error.to_string())?;
    let plan: Plan =
        serde_json::from_str(&line.ok_or("no plan")?).map_err(|error| error.to_string())?;
    let targets = Targets::new(plan.relays, plan.shares, Witness::default());
    let ports = exits::balancers(&targets, &plan.transport, plan.placement, plan.slots).await?;
    let held = plan.devices.iter().enumerate().map(|(n, device)| {
        let port = ports[n % ports.len()];
        let config = exits::config(
            *device,
            plan.service,
            &plan.directory,
            &plan.ca,
            (&plan.transport, plan.websockets),
            plan.origin,
            port,
        )?;
        let direct = (plan.placement == Placement::Direct).then(|| targets.clone());
        Ok(Arc::new(Exit::new(*device, config, direct)))
    });
    let mut held = held.collect::<Outcome<Vec<_>>>()?;
    let (start, stop) = (Instant::now(), CancellationToken::new());
    {
        let (held, stop) = (held.clone(), stop.clone());
        let pause = Duration::from_secs_f64(1.0 / plan.per_second);
        tokio::spawn(async move {
            for exit in held {
                tokio::spawn(exit.run(start, stop.clone()));
                sleep(pause).await;
            }
        });
    }
    for token in plan.machines {
        let exit = Arc::new(Exit::new(Uuid::new_v4(), Default::default(), None));
        held.push(exit.clone());
        let (directory, ca) = (plan.directory.clone(), plan.public_ca.clone());
        tokio::spawn(machines::hold(
            exit,
            token,
            directory,
            ca,
            start,
            stop.clone(),
        ));
    }
    tokio::spawn(async move {
        let mut told = vec![(false, 0, 0, 0, 0); held.len()];
        let mut output = BufWriter::new(tokio::io::stdout());
        loop {
            for (n, (exit, told)) in held.iter().zip(&mut told).enumerate() {
                let now = (
                    exit.ready.load(Relaxed),
                    exit.sessions.load(Relaxed),
                    exit.errors.load(Relaxed),
                    exit.tries.load(Relaxed),
                    exit.refused_for.load(Relaxed),
                );
                if now != *told {
                    *told = now;
                    let line = format!(
                        "{n} {} {} {} {} {}\n",
                        u8::from(now.0),
                        now.1,
                        now.2,
                        now.3,
                        now.4
                    );
                    if output.write_all(line.as_bytes()).await.is_err() {
                        return;
                    }
                }
            }
            if output.flush().await.is_err() {
                return;
            }
            sleep(Duration::from_millis(100)).await;
        }
    });
    while let Ok(Some(line)) = input.next_line().await {
        let (up, relay) = match line.strip_prefix('+') {
            Some(relay) => (true, relay),
            None => (false, &*line),
        };
        if let Ok(relay) = relay.parse() {
            targets.set(relay, up);
        }
    }
    stop.cancel();
    Ok(())
}
