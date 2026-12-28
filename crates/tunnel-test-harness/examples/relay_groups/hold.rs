//! Exits in processes of their own, for more than one process may have open
//! files for.  Such a process reads its plan as the first line it is given and
//! then which relays stop, and prints every change of its exits.

use std::{
    net::SocketAddr,
    path::PathBuf,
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
}

pub struct Holder {
    commands: ChildStdin,
    process: Child,
    mirror_task: tokio::task::JoinHandle<bool>,
}

impl Holder {
    /// Start one and copy what it reports to `mirrors`, in the plan's order.
    pub async fn start(plan: &Plan, mirrors: Vec<Arc<Exit>>, start: Instant) -> Outcome<Self> {
        let program = std::env::current_exe().map_err(|error| error.to_string())?;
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
                    exit.ready_at.store(now, Relaxed);
                }
                exit.errors.store(errors, Relaxed);
                exit.tries.store(tries, Relaxed);
                exit.refused_for.store(refused_for, Relaxed);
                let was_ready = exit.ready.swap(ready == 1, Relaxed);
                if was_ready && ready == 0 {
                    exit.lost_at.store(now, Relaxed);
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
    pub async fn finish(mut self) -> bool {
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

    async fn say(&mut self, line: &str) -> Outcome {
        let line = format!("{line}\n");
        self.commands
            .write_all(line.as_bytes())
            .await
            .map_err(|error| error.to_string())
    }

    /// Take a relay out of this process's load balancer.
    pub async fn take_out(&mut self, relay: usize) -> Outcome {
        self.say(&relay.to_string()).await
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
            &plan.transport,
            plan.origin,
            port,
        )?;
        let direct = (plan.placement == Placement::Direct).then(|| targets.clone());
        Ok(Arc::new(Exit::new(*device, config, direct)))
    });
    let held = held.collect::<Outcome<Vec<_>>>()?;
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
        if let Ok(relay) = line.parse() {
            targets.set(relay, false);
        }
    }
    stop.cancel();
    Ok(())
}
