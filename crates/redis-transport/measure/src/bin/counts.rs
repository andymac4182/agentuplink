//! Allocations of each case, beside today's client, without a server.
//!
//! `counts` prints the table and fails when this crate is over its budget.
//! `counts <client> <case> <callers> <rounds>` only runs, for a tool that
//! counts processor instructions around it.

use std::sync::{Arc, atomic::Ordering::Relaxed};

use redis_transport::{Dial, Error};
use redis_transport_measure::{
    Alone, Case, Client, Ours, Plain, Today, Twin,
    canned::Canned,
    live::{BYTES, CALLS, Counting},
    multiplexed,
};
use tokio::sync::Barrier;

#[global_allocator]
static COUNTING: Counting = Counting;

/// Allocations and bytes for each command, once everything is warm.  In a
/// burst all callers ask at once and nobody asks again before all are done.
async fn count<C: Client>(
    client: C,
    case: &Arc<Case>,
    callers: usize,
    rounds: usize,
    burst: bool,
) -> [f64; 2] {
    let gate = Arc::new(Barrier::new(callers + 1));
    let together = Arc::new(Barrier::new(callers));
    let tasks: Vec<_> = (0..callers)
        .map(|_| {
            let (mut client, case, gate) = (client.clone(), Arc::clone(case), Arc::clone(&gate));
            let together = Arc::clone(&together);
            tokio::spawn(async move {
                for phase in [100, rounds] {
                    for _ in 0..phase {
                        if burst {
                            together.wait().await;
                        }
                        assert_eq!(client.run(&case).await, (case.values, case.bytes));
                    }
                    gate.wait().await;
                    gate.wait().await;
                }
            })
        })
        .collect();
    gate.wait().await;
    let before = [CALLS.load(Relaxed), BYTES.load(Relaxed)];
    gate.wait().await;
    gate.wait().await;
    let after = [CALLS.load(Relaxed), BYTES.load(Relaxed)];
    gate.wait().await;
    for task in tasks {
        task.await.unwrap();
    }
    let commands = (callers * rounds) as f64;
    [0, 1].map(|index| (after[index] - before[index]) as f64 / commands)
}

async fn run(
    client: &str,
    case: &Arc<Case>,
    callers: usize,
    rounds: usize,
    burst: bool,
) -> [f64; 2] {
    let stream = Canned::new(case.command().len(), case.wire.as_slice());
    match client {
        "ours" => count(Ours::new(stream), case, callers, rounds, burst).await,
        "twin" => count(Twin::new(stream), case, callers, rounds, burst).await,
        "today" => {
            count(
                Today::over(multiplexed(stream).await),
                case,
                callers,
                rounds,
                burst,
            )
            .await
        }
        "kept" | "leased" => {
            struct Door(Case);
            impl Dial for Door {
                type Stream = Canned;
                async fn dial(&self, _: tokio::time::Instant) -> Result<Canned, Error> {
                    Ok(Canned::new(self.0.command().len(), self.0.wire.as_slice()))
                }
            }
            let door = Door(Case::clone(case));
            if client == "kept" {
                count(Alone::<_, true>::new(door), case, callers, rounds, burst).await
            } else {
                count(Alone::<_, false>::new(door), case, callers, rounds, burst).await
            }
        }
        "plain" => {
            count(
                Plain(multiplexed(stream).await),
                case,
                callers,
                rounds,
                burst,
            )
            .await
        }
        other => panic!("{other}: ours, twin, today, plain, kept or leased"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let cases: Vec<_> = Case::all().into_iter().map(Arc::new).collect();
    if let [client, case, callers, rounds] = arguments.as_slice() {
        let case = &cases[case.parse::<usize>().unwrap()];
        run(
            client,
            case,
            callers.parse().unwrap(),
            rounds.parse().unwrap(),
            false,
        )
        .await;
        return;
    }
    println!("Allocations (bytes) for each command, warm, by callers that ask at once\n");
    println!("| Case | Callers | This crate | redis-twin | Today's batches | redis-rs alone |");
    println!("|---|---:|---:|---:|---:|---:|");
    let mut over = Vec::new();
    for case in &cases {
        for callers in [1, 8, 64, 256, 512] {
            let mut row = format!("| {} | {callers} |", case.name);
            for client in ["ours", "twin", "today", "plain"] {
                let [calls, bytes] =
                    run(client, case, callers, (640 / callers).max(20), callers > 1).await;
                row += &format!(" {calls:.2} ({bytes:.0}) |");
                // A thread keeps 1 MiB for its next commands.  Those that
                // are more than that together need some new buffers.
                let room = case.wire.len().max(case.command().len()).max(512);
                let budget = if room * callers <= 512 * 1024 {
                    0.05
                } else {
                    6.0
                };
                if client == "ours" && calls > budget {
                    over.push(format!("{} {callers}: {calls:.2}", case.name));
                }
            }
            println!("{row}");
        }
    }
    println!("\n| Case | Leased once | Leased for each |\n|---|---:|---:|");
    for case in &cases {
        let mut row = format!("| {} |", case.name);
        for client in ["kept", "leased"] {
            let [calls, bytes] = run(client, case, 1, 640, false).await;
            row += &format!(" {calls:.2} ({bytes:.0}) |");
            if calls > if client == "kept" { 0.05 } else { 6.0 } {
                over.push(format!("{} {client}: {calls:.2}", case.name));
            }
        }
        println!("{row}");
    }
    assert!(over.is_empty(), "over budget: {over:?}");
}
