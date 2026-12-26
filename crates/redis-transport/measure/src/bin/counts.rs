//! Allocations of each case, beside today's client, without a server.
//!
//! `counts` prints the table and fails when this crate is over its budget.
//! `counts <client> <case> <callers> <rounds>` only runs, for a tool that
//! counts processor instructions around it.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use redis_transport_measure::{Case, Client, Ours, Plain, Today, canned::Canned, multiplexed};
use tokio::sync::Barrier;

struct Counting;

static CALLS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call goes to the system's allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        CALLS.fetch_add(1, Relaxed);
        BYTES.fetch_add(layout.size() as u64, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        CALLS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size.saturating_sub(layout.size()) as u64, Relaxed);
        unsafe { System.realloc(pointer, layout, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Allocations and bytes for each command, once everything is warm.
async fn count<C: Client>(client: C, case: &Arc<Case>, callers: usize, rounds: usize) -> [f64; 2] {
    let gate = Arc::new(Barrier::new(callers + 1));
    let tasks: Vec<_> = (0..callers)
        .map(|_| {
            let (mut client, case, gate) = (client.clone(), Arc::clone(case), Arc::clone(&gate));
            tokio::spawn(async move {
                for phase in [100, rounds] {
                    for _ in 0..phase {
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

async fn run(client: &str, case: &Arc<Case>, callers: usize, rounds: usize) -> [f64; 2] {
    let stream = Canned::new(case.command().len(), &case.wire);
    match client {
        "ours" => count(Ours::new(stream), case, callers, rounds).await,
        "today" => {
            count(
                Today::over(multiplexed(stream).await),
                case,
                callers,
                rounds,
            )
            .await
        }
        "plain" => count(Plain(multiplexed(stream).await), case, callers, rounds).await,
        other => panic!("{other}: ours, today or plain"),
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
        )
        .await;
        return;
    }
    println!("Allocations (bytes) for each command, warm, by callers at once\n");
    println!("| Case | Callers | This crate | Today's batches | redis-rs alone |");
    println!("|---|---:|---:|---:|---:|");
    let mut over = Vec::new();
    for case in &cases {
        for callers in [1, 8, 64] {
            let mut row = format!("| {} | {callers} |", case.name);
            for client in ["ours", "today", "plain"] {
                let [calls, bytes] = run(client, case, callers, 640 / callers).await;
                row += &format!(" {calls:.2} ({bytes:.0}) |");
                // An answer larger than what a thread keeps needs a buffer.
                let budget = if case.wire.len() > 16 * 1024 {
                    8.0
                } else {
                    0.0
                };
                if client == "ours" && calls > budget {
                    over.push(format!("{} {callers}: {calls:.2}", case.name));
                }
            }
            println!("{row}");
        }
    }
    assert!(over.is_empty(), "over budget: {over:?}");
}
