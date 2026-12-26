//! What a connection keeps, beside today's client, without a server.
//!
//! The buffers of TLS and of the system come on top, the same for each.

use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};

use redis_transport_measure::{
    Case, Client, Ours, Plain, Today, Twin,
    canned::Canned,
    live::{Counting, LIVE},
    multiplexed,
};

#[global_allocator]
static COUNTING: Counting = Counting;

const CONNECTIONS: usize = 200;

async fn keep<C: Client>(name: &str, connect: impl AsyncFn(Canned) -> C, case: &Case) {
    let live = || LIVE.load(Relaxed);
    let answer: Arc<[u8]> = case.wire.as_slice().into();
    let stream = || Canned::new(case.command().len(), Arc::clone(&answer));
    // What the last one had is gone by then.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let empty = live();
    let mut first = connect(stream()).await;
    first.run(case).await;
    drop(first);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let before = live();
    let mut clients = Vec::with_capacity(CONNECTIONS);
    for _ in 0..CONNECTIONS {
        clients.push(connect(stream()).await);
    }
    let each = |now: i64| (now - before) / CONNECTIONS as i64;
    let new = each(live());
    // One connection after the other, or the thread keeps something for each.
    for client in &clients {
        let mut callers = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let mut client = client.clone();
            let case = Arc::new(case.clone());
            callers.spawn(async move { client.run(&case).await });
        }
        callers.join_all().await;
    }
    let used = each(live());
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    let quiet = each(live());
    println!(
        "| {} | {name} | {} | {new} | {used} | {quiet} |",
        case.name,
        before - empty
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    println!("Bytes for each connection, and for the thread\n");
    println!("| Case | Client | Thread | New | After 8 commands at once | Quiet for 2 s |");
    println!("|---|---|---:|---:|---:|---:|");
    let all = Case::all();
    for case in [&all[0], &all[5]] {
        let today = async |stream| Today::over(multiplexed(stream).await);
        keep(Ours::NAME, async |stream| Ours::new(stream), case).await;
        keep(Twin::NAME, async |stream| Twin::new(stream), case).await;
        keep(Today::NAME, today, case).await;
        keep(
            Plain::NAME,
            async |stream| Plain(multiplexed(stream).await),
            case,
        )
        .await;
    }
}
