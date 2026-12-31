//! What a connection keeps, without a server.
//!
//! The buffers of TLS and of the system come on top, the same for each.

use std::{
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};

use redis_transport::{Dial, Error};
use redis_transport_measure::{
    Alone, Case, Client, Ours,
    canned::Canned,
    live::{Counting, LIVE},
};
use tokio::time::Instant;

#[global_allocator]
static COUNTING: Counting = Counting;

const CONNECTIONS: usize = 200;

struct Door {
    command: usize,
    answer: Arc<[u8]>,
}

impl Dial for Door {
    type Stream = Canned;

    async fn dial(&self, _: Instant) -> Result<Canned, Error> {
        Ok(Canned::new(self.command, Arc::clone(&self.answer)))
    }
}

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
        let answer: Arc<[u8]> = case.wire.as_slice().into();
        let command = case.command().len();
        let door = || Door {
            command,
            answer: Arc::clone(&answer),
        };
        keep(Ours::NAME, async |stream| Ours::new(stream), case).await;
        keep(
            "leased once",
            async |_| Alone::<Canned, true>::new(door()),
            case,
        )
        .await;
        keep(
            "leased for each",
            async |_| Alone::<Canned, false>::new(door()),
            case,
        )
        .await;
    }
}
