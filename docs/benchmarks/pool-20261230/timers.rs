#![allow(dead_code)]
#[path = "before.rs"]
mod before;
#[path = "candidate.rs"]
mod candidate;
#[path = "retirement.rs"]
mod retirement;
use std::{
    future::{Future, poll_fn},
    hint::black_box,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::time::{self, Instant as Sim};
static POLLS: AtomicUsize = AtomicUsize::new(0);
const LINKS: usize = 20_000;
const CALLS: usize = 2_000_000;
macro_rules! evaluate {
    ($name:ident) => {{
        use $name::{IdleEviction, LinkLease, LinkUsage};
        let idle = Duration::from_secs(60);
        let mut leases = Vec::with_capacity(LINKS);
        let mut tasks = Vec::with_capacity(LINKS);
        for _ in 0..LINKS {
            let usage = LinkUsage::new(32);
            leases.push(LinkLease::checkout(&usage).unwrap());
            let evict = IdleEviction::new(usage, idle);
            tasks.push(tokio::spawn(async move {
                let mut claim = std::pin::pin!(evict.claimed());
                poll_fn(|cx| {
                    POLLS.fetch_add(1, Relaxed);
                    claim.as_mut().poll(cx)
                })
                .await;
                Sim::now()
            }));
        }
        time::sleep(Duration::from_millis(4)).await;
        let initial = POLLS.swap(0, Relaxed);
        assert!(initial >= LINKS);
        let wall = Instant::now();
        for _ in 0..16 {
            time::sleep(Duration::from_millis(15_005)).await;
        }
        let us = wall.elapsed().as_micros();
        let polls = POLLS.swap(0, Relaxed);
        assert!(tasks.iter().all(|t| !t.is_finished()));
        let now = Sim::now();
        let release = Instant::now();
        drop(leases);
        let drop_us = release.elapsed().as_micros();
        let mut latest = Duration::ZERO;
        for t in tasks {
            let delayed = t.await.unwrap() - now;
            assert!(
                delayed >= idle && delayed <= idle * 5 / 4 + Duration::from_millis(4),
                "{delayed:?}"
            );
            latest = latest.max(delayed);
        }
        POLLS.store(0, Relaxed);
        let usage = LinkUsage::new(32);
        let object_bytes = std::mem::size_of_val(&usage);
        let mut retired = std::pin::pin!(usage.wait_retired());
        let retire_size = std::mem::size_of_val(retired.as_ref().get_ref());
        poll_fn(|cx| {
            assert!(retired.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        usage.retire();
        time::timeout(Duration::from_millis(5), retired)
            .await
            .unwrap();
        time::timeout(Duration::from_millis(5), usage.wait_retired())
            .await
            .unwrap();
        let usage = LinkUsage::new(32);
        let obj = IdleEviction::new(usage.clone(), idle);
        let size = std::mem::size_of_val(&obj.claimed());
        let checkout = Instant::now();
        for _ in 0..CALLS {
            drop(black_box(LinkLease::checkout(black_box(&usage)).unwrap()));
        }
        let ns = checkout.elapsed().as_nanos() as f64 / CALLS as f64;
        println!(
            "{},{initial},{polls},{us},{drop_us},{},{size},{ns:.2},{object_bytes},{retire_size}",
            stringify!($name),
            latest.as_millis()
        );
    }};
}
fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        println!(
            "version,initial,polls,held_us,last_drop_us,latest_ms,future_bytes,checkout_ns,usage_bytes,retire_future"
        );
        // Each implementation runs twice in each position.
        evaluate!(before);
        evaluate!(candidate);
        evaluate!(retirement);

        evaluate!(before);
        evaluate!(retirement);
        evaluate!(candidate);

        evaluate!(candidate);
        evaluate!(before);
        evaluate!(retirement);

        evaluate!(candidate);
        evaluate!(retirement);
        evaluate!(before);

        evaluate!(retirement);
        evaluate!(before);
        evaluate!(candidate);

        evaluate!(retirement);
        evaluate!(candidate);
        evaluate!(before);
    });
}
