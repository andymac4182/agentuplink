#![allow(dead_code)]
#[path = "before.rs"]
mod before;
#[path = "candidate.rs"]
mod candidate;
mod live;
#[path = "retirement.rs"]
mod retirement;
#[global_allocator]
static COUNT: live::Counting = live::Counting;
use std::sync::atomic::Ordering::Relaxed;
macro_rules! sizes {
    ($kind:ident) => {{
        let n = 20000;
        let mut links = Vec::with_capacity(n);
        let start = live::LIVE.load(Relaxed);
        let calls = live::CALLS.load(Relaxed);
        for _ in 0..n {
            links.push($kind::LinkUsage::new(32));
        }
        std::hint::black_box(&links);
        let bytes = live::LIVE.load(Relaxed) - start;
        let count = live::CALLS.load(Relaxed) - calls;
        assert_eq!(bytes % n as i64, 0);
        assert_eq!(count % n as u64, 0);
        let heap = bytes / n as i64;
        let allocations = count / n as u64;
        let usage = std::mem::size_of_val(&links[0]);
        let lease = std::mem::size_of::<$kind::LinkLease>();
        links.clear();
        assert_eq!(live::LIVE.load(Relaxed), start);
        println!("{},{allocations},{heap},{usage},{lease}", stringify!($kind));
    }};
}
fn main() {
    println!("version,allocations,heap_bytes,usage_bytes,lease_bytes");
    sizes!(before);
    sizes!(retirement);
    sizes!(candidate);
}
