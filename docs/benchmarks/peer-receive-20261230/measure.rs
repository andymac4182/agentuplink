// Build with the commands in README.md outside the workspace test executables.
use mesh_http::BodyBudget;
use std::hint::black_box;
#[cfg(count_allocations)]
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;
use tunnel_cluster::peer_frame::{ConnectionBudget, PeerRecordDecoder, PeerRecordKind};

#[cfg(count_allocations)]
#[path = "../../../crates/redis-transport/measure/src/live.rs"]
mod live;
#[cfg(count_allocations)]
#[global_allocator]
static ALLOC: live::Counting = live::Counting;

fn run<const OWN: bool, const ONE: bool>(
    input: &[u8],
    count: usize,
    body_len: usize,
) -> (u64, u64, f64) {
    let budget = BodyBudget::new(Default::default(), input.len(), input.len(), input.len());
    let conn = ConnectionBudget::new();
    let stream = conn.open_stream().unwrap();
    let mut decoder = PeerRecordDecoder::new(&stream);
    let mut receive = |bytes: &[u8]| {
        let record = if ONE {
            let (consumed, record) = decoder.push_first(bytes).unwrap();
            assert_eq!(consumed, bytes.len());
            record.unwrap()
        } else {
            let part = decoder.first_record(bytes);
            assert_eq!(part, bytes.len());
            decoder.push(&bytes[..part]).unwrap().pop().unwrap()
        };
        assert_eq!(record.body().len(), body_len);
        black_box(record);
    };
    let mut process = || {
        let bytes = black_box(input);
        if OWN {
            let held = budget.receive_owned(bytes).unwrap();
            receive(black_box(held.as_ref()));
        } else {
            let held = budget.receive(bytes).unwrap();
            receive(black_box(held.as_ref()));
        }
    };
    for _ in 0..2048 {
        process();
    }
    #[cfg(count_allocations)]
    let initial = (
        live::LIVE.load(Relaxed),
        live::BYTES.load(Relaxed),
        live::CALLS.load(Relaxed),
    );
    let start = Instant::now();
    for _ in 0..count {
        process();
    }
    let ns = start.elapsed().as_nanos() as f64 / count as f64;
    #[cfg(count_allocations)]
    assert_eq!(live::LIVE.load(Relaxed), initial.0);
    assert_eq!(budget.connection_bytes(), 0);
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(conn.reserved_bytes(), 0);
    decoder.finish().unwrap();
    #[cfg(count_allocations)]
    return (
        live::CALLS.load(Relaxed) - initial.2,
        live::BYTES.load(Relaxed) - initial.1,
        ns,
    );
    #[cfg(not(count_allocations))]
    (0, 0, ns)
}

fn main() {
    eprintln!(
        "inline chunk bytes: shared {}, owned {}",
        std::mem::size_of::<mesh_http::Chunk>(),
        std::mem::size_of::<mesh_http::ReceivedChunk>()
    );
    println!("payload,run,index,variant,n,calls,bytes,ns_per_frame");
    for len in [0, 256, 1024, 16384] {
        let kind = if len == 0 {
            PeerRecordKind::Keepalive
        } else {
            PeerRecordKind::CompleteDeviceData
        };
        let frame = ConnectionBudget::new()
            .open_stream()
            .unwrap()
            .encode_parts(kind, &[&vec![71; len]])
            .unwrap()
            .wire();
        for (i, order) in [
            [0, 1, 2],
            [2, 1, 0],
            [1, 0, 2],
            [2, 0, 1],
            [1, 2, 0],
            [0, 2, 1],
        ]
        .iter()
        .enumerate()
        {
            let n = if len == 16384 { 20000 } else { 100000 };
            for (j, variant) in order.iter().enumerate() {
                let (calls, bytes, ns) = match variant {
                    0 => run::<false, false>(&frame, n, len),
                    1 => run::<true, false>(&frame, n, len),
                    _ => run::<true, true>(&frame, n, len),
                };
                println!("{len},{i},{j},{variant},{n},{calls},{bytes},{ns:.3}");
            }
        }
    }
}
