//! Compare two builds of the actual stateless HTTP/3 decoder in one process.
use std::hint::black_box;
#[cfg(not(count_allocations))]
use std::time::Instant;

#[cfg(count_allocations)]
#[path = "../../../crates/redis-transport/measure/src/live.rs"]
mod live;
#[cfg(count_allocations)]
#[global_allocator]
static ALLOC: live::Counting = live::Counting;

#[cfg(count_allocations)]
fn snapshot() -> (u64, u64, i64) {
    use std::sync::atomic::Ordering::Relaxed;
    (
        live::CALLS.load(Relaxed),
        live::BYTES.load(Relaxed),
        live::LIVE.load(Relaxed),
    )
}

type Decode = fn(&[u8], bool) -> usize;

macro_rules! decoder {
    ($version:ident) => {
        #[inline(never)]
        fn $version(mut input: &[u8], response: bool) -> usize {
            let decoded = $version::qpack::decode_stateless(&mut input, 65536).unwrap();
            let header = $version::proto::headers::Header::try_from(decoded.fields).unwrap();
            if response {
                black_box(header.into_response_parts().unwrap()).1.len()
            } else {
                black_box(header.into_request_parts().unwrap()).3.len()
            }
        }
    };
}

decoder!(previous);
decoder!(candidate);

fn run(op: Decode, input: &[u8], response: bool, n: u64) -> (u64, u64) {
    #[cfg(count_allocations)]
    let start = snapshot();
    #[cfg(not(count_allocations))]
    let start = Instant::now();
    for _ in 0..n {
        black_box(op(black_box(input), response));
    }
    #[cfg(count_allocations)]
    {
        let end = snapshot();
        assert_eq!(start.2, end.2);
        assert_eq!((end.0 - start.0) % n, 0);
        assert_eq!((end.1 - start.1) % n, 0);
        ((end.0 - start.0) / n, (end.1 - start.1) / n)
    }
    #[cfg(not(count_allocations))]
    {
        (start.elapsed().as_nanos() as u64, 0)
    }
}

fn main() {
    let mut post = vec![
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "relay.test"),
        (":path", "/echo"),
        ("content-type", "application/octet-stream"),
        (
            "x-test-route",
            "owner-001/volume-001/session-001/handle-001",
        ),
    ];
    let mut cases = vec![
        ("post", false, post.clone()),
        (
            "get",
            false,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "relay.test"),
                (":path", "/"),
            ],
        ),
        ("status", true, vec![(":status", "200")]),
        (
            "response",
            true,
            vec![
                (":status", "200"),
                ("content-type", "application/octet-stream"),
                ("x-frame", "message"),
            ],
        ),
    ];
    post.extend([("content-length", "1024"), ("cache-control", "no-cache")]);
    cases.push(("eight", false, post.clone()));
    post.extend([
        ("x-mode", "fetch"),
        ("x-user", "b"),
        ("x-tenant", "d"),
        ("x-api", "2"),
        ("x-client", "a-1"),
    ]);
    cases.push(("large", false, post));

    #[cfg(count_allocations)]
    println!("case,previous_allocations,previous_bytes,candidate_allocations,candidate_bytes");
    #[cfg(not(count_allocations))]
    println!("case,pair,first,iterations,previous_ns_total,candidate_ns_total");
    for (name, response, fields) in cases {
        let input = || fields.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes()));
        let mut wire = Vec::new();
        let mut check = Vec::new();
        previous::qpack::encode_fields(&mut wire, input()).unwrap();
        candidate::qpack::encode_fields(&mut check, input()).unwrap();
        assert_eq!(wire, check);
        let expected = fields.len() - if response { 1 } else { 4 };
        let ops = [previous as Decode, candidate as Decode];
        for op in ops {
            for _ in 0..100 {
                assert_eq!(op(&wire, response), expected);
            }
        }
        let n = 4000;
        for pair in 0..if cfg!(count_allocations) { 1 } else { 64 } {
            let mut samples = [(0, 0); 2];
            for index in [pair % 2, 1 - pair % 2] {
                samples[index] = run(ops[index], &wire, response, n);
            }
            let [a, b] = samples;
            #[cfg(count_allocations)]
            println!("{name},{},{},{},{}", a.0, a.1, b.0, b.1);
            #[cfg(not(count_allocations))]
            println!(
                "{name},{pair},{},{n},{},{}",
                ["previous", "candidate"][pair % 2],
                a.0,
                b.0
            );
        }
    }
}
