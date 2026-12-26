//! Separate from small stack-polled waves. Keep callers alive and suspend the
//! responder until every pending query has actually been polled at least once.
use crate::duplex::Client;
use crate::meter::{Limit, Report, Rule, Start};
use redis_twin::{Lane, Pool, Session, wire::Frame};
use std::{
    future::{Future, poll_fn},
    hint::black_box,
    pin::pin,
    rc::Rc,
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    runtime::Runtime,
    sync::{Barrier, mpsc},
    task::{LocalSet, spawn_local},
    time::timeout,
};

const REQUEST: [u8; 21] = *b"*2\r\n$3\r\nGET\r\n$2\r\n??\r\n";
const SAMPLES: usize = 8192;
const WARM: usize = 4;

struct Item {
    args: [Vec<u8>; 2],
    request: [u8; 21],
    reply: [u8; 264],
}

fn fixture(id: usize) -> Item {
    let key = (id as u16).to_be_bytes();
    let mut request = REQUEST;
    request[17..19].copy_from_slice(&key);
    let mut reply = [0; 264];
    reply[..6].copy_from_slice(b"$256\r\n");
    for word in reply[6..262].as_chunks_mut::<2>().0 {
        word.copy_from_slice(&key);
    }
    reply[262..].copy_from_slice(b"\r\n");
    Item {
        args: [b"GET".to_vec(), key.to_vec()],
        request,
        reply,
    }
}

async fn worker<D: Client>(driver: Rc<D>, item: Rc<Item>, phase: Rc<Barrier>) {
    loop {
        phase.wait().await;
        {
            let mut answer = pin!(driver.get(&item.args));
            poll_fn(|cx| {
                assert!(answer.as_mut().poll(cx).is_pending(), "premature reply");
                Poll::Ready(())
            })
            .await;
            phase.wait().await;
            let data = answer.await;
            assert_eq!(black_box(data.as_ref()), &item.reply[6..262]);
        }
        phase.wait().await;
    }
}

async fn wave(peer: &mut DuplexStream, items: &[Rc<Item>], phase: &Barrier) {
    phase.wait().await;
    // No reply can leave before all callers have attempted submission.
    // Only the explicit admission case requires a queue smaller than the wave.
    phase.wait().await;
    let mut seen = [0u64; 8];
    for _ in items {
        let mut request = [0u8; REQUEST.len()];
        peer.read_exact(&mut request).await.unwrap();
        let id = u16::from_be_bytes([request[17], request[18]]) as usize;
        let item = &items[id];
        assert_eq!(request, item.request);
        let bit = 1u64 << (id % 64);
        assert_eq!(seen[id / 64] & bit, 0, "duplicate caller {id}");
        seen[id / 64] |= bit;
        peer.write_all(&item.reply).await.unwrap();
    }
    phase.wait().await;
    assert!(
        seen[..items.len() / 64]
            .iter()
            .all(|bits| *bits == u64::MAX)
    );
}

#[derive(Clone, Copy)]
enum Case {
    Owned,
    #[cfg(feature = "views")]
    Projected,
    Serial,
    Negative,
}

impl Case {
    fn label(self) -> &'static str {
        match self {
            Self::Owned => "saturated_get",
            #[cfg(feature = "views")]
            Self::Projected => "saturated_projected",
            Self::Serial => "duplex_control",
            Self::Negative => "saturated_negative",
        }
    }

    fn per_wave(self, size: usize) -> Limit {
        let n = size as u64;
        if matches!(self, Self::Serial) {
            return Limit(0, 0, 0, 0, 40_000 * n);
        }
        if !cfg!(feature = "views") {
            return Limit(5 * n, 0, 640 * n, 4 * n, 18_000 * n);
        }
        // Pinned 64-bit Tokio target. Catch even a single spare mailbox
        // allocation in a measured wave. A retained view needs no heap
        // requests and an owned reply needs only its payload.
        let owned = if matches!(self, Self::Owned | Self::Negative) {
            n
        } else {
            0
        };
        let instructions = match size {
            256 => 14_500,
            512 => 16_000,
            _ => unreachable!(),
        };
        Limit(owned, 0, 256 * owned, 0, instructions * n)
    }
}

fn measure<D: Client + 'static>(rt: &Runtime, report: &mut Report, size: usize, case: Case) {
    measure_with(rt, report, size, case, case.label(), D::open);
}

fn measure_with<D: Client + 'static>(
    rt: &Runtime,
    report: &mut Report,
    size: usize,
    case: Case,
    label: &str,
    open: impl AsyncFnOnce(DuplexStream) -> D,
) {
    let local = LocalSet::new();
    let (phase, items, mut peer, workers) = local.block_on(rt, async {
        let (io, mut peer) = duplex(4096);
        let driver = Rc::new(open(io).await);
        let phase = Rc::new(Barrier::new(size + 1));
        let items: Vec<_> = (0..size).map(|id| Rc::new(fixture(id))).collect();
        let workers: Vec<_> = items
            .iter()
            .map(|item| spawn_local(worker(driver.clone(), item.clone(), phase.clone())))
            .collect();
        timeout(Duration::from_secs(15), async {
            for _ in 0..WARM {
                wave(&mut peer, &items, &phase).await;
            }
        })
        .await
        .expect("stalled warmup");
        (phase, items, peer, workers)
    });
    let limit = Rule::per_batch(D::GATE.then_some(case.per_wave(size)), size);
    report.row(D::LABEL, label, size, "request", SAMPLES, limit, || {
        local.block_on(rt, async {
            timeout(Duration::from_secs(30), async {
                let start = Start::now();
                for _ in 0..SAMPLES / size {
                    wave(&mut peer, &items, &phase).await;
                    if matches!(case, Case::Negative) {
                        add_regression(size);
                    }
                }
                start.finish()
            })
            .await
            .expect("stalled contention measurement")
        })
    });
    local.block_on(rt, async {
        for worker in workers {
            worker.abort();
            assert!(worker.await.unwrap_err().is_cancelled());
        }
        drop(peer);
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
    });
}

/// Use the same saturated GET gates. Make a real regression large enough to
/// trip them even with a very cheap transport and no channel allocations.
#[inline(never)]
fn add_regression(size: usize) {
    for _ in 0..size {
        drop(black_box(vec![black_box(42_u8); 1024]));
        if crate::meter::CPU {
            let mut value = 1u64;
            for _ in 0..8192 {
                value = black_box(value).wrapping_add(black_box(1));
            }
            black_box(value);
        }
    }
}

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

pub fn run(report: &mut Report) {
    let rt = runtime();
    for size in [256, 512] {
        measure::<Lane>(&rt, report, size, Case::Owned);
        #[cfg(feature = "views")]
        measure::<crate::duplex::Projected>(&rt, report, size, Case::Projected);
        #[cfg(feature = "uplink")]
        {
            measure::<crate::uplink::Uplink>(&rt, report, size, Case::Owned);
            #[cfg(feature = "views")]
            measure::<crate::uplink::Uplink>(&rt, report, size, Case::Projected);
        }
        #[cfg(feature = "competitor")]
        {
            measure::<crate::transport::Transport<false>>(&rt, report, size, Case::Owned);
            #[cfg(feature = "views")]
            measure::<crate::transport::Transport<true>>(&rt, report, size, Case::Projected);
        }
    }
}

// A separate test with the same admission bounds even when client defaults
// change. At the second barrier no reply has been released, so at most 128
// requests can be in flight and at most 256 more can be queued.
#[cfg(feature = "views")]
pub fn admission(report: &mut Report, negative: bool) {
    use crate::duplex::Projected;
    use redis_twin::Config;

    const WIDTH: usize = 512;
    const GET: &str = "admission_get";
    const VIEW: &str = "admission_projected";
    let config = Config {
        queue: 256,
        max_batches: 2,
        batch_commands: 64,
        batch_bytes: 16 * 1024,
        ..Config::default()
    };
    assert!(config.queue + config.max_batches * config.batch_commands < WIDTH);
    let open = |io: DuplexStream| {
        Session::with_config(io, config)
            .unwrap()
            .into_lane()
            .unwrap()
    };
    let rt = runtime();
    if negative {
        measure_with(
            &rt,
            report,
            WIDTH,
            Case::Negative,
            "admission_negative",
            async |io| open(io),
        );
        return;
    }
    measure_with(&rt, report, WIDTH, Case::Owned, GET, async |io| open(io));
    measure_with(&rt, report, WIDTH, Case::Projected, VIEW, async |io| {
        Projected(open(io))
    });
    #[cfg(feature = "uplink")]
    {
        // The reviewed batcher has these same fixed limits. This adapter
        // always materializes replies, including when the caller only reads.
        use crate::uplink::Uplink;
        measure_with(&rt, report, WIDTH, Case::Owned, GET, Uplink::open);
        measure_with(&rt, report, WIDTH, Case::Projected, VIEW, Uplink::open);
    }
    #[cfg(feature = "competitor")]
    {
        use crate::transport::Transport;
        use redis_transport::{SharedConfig, share_verified};
        let share = |io| {
            share_verified(
                io,
                SharedConfig {
                    queue_commands: config.queue,
                    queue_bytes: config.waiting_bytes,
                    batches: config.max_batches,
                    far_batches: config.max_batches,
                    batch_commands: config.batch_commands,
                    batch_bytes: config.batch_bytes,
                    ..SharedConfig::default()
                },
            )
        };
        measure_with(&rt, report, WIDTH, Case::Owned, GET, async |io| {
            Transport::<false>(share(io))
        });
        measure_with(&rt, report, WIDTH, Case::Projected, VIEW, async |io| {
            Transport::<true>(share(io))
        });
    }
}

pub fn negative(report: &mut Report) {
    let rt = runtime();
    for size in [256, 512] {
        measure::<Lane>(&rt, report, size, Case::Negative);
    }
}

// The same workers, barriers and responder exercise an exclusive lease.
// The lease avoids the shared driver and its request queue.
struct Serial(Pool);

impl Client for Serial {
    const LABEL: &'static str = "control";
    const GATE: bool = true;
    type Data = [u8; 256];

    async fn open(io: DuplexStream) -> Self {
        Self(Pool::new(vec![Session::new(io)]).unwrap())
    }

    async fn get(&self, args: &[Vec<u8>]) -> Self::Data {
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        self.0
            .lease(until)
            .await
            .unwrap()
            .execute_with(args, until, |reply| {
                let Frame::Bulk(Some(bytes)) = reply else {
                    panic!("expected a bulk reply")
                };
                bytes.try_into().unwrap()
            })
            .await
            .unwrap()
    }

    async fn pipeline_check(&self, _: &[Vec<Vec<u8>>]) {
        unreachable!()
    }
}

/// Stress the channel alone. On 64-bit Tokio 1.54.2 a block containing
/// 32 80-byte messages plus four bookkeeping words occupies 2,592 bytes.
/// The send/receive order here is intentionally a full burst and drain.
pub fn controls(report: &mut Report) {
    let rt = runtime();
    for size in [256, 512] {
        measure::<Serial>(&rt, report, size, Case::Serial);
        let (tx, mut rx) = mpsc::unbounded_channel::<[u64; 10]>();
        let mut burst = || {
            for i in 0..size {
                tx.send(black_box([i as u64; 10])).unwrap();
            }
            for i in 0..size {
                assert_eq!(black_box(rx.try_recv().unwrap()), [i as u64; 10]);
            }
        };
        for _ in 0..WARM {
            burst();
        }
        report.row(
            "control",
            "mpsc_80",
            size,
            "request",
            SAMPLES,
            None::<Limit>,
            || {
                let start = Start::now();
                for _ in 0..SAMPLES / size {
                    burst();
                }
                start.finish()
            },
        );
    }
}
