//! Diagnostic, not a throughput sample. Keep one physical lane alive across all
//! stages and emit the actual totals from a single run. Never average away a
//! transition, or allocate result/output storage while a window is open.
use super::*;
use tokio::sync::mpsc;

struct Reading {
    case: &'static str,
    stage: &'static str,
    sample: Sample,
    limit: Option<Limit>,
}

pub(crate) struct Trace {
    width: usize,
    baseline: bool,
    readings: Vec<Reading>,
    start: Start,
}

impl Trace {
    fn new(width: usize, baseline: bool) -> Self {
        Self {
            width,
            baseline,
            readings: Vec::with_capacity(32),
            start: Start::now(),
        }
    }

    // Like idle_warm, this excludes the fixture and pre-existing socket. This
    // time record setup, the first checkout and the whole warmup separately.
    pub(crate) async fn open<D: Client>(
        case: &'static str,
        width: usize,
        baseline: bool,
    ) -> (Self, D, DuplexStream) {
        let (mut io, mut peer) = duplex(64 * 1024);
        let mut bytes = vec![0; 64 * 1024];
        io.write_all(&bytes).await.unwrap();
        peer.read_exact(&mut bytes).await.unwrap();
        peer.write_all(&bytes).await.unwrap();
        io.read_exact(&mut bytes).await.unwrap();
        drop(bytes);
        let mut trace = Self::new(width, baseline);
        let driver = D::open(io).await;
        trace.record(case, "open", trace.start, None);
        (trace, driver, peer)
    }

    fn record(
        &mut self,
        case: &'static str,
        stage: &'static str,
        start: Start,
        limit: Option<Limit>,
    ) {
        let sample = start.finish();
        assert!(self.readings.len() < self.readings.capacity());
        self.readings.push(Reading {
            case,
            stage,
            sample,
            limit,
        });
    }

    // Both comparison windows contain exactly n waves. They overlap so a
    // one-time event in either has to be visible in the corresponding result.
    pub(crate) async fn chain(
        &mut self,
        case: &'static str,
        n: usize,
        per_wave: Option<Limit>,
        mut wave: impl AsyncFnMut(),
    ) {
        assert!(n >= 64);
        let limit = per_wave.map(|Limit(a, r, b, l, _)| {
            let waves = n as u64;
            Limit(a * waves, r * waves, b * waves, l * waves, 0)
        });
        let mut done = 0;
        let mut after_eight = None;
        for (end, stage) in [
            (1, "first"),
            (8, "2_8"),
            (32, "9_32"),
            (33, "33"),
            (64, "34_64"),
        ] {
            let start = Start::now();
            for _ in done..end {
                wave().await;
            }
            self.record(case, stage, start, None);
            if end == 8 {
                after_eight = Some(Start::now());
            }
            done = end;
        }
        self.record(case, "held_64", self.start, None);
        let after_64 = Start::now();
        for _ in 64..8 + n {
            wave().await;
        }
        self.record(
            case,
            "after_8",
            after_eight.unwrap(),
            if self.baseline { limit } else { None },
        );
        for _ in 8 + n..64 + n {
            wave().await;
        }
        self.record(case, "after_64", after_64, limit);
    }
}

pub(crate) fn measure(report: &mut Report, run: impl AsyncFnOnce() -> Trace + Send + 'static) {
    let trace = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            timeout(Duration::from_secs(30), run())
                .await
                .expect("cold replay stalled")
        })
    })
    .join()
    .expect("cold replay");
    for r in trace.readings {
        let driver = if r.case.starts_with("mpsc_") {
            "control"
        } else {
            "twin"
        };
        let name = format!("cold_{}_{}", r.case, r.stage);
        report.series(driver, &name, trace.width, "window", 1, r.limit, [r.sample]);
    }
}

fn get<D: Client + 'static>(report: &mut Report, baseline: bool, projected: bool, width: usize) {
    measure(report, async move || {
        let cases: Vec<_> = (0..width).map(|id| Case::new(id as u8)).collect();
        let queries: Vec<_> = cases.iter().map(|c| c.args.clone()).collect();
        let name = if projected {
            "lane_projected"
        } else {
            "lane_get"
        };
        let (mut trace, driver, mut peer) = Trace::open::<D>(name, width, baseline).await;
        let count = width as u64;
        let owned = if projected { 0 } else { count };
        let limit = Limit(owned, 0, 256 * owned, 0, 0);
        trace
            .chain(name, 4096 / width, Some(limit), async || {
                burst(&driver, &mut peer, &cases).await;
            })
            .await;
        if width == 64 {
            // Match the original 8 separate waves + 3 x 4096 commands before
            // changing shape. Reopening here would lose the small FIFO cells.
            let start = Start::now();
            for _ in 128..8 + 3 * 64 {
                burst(&driver, &mut peer, &cases).await;
            }
            trace.record(name, "129_200", start, None);
            let (pipeline, limit) = if projected {
                ("pipeline_projected", Limit(0, 0, 0, 0, 0))
            } else {
                (
                    "pipeline_get",
                    Limit(
                        count + 1,
                        0,
                        count * (256 + size_of::<Value>() as u64),
                        0,
                        0,
                    ),
                )
            };
            trace
                .chain(pipeline, 64, Some(limit), async || {
                    tokio::join!(biased; driver.pipeline_check(&queries), serve(&mut peer, &cases));
                })
                .await;
        } else if !projected {
            // This is a real idle connection, not a paused timer. Include the
            // channel's retained block even if other buffers have been trimmed.
            tokio::time::sleep(redis_twin::Config::default().watchdog + Duration::from_millis(50))
                .await;
            settle().await;
            trace.record(name, "held_after_watchdog", trace.start, None);
            let start = Start::now();
            burst(&driver, &mut peer, &cases).await;
            trace.record(name, "resume", start, None);
        }
        drop(black_box((driver, peer)));
        trace
    });
}

// Size controls for both the inline request and the newer boxed producer.
// The channel moves a word, without allocating a fresh box on every send.
fn channel<T: Copy + Eq + Send + 'static>(
    report: &mut Report,
    baseline: bool,
    case: &'static str,
    message: T,
) {
    measure(report, async move || {
        let mut trace = Trace::new(1, baseline);
        let (tx, mut rx) = mpsc::unbounded_channel::<T>();
        trace.record(case, "open", trace.start, None);
        trace
            .chain(case, 4096, None, async || {
                tx.send(black_box(message)).unwrap();
                assert!(rx.recv().await.unwrap() == message);
            })
            .await;
        trace
    });
}

pub(crate) fn run(report: &mut Report, baseline: bool) {
    channel(report, baseline, "mpsc_80", [42_u64; 10]);
    channel(report, baseline, "mpsc_word", 42_usize);
    for width in [1, 64] {
        get::<Lane>(report, baseline, false, width);
        get::<Projected>(report, baseline, true, width);
    }
    crate::workloads::cold_arrays(report, baseline);
}
