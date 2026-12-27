//! All clients see identical in-memory input and the same responder.
use crate::meter::{CPU, Limit, Report, Rule, Sample, Start};
use redis_twin::{Lane, Pool, Session, Value, wire::Frame};
use std::{hint::black_box, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    runtime::Runtime,
    task::yield_now,
    time::{Instant, timeout},
};

#[cfg(all(feature = "views", not(feature = "cpu")))]
pub(crate) mod cold;

pub trait Client: Sized {
    const LABEL: &'static str;
    const GATE: bool;
    type Data: AsRef<[u8]>;
    async fn open(io: DuplexStream) -> Self;
    async fn get(&self, args: &[Vec<u8>]) -> Self::Data;
    async fn pipeline_check(&self, queries: &[Vec<Vec<u8>>]);
}

impl Client for Lane {
    const LABEL: &'static str = "twin";
    const GATE: bool = true;
    type Data = Vec<u8>;
    async fn open(io: DuplexStream) -> Self {
        Session::new(io).into_lane().unwrap()
    }
    async fn get(&self, args: &[Vec<u8>]) -> Vec<u8> {
        let Value::Bulk(Some(data)) = self.query(args).await.unwrap() else {
            panic!("GET was not a bulk value")
        };
        data
    }
    async fn pipeline_check(&self, queries: &[Vec<Vec<u8>>]) {
        let answers = self.pipeline(queries).await.unwrap();
        assert_eq!(answers.len(), queries.len());
        for (id, value) in answers.into_iter().enumerate() {
            let Value::Bulk(Some(bytes)) = value else {
                panic!("missing pipeline reply")
            };
            assert_eq!(bytes.as_slice(), &[id as u8; 256]);
        }
    }
}

struct Case {
    args: Vec<Vec<u8>>,
    request: [u8; 20],
    reply: Vec<u8>,
}

#[cfg(feature = "views")]
pub(crate) struct Projected(pub(crate) Lane);

#[cfg(feature = "views")]
pub(crate) struct Retained(redis_twin::Response);

#[cfg(feature = "views")]
impl AsRef<[u8]> for Retained {
    fn as_ref(&self) -> &[u8] {
        let Frame::Bulk(Some(data)) = self.0.view() else {
            panic!("GET was not a bulk value")
        };
        data
    }
}

#[cfg(feature = "views")]
impl Client for Projected {
    const LABEL: &'static str = "twin";
    const GATE: bool = true;
    type Data = Retained;
    async fn open(io: DuplexStream) -> Self {
        Self(Lane::open(io).await)
    }
    async fn get(&self, args: &[Vec<u8>]) -> Retained {
        Retained(self.0.query_view(args).await.unwrap())
    }
    async fn pipeline_check(&self, queries: &[Vec<Vec<u8>>]) {
        let response = self.0.pipeline_view(queries).await.unwrap();
        let Frame::Array(values) = response.view() else {
            panic!("expected a retained pipeline")
        };
        assert_eq!(values.len(), queries.len());
        for (id, value) in values.enumerate() {
            let Frame::Bulk(Some(bytes)) = value else {
                panic!("missing retained reply")
            };
            assert_eq!(bytes, &[id as u8; 256]);
        }
    }
}

impl Case {
    fn new(id: u8) -> Self {
        let mut request = *b"*2\r\n$3\r\nGET\r\n$1\r\n?\r\n";
        request[17] = id;
        let mut reply = b"$256\r\n".to_vec();
        reply.extend_from_slice(&[id; 256]);
        reply.extend_from_slice(b"\r\n");
        Self {
            args: vec![b"GET".to_vec(), vec![id]],
            request,
            reply,
        }
    }
    fn check(&self, value: &[u8]) {
        assert_eq!(black_box(value), &self.reply[6..262]);
    }
}

// All requests in each wave have distinct binary keys and response bodies.
// Verify bytes, response association, and that each request occurred once.
async fn serve(socket: &mut DuplexStream, cases: &[Case]) {
    let mut seen = 0_u64;
    for _ in cases {
        let mut bytes = [0u8; 20];
        socket.read_exact(&mut bytes).await.unwrap();
        let id = bytes[17] as usize;
        let case = &cases[id];
        assert_eq!(bytes, case.request);
        assert_eq!(seen & (1u64 << id), 0);
        seen |= 1u64 << id;
        socket.write_all(&case.reply).await.unwrap();
    }
    assert_eq!(seen.count_ones() as usize, cases.len());
}

async fn one(driver: &impl Client, case: &Case) {
    let value = driver.get(&case.args).await;
    case.check(value.as_ref());
}

// Poll all callers on the stack. A task allocation per caller would obscure
// the queue and reply allocation costs we want to measure.
async fn eight(driver: &impl Client, cases: &[Case]) {
    tokio::join!(biased;
        one(driver, &cases[0]), one(driver, &cases[1]),
        one(driver, &cases[2]), one(driver, &cases[3]),
        one(driver, &cases[4]), one(driver, &cases[5]),
        one(driver, &cases[6]), one(driver, &cases[7])
    );
}

async fn burst(driver: &impl Client, server: &mut DuplexStream, cases: &[Case]) {
    let calls = async {
        match cases.len() {
            1 => one(driver, &cases[0]).await,
            8 => eight(driver, cases).await,
            64 => {
                tokio::join!(biased;
                    eight(driver, cases), eight(driver, &cases[8..]),
                    eight(driver, &cases[16..]), eight(driver, &cases[24..]),
                    eight(driver, &cases[32..]), eight(driver, &cases[40..]),
                    eight(driver, &cases[48..]), eight(driver, &cases[56..])
                );
            }
            _ => unreachable!(),
        }
    };
    tokio::join!(biased; calls, serve(server, cases));
}

async fn settle() {
    for _ in 0..5 {
        yield_now().await;
    }
}

fn lane<D: Client>(report: &mut Report, rt: &Runtime, size: usize, projected: bool) {
    let cases: Vec<_> = (0..size).map(|id| Case::new(id as u8)).collect();
    let (io, mut peer) = duplex(64 * 1024);
    let driver = rt.block_on(async {
        let driver = D::open(io).await;
        for _ in 0..WARM_ROUNDS {
            burst(&driver, &mut peer, &cases).await;
        }
        driver
    });
    let count = 4096;
    let instructions = match size {
        1 => 19_000,
        8 => 8_500,
        64 => 7_000,
        _ => unreachable!(),
    };
    let limit = D::GATE.then_some(if !cfg!(feature = "views") {
        Limit(4, 0, 432, 4, instructions)
    } else if projected {
        Limit(0, 0, 0, 0, instructions)
    } else {
        Limit(1, 0, 256, 0, instructions)
    });
    let label = if projected {
        "lane_projected"
    } else {
        "lane_get"
    };
    report.row(D::LABEL, label, size, "request", count, limit, || {
        rt.block_on(async {
            timeout(Duration::from_secs(30), async {
                let begin = Start::now();
                for _ in 0..count / size {
                    burst(&driver, &mut peer, &cases).await;
                }
                begin.finish()
            })
            .await
            .expect("unanswered duplex GET")
        })
    });
    let queries: Vec<_> = cases.iter().map(|case| case.args.clone()).collect();
    let instructions = match size {
        1 => 19_000,
        8 => 4_600,
        64 => 2_800,
        _ => unreachable!(),
    };
    let width = size as u64;
    let bytes = 256 + std::mem::size_of::<Value>() as u64;
    // One array of replies plus N individual payloads. Compare the exact
    // integer batch total, including fractional allocations per command.
    let limit = D::GATE.then_some(if projected {
        Limit(0, 0, 0, 0, instructions * width)
    } else if cfg!(feature = "views") {
        Limit(width + 1, 0, bytes * width, 0, instructions * width)
    } else {
        Limit(width + 4, 0, bytes * width + 160, 4, instructions * width)
    });
    report.row(
        D::LABEL,
        if projected {
            "pipeline_projected"
        } else {
            "pipeline_get"
        },
        size,
        "request",
        count,
        Rule::per_batch(limit, size),
        || {
            rt.block_on(async {
                timeout(Duration::from_secs(30), async {
                    let mut sample = None;
                    for i in 0..(count / size + WARM_ROUNDS) {
                        if i == WARM_ROUNDS {
                            sample = Some(Start::now());
                        }
                        tokio::join!(biased;
                            driver.pipeline_check(&queries),
                            serve(&mut peer, &cases)
                        );
                    }
                    sample.unwrap().finish()
                })
                .await
                .expect("unanswered duplex pipeline")
            })
        },
    );
    drop((driver, peer));
    rt.block_on(settle());
}

// Include the connected driver, its pending reads, and its warmed buffers.
// Prime both directions before sampling so transport capacity is already live.
fn idle<D: Client>(report: &mut Report, size: usize) {
    let limit = D::GATE.then_some(Limit(
        21,
        0,
        if cfg!(feature = "views") {
            10_240
        } else {
            18_432
        },
        if cfg!(feature = "views") {
            9_728
        } else {
            17_408
        },
        if size == 1 { 50_000 } else { 30_000 },
    ));
    // A one-lane CPU sample is short enough for incidental kernel work to
    // dominate. Average 16 independent setup windows within each repetition.
    let trials = if CPU && size == 1 { 16 } else { 1 };
    report.row(
        D::LABEL,
        "idle_warm",
        size,
        "lane",
        size * trials,
        limit,
        || Sample::group(trials, || idle_sample::<D>(size)),
    );
}

fn idle_sample<D: Client>(size: usize) -> Sample {
    // Include retained per-thread client state, without accidentally
    // inheriting a cache populated by the previous burst experiment.
    std::thread::spawn(move || {
        let cases = [Case::new(0)];
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut sockets = Vec::with_capacity(size);
            let mut held = Vec::with_capacity(size);
            for _ in 0..size {
                let (mut io, mut peer) = duplex(1024);
                for direction in [false, true] {
                    let (send, recv) = if direction {
                        (&mut io, &mut peer)
                    } else {
                        (&mut peer, &mut io)
                    };
                    send.write_all(&[0u8; 1024]).await.unwrap();
                    recv.read_exact(&mut [0u8; 1024]).await.unwrap();
                }
                sockets.push((io, peer));
            }
            let start = Start::now();
            for (io, mut peer) in sockets.drain(..) {
                let driver = D::open(io).await;
                tokio::join!(biased; one(&driver, &cases[0]), serve(&mut peer, &cases));
                held.push((driver, peer));
            }
            settle().await;
            let sample = start.finish();
            drop(black_box(held));
            settle().await;
            sample
        })
    })
    .join()
    .expect("idle sample")
}

fn exclusive(report: &mut Report, rt: &Runtime, borrow: bool) {
    let (io, mut peer) = duplex(1024);
    let cases = [Case::new(0)];
    let mut client = Session::new(io);
    let case = if borrow {
        "session_borrow"
    } else {
        "session_owned"
    };
    let limit = if borrow {
        Limit(0, 0, 0, 0, 7_800)
    } else {
        Limit(1, 0, 256, 0, 8_600)
    };
    let n = 4096;
    report.row("twin", case, 1, "request", n, Some(limit), || {
        rt.block_on(async {
            let mut sample = None;
            for idx in 0..(n + 16) {
                if idx == 16 {
                    sample = Some(Start::now());
                }
                let get = async {
                    let end = Instant::now() + Duration::from_secs(2);
                    if borrow {
                        client
                            .execute_with(&cases[0].args, end, |frame| {
                                let Frame::Bulk(Some(data)) = frame else {
                                    panic!("missing GET")
                                };
                                cases[0].check(data);
                            })
                            .await
                            .unwrap();
                    } else {
                        let Value::Bulk(Some(data)) =
                            client.execute(&cases[0].args, end).await.unwrap()
                        else {
                            panic!("missing GET")
                        };
                        cases[0].check(&data);
                    }
                };
                tokio::join!(biased; get, serve(&mut peer, &cases));
            }
            sample.unwrap().finish()
        })
    });
}

fn pool_lease(report: &mut Report, rt: &Runtime, size: usize) {
    let (sessions, peers): (Vec<_>, Vec<_>) = (0..size)
        .map(|_| {
            let (io, other) = duplex(1024);
            (Session::new(io), other)
        })
        .unzip();
    let pool = Pool::new(sessions).unwrap();
    let n = 16_384;
    report.row(
        "twin",
        "pool_lease",
        size,
        "lease",
        n,
        Some(Limit(0, 0, 0, 0, 1_000)),
        || {
            rt.block_on(async {
                let end = Instant::now() + Duration::from_secs(10);
                drop(pool.lease(end).await.unwrap());
                let start = Start::now();
                for _ in 0..n {
                    drop(black_box(pool.lease(end).await.unwrap()));
                }
                let sample = start.finish();
                assert_eq!(pool.available(), size);
                sample
            })
        },
    );
    drop(peers);
}

fn pool_get(report: &mut Report, rt: &Runtime, borrow: bool) {
    let (io, mut peer) = duplex(1024);
    let cases = [Case::new(0)];
    let pool = Pool::new(vec![Session::new(io)]).unwrap();
    let (case, limit) = if borrow {
        ("pool_borrow", Limit(0, 0, 0, 0, 9_500))
    } else {
        ("pool_owned", Limit(1, 0, 256, 0, 10_000))
    };
    let n = 4096;
    report.row("twin", case, 1, "request", n, Some(limit), || {
        rt.block_on(async {
            let mut sample = None;
            for i in 0..(n + 16) {
                if i == 16 {
                    sample = Some(Start::now());
                }
                let get = async {
                    let end = Instant::now() + Duration::from_secs(2);
                    if borrow {
                        let mut lease = pool.lease(end).await.unwrap();
                        lease
                            .execute_with(&cases[0].args, end, |frame| {
                                let Frame::Bulk(Some(data)) = frame else {
                                    panic!("missing lease GET")
                                };
                                cases[0].check(data);
                            })
                            .await
                            .unwrap();
                    } else {
                        let Value::Bulk(Some(data)) =
                            pool.execute(&cases[0].args, end).await.unwrap()
                        else {
                            panic!("missing pool GET")
                        };
                        cases[0].check(&data);
                    }
                };
                tokio::join!(biased; get, serve(&mut peer, &cases));
            }
            let result = sample.unwrap().finish();
            assert_eq!(pool.available(), 1);
            result
        })
    });
}

pub fn run(report: &mut Report) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    exclusive(report, &rt, true);
    exclusive(report, &rt, false);
    pool_get(report, &rt, true);
    pool_get(report, &rt, false);
    for size in [1, 8, 64] {
        pool_lease(report, &rt, size);
        lane::<Lane>(report, &rt, size, false);
        idle::<Lane>(report, size);
        #[cfg(feature = "uplink")]
        {
            lane::<crate::uplink::Uplink>(report, &rt, size, false);
            idle::<crate::uplink::Uplink>(report, size);
        }
        #[cfg(any(feature = "views", feature = "competitor"))]
        {
            #[cfg(feature = "competitor")]
            use crate::transport::Transport;
            #[cfg(feature = "competitor")]
            lane::<Transport<false>>(report, &rt, size, false);
            #[cfg(feature = "competitor")]
            idle::<Transport<false>>(report, size);
            // In projected cases callers inspect the bytes and discard them.
            // Drivers returning owned replies use the same public API.
            #[cfg(not(feature = "views"))]
            lane::<Lane>(report, &rt, size, true);
            #[cfg(feature = "views")]
            lane::<Projected>(report, &rt, size, true);
            #[cfg(feature = "uplink")]
            lane::<crate::uplink::Uplink>(report, &rt, size, true);
            #[cfg(feature = "competitor")]
            lane::<Transport<true>>(report, &rt, size, true);
        }
    }
    #[cfg(feature = "views")]
    prefixed_admission(report, &rt);
}

// Enter the current-thread runtime without driving it. A queued PING takes
// 14 bytes of the exact request budget. There is a free queue position and
// room in the caller window, but the next complete command cannot fit.
#[cfg(feature = "views")]
fn prefixed_admission(report: &mut Report, rt: &Runtime) {
    use redis_twin::{Config, Error, wire};
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let _entered = rt.enter();
    let mut cx = Context::from_waker(Waker::noop());
    for width in [9usize, 10, 128, 129, 4096] {
        let key = b"\x00\r\n\xfftail".as_slice();
        let split = width - key.len();
        let prefix = vec![0xa5; split + 1];
        let logical: [&[u8]; 2] = [b"DEL", key];
        let mut physical = prefix[..split].to_vec();
        physical.extend_from_slice(key);
        let flat: [&[u8]; 2] = [b"DEL", &physical];
        let waiting_bytes = wire::packed_len(&flat).unwrap();
        let (io, _peer) = duplex(64);
        let lane = Session::with_config(
            io,
            Config {
                queue: 2,
                waiting_bytes,
                timeout: Duration::from_secs(60),
                ..Config::default()
            },
        )
        .unwrap()
        .into_lane()
        .unwrap();
        let mut head = pin!(lane.query_args(&[b"PING"]));
        assert!(head.as_mut().poll(&mut cx).is_pending());
        for case in [
            "flat_wait_credit",
            "prefix_wait_credit",
            "prefix_over_credit",
        ] {
            let mut once = || {
                let result = if case == "flat_wait_credit" {
                    pin!(lane.query_with(black_box(&flat), |_| ())).poll(&mut cx)
                } else {
                    let end = split + usize::from(case == "prefix_over_credit");
                    pin!(lane.query_prefixed_with(
                        black_box(&logical),
                        1,
                        black_box(&prefix[..end]),
                        |_| ()
                    ))
                    .poll(&mut cx)
                };
                if case == "prefix_over_credit" {
                    assert_eq!(result, Poll::Ready(Err(Error::NotDispatched)));
                } else {
                    assert_eq!(result, Poll::Pending);
                }
                // Dropping a pending admission also exercises waiter unlinking.
            };
            for _ in 0..64 {
                once();
            }
            let n = 4096;
            // Zero heap traffic in every repeat. Over-budget commands
            // return during preflight without registering a FIFO waiter.
            let instructions = if case == "prefix_over_credit" {
                520
            } else {
                2_700
            };
            let limit = Some(Limit(0, 0, 0, 0, instructions));
            report.row("twin", case, width, "request", n, limit, || {
                let start = Start::now();
                for _ in 0..n {
                    once();
                }
                start.finish()
            });
        }
        assert!(head.as_mut().poll(&mut cx).is_pending());
    }
}

// Cycle through two 32-entry channel blocks and all primary reply slots.
// Report the initial transitions separately from steady-state costs.
const WARM_ROUNDS: usize = 64;
