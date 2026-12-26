//! Warm command paths with independently encoded requests, complete replies
//! and a single physical stream. Setup and fixture generation precede sampling.
use crate::{
    duplex::Client,
    meter::{CPU, Limit, Report, Start},
};
use redis_twin::{Lane, Pool, Session, Value, wire::Frame};
use std::{hint::black_box, io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    runtime::Runtime,
    time::{Instant, timeout},
};

const PAYLOAD: usize = 256;
const STREAM: usize = 64 * 1024;
const PREFIX: &[u8] = b"item:{sample}:";
const SCRIPT: &[u8] = b"0123456789abcdef0123456789abcdef01234567";

#[derive(Clone, Copy)]
enum Kind {
    Script,
    Lookup,
    Lease,
}

#[derive(Clone, Copy)]
struct Plan {
    kind: Kind,
    width: usize,
    projected: bool,
    negative: bool,
}

impl Plan {
    fn label(self) -> &'static str {
        match (self.kind, self.projected) {
            (Kind::Script, false) => "evalsha_3x256_owned",
            (Kind::Script, true) => "evalsha_3x256_projected",
            (Kind::Lookup, false) => "mget_128x256_owned",
            (Kind::Lookup, true) => "mget_128x256_projected",
            (Kind::Lease, false) => "lease_set_get_wait_owned",
            (Kind::Lease, true) => "lease_set_get_wait_projected",
        }
    }

    fn limit(self) -> Limit {
        let (items, instructions) = match (self.kind, self.width) {
            (Kind::Script, 1) => (3, 26_000),
            (Kind::Script, 8) => (3, 14_000),
            (Kind::Script, 64) => (3, 12_000),
            (Kind::Lookup, 1) => (128, if self.projected { 92_000 } else { 170_000 }),
            (Kind::Lookup, 8) => (128, if self.projected { 86_000 } else { 160_000 }),
            (Kind::Lease, 1) if self.projected => return Limit(0, 0, 0, 0, 25_000),
            (Kind::Lease, 1) => return Limit(2, 0, 2 + PAYLOAD as u64, 0, 28_000),
            _ => unreachable!(),
        };
        // Exactly one result vector and one owned bulk per element. Projected
        // responses reuse the lane's storage after warmup.
        let bytes = items * (PAYLOAD + size_of::<Value>()) as u64;
        if self.projected {
            Limit(0, 0, 0, 0, instructions)
        } else if cfg!(feature = "views") {
            Limit(items + 1, 0, bytes, 0, instructions)
        } else {
            // Historical clients without the retained response API.
            Limit(items + 4, 0, bytes + 4096, 0, instructions)
        }
    }

    fn measure(
        self,
        report: &mut Report,
        rt: &Runtime,
        driver: &str,
        mut execute: impl AsyncFnMut(),
    ) {
        let n = if self.negative {
            32
        } else {
            match self.kind {
                Kind::Script => 2048,
                Kind::Lookup => 256,
                Kind::Lease => 1024,
            }
        };
        let unit = if matches!(self.kind, Kind::Lease) {
            "sequence"
        } else {
            "request"
        };
        let limit = (driver == "twin").then(|| self.limit());
        report.row(driver, self.label(), self.width, unit, n, limit, || {
            rt.block_on(async {
                timeout(Duration::from_secs(20), async {
                    for _ in 0..WARM_ROUNDS {
                        execute().await;
                    }
                    let start = Start::now();
                    for _ in 0..n / self.width {
                        execute().await;
                        if self.negative {
                            regression();
                        }
                    }
                    start.finish()
                })
                .await
                .expect("stalled workload")
            })
        });
    }
}

// Exercise the real gates with a superfluous allocation and a full byte scan.
#[inline(never)]
fn regression() {
    let bytes = black_box(vec![black_box(31u8); 64 * 1024]);
    if CPU {
        let mut sum = 0u64;
        for b in bytes {
            sum = black_box(sum).wrapping_add(black_box(u64::from(b)));
        }
        black_box(sum);
    }
}

fn bulk(wire: &mut Vec<u8>, body: &[u8]) {
    write!(wire, "${}\r\n", body.len()).unwrap();
    wire.extend_from_slice(body);
    wire.extend_from_slice(b"\r\n");
}

struct Command {
    args: Vec<Vec<u8>>,
    wire: Vec<u8>,
    reply: Vec<u8>,
}

impl Command {
    fn new(args: Vec<Vec<u8>>, reply: Vec<u8>) -> Self {
        let mut wire = format!("*{}\r\n", args.len()).into_bytes();
        for word in &args {
            bulk(&mut wire, word);
        }
        Self { args, wire, reply }
    }

    async fn answer(&self, peer: &mut DuplexStream, received: &[u8]) {
        assert_eq!(received, self.wire);
        peer.write_all(&self.reply).await.unwrap();
    }

    #[cfg(feature = "competitor")]
    fn request(&self) -> redis_transport::Request {
        redis_transport::Request::new(std::str::from_utf8(&self.args[0]).unwrap())
            .args(&self.args[1..])
    }
}

fn body(caller: u8, index: u8) -> [u8; PAYLOAD] {
    let mut data =
        std::array::from_fn(|i| (i as u8).wrapping_mul(109).wrapping_add(index) ^ caller);
    data[..2].copy_from_slice(&[caller, index]);
    data
}

struct Query {
    cmd: Command,
    expected: Vec<[u8; PAYLOAD]>,
}

impl Query {
    fn new(kind: Kind, caller: u8) -> Self {
        let (mut args, count) = match kind {
            Kind::Script => (vec![b"EVALSHA".to_vec(), SCRIPT.to_vec(), b"3".to_vec()], 3),
            Kind::Lookup => (vec![b"MGET".to_vec()], 128),
            Kind::Lease => unreachable!(),
        };
        let mut reply = format!("*{count}\r\n").into_bytes();
        let mut expected = Vec::with_capacity(count);
        for index in 0..count {
            let mut key = PREFIX.to_vec();
            key.extend_from_slice(&[caller, index as u8]);
            args.push(key);
            let value = body(caller, index as u8);
            bulk(&mut reply, &value);
            expected.push(value);
        }
        Self {
            cmd: Command::new(args, reply),
            expected,
        }
    }

    fn verify<'a>(&self, mut rows: impl Iterator<Item = &'a [u8]>) {
        for expected in &self.expected {
            assert_eq!(black_box(rows.next().expect("short reply")), expected);
        }
        assert!(rows.next().is_none(), "excess items");
    }
}

trait ReadArray: Client {
    async fn read(&self, query: &Query, projected: bool);
}

impl ReadArray for Lane {
    async fn read(&self, query: &Query, projected: bool) {
        #[cfg(feature = "views")]
        if projected {
            let reply = self.query_view(&query.cmd.args).await.unwrap();
            let Frame::Array(rows) = reply.view() else {
                panic!("missing array")
            };
            query.verify(rows.map(|row| match row {
                Frame::Bulk(Some(value)) => value,
                _ => panic!("missing array item"),
            }));
            return;
        }
        assert!(!projected);
        let Value::Array(rows) = self.query(&query.cmd.args).await.unwrap() else {
            panic!("missing array")
        };
        query.verify(black_box(&rows).iter().map(|row| match row {
            Value::Bulk(Some(value)) => value.as_slice(),
            _ => panic!("missing array item"),
        }));
    }
}

#[cfg(feature = "uplink")]
impl ReadArray for crate::uplink::Uplink {
    async fn read(&self, query: &Query, _: bool) {
        let rows = self.array(&query.cmd.args).await;
        query.verify(black_box(&rows).iter().map(|row| match row {
            redis::Value::BulkString(value) => value.as_slice(),
            _ => panic!("missing array item"),
        }));
    }
}

#[cfg(feature = "competitor")]
impl ReadArray for crate::transport::Transport<false> {
    async fn read(&self, query: &Query, projected: bool) {
        use redis_transport::Value as Item;
        let end = Instant::now() + Duration::from_secs(2);
        let reply = self.0.run(query.cmd.request(), end).await.unwrap();
        let Item::Array(rows) = reply.value() else {
            panic!("missing array")
        };
        let items = rows.map(|row| match row {
            Item::Bulk(value) => value,
            _ => panic!("missing array item"),
        });
        if projected {
            query.verify(items);
        } else {
            let mut owned = Vec::with_capacity(rows.len());
            owned.extend(items.map(<[u8]>::to_vec));
            drop(reply);
            query.verify(black_box(&owned).iter().map(Vec::as_slice));
        }
    }
}

async fn eight(client: &impl ReadArray, queries: &[Query], project: bool) {
    tokio::join!(biased;
        client.read(&queries[0], project), client.read(&queries[1], project),
        client.read(&queries[2], project), client.read(&queries[3], project),
        client.read(&queries[4], project), client.read(&queries[5], project),
        client.read(&queries[6], project), client.read(&queries[7], project)
    );
}

async fn callers(client: &impl ReadArray, queries: &[Query], project: bool) {
    match queries.len() {
        1 => client.read(&queries[0], project).await,
        8 => eight(client, queries, project).await,
        64 => {
            tokio::join!(biased;
                eight(client, queries, project), eight(client, &queries[8..], project),
                eight(client, &queries[16..], project), eight(client, &queries[24..], project),
                eight(client, &queries[32..], project), eight(client, &queries[40..], project),
                eight(client, &queries[48..], project), eight(client, &queries[56..], project)
            );
        }
        _ => unreachable!(),
    }
}

fn arrays<D: ReadArray>(plan: Plan, rt: &Runtime, report: &mut Report) {
    let queries: Vec<_> = (0..plan.width)
        .map(|id| Query::new(plan.kind, id as u8))
        .collect();
    let first = &queries[0].cmd.wire;
    let tag = first
        .windows(PREFIX.len())
        .position(|word| word == PREFIX)
        .unwrap()
        + PREFIX.len();
    let mut received = vec![0; first.len()];
    let (io, mut peer) = duplex(STREAM);
    let client = rt.block_on(D::open(io));
    plan.measure(report, rt, D::LABEL, async || {
        let serve = async {
            let mut seen = 0u64;
            for _ in &queries {
                peer.read_exact(&mut received).await.unwrap();
                let id = received[tag] as usize;
                let query = &queries[id];
                assert_eq!(seen & (1 << id), 0, "duplicate request");
                seen |= 1 << id;
                query.cmd.answer(&mut peer, &received).await;
            }
            assert_eq!(seen.count_ones() as usize, plan.width);
        };
        tokio::join!(biased; callers(&client, &queries, plan.projected), serve);
    });
    drop((client, peer));
    settle(rt);
}

#[cfg(all(feature = "views", not(feature = "cpu")))]
pub(crate) fn cold_arrays(report: &mut Report, baseline: bool) {
    use crate::duplex::cold::{Trace, measure};
    for (kind, n) in [(Kind::Script, 2048), (Kind::Lookup, 256)] {
        for projected in [false, true] {
            measure(report, async move || {
                let plan = Plan {
                    kind,
                    width: 1,
                    projected,
                    negative: false,
                };
                let query = Query::new(kind, 0);
                let mut received = vec![0; query.cmd.wire.len()];
                let (mut trace, client, mut peer) =
                    Trace::open::<Lane>(plan.label(), 1, baseline).await;
                trace
                    .chain(plan.label(), n, Some(plan.limit()), async || {
                        let reply = async {
                            peer.read_exact(&mut received).await.unwrap();
                            query.cmd.answer(&mut peer, &received).await;
                        };
                        tokio::join!(biased; client.read(&query, projected), reply);
                    })
                    .await;
                trace
            });
        }
    }
}

fn settle(rt: &Runtime) {
    rt.block_on(async {
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
    });
}

type Sequence = [Command; 3];

fn sequence() -> Sequence {
    let key = b"item:{sample}:owner".to_vec();
    let payload = body(19, 42).to_vec();
    let mut reply = Vec::new();
    bulk(&mut reply, &payload);
    [
        Command::new(
            vec![
                b"SET".to_vec(),
                key.clone(),
                payload,
                b"PX".to_vec(),
                b"30000".to_vec(),
            ],
            b"+OK\r\n".to_vec(),
        ),
        Command::new(vec![b"GET".to_vec(), key], reply),
        Command::new(
            vec![b"WAIT".to_vec(), b"1".to_vec(), b"250".to_vec()],
            b":1\r\n".to_vec(),
        ),
    ]
}

fn verify_step(steps: &Sequence, i: usize, value: Frame<'_>) {
    match (i, value) {
        (0, Frame::Simple(b"OK")) | (2, Frame::Integer(1)) => {}
        (1, Frame::Bulk(Some(value))) => assert_eq!(black_box(value), steps[0].args[2]),
        _ => panic!("unexpected lease reply at step {i}"),
    }
}

fn verify_owned(steps: &Sequence, i: usize, value: Value) {
    let frame = match black_box(&value) {
        Value::Simple(data) => Frame::Simple(data),
        Value::Bulk(Some(data)) => Frame::Bulk(Some(data)),
        Value::Integer(n) => Frame::Integer(*n),
        _ => panic!("unexpected lease reply"),
    };
    verify_step(steps, i, frame);
}

trait Exclusive: Sized {
    const LABEL: &'static str;
    async fn open() -> (Self, DuplexStream);
    async fn execute_sequence(&self, steps: &Sequence, project: bool);
}

impl Exclusive for Pool {
    const LABEL: &'static str = "twin";

    async fn open() -> (Self, DuplexStream) {
        let (io, peer) = duplex(STREAM);
        (Self::new(vec![Session::new(io)]).unwrap(), peer)
    }

    async fn execute_sequence(&self, steps: &Sequence, project: bool) {
        let end = Instant::now() + Duration::from_secs(2);
        let mut lease = self.lease(end).await.unwrap();
        for (i, cmd) in steps.iter().enumerate() {
            if project {
                lease
                    .execute_with(&cmd.args, end, |frame| verify_step(steps, i, frame))
                    .await
                    .unwrap();
            } else {
                verify_owned(steps, i, lease.execute(&cmd.args, end).await.unwrap());
            }
        }
    }
}

#[cfg(feature = "transport-leases")]
mod reference {
    use super::*;
    use redis_transport::{
        Dial, Error, Factory, Fresh, LeaseConfig, Leases, Value as Item, Verify,
    };
    use std::sync::Arc;
    use tokio::sync::mpsc;

    pub(super) type Reference = Leases<DuplexStream, ()>;

    // Hand the server half out during initial setup. Dropping the receiver
    // makes accidental replacement of the warmed connection fail the run.
    struct InMemory(mpsc::UnboundedSender<DuplexStream>);
    impl Dial for InMemory {
        type Stream = DuplexStream;
        async fn dial(&self, _: Instant) -> Result<DuplexStream, Error> {
            let (io, peer) = duplex(STREAM);
            assert!(self.0.send(peer).is_ok(), "unexpected reconnect");
            Ok(io)
        }
    }
    struct Local;
    impl Verify for Local {
        type Identity = ();
        async fn verify(&self, _: &mut Fresh<'_>) -> Result<(), Error> {
            Ok(())
        }
    }

    impl Exclusive for Reference {
        const LABEL: &'static str = "transport";
        async fn open() -> (Self, DuplexStream) {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let factory = Factory::new(InMemory(tx), Default::default(), Local, Default::default());
            let pool = Leases::new(
                Arc::new(factory),
                LeaseConfig {
                    connections: 1,
                    ..Default::default()
                },
            );
            drop(
                pool.lease(Instant::now() + Duration::from_secs(2))
                    .await
                    .unwrap(),
            );
            let peer = rx.try_recv().unwrap();
            (pool, peer)
        }

        async fn execute_sequence(&self, steps: &Sequence, project: bool) {
            let end = Instant::now() + Duration::from_secs(2);
            let mut lease = self.lease(end).await.unwrap();
            for (i, cmd) in steps.iter().enumerate() {
                let reply = lease.run(cmd.request(), end).await.unwrap();
                if project {
                    let frame = match reply.value() {
                        Item::Status(data) => Frame::Simple(data),
                        Item::Bulk(data) => Frame::Bulk(Some(data)),
                        Item::Integer(n) => Frame::Integer(n),
                        _ => panic!("unexpected lease reply"),
                    };
                    verify_step(steps, i, frame);
                } else {
                    let owned = match reply.value() {
                        Item::Status(data) => Value::Simple(data.to_vec()),
                        Item::Bulk(data) => Value::Bulk(Some(data.to_vec())),
                        Item::Integer(n) => Value::Integer(n),
                        _ => panic!("unexpected lease reply"),
                    };
                    drop(reply);
                    verify_owned(steps, i, owned);
                }
            }
        }
    }
}

fn leased<D: Exclusive>(plan: Plan, rt: &Runtime, report: &mut Report) {
    let steps = sequence();
    let mut received = [0; 512];
    let (client, mut peer) = rt.block_on(D::open());
    plan.measure(report, rt, D::LABEL, async || {
        let serve = async {
            for cmd in &steps {
                let buf = &mut received[..cmd.wire.len()];
                peer.read_exact(buf).await.unwrap();
                cmd.answer(&mut peer, buf).await;
            }
        };
        tokio::join!(biased; client.execute_sequence(&steps, plan.projected), serve);
    });
    drop((client, peer));
    settle(rt);
}

// The historical companion can point at a client from before Script existed.
#[cfg(all(feature = "views", not(feature = "competitor")))]
#[path = "../../tests/support/renewal.rs"]
mod renewal;

#[cfg(all(feature = "views", not(feature = "competitor")))]
fn renewals(report: &mut Report, rt: &Runtime, negative: bool, cold: bool) {
    use renewal::{Batch, HASH, MISS, ROWS, SOURCE, WAIT, WAIT_WIRE};
    let batch = Batch::new();
    let script = redis_twin::Script::new(HASH, SOURCE);
    let mut received = vec![0; batch.eval.len()];
    let (pool, mut peer) = rt.block_on(Pool::open());
    let mut execute = async || {
        let renew = async {
            let end = Instant::now() + Duration::from_secs(2);
            let mut lease = pool.lease(end).await.unwrap();
            script
                .execute_leased_with(&mut lease, &batch.keys, &batch.args, end, |frame| {
                    let Frame::Array(mut rows) = black_box(frame) else {
                        panic!("expected renewal rows")
                    };
                    for expected in &batch.expected {
                        assert_eq!(rows.next(), Some(Frame::Integer(*expected)));
                    }
                    assert_eq!(rows.next(), None);
                })
                .await
                .unwrap();
            let ack = lease
                .execute_with(&WAIT, end, |frame| frame == Frame::Integer(1))
                .await
                .unwrap();
            assert!(ack);
        };
        let serve = async {
            let hash = &mut received[..batch.evalsha.len()];
            peer.read_exact(hash).await.unwrap();
            assert_eq!(hash, batch.evalsha.as_slice());
            if cold {
                peer.write_all(MISS).await.unwrap();
                peer.read_exact(&mut received).await.unwrap();
                assert_eq!(received, batch.eval);
            }
            peer.write_all(&batch.reply).await.unwrap();
            let wait = &mut received[..WAIT_WIRE.len()];
            peer.read_exact(wait).await.unwrap();
            assert_eq!(wait, WAIT_WIRE);
            peer.write_all(b":1\r\n").await.unwrap();
        };
        tokio::join!(biased; renew, serve);
    };
    // The only allocation allowed on a miss is the 8-byte NOSCRIPT code.
    let (case, limits) = if cold {
        ("lease_renew_miss_wait", Limit(1, 0, 8, 0, 120_000))
    } else {
        ("lease_renew_hit_wait", Limit(0, 0, 0, 0, 65_000))
    };
    let n = if negative { 32 } else { 1024 };
    report.row("twin", case, ROWS, "sequence", n, Some(limits), || {
        rt.block_on(async {
            timeout(Duration::from_secs(20), async {
                for _ in 0..WARM_ROUNDS {
                    execute().await;
                }
                let start = Start::now();
                for _ in 0..n {
                    execute().await;
                    if negative {
                        regression();
                    }
                }
                start.finish()
            })
            .await
            .expect("stalled renewal")
        })
    });
}

pub fn run(report: &mut Report, negative: bool) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    #[cfg(all(feature = "views", not(feature = "competitor")))]
    for cold in [false, true] {
        renewals(report, &rt, negative, cold);
    }
    for kind in [Kind::Script, Kind::Lookup, Kind::Lease] {
        let widths: &[usize] = match kind {
            Kind::Script => &[1, 8, 64],
            Kind::Lookup => &[1, 8],
            Kind::Lease => &[1],
        };
        for &width in widths {
            for projected in [false, true] {
                if negative && (width != 1 || projected) {
                    continue;
                }
                if projected && !cfg!(feature = "views") && !matches!(kind, Kind::Lease) {
                    continue;
                }
                let plan = Plan {
                    kind,
                    width,
                    projected,
                    negative,
                };
                if matches!(kind, Kind::Lease) {
                    leased::<Pool>(plan, &rt, report);
                    #[cfg(feature = "transport-leases")]
                    if !negative {
                        leased::<reference::Reference>(plan, &rt, report);
                    }
                } else {
                    arrays::<Lane>(plan, &rt, report);
                    if !negative {
                        #[cfg(feature = "uplink")]
                        arrays::<crate::uplink::Uplink>(plan, &rt, report);
                        #[cfg(feature = "competitor")]
                        arrays::<crate::transport::Transport<false>>(plan, &rt, report);
                    }
                }
            }
        }
    }
}

// Cycle through two 32-entry channel blocks and all primary reply slots.
// Report the initial transitions separately from steady-state costs.
const WARM_ROUNDS: usize = 64;
