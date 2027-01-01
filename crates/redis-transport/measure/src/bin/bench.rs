//! Warm, in-process measurements of the public `redis-transport` API.
//!
//! Canned streams remove Redis and socket scheduling from the timed path.
//! On macOS the process-wide Apple Silicon instruction and cycle counters
//! bracket every measurement; other platforms report those fields as n/a.

use std::{
    future::Future,
    hint::black_box,
    mem::{MaybeUninit, align_of, offset_of, size_of},
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

use redis_transport::{
    ConnectConfig, Decode, Dial, Error, Factory, Isolation, Login, OpKind, Owner, OwnerConfig,
    Plan, PreparedScript, Request, RetryPolicy, SnapshotLimits, SnapshotRead, SnapshotScratch,
    encode_command, encode_shared, plan, plan_and_encode_into, project, project_into,
};
use redis_transport_measure::{
    Alone, Any, Case, Client, Ours,
    canned::Canned,
    live::{BYTES, CALLS, Counting},
};
use tokio::{runtime::Builder, sync::Barrier, time::Instant as TokioInstant};

#[global_allocator]
static COUNTING: Counting = Counting;

const WARMUP: usize = 100;
const MICRO_ITERS: usize = 20_000;
#[cfg(target_os = "macos")]
const RUSAGE_INFO_V4: i32 = 4;

#[cfg(target_os = "macos")]
#[repr(C)]
struct RusageInfoV4 {
    ri_uuid: [u8; 16],
    ri_user_time: u64,
    ri_system_time: u64,
    ri_pkg_idle_wkups: u64,
    ri_interrupt_wkups: u64,
    ri_pageins: u64,
    ri_wired_size: u64,
    ri_resident_size: u64,
    ri_phys_footprint: u64,
    ri_proc_start_abstime: u64,
    ri_proc_exit_abstime: u64,
    ri_child_user_time: u64,
    ri_child_system_time: u64,
    ri_child_pkg_idle_wkups: u64,
    ri_child_interrupt_wkups: u64,
    ri_child_pageins: u64,
    ri_child_elapsed_abstime: u64,
    ri_diskio_bytesread: u64,
    ri_diskio_byteswritten: u64,
    ri_cpu_time_qos_default: u64,
    ri_cpu_time_qos_maintenance: u64,
    ri_cpu_time_qos_background: u64,
    ri_cpu_time_qos_utility: u64,
    ri_cpu_time_qos_legacy: u64,
    ri_cpu_time_qos_user_initiated: u64,
    ri_cpu_time_qos_user_interactive: u64,
    ri_billed_system_time: u64,
    ri_serviced_system_time: u64,
    ri_logical_writes: u64,
    ri_lifetime_max_phys_footprint: u64,
    ri_instructions: u64,
    ri_cycles: u64,
    ri_billed_energy: u64,
    ri_serviced_energy: u64,
    ri_interval_max_phys_footprint: u64,
    ri_runnable_time: u64,
}

#[cfg(target_os = "macos")]
const _: () = {
    assert!(size_of::<RusageInfoV4>() == 296);
    assert!(align_of::<RusageInfoV4>() == 8);
    assert!(offset_of!(RusageInfoV4, ri_instructions) == 248);
    assert!(offset_of!(RusageInfoV4, ri_cycles) == 256);
};

#[cfg(target_os = "macos")]
#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut RusageInfoV4) -> i32;
    fn getpid() -> i32;
}

#[derive(Clone, Copy)]
struct Hardware {
    instructions: u64,
    cycles: u64,
}

#[cfg(target_os = "macos")]
fn hardware() -> Option<Hardware> {
    let mut usage = MaybeUninit::<RusageInfoV4>::zeroed();
    // SAFETY: the buffer has the exact SDK rusage_info_v4 layout and size.
    let result = unsafe { proc_pid_rusage(getpid(), RUSAGE_INFO_V4, usage.as_mut_ptr()) };
    if result != 0 {
        return None;
    }
    // SAFETY: proc_pid_rusage succeeded and initialized the complete structure.
    let usage = unsafe { usage.assume_init() };
    Some(Hardware {
        instructions: usage.ri_instructions,
        cycles: usage.ri_cycles,
    })
}

#[cfg(not(target_os = "macos"))]
fn hardware() -> Option<Hardware> {
    None
}

#[derive(Clone, Copy)]
struct Snapshot {
    calls: u64,
    bytes: u64,
    hardware: Option<Hardware>,
}

fn snapshot() -> Snapshot {
    Snapshot {
        calls: CALLS.load(Relaxed),
        bytes: BYTES.load(Relaxed),
        hardware: hardware(),
    }
}

fn emit(name: &str, operations: usize, elapsed: Duration, before: Snapshot, after: Snapshot) {
    let operations = operations as f64;
    let ns = elapsed.as_nanos() as f64 / operations;
    let allocs = after.calls.saturating_sub(before.calls) as f64 / operations;
    let bytes = after.bytes.saturating_sub(before.bytes) as f64 / operations;
    let (instructions, cycles) = match (before.hardware, after.hardware) {
        (Some(before), Some(after)) => (
            format!(
                "{:.1}",
                after.instructions.saturating_sub(before.instructions) as f64 / operations
            ),
            format!(
                "{:.1}",
                after.cycles.saturating_sub(before.cycles) as f64 / operations
            ),
        ),
        _ => ("n/a".to_owned(), "n/a".to_owned()),
    };
    println!(
        "| {name} | {instructions} | {cycles} | {ns:.1} | {:.0} | {allocs:.3} | {bytes:.1} |",
        1_000_000_000.0 / ns
    );
}

fn emit_header() {
    println!("Runtime: Tokio current_thread; warmed canned in-process replies.");
    println!("| Benchmark | insns/op | cycles/op | ns/op | ops/s | allocs/op | bytes/op |");
    println!("|---|---:|---:|---:|---:|---:|---:|");
}

fn selected(filters: &[String], group: &str, name: &str) -> bool {
    filters.is_empty()
        || filters.iter().any(|filter| {
            filter == "all"
                || group.to_ascii_lowercase().contains(filter)
                || name.to_ascii_lowercase().contains(filter)
        })
}

trait Operation: Clone + Send + 'static {
    fn run(&mut self) -> impl Future<Output = ()> + Send;
}

async fn measure_operation<C: Operation>(name: &str, mut client: C, iterations: usize) {
    for _ in 0..WARMUP {
        client.run().await;
    }
    let before = snapshot();
    let start = Instant::now();
    for _ in 0..iterations {
        client.run().await;
    }
    let elapsed = start.elapsed();
    let after = snapshot();
    emit(name, iterations, elapsed, before, after);
}

async fn measure_concurrent<C: Operation>(
    name: &str,
    client: C,
    callers: usize,
    rounds: usize,
    burst: bool,
) {
    let gate = Arc::new(Barrier::new(callers + 1));
    let together = Arc::new(Barrier::new(callers));
    let tasks: Vec<_> = (0..callers)
        .map(|_| {
            let (mut client, gate, together) =
                (client.clone(), Arc::clone(&gate), Arc::clone(&together));
            tokio::spawn(async move {
                for phase in [WARMUP, rounds] {
                    for _ in 0..phase {
                        if burst {
                            together.wait().await;
                        }
                        client.run().await;
                    }
                    gate.wait().await;
                    gate.wait().await;
                }
            })
        })
        .collect();

    gate.wait().await;
    let before = snapshot();
    let start = Instant::now();
    gate.wait().await;
    gate.wait().await;
    let elapsed = start.elapsed();
    let after = snapshot();
    gate.wait().await;
    for task in tasks {
        task.await.unwrap();
    }
    emit(name, callers * rounds, elapsed, before, after);
}

fn measure_sync(name: &str, iterations: usize, mut operation: impl FnMut()) {
    for _ in 0..WARMUP {
        operation();
    }
    let before = snapshot();
    let start = Instant::now();
    for _ in 0..iterations {
        operation();
    }
    let elapsed = start.elapsed();
    let after = snapshot();
    emit(name, iterations, elapsed, before, after);
}

fn request_for(case: &Case) -> Request {
    let name = std::str::from_utf8(&case.words[0]).expect("command name is UTF-8");
    let mut request = Request::new(name).args(&case.words[1..]);
    for _ in 1..case.times {
        request = request.and(name).args(&case.words[1..]);
    }
    request
}

fn bulk_reply(values: &[Vec<u8>]) -> Vec<u8> {
    let mut reply = format!("*{}\r\n", values.len()).into_bytes();
    for value in values {
        reply.extend_from_slice(format!("${}\r\n", value.len()).as_bytes());
        reply.extend_from_slice(value);
        reply.extend_from_slice(b"\r\n");
    }
    reply
}

fn micro(filters: &[String]) {
    let cases = Case::all();
    let key = b"measure:item:00000000".as_slice();
    let hash = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice();
    let get = cases.iter().find(|case| case.name == "GET 256 B").unwrap();
    let set = cases.iter().find(|case| case.name == "SET 4 KiB").unwrap();
    let mget128 = cases
        .iter()
        .find(|case| case.name == "MGET 128 x 256 B")
        .unwrap();
    let mget257 = cases
        .iter()
        .find(|case| case.name == "MGET 257, all there")
        .unwrap();
    let pipelined = cases
        .iter()
        .find(|case| case.name == "64 x GET 256 B in one request")
        .unwrap();

    let request_cases = [
        ("Request build + place / GET 256 B", get),
        ("Request build + place / SET 4 KiB", set),
        ("Request build + place / MGET 128", mget128),
        ("Request build + place / MGET 257", mget257),
        ("Request build + place / 64 x GET", pipelined),
    ];
    for (name, case) in request_cases {
        if selected(filters, "micro", name) {
            measure_sync(name, MICRO_ITERS, || {
                let request = request_for(case);
                black_box(request.place());
                black_box(request);
            });
        }
    }
    let evalsha = "Request build + place / EVALSHA number";
    if selected(filters, "micro", evalsha) {
        let keys: Vec<Vec<u8>> = (0..3)
            .map(|index| format!("measure:item:{index:08}").into_bytes())
            .collect();
        measure_sync(evalsha, MICRO_ITERS, || {
            let request = Request::new("EVALSHA")
                .arg(hash)
                .number(keys.len() as i64)
                .args(&keys);
            black_box(request.place());
            black_box(request);
        });
    }

    let set_value = vec![b's'; 4096];
    let fields_get = vec![b"GET".as_slice(), key];
    let fields_set = vec![b"SET".as_slice(), key, set_value.as_slice()];
    let fields128 = fields_for_case(mget128);
    let fields257 = fields_for_case(mget257);
    for (name, fields) in [
        (
            "pipeline::encode_command / GET 256 B",
            fields_get.as_slice(),
        ),
        (
            "pipeline::encode_command / SET 4 KiB",
            fields_set.as_slice(),
        ),
        ("pipeline::encode_command / MGET 128", fields128.as_slice()),
        ("pipeline::encode_command / MGET 257", fields257.as_slice()),
    ] {
        if selected(filters, "micro", name) {
            measure_sync(name, MICRO_ITERS, || {
                black_box(encode_command(fields, usize::MAX).unwrap());
            });
        }
    }

    let decode_name = "Reply::values + Decode / GET 256 B";
    if selected(filters, "micro", decode_name) {
        let reply = {
            let runtime = Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let client = Ours::new(Canned::new(get.command().len(), get.wire.clone()));
                client
                    .0
                    .run(
                        request_for(get),
                        TokioInstant::now() + Duration::from_secs(2),
                    )
                    .await
                    .expect("one warm canned GET reply")
            })
        };
        measure_sync(decode_name, MICRO_ITERS, || {
            let value = reply.values().next().expect("one GET value");
            let decoded = <&[u8]>::decode(value).expect("bulk byte slice");
            black_box(decoded);
        });
    }

    let source = lua_source();
    let script_name = "Script::prepare + Script::paired / 1.5 KiB";
    if selected(filters, "micro", script_name) {
        measure_sync("Script::prepare + Script::paired / 1.5 KiB", 10_000, || {
            let mut digest = [0; 40];
            let script = redis_transport::Script::prepare(&source, &mut digest);
            black_box(script.paired());
        });
    }

    let snapshot_name = "mget_snapshot plan + encode_shared + project / 16 callers";
    if selected(filters, "micro", snapshot_name) {
        let reads = snapshot_reads();
        let planned = plan(&reads, SnapshotLimits::default());
        let Plan::Shared { members, .. } = planned else {
            panic!("the canned MGET snapshot must share");
        };
        let reply = snapshot_reply();
        assert_eq!(members.len(), 16);
        measure_sync(snapshot_name, 5_000, || {
            let planned = plan(&reads, SnapshotLimits::default());
            let encoded = encode_shared(&planned).expect("shared MGET plan");
            let Plan::Shared { members, .. } = planned else {
                unreachable!("same reads must have the same plan");
            };
            let projected = project(&reply, &members, &[]).expect("valid canned reply");
            black_box((encoded, projected));
        });
    }

    let scratch_snapshot_name = "mget_snapshot scratch plan + encode + project_into / 16 callers";
    if selected(filters, "micro", scratch_snapshot_name) {
        let reads = snapshot_reads();
        let limits = SnapshotLimits::default();
        let reply = snapshot_reply();
        let mut scratch = SnapshotScratch::default();
        let mut encoded = Vec::new();
        let mut values_out = Vec::new();
        let mut rows_out = Vec::new();
        assert!(plan_and_encode_into(
            &reads,
            limits,
            &mut scratch,
            &mut encoded
        ));
        measure_sync(scratch_snapshot_name, 5_000, || {
            assert!(plan_and_encode_into(
                &reads,
                limits,
                &mut scratch,
                &mut encoded
            ));
            project_into(&reply, &scratch, &[], &mut values_out, &mut rows_out)
                .expect("valid canned reply");
            black_box((&encoded, &values_out, &rows_out));
        });
    }
}

fn fields_for_case(case: &Case) -> Vec<&[u8]> {
    case.words.iter().map(Vec::as_slice).collect()
}

fn snapshot_reads() -> Vec<SnapshotRead> {
    let isolation = Isolation {
        scope: b"tenant-a".to_vec(),
        connection: 7,
        db: 0,
        layout: 1,
        semantics: 1,
    };
    (0..16)
        .map(|index| SnapshotRead {
            isolation: isolation.clone(),
            common_keys: vec![b"common:version".to_vec()],
            row_keys: vec![format!("row:{index:02}").into_bytes()],
            reply_budget: 1024,
            cancelled: false,
        })
        .collect()
}

fn snapshot_reply() -> Vec<u8> {
    bulk_reply(
        &(0..17)
            .map(|index| format!("value:{index:02}").into_bytes())
            .collect::<Vec<_>>(),
    )
}

fn lua_source() -> String {
    let body = "return redis.call('MGET', KEYS[1], KEYS[2], KEYS[3])";
    let padding = 1536 - body.len() - 4;
    format!("-- {}\n{body}", "x".repeat(padding))
}

#[derive(Clone)]
struct SharedCase {
    shared: redis_transport::Shared,
    case: Arc<Case>,
}

impl Operation for SharedCase {
    fn run(&mut self) -> impl Future<Output = ()> + Send {
        async move {
            let reply = self
                .shared
                .run(
                    request_for(&self.case),
                    TokioInstant::now() + Duration::from_secs(2),
                )
                .await
                .expect("canned shared reply");
            black_box(reply.wire_len());
        }
    }
}

fn shared_case(case: &Case) -> SharedCase {
    SharedCase {
        shared: Ours::new(Canned::new(case.command().len(), case.wire.clone())).0,
        case: Arc::new(case.clone()),
    }
}

#[derive(Clone)]
struct SharedScript {
    shared: redis_transport::Shared,
    script: Arc<PreparedScript>,
    keys: Arc<Vec<Vec<u8>>>,
    prepared: bool,
}

impl Operation for SharedScript {
    fn run(&mut self) -> impl Future<Output = ()> + Send {
        async move {
            let deadline = TokioInstant::now() + Duration::from_secs(2);
            let reply = if self.prepared {
                self.shared
                    .prepared_script(
                        &self.script,
                        self.keys.as_slice(),
                        &[] as &[Vec<u8>],
                        deadline,
                    )
                    .await
            } else {
                self.shared
                    .script(
                        self.script.as_script(),
                        self.keys.as_slice(),
                        &[] as &[Vec<u8>],
                        deadline,
                    )
                    .await
            }
            .expect("canned EVALSHA reply");
            black_box(reply.wire_len());
        }
    }
}

fn shared_script() -> SharedScript {
    let script = Arc::new(PreparedScript::new(lua_source()));
    assert_eq!(script.source().len(), 1536, "script source size");
    let keys: Arc<Vec<Vec<u8>>> = Arc::new(
        (0..3)
            .map(|index| format!("measure:item:{index:08}").into_bytes())
            .collect(),
    );
    let mut fields = vec![b"EVALSHA".as_slice(), script.hash().as_bytes(), b"3"];
    fields.extend(keys.iter().map(Vec::as_slice));
    let wire = encode_command(&fields, usize::MAX).unwrap();
    let response = bulk_reply(&vec![vec![b'v'; 256]; 3]);
    let case = Case {
        name: "EVALSHA 1.5 KiB script",
        words: fields.iter().map(|field| field.to_vec()).collect(),
        times: 1,
        values: 3,
        bytes: 768,
        wire: response.clone(),
    };
    let case_len = case.command().len();
    assert_eq!(
        case_len,
        wire.len(),
        "EVALSHA hash, numkeys and keys length"
    );
    SharedScript {
        shared: Ours::new(Canned::new(case_len, response)).0,
        script,
        keys,
        prepared: false,
    }
}

fn shared_prepared_script() -> SharedScript {
    let mut client = shared_script();
    client.prepared = true;
    client
}

fn shared(filters: &[String]) {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        for case in Case::all() {
            let cases = [case.name.to_owned()];
            if !selected(filters, "shared", &cases[0]) {
                continue;
            }
            let callers = [1, 64, 512];
            for count in callers {
                let rounds = if count == 1 {
                    2000
                } else if count == 64 {
                    80
                } else {
                    24
                };
                let client = shared_case(&case);
                let name = format!("Shared::run / {} / c={count} steady", case.name);
                measure_concurrent(&name, client, count, rounds, false).await;
                if count > 1 {
                    let client = shared_case(&case);
                    let name = format!("Shared::run / {} / c={count} burst", case.name);
                    measure_concurrent(&name, client, count, rounds, true).await;
                }
            }
        }

        let script_name = "Shared::script / EVALSHA 1.5 KiB";
        if selected(filters, "shared", script_name) {
            measure_operation(
                "Shared::script / EVALSHA 1.5 KiB / c=1",
                shared_script(),
                2000,
            )
            .await;
            let name = "Shared::script / EVALSHA 1.5 KiB / c=64 steady";
            measure_concurrent(name, shared_script(), 64, 80, false).await;
            let name = "Shared::script / EVALSHA 1.5 KiB / c=64 burst";
            measure_concurrent(name, shared_script(), 64, 80, true).await;
        }

        let prepared_name = "Shared::prepared_script / EVALSHA 1.5 KiB";
        if selected(filters, "shared", prepared_name) {
            measure_operation(
                "Shared::prepared_script / EVALSHA 1.5 KiB / c=1",
                shared_prepared_script(),
                2000,
            )
            .await;
            measure_concurrent(
                "Shared::prepared_script / EVALSHA 1.5 KiB / c=64 steady",
                shared_prepared_script(),
                64,
                80,
                false,
            )
            .await;
        }
    });
}

#[derive(Clone)]
struct Door(Case);

impl Dial for Door {
    type Stream = Canned;

    async fn dial(&self, _: TokioInstant) -> Result<Canned, Error> {
        Ok(Canned::new(self.0.command().len(), self.0.wire.clone()))
    }
}

#[derive(Clone)]
struct OwnerCase {
    owner: Owner,
    case: Arc<Case>,
    read: bool,
}

impl Operation for OwnerCase {
    fn run(&mut self) -> impl Future<Output = ()> + Send {
        async move {
            let request = request_for(&self.case);
            let deadline = TokioInstant::now() + Duration::from_secs(2);
            let reply = if self.read {
                self.owner
                    .run_op(request, OpKind::Read, deadline, RetryPolicy::Never)
                    .await
            } else {
                self.owner.run(request, deadline).await
            }
            .expect("canned owner reply");
            black_box(reply.wire_len());
        }
    }
}

fn owner_case(case: &Case, read: bool) -> OwnerCase {
    let factory = Arc::new(Factory::new(
        Door(case.clone()),
        Login::default(),
        Any,
        ConnectConfig::default(),
    ));
    OwnerCase {
        owner: Owner::new(factory, OwnerConfig::default()),
        case: Arc::new(case.clone()),
        read,
    }
}

#[derive(Clone)]
struct OwnerScript {
    owner: Owner,
    script: Arc<PreparedScript>,
    keys: Arc<Vec<Vec<u8>>>,
    prepared: bool,
}

impl Operation for OwnerScript {
    fn run(&mut self) -> impl Future<Output = ()> + Send {
        async move {
            let deadline = TokioInstant::now() + Duration::from_secs(2);
            let reply = if self.prepared {
                self.owner
                    .prepared_script(
                        &self.script,
                        self.keys.as_slice(),
                        &[] as &[Vec<u8>],
                        deadline,
                    )
                    .await
            } else {
                self.owner
                    .script(
                        self.script.as_script(),
                        self.keys.as_slice(),
                        &[] as &[Vec<u8>],
                        deadline,
                    )
                    .await
            }
            .expect("canned owner EVALSHA reply");
            black_box(reply.wire_len());
        }
    }
}

fn owner_script(prepared: bool) -> OwnerScript {
    let script = Arc::new(PreparedScript::new(lua_source()));
    assert_eq!(script.source().len(), 1536, "script source size");
    let keys: Arc<Vec<Vec<u8>>> = Arc::new(
        (0..3)
            .map(|index| format!("measure:item:{index:08}").into_bytes())
            .collect(),
    );
    let mut fields = vec![b"EVALSHA".as_slice(), script.hash().as_bytes(), b"3"];
    fields.extend(keys.iter().map(Vec::as_slice));
    let command = encode_command(&fields, usize::MAX).unwrap();
    let response = bulk_reply(&vec![vec![b'v'; 256]; 3]);
    let case = Case {
        name: "EVALSHA 1.5 KiB script",
        words: fields.iter().map(|field| field.to_vec()).collect(),
        times: 1,
        values: 3,
        bytes: 768,
        wire: response,
    };
    assert_eq!(case.command().len(), command.len());
    let factory = Arc::new(Factory::new(
        Door(case),
        Login::default(),
        Any,
        ConnectConfig::default(),
    ));
    OwnerScript {
        owner: Owner::new(factory, OwnerConfig::default()),
        script,
        keys,
        prepared,
    }
}

fn owner(filters: &[String]) {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let cases = Case::all();
        for target in ["GET 256 B", "script, 3 x 256 B", "MGET 128 x 256 B"] {
            let Some(case) = cases.iter().find(|case| case.name == target) else {
                panic!("missing canned case {target}");
            };
            for read in [false, true] {
                let method = if read {
                    "Owner::run_op(Read)"
                } else {
                    "Owner::run"
                };
                for callers in [1, 64] {
                    let name = format!("{method} / {target} / c={callers}");
                    if !selected(filters, "owner", &name) {
                        continue;
                    }
                    let client = owner_case(case, read);
                    let rounds = if callers == 1 { 2000 } else { 80 };
                    measure_concurrent(&name, client, callers, rounds, false).await;
                }
            }
        }

        let script_name = "Owner::script / EVALSHA 1.5 KiB / c=64";
        if selected(filters, "owner", script_name) {
            measure_concurrent(script_name, owner_script(false), 64, 80, false).await;
        }
        let prepared_single = "Owner::prepared_script / EVALSHA 1.5 KiB / c=1";
        if selected(filters, "owner", prepared_single) {
            measure_operation(prepared_single, owner_script(true), 2000).await;
        }
        let prepared_concurrent = "Owner::prepared_script / EVALSHA 1.5 KiB / c=64";
        if selected(filters, "owner", prepared_concurrent) {
            measure_concurrent(prepared_concurrent, owner_script(true), 64, 80, false).await;
        }
    });
}

#[derive(Clone)]
struct LeasedCase<const KEPT: bool> {
    client: Alone<Canned, KEPT>,
    case: Arc<Case>,
}

impl<const KEPT: bool> Operation for LeasedCase<KEPT> {
    fn run(&mut self) -> impl Future<Output = ()> + Send {
        async move {
            let result = self.client.run(&self.case).await;
            black_box(result);
        }
    }
}

fn leased_case<const KEPT: bool>(case: &Case) -> LeasedCase<KEPT> {
    LeasedCase {
        client: Alone::new(Door(case.clone())),
        case: Arc::new(case.clone()),
    }
}

fn lease(filters: &[String]) {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let cases = Case::all();
        for target in [
            "GET 256 B",
            "32 pairs of integers",
            "MGET 128 x 256 B",
            "64 x GET 256 B in one request",
        ] {
            let case = cases.iter().find(|case| case.name == target).unwrap();
            for kept in [true, false] {
                let method = if kept {
                    "Leased::run kept"
                } else {
                    "Leased::run leased"
                };
                let name = format!("{method} / {target} / c=1");
                if !selected(filters, "lease", &name) {
                    continue;
                }
                if kept {
                    measure_operation(&name, leased_case::<true>(case), 2000).await;
                } else {
                    measure_operation(&name, leased_case::<false>(case), 2000).await;
                }
            }
        }
    });
}

fn main() {
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .map(|argument| argument.to_ascii_lowercase())
        .collect();
    emit_header();
    micro(&filters);
    shared(&filters);
    owner(&filters);
    lease(&filters);
}
