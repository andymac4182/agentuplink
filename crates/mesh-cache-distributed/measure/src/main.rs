//! Single-threaded, deterministic probes of the public cache operations.

#[path = "../../../redis-twin/measure/src/meter.rs"]
#[allow(
    dead_code,
    reason = "The shared probe also supports disjoint windows and batch limits"
)]
mod meter;
mod workloads;

use meter::{CPU, Limit, Report, Start};
use std::{collections::BTreeMap, env, fs, hint::black_box, process::ExitCode};

const WARM: usize = 256;
const COUNT: usize = 16_384;
const TOTAL: usize = WARM + COUNT * meter::REPEATS;
const DRIVER: &str = "mesh-cache";

type Ceilings = BTreeMap<(String, usize), u64>;

fn read_limits(path: &str) -> Result<Ceilings, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{path} {error}"))?;
    let mut lines = text.lines();
    let header = if CPU {
        "case,size,instructions_op"
    } else {
        "case,size,bytes_op"
    };
    if lines.next() != Some(header) {
        return Err(format!("expected {header}"));
    }
    let mut caps = Ceilings::new();
    for line in lines {
        let mut fields = line.split(',');
        let (Some(name), Some(size), Some(cap), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("invalid limit row {line:?}"));
        };
        let size: usize = size
            .parse()
            .map_err(|_| format!("invalid size in {line:?}"))?;
        let cap: u64 = cap
            .parse()
            .map_err(|_| format!("invalid ceiling in {line:?}"))?;
        if name.is_empty() || size == 0 || caps.insert((name.to_owned(), size), cap).is_some() {
            return Err(format!("invalid or duplicate limit {line:?}"));
        }
    }
    if caps.is_empty() {
        return Err("empty limits file".into());
    }
    Ok(caps)
}

struct Meter {
    report: Report,
    caps: Option<Ceilings>,
    negative: bool,
    missing: bool,
}

impl Meter {
    fn measure(&mut self, name: &str, size: usize, allocs: u64, mut work: impl FnMut()) {
        let cap = self.caps.as_mut().map(|caps| {
            caps.remove(&(name.to_owned(), size)).unwrap_or_else(|| {
                eprintln!("missing limit for {name},{size}");
                self.missing = true;
                0
            })
        });
        let inject = self.negative && name == "memory_hit" && size == 64;
        let limit = if inject {
            Some(Limit(0, 0, 0, 0, 0))
        } else if CPU {
            cap.map(|cpu| Limit(0, 0, 0, 0, cpu))
        } else {
            // Always enforce structural allocation counts and zero growth.
            // An optional reviewed file can also bound requested bytes on fills.
            let bytes = if allocs == 0 {
                0
            } else {
                cap.unwrap_or(u64::MAX)
            };
            Some(Limit(allocs, 0, bytes, 0, 0))
        };

        for _ in 0..WARM {
            work();
        }
        let mut perturb = inject && !CPU;
        self.report
            .row(DRIVER, name, size, "operation", COUNT, limit, || {
                let start = Start::now();
                for _ in 0..COUNT {
                    work();
                }
                // An isolated bad repeat must fail a zero ceiling even though
                // the median remains zero. CPU mode sets a real zero limit.
                if std::mem::take(&mut perturb) {
                    drop(black_box(vec![0u8; black_box(64)]));
                }
                start.finish()
            });
    }
}

fn run() -> Result<ExitCode, String> {
    if CPU && !cfg!(target_os = "macos") {
        return Err("the standalone cache instruction CSV requires macOS; use the shared JSONL reporter for an explicit unsupported-counter record".into());
    }
    if CPU && cfg!(debug_assertions) {
        return Err("use --release with --features cpu".into());
    }
    let args: Vec<_> = env::args().skip(1).collect();
    let (caps, negative) = match args.as_slice() {
        [] => (None, false),
        [flag] if flag == "--negative-control" => (None, true),
        [flag] if flag == "--diagnose" => (None, false),
        [flag, path] if flag == "--limits" => (Some(read_limits(path)?), false),
        _ => {
            return Err(
                "usage: mesh-cache-budgets [--limits FILE | --negative-control | --diagnose]"
                    .into(),
            );
        }
    };
    // Enter a clock and timer driver. No executor tasks or background work
    // run during these measurements. The workload explicitly polls futures.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("Tokio timer driver");
    let _entered = runtime.enter();
    let mut meter = Meter {
        report: Report::new(),
        caps,
        negative,
        missing: false,
    };
    if args.first().is_some_and(|arg| arg == "--diagnose") {
        workloads::diagnose(&mut meter.report);
    } else {
        workloads::run(&mut meter);
    }
    if meter.missing || meter.caps.is_some_and(|caps| !caps.is_empty()) {
        return Err("limits must cover exactly the emitted rows".into());
    }
    Ok(if meter.report.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::FAILURE
    })
}
