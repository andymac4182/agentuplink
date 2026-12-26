mod codecs;
mod contention;
mod duplex;
mod meter;
#[cfg(feature = "competitor")]
mod transport;
#[cfg(feature = "uplink")]
mod uplink;
mod workloads;

use meter::{Limit, Report, Start};
use std::{hint::black_box, process::ExitCode};

// Inject one real allocation and resize in each possible repeat position.
// Heap medians stay zero. In the mixed case the one-byte positive ceiling
// uses the median while zero resize and retained-growth limits still fire.
#[cfg(not(feature = "cpu"))]
fn single_bad_repeat(report: &mut Report) {
    for (case, limit) in [
        ("negative_once", Limit(0, 0, 0, 0, 0)),
        ("negative_mixed", Limit(1, 0, 1, 0, 0)),
    ] {
        for bad in 1..=meter::REPEATS {
            let mut repeat = 0;
            report.row("twin", case, bad, "window", 1, Some(limit), || {
                repeat += 1;
                let start = Start::now();
                let mut block = Vec::new();
                if repeat == bad {
                    block = black_box(vec![0_u8; black_box(64)]);
                    block.reserve_exact(black_box(64));
                }
                let sample = start.finish();
                drop(black_box(block));
                sample
            });
        }
    }
}

fn main() -> ExitCode {
    if meter::CPU && cfg!(debug_assertions) {
        eprintln!("CPU budgets require an optimized release build");
        return ExitCode::FAILURE;
    }
    let mut report = Report::new();
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        #[cfg(not(feature = "cpu"))]
        (Some("--negative-once"), None) => single_bad_repeat(&mut report),
        (Some("--negative-control"), None) => {
            // Cross an actual zero budget with measured work, through the
            // same gate as the passing cases. The integration test checks it.
            report.row(
                "twin",
                "negative",
                1,
                "request",
                1024,
                Some(Limit(0, 0, 0, 0, 0)),
                || {
                    let mut held = Vec::with_capacity(1024);
                    let begin = Start::now();
                    for i in 0..1024 {
                        let mut block = black_box(vec![black_box(i as u8); 64]);
                        block.reserve_exact(64);
                        held.push(black_box(block));
                    }
                    let sample = begin.finish();
                    drop(black_box(held));
                    sample
                },
            );
        }
        (None, None) => {
            codecs::run(&mut report);
            duplex::run(&mut report);
        }
        #[cfg(all(feature = "views", not(feature = "cpu")))]
        (Some("--cold"), None) => duplex::cold::run(&mut report, false),
        #[cfg(all(feature = "views", not(feature = "cpu")))]
        (Some("--cold-baseline"), None) => duplex::cold::run(&mut report, true),
        (Some("--workloads"), None) => workloads::run(&mut report, false),
        (Some("--negative-workloads"), None) => workloads::run(&mut report, true),
        #[cfg(feature = "views")]
        (Some("--admission"), None) => contention::admission(&mut report, false),
        #[cfg(feature = "views")]
        (Some("--negative-admission"), None) => contention::admission(&mut report, true),
        (Some("--contention"), None) => contention::run(&mut report),
        (Some("--contention-controls"), None) => contention::controls(&mut report),
        (Some("--negative-contention"), None) => contention::negative(&mut report),
        _ => {
            eprintln!(
                "usage: redis-budgets [--negative-control | --negative-once (alloc only) | --cold | --cold-baseline (alloc views only) | --admission | --negative-admission (views only) | --contention | --contention-controls | --negative-contention | --workloads | --negative-workloads]"
            );
            return ExitCode::FAILURE;
        }
    }
    if report.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}
