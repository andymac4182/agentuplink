mod codecs;
mod contention;
mod duplex;
mod meter;
#[cfg(feature = "competitor")]
mod transport;
#[cfg(feature = "uplink")]
mod uplink;

use meter::{Limit, Report, Start};
use std::{hint::black_box, process::ExitCode};

fn main() -> ExitCode {
    if meter::CPU && cfg!(debug_assertions) {
        eprintln!("CPU budgets require an optimized release build");
        return ExitCode::FAILURE;
    }
    let mut report = Report::new();
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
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
        (Some("--contention"), None) => contention::run(&mut report),
        (Some("--contention-controls"), None) => contention::controls(&mut report),
        (Some("--negative-contention"), None) => contention::negative(&mut report),
        _ => {
            eprintln!(
                "usage: redis-budgets [--negative-control | --contention | --contention-controls | --negative-contention]"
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
