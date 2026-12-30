#![forbid(unsafe_code)]

mod cases;
mod engine;
mod gateway;
mod observations;

use std::process::ExitCode;

const DEFAULT_SEED: u64 = 388;
const DEFAULT_OPERATIONS: u64 = 32;
const MAX_OPERATIONS: u64 = 128;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    match Args::parse() {
        Ok(args) => cases::run(args).await,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

#[derive(Clone, Copy)]
struct Args {
    seed: u64,
    operations: u64,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut seed = DEFAULT_SEED;
        let mut operations = DEFAULT_OPERATIONS;
        let mut args = std::env::args().skip(1);
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--seed" => {
                    seed = next_value(&mut args, "--seed")?
                        .parse()
                        .map_err(|_| "--seed must be an unsigned integer".to_owned())?;
                }
                "--operations" => {
                    operations = next_value(&mut args, "--operations")?
                        .parse()
                        .map_err(|_| "--operations must be an unsigned integer".to_owned())?;
                }
                "--help" | "-h" => {
                    println!("mesh-gateway-cache-fixture [--seed N] [--operations 1..128]");
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        if !(1..=MAX_OPERATIONS).contains(&operations) {
            return Err("--operations must be between 1 and 128".to_owned());
        }
        Ok(Self { seed, operations })
    }
}

fn next_value(args: &mut std::iter::Skip<std::env::Args>, name: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {name}"))
}
