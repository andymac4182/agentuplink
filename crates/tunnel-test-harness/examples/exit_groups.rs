//! What a call to an exit node group costs beside a call to one exit, with
//! the exits on several relays: the delay of a call, how many calls cross
//! from one relay to another, and the processor time of each relay and Redis.
//!
//! Real `tunnel-relay serve` processes, a TLS Redis and real exit sessions,
//! all on loopback.  The way between relays, and to Redis, can be made longer.
//!
//! ```sh
//! cargo build --release --locked --bins -p tunnel-relay -p tunnel-authority
//! cargo run --release --locked -p tunnel-test-harness --features masque \
//!   --example exit_groups -- --relays 3 --exits 3 --peer-delay-us 250 \
//!   --cases "to=group,rate=300;to=local,rate=300;to=remote,rate=300"
//! ```
#[cfg(unix)]
#[path = "exit_groups/delay.rs"]
mod delay;
#[cfg(unix)]
#[path = "relay_groups/exits.rs"]
#[allow(dead_code)]
mod exits;
#[cfg(unix)]
#[path = "relay_groups/group.rs"]
#[allow(dead_code)]
mod group;
#[cfg(unix)]
#[path = "exit_groups/load.rs"]
mod load;
#[cfg(unix)]
#[path = "exit_groups/origin.rs"]
mod origin;
#[cfg(unix)]
#[path = "exit_groups/run.rs"]
mod run;

#[cfg(unix)]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    if tunnel_transport::install_process_crypto_provider().is_err() {
        eprintln!("exit_groups: crypto provider unavailable");
        return std::process::ExitCode::FAILURE;
    }
    match run::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("exit_groups: {failure}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("exit_groups needs a Unix host.");
    std::process::ExitCode::FAILURE
}
