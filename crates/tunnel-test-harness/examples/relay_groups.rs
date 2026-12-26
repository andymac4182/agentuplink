//! Many real relays on one machine: `tunnel-authority serve`, `tunnel-relay
//! serve` and a TLS Redis for each group of relays, real exit sessions through
//! a stand-in for the load balancer, and callers that send requests to every
//! relay.  One relay can be stopped or killed, or a whole group's Redis, while
//! requests run.  Everything is on loopback and is removed at the end.
//!
//! ```sh
//! cargo build --release --locked --bins -p tunnel-relay -p tunnel-authority
//! cargo run --release --locked -p tunnel-test-harness --features fleet \
//!   --example relay_groups -- --relays 8 --exits 800 --rps 400 --stop kill
//! ```
//!
//! `--stop roll` updates every relay of the first group, one after the other,
//! from the programs in `--first-binaries` to those in `--binaries`.  With
//! `--t3`, this computer has to know T3's names:
//! `127.0.0.1 home.groups.test relay.groups.test` in `/etc/hosts`.
#[cfg(unix)]
#[path = "relay_groups/exits.rs"]
mod exits;
#[cfg(unix)]
#[path = "relay_groups/group.rs"]
mod group;
#[cfg(unix)]
#[path = "relay_groups/hold.rs"]
mod hold;
#[cfg(unix)]
#[path = "relay_groups/load.rs"]
mod load;
#[cfg(unix)]
#[path = "relay_groups/machines.rs"]
mod machines;
#[cfg(unix)]
#[path = "relay_groups/run.rs"]
mod run;
#[cfg(unix)]
#[path = "relay_groups/script.rs"]
mod script;
#[cfg(unix)]
#[path = "relay_groups/streams.rs"]
mod streams;

#[cfg(unix)]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    if tunnel_transport::install_process_crypto_provider().is_err() {
        eprintln!("relay_groups: crypto provider unavailable");
        return std::process::ExitCode::FAILURE;
    }
    let holds = std::env::args().nth(1).as_deref() == Some(hold::HOLD);
    let outcome = if holds {
        hold::hold().await
    } else {
        run::run().await
    };
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("relay_groups: {failure}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("relay_groups needs a Unix host.");
    std::process::ExitCode::FAILURE
}
