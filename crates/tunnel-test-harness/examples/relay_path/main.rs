//! One request through everything: caller, relay, another relay, exit node and
//! service, each the real program in a network namespace of its own, with a
//! long or lossy link where you want it. `scripts/path-bench.py` starts it.
#[cfg(target_os = "linux")]
mod group;
#[cfg(target_os = "linux")]
mod network;
#[cfg(target_os = "linux")]
mod run;
#[cfg(target_os = "linux")]
mod transfer;

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    if tunnel_transport::install_process_crypto_provider().is_err() {
        eprintln!("relay_path: crypto provider unavailable");
        return std::process::ExitCode::FAILURE;
    }
    let result = match std::env::args().nth(1).as_deref() {
        Some("origin") => transfer::origin().await,
        _ => run::run().await,
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("relay_path: {failure}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("relay_path needs Linux.");
    std::process::ExitCode::FAILURE
}
