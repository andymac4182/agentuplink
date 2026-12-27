//! One request through everything: caller, relay, another relay, exit node and
//! service, each the real program in a network namespace of its own, with a
//! long or lossy link where you want it. `scripts/path-bench.py` starts it.
#[cfg(unix)]
mod group;
#[cfg(unix)]
mod network;
#[cfg(unix)]
mod run;
#[cfg(unix)]
mod transfer;

#[cfg(unix)]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    // Keep the Unix fixture type-checked on macOS as well, but never try to
    // create network namespaces on a host that does not support them.
    if !cfg!(target_os = "linux") {
        eprintln!("relay_path needs Linux.");
        return std::process::ExitCode::FAILURE;
    }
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

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("relay_path needs Linux.");
    std::process::ExitCode::FAILURE
}
