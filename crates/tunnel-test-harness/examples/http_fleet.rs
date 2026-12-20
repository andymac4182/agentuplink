//! Isolated loopback worker for `scripts/http-load.py fleet`. The orchestrator
//! owns a fresh Redis process and private directory. Only fixed commands and
//! aggregate counters cross the worker boundary. No caller tokens are needed.
#[cfg(unix)]
#[path = "http_fleet/driver.rs"]
mod driver;

#[cfg(unix)]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    if tunnel_transport::install_process_crypto_provider().is_err() {
        eprintln!("http_fleet: crypto provider unavailable");
        return std::process::ExitCode::FAILURE;
    }
    match driver::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(failure) => {
            let _ = driver::reply("failed", serde_json::json!(failure));
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("The disposable fleet workload requires a Unix host.");
    std::process::ExitCode::FAILURE
}
