//! Local synthetic caller verifier. See the server module for the RPC
//! contract, fixture format, route mapping, and command-line usage.

#[cfg(unix)]
#[path = "caller_verifier/server.rs"]
mod server;

#[cfg(unix)]
pub use server::{ConfigError, MockFixtures, Verifier, serve_one};

#[cfg(unix)]
#[tokio::main]
async fn main() {
    if let Err(error) = server::run_cli().await {
        eprintln!("caller verifier: {error}");
        std::process::exit(2);
    }
}

#[cfg(not(unix))]
fn main() {}
