//! `tunnel run`, as T3 Code starts it: everything but the metrics address
//! comes from the environment.

use std::net::SocketAddr;
use std::process::ExitCode;

use t3_connect_tunnel::ConnectorToken;
use tokio_util::sync::CancellationToken;

use super::{ConnectorOptions, ConnectorState, Log, run};

/// T3 Code requests recovery after four.
const REJECTIONS_BEFORE_EXIT: usize = 5;

/// Hold the tunnel of `TUNNEL_TOKEN` until a signal ends the process.  The
/// process-wide TLS provider must be installed already.
pub async fn run_from_environment(metrics: SocketAddr) -> ExitCode {
    let log = Log::stderr();
    let Some(token) = std::env::var("TUNNEL_TOKEN")
        .ok()
        .and_then(|text| ConnectorToken::decode(&text).ok())
    else {
        // A token of another server, such as a Cloudflare one left from
        // before the switch.  T3 Code asks its server for a new token after
        // it has counted enough of these lines from one process.
        log.error("TUNNEL_TOKEN is not a T3 Connect connector token of an Agent Uplink server");
        for _ in 0..REJECTIONS_BEFORE_EXIT {
            log.rejected();
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        return ExitCode::FAILURE;
    };
    let file = |name| {
        std::env::var_os(name)
            .filter(|path| !path.is_empty())
            .map(Into::into)
    };
    let stop = CancellationToken::new();
    tokio::spawn(stop_on_signal(stop.clone()));
    let options = ConnectorOptions {
        token,
        metrics,
        ca_file: file("T3_CONNECT_CA_FILE"),
        // T3 Code trusts these too, and passes its environment on.
        extra_ca_file: file("NODE_EXTRA_CA_CERTS"),
        proxy: std::env::var("T3_CONNECT_PROXY")
            .ok()
            .filter(|proxy| !proxy.is_empty()),
    };
    match run(options, ConnectorState::default(), log.clone(), stop).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            log.error(&message);
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
async fn stop_on_signal(stop: CancellationToken) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut terminate) = signal(SignalKind::terminate()) else {
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
    stop.cancel();
}

#[cfg(not(unix))]
async fn stop_on_signal(stop: CancellationToken) {
    let _ = tokio::signal::ctrl_c().await;
    stop.cancel();
}
