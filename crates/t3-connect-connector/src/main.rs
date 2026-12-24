#![forbid(unsafe_code)]

use std::process::ExitCode;

use t3_connect_connector::{ConnectorOptions, ConnectorState, Log, command, run, version_line};
use t3_connect_tunnel::ConnectorToken;
use tokio_util::sync::CancellationToken;

/// T3 Code requests recovery after four.
const REJECTIONS_BEFORE_EXIT: usize = 5;

#[tokio::main]
async fn main() -> ExitCode {
    let log = Log::stderr();
    let metrics = match command::parse(std::env::args().skip(1)) {
        Ok(command::Command::Version) => {
            println!("{}", version_line());
            return ExitCode::SUCCESS;
        }
        Ok(command::Command::Help) => {
            print!("{}", command::HELP);
            return ExitCode::SUCCESS;
        }
        Ok(command::Command::Run { metrics }) => metrics,
        Err(message) => {
            eprintln!("{message}\n\n{}", command::HELP);
            return ExitCode::from(2);
        }
    };
    if tunnel_identity::install_process_crypto_provider().is_err() {
        log.error("another TLS provider is already installed");
        return ExitCode::FAILURE;
    }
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
