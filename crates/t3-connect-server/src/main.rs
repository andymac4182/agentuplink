//! `t3-connect-server <command> --config FILE`.

use std::process::ExitCode;

use t3_connect_server::{Config, Server, accept_redis_restart, initialize};

const USAGE: &str = "usage: t3-connect-server <command> --config FILE

  init                  create the keys in state_dir and the relay's records in Redis
  check                 read the configuration and say whether it can be used
  serve                 run the server
  accept-redis-restart  vouch that Redis restarted and kept all its data";

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let [
        command @ ("init" | "check" | "serve" | "accept-redis-restart"),
        "--config",
        path,
    ] = arguments[..]
    else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match run(command, path).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("t3-connect-server: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: &str, path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let config =
        Config::parse(&std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?)?;
    match command {
        "init" => {
            initialize(&config).await?;
            println!("ready to serve {}", config.relay_url);
        }
        "accept-redis-restart" => accept_redis_restart(&config).await?,
        "serve" => {
            let relay_url = config.relay_url.clone();
            let server = Server::start(config).await?;
            eprintln!(
                "t3-connect-server listening: address={} relay_url={relay_url}",
                server.address()
            );
            stop_requested().await?;
            server.shutdown().await;
        }
        _ => println!("the configuration is valid"),
    }
    Ok(())
}

#[cfg(unix)]
async fn stop_requested() -> std::io::Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        interrupted = tokio::signal::ctrl_c() => interrupted,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn stop_requested() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}
