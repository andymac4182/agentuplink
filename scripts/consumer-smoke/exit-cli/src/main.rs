use std::{error::Error, io};
use tokio::io::{AsyncBufReadExt, BufReader};
use tunnel_exit_node::{ConnectConfig, ConnectOptions, connect};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config_path = std::env::args_os()
        .nth(1)
        .ok_or("usage: consumer-smoke-exit-cli <config.toml>")?;
    let config = ConnectConfig::load(config_path)?;
    let mut exit = connect(ConnectOptions::new(config)).await?;
    exit.wait_ready().await?;
    println!("READY");

    let mut line = String::new();
    BufReader::new(tokio::io::stdin())
        .read_line(&mut line)
        .await?;
    exit.shutdown().await?;
    if line.trim() != "stop" {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "missing stop command").into());
    }
    Ok(())
}
