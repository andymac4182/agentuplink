//! `tunnel-exit-node connector`, for a program that starts the exit node
//! itself (docs/public-services.md, "Connector protocol").

use std::{
    ffi::OsString,
    io::{Read, Write},
    sync::{Arc, mpsc},
};

use tokio_util::sync::CancellationToken;
use tunnel_exit_node::connector::{ConnectorOptions, Event, Observer, PROTOCOL, run};

use crate::{Cause, CliError, allow_command};

/// Events a reader may leave unread, besides what its pipe holds.
const EVENT_QUEUE: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    Version,
    Run { stop_on_stdin_close: bool },
}

pub(crate) fn parse(args: &[OsString]) -> Result<Action, CliError> {
    match args {
        [] => Ok(Action::Run {
            stop_on_stdin_close: false,
        }),
        [flag] if flag == "--version" => Ok(Action::Version),
        [flag] if flag == "--stop-on-stdin-close" => Ok(Action::Run {
            stop_on_stdin_close: true,
        }),
        _ => Err(CliError::usage(
            "connector accepts --version or --stop-on-stdin-close",
        )),
    }
}

/// Standard output through one writer, so a slow reader never holds a
/// session up.
struct Lines {
    queue: mpsc::SyncSender<String>,
    stop: CancellationToken,
}

impl Observer for Lines {
    fn event(&self, event: &Event) {
        let Ok(line) = serde_json::to_string(event) else {
            return;
        };
        if self.queue.try_send(line).is_err() {
            // Whoever reads has gone or hangs, and would be told nothing true.
            eprintln!("tunnel-exit-node: nobody reads the events; stopping");
            self.stop.cancel();
        }
    }

    fn note(&self, text: &str) {
        eprintln!("tunnel-exit-node: {text}");
    }
}

fn write_lines(lines: &mpsc::Receiver<String>) {
    let mut output = std::io::stdout();
    for line in lines {
        if writeln!(output, "{line}")
            .and_then(|()| output.flush())
            .is_err()
        {
            return;
        }
    }
}

pub(crate) fn config_error(message: impl Into<String>) -> CliError {
    CliError {
        cause: Cause::ConfigError,
        message: message.into(),
        retryable: false,
    }
}

pub(crate) fn variable(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

pub(crate) fn text(name: &str) -> Result<Option<String>, CliError> {
    variable(name)
        .map(OsString::into_string)
        .transpose()
        .map_err(|_| config_error(format!("{name} is not UTF-8")))
}

pub(crate) async fn execute(action: Action) -> Result<(), CliError> {
    let Action::Run {
        stop_on_stdin_close,
    } = action
    else {
        let version = env!("CARGO_PKG_VERSION");
        println!(
            "{}",
            serde_json::json!({ "protocol": PROTOCOL, "version": version })
        );
        return Ok(());
    };
    let missing = |name: &str| config_error(format!("{name} is not set"));
    let options = ConnectorOptions {
        token: text("RELAY_CONNECTOR_TOKEN")?.ok_or_else(|| missing("RELAY_CONNECTOR_TOKEN"))?,
        state_dir: variable("RELAY_CONNECTOR_STATE_DIR")
            .ok_or_else(|| missing("RELAY_CONNECTOR_STATE_DIR"))?
            .into(),
        extra_ca_file: variable("NODE_EXTRA_CA_CERTS").map(Into::into),
        proxy: text("RELAY_CONNECTOR_PROXY")?,
        // Whoever starts this may give it no home, and then nobody has rules.
        allow_file: allow_command::file().ok(),
    };
    let stop = CancellationToken::new();
    tokio::spawn(stop_on_signal(stop.clone()));
    if stop_on_stdin_close {
        // A thread of its own: a pending read of standard input would keep
        // the runtime from shutting down.
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut unused = [0; 256];
            while matches!(std::io::stdin().read(&mut unused), Ok(1..)) {}
            stop.cancel();
        });
    }
    let (queue, lines) = mpsc::sync_channel(EVENT_QUEUE);
    std::thread::spawn(move || write_lines(&lines));
    let lines = Arc::new(Lines {
        queue,
        stop: stop.clone(),
    });
    run(options, lines, stop).await.map_err(config_error)
}

#[cfg(unix)]
pub(crate) async fn stop_on_signal(stop: CancellationToken) {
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
pub(crate) async fn stop_on_signal(stop: CancellationToken) {
    let _ = tokio::signal::ctrl_c().await;
    stop.cancel();
}
