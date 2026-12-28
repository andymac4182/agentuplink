//! `tunnel-exit-node connector`, for a program that starts the exit node
//! itself (docs/public-services.md, "Connector protocol").

use std::{
    ffi::OsString,
    io::{Read, Write},
    net::SocketAddr,
    sync::{Arc, mpsc},
};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tunnel_exit_node::connector::{
    ConnectorOptions, Direct, DirectRequests, Event, From, Observer, PROTOCOL, Sealing,
    run_with_direct_requests,
};

use crate::{Cause, CliError, allow_command, join_command, open_files};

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

/// Whoever asked for this and wrote it wrong must not run without it.
fn sealing(mode: Option<&str>, origin: Option<&str>) -> Result<Option<Sealing>, CliError> {
    let Some(only) = sealed_mode(mode.unwrap_or("off"))
        .ok_or_else(|| config_error("RELAY_CONNECTOR_SEALED is off, on or only"))?
    else {
        return Ok(None);
    };
    // From whoever starts this program, because the relay must not choose it.
    let origin = origin
        .and_then(join_command::origin)
        .ok_or_else(|| config_error("RELAY_CONNECTOR_SEALED_ORIGIN is not a loopback address"))?;
    Ok(Some(Sealing {
        origin,
        only,
        direct: None,
    }))
}

/// The command's saved format also represents an explicit `ask`. A
/// missing listen field must never be interpreted as an explicit null.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct DirectSetting {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    listen: Option<SocketAddr>,
    #[serde(default)]
    from: From,
    #[serde(default)]
    at: Vec<String>,
}

impl DirectSetting {
    pub(crate) fn parse(listen: &str, from: Option<&str>, at: Option<&str>) -> Option<Self> {
        if listen == "ask" && from.or(at).is_none() {
            return Some(Self {
                listen: None,
                from: From::Near,
                at: Vec::new(),
            });
        }
        let Direct { listen, from, at } = Direct::parse(listen, from, at)?;
        Some(Self {
            listen: Some(listen),
            from,
            at,
        })
    }

    pub(crate) fn apply(self, sealing: &mut Sealing) -> Result<DirectRequests, CliError> {
        let Self { listen, from, at } = self;
        if let Some(listen) = listen {
            sealing.direct = Some(Direct { listen, from, at });
            Ok(DirectRequests::Off)
        } else if from == From::Near && at.is_empty() {
            Ok(DirectRequests::On)
        } else {
            Err(config_error(
                "a saved direct request cannot specify a fixed listener policy",
            ))
        }
    }
}

fn direct(
    listen: Option<&str>,
    from: Option<&str>,
    at: Option<&str>,
) -> Result<Option<DirectSetting>, CliError> {
    let Some(listen) = listen else {
        return match from.or(at) {
            None => Ok(None),
            Some(_) => Err(config_error("RELAY_CONNECTOR_DIRECT is not set")),
        };
    };
    DirectSetting::parse(listen, from, at).map(Some).ok_or_else(|| {
        config_error(
            "RELAY_CONNECTOR_DIRECT is ask, or an address and a port, RELAY_CONNECTOR_DIRECT_FROM near or anywhere, and RELAY_CONNECTOR_DIRECT_AT hosts and ports with commas between",
        )
    })
}

/// `off`, or whether nothing else is taken.
#[allow(clippy::option_option)]
pub(crate) fn sealed_mode(text: &str) -> Option<Option<bool>> {
    match text {
        "off" => Some(None),
        "on" => Some(Some(false)),
        "only" => Some(Some(true)),
        _ => None,
    }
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
    let mut requests = DirectRequests::Off;
    let options = ConnectorOptions {
        token: text("RELAY_CONNECTOR_TOKEN")?.ok_or_else(|| missing("RELAY_CONNECTOR_TOKEN"))?,
        state_dir: variable("RELAY_CONNECTOR_STATE_DIR")
            .ok_or_else(|| missing("RELAY_CONNECTOR_STATE_DIR"))?
            .into(),
        extra_ca_file: variable("NODE_EXTRA_CA_CERTS").map(Into::into),
        proxy: text("RELAY_CONNECTOR_PROXY")?,
        // Whoever starts this may give it no home, and then nobody has rules.
        allow_file: allow_command::file().ok(),
        sealing: {
            let mut sealing = sealing(
                text("RELAY_CONNECTOR_SEALED")?.as_deref(),
                text("RELAY_CONNECTOR_SEALED_ORIGIN")?.as_deref(),
            )?;
            let direct = direct(
                text("RELAY_CONNECTOR_DIRECT")?.as_deref(),
                text("RELAY_CONNECTOR_DIRECT_FROM")?.as_deref(),
                text("RELAY_CONNECTOR_DIRECT_AT")?.as_deref(),
            )?;
            match (&mut sealing, direct) {
                (Some(sealing), Some(direct)) => requests = direct.apply(sealing)?,
                (None, Some(_)) => {
                    return Err(config_error(
                        "RELAY_CONNECTOR_DIRECT needs RELAY_CONNECTOR_SEALED on or only",
                    ));
                }
                (_, None) => {}
            }
            sealing
        },
    };
    if options.sealing.is_some() {
        open_files::ask_for_more();
    }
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
    run_with_direct_requests(options, lines, stop, requests)
        .await
        .map_err(config_error)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing_is_off_unless_asked_for_and_never_by_mistake() {
        let origin = Some("127.0.0.1:3773");
        assert!(matches!(sealing(None, None), Ok(None)));
        assert!(matches!(sealing(Some("off"), origin), Ok(None)));
        for (mode, only) in [("on", false), ("only", true)] {
            let Ok(Some(sealing)) = sealing(Some(mode), origin) else {
                panic!("{mode}");
            };
            assert_eq!(sealing.only, only);
            assert_eq!(sealing.origin.url(), "http://127.0.0.1:3773");
        }
        for (mode, origin) in [
            ("Only", origin),
            ("true", origin),
            ("on", None),
            ("only", Some("192.0.2.1:80")),
        ] {
            assert!(sealing(Some(mode), origin).is_err(), "{mode} {origin:?}");
        }
        assert!(matches!(direct(None, None, None), Ok(None)));
        let ask = direct(Some("ask"), None, None).unwrap().unwrap();
        assert!(ask.listen.is_none() && ask.at.is_empty());
        assert!(direct(Some("ask"), Some("near"), None).is_err());
        assert!(direct(Some("ask"), None, Some("home.test:7443")).is_err());
        assert!(matches!(
            direct(Some("0.0.0.0:7443"), None, None),
            Ok(Some(_))
        ));
        assert!(direct(Some("7443"), None, None).is_err());
        assert!(direct(None, Some("anywhere"), None).is_err());
    }
}
