//! `tunnel-exit-node join` and `leave`, for a person who wants one loopback
//! service at an address of their server (docs/public-services.md).

use std::{
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tunnel_connector::LoopbackOrigin;
use tunnel_exit_node::connector::{
    Asked, ConnectorOptions, Event, Observer, Rejection, Request, ask, leave, run,
};
use url::Url;

use crate::{
    CliError, allow_command,
    connector_command::{config_error, stop_on_signal, text, variable},
};

const SAVED: &str = "address.json";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    Join(Wanted),
    Leave { server: String, name: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Wanted {
    server: String,
    name: String,
    origin: LoopbackOrigin,
    access: String,
    webhooks: Option<String>,
}

/// What a machine keeps of an address it has.
#[derive(Deserialize, Serialize)]
struct Saved {
    wanted: Wanted,
    token: String,
    hostname: String,
}

/// `https://home.example.com`, and nothing after the host.
fn server(text: &str) -> Result<String, CliError> {
    Url::parse(text)
        .ok()
        .filter(|url| {
            url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none()
        })
        .map(|url| url.origin().ascii_serialization())
        .ok_or_else(|| CliError::usage("the server is an address such as https://home.example.com"))
}

/// `127.0.0.1:3000`, or the port alone.
fn origin(text: &str) -> Result<LoopbackOrigin, CliError> {
    let (host, port) = text.rsplit_once(':').unwrap_or(("127.0.0.1", text));
    port.parse()
        .ok()
        .and_then(|port| LoopbackOrigin::new(host.trim_matches(['[', ']']), port).ok())
        .ok_or_else(|| CliError::usage("--to is a loopback address such as 127.0.0.1:3000"))
}

pub(crate) fn parse(command: &str, args: &[OsString]) -> Result<Action, CliError> {
    let joins = command == "join";
    let mut words = args.iter().map(|word| {
        word.to_str()
            .ok_or_else(|| CliError::usage("arguments must be valid UTF-8"))
    });
    let (mut address, mut name, mut to, mut access, mut webhooks) = (None, None, None, None, None);
    while let Some(word) = words.next().transpose()? {
        let slot = match word {
            "--name" => &mut name,
            "--to" if joins => &mut to,
            "--access" if joins => &mut access,
            "--webhooks" if joins => &mut webhooks,
            _ if word.starts_with('-') => {
                return Err(CliError::usage(format!("{command} does not know {word}")));
            }
            _ => {
                if address.replace(word).is_some() {
                    return Err(CliError::usage(format!("{command} takes one server")));
                }
                continue;
            }
        };
        let value = words
            .next()
            .transpose()?
            .ok_or_else(|| CliError::usage(format!("{word} needs a value")))?;
        if slot.replace(value).is_some() {
            return Err(CliError::usage(format!("{word} is there twice")));
        }
    }
    let missing = |what: &str| CliError::usage(format!("{command} needs {what}"));
    let server = server(address.ok_or_else(|| missing("a server"))?)?;
    let name = name.ok_or_else(|| missing("--name"))?.to_owned();
    // It becomes a directory.  The relay checks the rest.
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    if name.is_empty() || name.len() > 32 || !name.bytes().all(plain) {
        return Err(CliError::usage(
            "a name is 1 to 32 lower-case letters, digits and hyphens",
        ));
    }
    if !joins {
        return Ok(Action::Leave { server, name });
    }
    let access = access.unwrap_or("owner");
    if !matches!(access, "owner" | "members" | "service") {
        return Err(CliError::usage("--access is owner, members or service"));
    }
    Ok(Action::Join(Wanted {
        server,
        name,
        origin: origin(to.ok_or_else(|| missing("--to"))?)?,
        access: access.to_owned(),
        webhooks: webhooks.map(str::to_owned),
    }))
}

/// Where a person's things are on this machine.
pub(crate) fn home() -> Result<PathBuf, CliError> {
    match variable("AGENT_UPLINK_HOME") {
        Some(home) => Ok(PathBuf::from(home)),
        None => std::env::home_dir()
            .map(|home| home.join(".agent-uplink"))
            .ok_or_else(|| config_error("AGENT_UPLINK_HOME is not set and there is no home")),
    }
}

/// Where the key and the token of one address are kept.
fn directory(server: &str, name: &str) -> Result<PathBuf, CliError> {
    let base = home()?;
    // A port is part of the server, and `:` is no file name on Windows.
    let server = server.trim_start_matches("https://").replace(':', "_");
    Ok(base.join("addresses").join(server).join(name))
}

fn saved(directory: &Path) -> Result<Option<Saved>, CliError> {
    let path = directory.join(SAVED);
    match std::fs::read(&path) {
        Ok(text) => serde_json::from_slice(&text)
            .map(Some)
            .map_err(|_| config_error(format!("{} is damaged", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(config_error(format!("{}: {error}", path.display()))),
    }
}

/// Keep other `join`s for the same address on this machine out until the file
/// is closed, whatever becomes of this process.
fn lock(directory: &Path) -> Result<std::fs::File, CliError> {
    let path = directory.with_extension("lock");
    let failed = |error: std::io::Error| config_error(format!("{}: {error}", path.display()));
    let parent = path.parent().unwrap_or(directory);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(parent).map_err(failed)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(failed)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(config_error(
            "another join for this address is running on this machine",
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(failed(error)),
    }
}

/// The directory is private already: the key was made there first.
fn save(directory: &Path, saved: &Saved) -> std::io::Result<()> {
    let staged = directory.join(".address.json");
    let _ = std::fs::remove_file(&staged);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&staged)?;
    file.write_all(&serde_json::to_vec(saved)?)?;
    file.sync_all()?;
    std::fs::rename(&staged, directory.join(SAVED))
}

/// Tells a person what the connector does.
struct Terminal {
    command: String,
}

impl Observer for Terminal {
    fn event(&self, event: &Event) {
        match event {
            Event::Connected { hostname, origin } => {
                eprintln!("https://{hostname} leads to {origin}. Ctrl-C stops it.");
            }
            Event::Disconnected { retry_in_ms, .. } => {
                eprintln!(
                    "Disconnected. Trying again in {} s.",
                    retry_in_ms / 1000 + 1
                );
            }
            Event::Rejected { code } => {
                let why = match code {
                    Rejection::TokenUnknown | Rejection::DeviceRevoked => "This address has ended.",
                    Rejection::KeyReplaced => "Another machine uses this address now.",
                };
                eprintln!("{why} To start over, run: {}", self.command);
            }
            Event::Started { .. } | Event::Origin { .. } | Event::Heartbeat { .. } => {}
        }
    }

    fn note(&self, text: &str) {
        eprintln!("{text}");
    }
}

fn show(asked: &Asked) {
    eprintln!(
        "Open {}\nand check that it shows this code and this key:\n\n  {}\n  {}\n\nWaiting for the answer ...",
        asked.verification_uri_complete, asked.user_code, asked.fingerprint
    );
}

pub(crate) async fn execute(action: Action) -> Result<(), CliError> {
    let extra_ca_file = variable("NODE_EXTRA_CA_CERTS").map(PathBuf::from);
    let proxy = text("RELAY_CONNECTOR_PROXY")?;
    let (server, name) = match &action {
        Action::Join(wanted) => (&wanted.server, &wanted.name),
        Action::Leave { server, name } => (server, name),
    };
    let directory = directory(server, name)?;
    let terminal = Terminal {
        command: format!("tunnel-exit-node leave {server} --name {name}"),
    };
    // `leave` may end an address that a `join` still serves.
    let _lock = match &action {
        Action::Join(_) => Some(lock(&directory)?),
        Action::Leave { .. } => None,
    };
    let before = saved(&directory)?;
    let wanted = match action {
        Action::Join(wanted) => wanted,
        Action::Leave { .. } => {
            let before = before.ok_or_else(|| {
                config_error(format!("this machine has no address {name} at {server}"))
            })?;
            leave(&before.token, extra_ca_file, proxy, &terminal)
                .await
                .map_err(config_error)?;
            std::fs::remove_dir_all(&directory)
                .map_err(|error| config_error(format!("{}: {error}", directory.display())))?;
            eprintln!("https://{} has ended.", before.hostname);
            return Ok(());
        }
    };

    let stop = CancellationToken::new();
    tokio::spawn(stop_on_signal(stop.clone()));
    let token = match before {
        Some(before) if before.wanted == wanted => before.token,
        Some(_) => {
            return Err(config_error(format!(
                "this machine has that address with other options; first run: {}",
                terminal.command
            )));
        }
        None => {
            let request = Request {
                server: wanted.server.clone(),
                name: wanted.name.clone(),
                origin: wanted.origin,
                access: wanted.access.clone(),
                webhooks: wanted.webhooks.clone(),
                state_dir: directory.clone(),
                extra_ca_file: extra_ca_file.clone(),
                proxy: proxy.clone(),
            };
            let asked = tokio::select! {
                () = stop.cancelled() => Err("stopped".to_owned()),
                asked = ask(request, &terminal, show) => asked,
            };
            let kept = asked.and_then(|(token, hostname)| {
                let saved = Saved {
                    wanted,
                    token,
                    hostname,
                };
                save(&directory, &saved).map_err(|error| error.to_string())?;
                Ok(saved.token)
            });
            match kept {
                Ok(token) => token,
                Err(error) => {
                    // The key was for a device that never came to be.
                    let _ = std::fs::remove_dir_all(&directory);
                    return Err(config_error(error));
                }
            }
        }
    };
    let options = ConnectorOptions {
        token,
        state_dir: directory,
        extra_ca_file,
        proxy,
        allow_file: Some(allow_command::file()?),
    };
    run(options, Arc::new(terminal), stop)
        .await
        .map_err(config_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<OsString> {
        text.split_whitespace().map(OsString::from).collect()
    }

    #[test]
    fn an_address_is_private_unless_it_is_asked_for() {
        let parsed = parse(
            "join",
            &words("https://home.example.com --to 3000 --name app"),
        );
        let Ok(Action::Join(wanted)) = parsed else {
            panic!("a join");
        };
        assert_eq!(wanted.access, "owner");
        assert_eq!(wanted.server, "https://home.example.com");
        assert_eq!(wanted.origin.url(), "http://127.0.0.1:3000");
        assert_eq!(wanted.webhooks, None);
    }

    #[test]
    fn one_join_at_a_time_has_an_address() {
        let base = std::env::temp_dir().join(format!("join-lock-{}", uuid::Uuid::new_v4()));
        let (app, other) = (base.join("home/app"), base.join("home/other"));
        let held = lock(&app).unwrap();
        assert!(lock(&app).is_err());
        assert!(lock(&other).is_ok());
        drop(held);
        assert!(lock(&app).is_ok());
        assert!(!app.exists(), "nothing of an address is there yet");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn what_cannot_be_meant_is_refused_before_anything_starts() {
        for wrong in [
            "https://home.example.com --name app",
            "https://home.example.com --to 3000",
            "http://home.example.com --to 3000 --name app",
            "https://home.example.com/path --to 3000 --name app",
            "https://home.example.com --to 192.0.2.1:3000 --name app",
            "https://home.example.com --to 3000 --name ../app",
            "https://home.example.com --to 3000 --name app --access all",
            "https://home.example.com --to 3000 --name app --name b",
            "https://home.example.com --to 3000 --name app --publc",
        ] {
            assert!(parse("join", &words(wrong)).is_err(), "{wrong}");
        }
        let to = "https://home.example.com --name app --to 3000";
        assert!(parse("leave", &words(to)).is_err());
    }
}
