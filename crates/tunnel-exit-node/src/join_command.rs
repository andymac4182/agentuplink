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
    Asked, ConnectorOptions, DirectRequests, Event, Observer, Rejection, Request, Sealing, ask,
    leave, run_with_direct_requests,
};
use url::Url;

use crate::{
    CliError, allow_command,
    connector_command::{DirectSetting, config_error, sealed_mode, stop_on_signal, text, variable},
    open_files,
};

const SAVED: &str = "address.json";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    Join {
        wanted: Wanted,
        /// `None` leaves it as it was, and off the first time.
        sealed: Option<Sealed>,
        /// As `sealed`.  Then `None` is off.
        #[allow(clippy::option_option)]
        direct: Option<Option<DirectSetting>>,
    },
    Leave {
        server: String,
        name: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Wanted {
    server: String,
    name: String,
    origin: LoopbackOrigin,
    access: String,
    webhooks: Option<String>,
}

/// Whether the machine takes connections that the relay cannot read, and
/// whether it takes any other.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Sealed {
    #[default]
    Off,
    On,
    Only,
}

impl Sealed {
    fn parse(text: &str) -> Result<Self, CliError> {
        match sealed_mode(text) {
            Some(None) => Ok(Self::Off),
            Some(Some(false)) => Ok(Self::On),
            Some(Some(true)) => Ok(Self::Only),
            None => Err(CliError::usage("--sealed is off, on or only")),
        }
    }

    fn at(
        self,
        origin: LoopbackOrigin,
        direct: Option<DirectSetting>,
    ) -> Result<(Option<Sealing>, DirectRequests), CliError> {
        if self == Self::Off {
            return Ok((None, DirectRequests::Off));
        }
        let mut sealing = Sealing {
            origin,
            only: self == Self::Only,
            direct: None,
        };
        let requests = match direct {
            Some(direct) => direct.apply(&mut sealing)?,
            None => DirectRequests::Off,
        };
        Ok((Some(sealing), requests))
    }
}

/// What a machine keeps of an address it has.
#[derive(Deserialize, Serialize)]
struct Saved {
    wanted: Wanted,
    token: String,
    hostname: String,
    /// Kept, so that a start without the option does not turn it off.
    #[serde(default)]
    sealed: Sealed,
    #[serde(default)]
    direct: Option<DirectSetting>,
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
pub(crate) fn origin(text: &str) -> Option<LoopbackOrigin> {
    let (host, port) = text.rsplit_once(':').unwrap_or(("127.0.0.1", text));
    port.parse()
        .ok()
        .and_then(|port| LoopbackOrigin::new(host.trim_matches(['[', ']']), port).ok())
}

/// A server and a name on it, as `join` takes them.
pub(crate) fn address(text: &str, name: &str) -> Result<(String, String), CliError> {
    Ok((server(text)?, plain_name(name)?))
}

/// One that can be a directory.  The relay checks the rest.
pub(crate) fn plain_name(name: &str) -> Result<String, CliError> {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    if name.is_empty() || name.len() > 32 || !name.bytes().all(plain) {
        return Err(CliError::usage(
            "a name is 1 to 32 lower-case letters, digits and hyphens",
        ));
    }
    Ok(name.to_owned())
}

pub(crate) fn parse(command: &str, args: &[OsString]) -> Result<Action, CliError> {
    let joins = command == "join";
    let mut words = args.iter().map(|word| {
        word.to_str()
            .ok_or_else(|| CliError::usage("arguments must be valid UTF-8"))
    });
    let (mut place, mut name, mut to, mut access) = (None, None, None, None);
    let (mut webhooks, mut sealed) = (None, None);
    let (mut listen, mut from, mut at) = (None, None, None);
    while let Some(word) = words.next().transpose()? {
        let slot = match word {
            "--name" => &mut name,
            "--to" if joins => &mut to,
            "--access" if joins => &mut access,
            "--webhooks" if joins => &mut webhooks,
            "--sealed" if joins => &mut sealed,
            "--direct" if joins => &mut listen,
            "--direct-from" if joins => &mut from,
            "--direct-at" if joins => &mut at,
            _ if word.starts_with('-') => {
                return Err(CliError::usage(format!("{command} does not know {word}")));
            }
            _ => {
                if place.replace(word).is_some() {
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
    let place = place.ok_or_else(|| missing("a server"))?;
    let (server, name) = address(place, name.ok_or_else(|| missing("--name"))?)?;
    if !joins {
        return Ok(Action::Leave { server, name });
    }
    let access = access.unwrap_or("owner");
    if !matches!(access, "owner" | "members" | "service") {
        return Err(CliError::usage("--access is owner, members or service"));
    }
    let origin = origin(to.ok_or_else(|| missing("--to"))?)
        .ok_or_else(|| CliError::usage("--to is a loopback address such as 127.0.0.1:3000"))?;
    Ok(Action::Join {
        wanted: Wanted {
            server,
            name,
            origin,
            access: access.to_owned(),
            webhooks: webhooks.map(str::to_owned),
        },
        sealed: sealed.map(Sealed::parse).transpose()?,
        direct: match (listen, from.or(at)) {
            (None, None) => None,
            (Some("off"), None) => Some(None),
            (Some("off") | None, Some(_)) => return Err(CliError::usage(DIRECT)),
            (Some(listen), _) => {
                let direct = DirectSetting::parse(listen, from, at);
                Some(Some(direct.ok_or_else(|| CliError::usage(DIRECT))?))
            }
        },
    })
}

pub(crate) const DIRECT: &str = "--direct is off, ask, or an address and a port of this machine such as 0.0.0.0:7443; without ask, --direct-from is near or anywhere, and --direct-at takes hosts with ports, with commas between";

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
pub(crate) fn directory(server: &str, name: &str) -> Result<PathBuf, CliError> {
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
pub(crate) fn lock(directory: &Path) -> Result<std::fs::File, CliError> {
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
            "another program serves this address on this machine",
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
pub(crate) struct Terminal {
    pub(crate) command: String,
    pub(crate) invite: String,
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
            Event::Sealed { key, only } => {
                let besides = if *only {
                    "Nothing else is taken"
                } else {
                    "All else is as before"
                };
                eprintln!(
                    "Experiment: this machine takes connections that the relay cannot read. {besides}.\nIts key: {key}\nTo let an app in, run: {}",
                    self.invite
                );
            }
            Event::Direct { at } => {
                let at = at.join(" and ");
                eprintln!(
                    "Apps on its own network find it at {at}, without the relay.\nOn a café's or a hotel's Wi-Fi strangers can try that too. They can't get in or read anything. For a computer that travels, take its Tailscale address or leave this off."
                );
            }
            Event::AppApproved { name, id } => eprintln!("{name} is approved ({id})."),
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
        Action::Join { wanted, .. } => (&wanted.server, &wanted.name),
        Action::Leave { server, name } => (server, name),
    };
    let directory = directory(server, name)?;
    let terminal = Terminal {
        command: format!("tunnel-exit-node leave {server} --name {name}"),
        invite: format!("tunnel-exit-node apps invite {server} --name {name}"),
    };
    // `leave` may end an address that a `join` still serves.
    let _lock = match &action {
        Action::Join { .. } => Some(lock(&directory)?),
        Action::Leave { .. } => None,
    };
    let before = saved(&directory)?;
    let (wanted, asked_sealed, asked_direct) = match action {
        Action::Join {
            wanted,
            sealed,
            direct,
        } => (wanted, sealed, direct),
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

    // Resolve the saved mode before asking the relay to create an address.
    let sealed = asked_sealed
        .or_else(|| before.as_ref().map(|saved| saved.sealed))
        .unwrap_or_default();
    if sealed == Sealed::Off && matches!(asked_direct, Some(Some(_))) {
        return Err(CliError::usage("--direct needs --sealed on or only"));
    }
    let stop = CancellationToken::new();
    tokio::spawn(stop_on_signal(stop.clone()));
    let origin = wanted.origin;
    let mut kept = match before {
        Some(before) if before.wanted == wanted => before,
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
                    sealed: Sealed::Off,
                    direct: None,
                };
                save(&directory, &saved).map_err(|error| error.to_string())?;
                Ok(saved)
            });
            match kept {
                Ok(saved) => saved,
                Err(error) => {
                    // The key was for a device that never came to be.
                    let _ = std::fs::remove_dir_all(&directory);
                    return Err(config_error(error));
                }
            }
        }
    };
    let direct = asked_direct.unwrap_or_else(|| kept.direct.clone());
    if (sealed, &direct) != (kept.sealed, &kept.direct) {
        (kept.sealed, kept.direct) = (sealed, direct);
        save(&directory, &kept).map_err(|error| config_error(error.to_string()))?;
    }
    let (sealing, requests) = kept.sealed.at(origin, kept.direct)?;
    let options = ConnectorOptions {
        sealing,
        token: kept.token,
        state_dir: directory,
        extra_ca_file,
        proxy,
        allow_file: Some(allow_command::file()?),
    };
    if options.sealing.is_some() {
        open_files::ask_for_more();
    }
    run_with_direct_requests(options, Arc::new(terminal), stop, requests)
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
        let Ok(Action::Join {
            wanted,
            sealed,
            direct,
        }) = parsed
        else {
            panic!("a join");
        };
        assert_eq!(wanted.access, "owner");
        assert_eq!(wanted.server, "https://home.example.com");
        assert_eq!(wanted.origin.url(), "http://127.0.0.1:3000");
        assert_eq!(wanted.webhooks, None);
        assert_eq!((sealed, direct), (None, None));
    }

    #[test]
    fn ask_is_explicit_and_can_be_turned_off() {
        let join = |flags: &str| {
            let options = format!("https://home.example.com --to 3000 --name app {flags}");
            let Action::Join { direct, .. } = parse("join", &words(&options)).unwrap() else {
                panic!("join");
            };
            direct
        };
        let direct = join("--sealed on --direct ask").unwrap().unwrap();
        let kept = serde_json::to_value(&direct).unwrap();
        assert_eq!(
            kept,
            serde_json::json!({"listen":null,"from":"near","at":[]})
        );
        let restored = serde_json::from_value::<DirectSetting>(kept).unwrap();
        assert_eq!(restored, direct);
        let origin = origin("3000").unwrap();
        let (sealed, requests) = Sealed::On.at(origin, Some(restored)).unwrap();
        assert!(sealed.unwrap().direct.is_none());
        assert_eq!(requests, DirectRequests::On);
        assert_eq!(
            Sealed::Off.at(origin, Some(direct)).unwrap(),
            (None, DirectRequests::Off)
        );
        let fixed =
            serde_json::from_str::<DirectSetting>(r#"{"listen":"127.0.0.1:7443"}"#).unwrap();
        assert_eq!(
            join("--sealed on --direct 127.0.0.1:7443"),
            Some(Some(fixed))
        );
        assert_eq!(join("--sealed on"), None);
        assert_eq!(join("--direct off"), Some(None));
        assert!(serde_json::from_str::<DirectSetting>("{}").is_err());
        let invalid =
            serde_json::from_str::<DirectSetting>(r#"{"listen":null,"from":"anywhere"}"#).unwrap();
        assert!(Sealed::Only.at(origin, Some(invalid)).is_err());
    }

    #[test]
    fn what_an_older_version_kept_has_no_sealed_connections() {
        let kept = r#"{"wanted":{"server":"https://home.example.com","name":"app",
            "origin":{"localHttpHost":"127.0.0.1","localHttpPort":3000},"access":"owner",
            "webhooks":null},"token":"t","hostname":"app--home.example.com"}"#;
        let mut kept: Saved = serde_json::from_str(kept).unwrap();
        let origin = kept.wanted.origin;
        assert_eq!(
            kept.sealed.at(origin, kept.direct.clone()).unwrap(),
            (None, DirectRequests::Off)
        );
        kept.sealed = Sealed::Only;
        kept.direct = DirectSetting::parse("0.0.0.0:7443", None, None);
        let kept: Saved = serde_json::from_str(&serde_json::to_string(&kept).unwrap()).unwrap();
        let (sealing, requests) = kept.sealed.at(origin, kept.direct).unwrap();
        assert_eq!(requests, DirectRequests::Off);
        let sealing = sealing.unwrap();
        assert!(sealing.only && sealing.direct.is_some());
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
            "https://home.example.com --to 3000 --name app --sealed yes",
            "https://home.example.com --to 3000 --name app --direct on",
            "https://home.example.com --to 3000 --name app --direct 7443",
            "https://home.example.com --to 3000 --name app --direct-from near",
            "https://home.example.com --to 3000 --name app --direct off --direct-at a:1",
            "https://home.example.com --to 3000 --name app --direct ask --direct-from anywhere",
            "https://home.example.com --to 3000 --name app --direct ask --direct-at a:1",
        ] {
            assert!(parse("join", &words(wrong)).is_err(), "{wrong}");
        }
        let to = "https://home.example.com --name app --to 3000";
        assert!(parse("leave", &words(to)).is_err());
    }
}
