//! `tunnel-exit-node apps`, for the person at the machine: which apps may
//! open a connection that the relay cannot read
//! (docs/end-to-end-encryption.md).
//!
//! It works on the machine's own files, so nothing here can be asked for
//! through the relay.

use std::{ffi::OsString, path::PathBuf, time::Duration};

use tunnel_sealed::{Fingerprint, Store};

use crate::{CliError, connector_command::config_error, direct_command, join_command};

/// Long enough to pick up a phone.
const INVITE_LASTS: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum What {
    Invite,
    List,
    Remove(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Where {
    /// What a `join` serves.
    Address { server: String, name: String },
    /// What `direct` serves.
    Direct { name: String },
    /// What a program's `connector` serves.
    State(PathBuf),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Action {
    what: What,
    place: Where,
}

pub(crate) fn parse(args: &[OsString]) -> Result<Action, CliError> {
    let usage = || {
        CliError::usage(
            "apps takes invite, list or remove ID, and then https://SERVER --name NAME, --name NAME alone for one without a relay, or --state-dir DIRECTORY",
        )
    };
    let word = |at: usize| args.get(at).and_then(|word| word.to_str());
    let (what, rest) = match word(0) {
        Some("invite") => (What::Invite, 1),
        Some("list") => (What::List, 1),
        Some("remove") => (What::Remove(word(1).ok_or_else(usage)?.to_owned()), 2),
        _ => return Err(usage()),
    };
    let place = match &args[rest.min(args.len())..] {
        [flag, directory] if flag == "--state-dir" => Where::State(directory.into()),
        [flag, name] if flag == "--name" => Where::Direct {
            name: join_command::plain_name(name.to_str().ok_or_else(usage)?)?,
        },
        [server, flag, name] if flag == "--name" => {
            let (server, name) = (server.to_str(), name.to_str());
            let (server, name) = server.zip(name).ok_or_else(usage)?;
            let (server, name) = join_command::address(server, name)?;
            Where::Address { server, name }
        }
        _ => return Err(usage()),
    };
    Ok(Action { what, place })
}

pub(crate) fn execute(action: Action) -> Result<(), CliError> {
    let directory = match &action.place {
        Where::Address { server, name } => join_command::directory(server, name)?,
        Where::Direct { name } => direct_command::directory(name)?,
        Where::State(directory) => directory.clone(),
    };
    let store = Store::in_state(&directory);
    let failed = |error: std::io::Error| config_error(format!("{}: {error}", directory.display()));
    match action.what {
        What::Invite => {
            let invite = store.invite(INVITE_LASTS).map_err(failed)?.ok_or_else(|| {
                config_error(
                    "this machine has not served sealed connections yet; start it first, with --sealed on or as direct",
                )
            })?;
            eprintln!(
                "Open this in the app. It lets one app in, once, for {} minutes.\nWhoever has it can use it, so do not send it through the relay.\n",
                INVITE_LASTS.as_secs() / 60
            );
            println!("{}", invite.encode());
        }
        What::List => {
            for app in store.approved().map_err(failed)? {
                let id = app.id.map(|id| id.to_string()).unwrap_or_default();
                println!("{id}  {}", app.name);
            }
        }
        What::Remove(id) => {
            let known = Fingerprint::parse(&id)
                .map(|id| store.remove(id).map_err(failed))
                .transpose()?;
            if known != Some(true) {
                return Err(config_error("no app with that ID is approved"));
            }
            eprintln!("Removed. What it has open ends within seconds.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<OsString> {
        text.split_whitespace().map(OsString::from).collect()
    }

    #[test]
    fn it_takes_an_address_or_a_directory() {
        let address = Where::Address {
            server: "https://home.example.com".into(),
            name: "app".into(),
        };
        for (text, what, place) in [
            (
                "invite https://home.example.com --name app",
                What::Invite,
                address.clone(),
            ),
            (
                "invite --name desk",
                What::Invite,
                Where::Direct {
                    name: "desk".into(),
                },
            ),
            (
                "list --state-dir /tmp/x",
                What::List,
                Where::State("/tmp/x".into()),
            ),
            (
                "remove abc https://home.example.com --name app",
                What::Remove("abc".into()),
                address,
            ),
        ] {
            let Ok(action) = parse(&words(text)) else {
                panic!("{text}");
            };
            assert_eq!((action.what, action.place), (what, place));
        }
        for wrong in [
            "",
            "invite",
            "remove",
            "remove abc",
            "invite http://home.example.com --name app",
            "invite https://home.example.com --name ../app",
            "list --state-dir",
            "list --state-dir a b",
        ] {
            assert!(parse(&words(wrong)).is_err(), "{wrong}");
        }
    }
}
