//! `tunnel-exit-node direct`, for a person whose own apps reach one loopback
//! service on this machine over their network, with no relay at all
//! (docs/end-to-end-encryption.md, "Without the relay").

use std::{ffi::OsString, path::PathBuf, sync::Arc};

use tokio_util::sync::CancellationToken;
use tunnel_connector::LoopbackOrigin;
use tunnel_exit_node::connector::{Direct, Sealing, run_directly};

use crate::{
    CliError,
    connector_command::{config_error, stop_on_signal},
    join_command::{self, Terminal},
    open_files,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Action {
    direct: Direct,
    origin: LoopbackOrigin,
    name: String,
}

pub(crate) fn parse(args: &[OsString]) -> Result<Action, CliError> {
    let usage = || {
        CliError::usage(
            "direct takes ADDRESS:PORT --to LOOPBACK --name NAME, and may have --from near or anywhere and --at HOST:PORT with commas between",
        )
    };
    let (listen, options) = args.split_first().ok_or_else(usage)?;
    let (mut to, mut name, mut from, mut at) = (None, None, None, None);
    for option in options.chunks(2) {
        let [option, value] = option else {
            return Err(usage());
        };
        let slot = match option.to_str() {
            Some("--to") => &mut to,
            Some("--name") => &mut name,
            Some("--from") => &mut from,
            Some("--at") => &mut at,
            _ => return Err(usage()),
        };
        if slot.replace(value.to_str().ok_or_else(usage)?).is_some() {
            return Err(usage());
        }
    }
    let listen = listen.to_str().ok_or_else(usage)?;
    Ok(Action {
        // With no relay there is no other way for an app to ask by.
        direct: Direct::parse(listen, from, at)
            .filter(|direct| direct.listen.is_some())
            .ok_or_else(usage)?,
        origin: to.and_then(join_command::origin).ok_or_else(usage)?,
        name: join_command::plain_name(name.ok_or_else(usage)?)?,
    })
}

/// Where the key and the apps of a service are kept that no relay knows.
pub(crate) fn directory(name: &str) -> Result<PathBuf, CliError> {
    Ok(join_command::home()?.join("direct").join(name))
}

pub(crate) async fn execute(action: Action) -> Result<(), CliError> {
    let directory = directory(&action.name)?;
    let _lock = join_command::lock(&directory)?;
    let terminal = Terminal {
        command: String::new(),
        invite: format!("tunnel-exit-node apps invite --name {}", action.name),
    };
    let sealing = Sealing {
        origin: action.origin,
        only: true,
        direct: Some(action.direct),
    };
    open_files::ask_for_more();
    let stop = CancellationToken::new();
    tokio::spawn(stop_on_signal(stop.clone()));
    run_directly(sealing, &directory, Arc::new(terminal), stop)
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
    fn it_takes_where_to_listen_and_what_that_leads_to() {
        let all = "0.0.0.0:7443 --to 3000 --name desk --at home.example.com:7443 --from anywhere";
        let Ok(action) = parse(&words(all)) else {
            panic!("{all}");
        };
        assert_eq!(action.origin.url(), "http://127.0.0.1:3000");
        assert_eq!(action.direct.at, ["home.example.com:7443"]);
        for wrong in [
            "",
            "0.0.0.0:7443",
            "0.0.0.0:7443 --to 3000",
            "0.0.0.0:7443 --name desk",
            "0.0.0.0:7443 --to 192.0.2.1:3000 --name desk",
            "0.0.0.0:7443 --to 3000 --name ../desk",
            "0.0.0.0:7443 --to 3000 --name desk --from",
            "0.0.0.0:7443 --to 3000 --name desk --from all",
            "0.0.0.0:7443 --to 3000 --to 3001 --name desk",
            "7443 --to 3000 --name desk",
            "ask --to 3000 --name desk",
        ] {
            assert!(parse(&words(wrong)).is_err(), "{wrong}");
        }
    }
}
