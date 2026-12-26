//! `tunnel-exit-node allow`: what may be opened through this machine
//! (docs/connect.md).

use std::{ffi::OsString, path::PathBuf};

use tunnel_exit_node::connector::{Rule, Rules};

use crate::{CliError, connector_command::config_error, join_command::home};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Action {
    remove: bool,
    rules: Vec<Rule>,
}

/// The file of rules, for every connector of this person on this machine.
pub(crate) fn file() -> Result<PathBuf, CliError> {
    Ok(home()?.join("connect.toml"))
}

pub(crate) fn parse(args: &[OsString]) -> Result<Action, CliError> {
    let words: Option<Vec<&str>> = args.iter().map(|word| word.to_str()).collect();
    let words = words.ok_or_else(|| CliError::usage("arguments must be valid UTF-8"))?;
    let (remove, rules) = match words.as_slice() {
        ["--remove", rules @ ..] if !rules.is_empty() => (true, rules),
        rules => (false, rules),
    };
    if let Some(flag) = rules.iter().find(|word| word.starts_with('-')) {
        return Err(CliError::usage(format!("allow does not know {flag}")));
    }
    let rules = rules
        .iter()
        .map(|rule| rule.parse().map_err(CliError::usage))
        .collect::<Result<_, _>>()?;
    Ok(Action { remove, rules })
}

pub(crate) fn execute(action: &Action) -> Result<(), CliError> {
    let file = file()?;
    let mut rules = Rules::read(&file).map_err(config_error)?;
    for rule in &action.rules {
        if action.remove && !rules.remove(rule) {
            return Err(config_error(format!("there is no rule {rule}")));
        }
        if !action.remove {
            rules.add(rule.clone());
        }
    }
    if !action.rules.is_empty() {
        rules.write(&file).map_err(config_error)?;
    }
    let mut any = false;
    for rule in rules.iter() {
        any = true;
        println!("{rule}");
    }
    if !any {
        eprintln!(
            "Nothing may be opened through this machine. For VNC, run: tunnel-exit-node allow tcp:5900"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_read_before_anything_changes() {
        let words = |text: &str| {
            text.split_whitespace()
                .map(OsString::from)
                .collect::<Vec<_>>()
        };
        let action = parse(&words("tcp:5900 udp:10.0.0.0/8:53")).unwrap();
        assert!(!action.remove && action.rules.len() == 2);
        assert!(parse(&words("--remove tcp:5900")).unwrap().remove);
        assert!(parse(&[]).unwrap().rules.is_empty());
        for wrong in ["5900", "--remove", "--all", "tcp:5900 --remove"] {
            assert!(parse(&words(wrong)).is_err(), "{wrong}");
        }
    }
}
