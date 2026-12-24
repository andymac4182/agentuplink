//! The part of `cloudflared`'s command line T3 Code uses.

use std::net::SocketAddr;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Version,
    Help,
    /// `tunnel [options] run`, with the token in `TUNNEL_TOKEN`.
    Run {
        metrics: SocketAddr,
    },
}

/// Options T3 Code passes that have no meaning here.  They are accepted and
/// ignored; anything else is refused, so a typing error is not silent.
const IGNORED_WITH_VALUE: &[&str] = &["--loglevel", "--output", "--protocol", "--edge-ip-version"];
const IGNORED_FLAGS: &[&str] = &["--no-autoupdate", "--post-quantum"];

/// # Errors
/// A message naming the argument that is not understood.
pub fn parse<I>(arguments: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut arguments = arguments.into_iter();
    match arguments.next().as_deref() {
        Some("version" | "--version" | "-v") => return Ok(Command::Version),
        Some("help" | "--help" | "-h") | None => return Ok(Command::Help),
        Some("tunnel") => {}
        Some(other) => return Err(format!("unknown command {other}")),
    }
    let mut metrics = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut run = false;
    while let Some(argument) = arguments.next() {
        let (name, inline) = match argument.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name.to_owned(), Some(value.into())),
            _ => (argument, None),
        };
        if name == "run" && !run {
            run = true;
        } else if name == "--metrics" {
            let value: String = inline
                .or_else(|| arguments.next())
                .ok_or("--metrics needs an address")?;
            metrics = value
                .parse()
                .map_err(|_| "--metrics needs an IP address and port".to_owned())?;
            if !metrics.ip().is_loopback() {
                return Err("--metrics must be a loopback address".into());
            }
        } else if IGNORED_WITH_VALUE.contains(&name.as_str()) {
            if inline.is_none() {
                arguments
                    .next()
                    .ok_or_else(|| format!("{name} needs a value"))?;
            }
        } else if !IGNORED_FLAGS.contains(&name.as_str()) {
            return Err(format!("unknown argument {name}"));
        }
    }
    if run {
        Ok(Command::Run { metrics })
    } else {
        Err("only `tunnel run` is supported".into())
    }
}

pub const HELP: &str = "\
Agent Uplink connector for T3 Code (T3 Connect).

T3 Code starts this program itself. Set T3CODE_CLOUDFLARED_PATH to its path.

  t3-connect-connector version
  TUNNEL_TOKEN=... t3-connect-connector tunnel [--metrics 127.0.0.1:0] run

T3_CONNECT_CA_FILE names a PEM file to trust in place of the public CAs.
";

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Result<Command, String> {
        parse(line.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn t3_codes_command_lines_are_accepted() {
        // apps/server/src/cloud/ManagedEndpointRuntime.ts.
        let run = Command::Run {
            metrics: "127.0.0.1:0".parse().expect("address"),
        };
        let line = "tunnel --no-autoupdate --loglevel info --output default --metrics 127.0.0.1:0";
        assert_eq!(parsed(&format!("{line} run")), Ok(run.clone()));
        assert_eq!(parsed(&format!("{line} --protocol http2 run")), Ok(run));
        assert_eq!(parsed("version"), Ok(Command::Version));
    }

    #[test]
    fn other_command_lines_are_named() {
        assert!(parsed("tunnel --token abc run").is_err());
        assert!(parsed("tunnel login").is_err());
        assert!(parsed("tunnel").is_err());
        assert!(parsed("tunnel --metrics 0.0.0.0:1 run").is_err());
        assert!(parsed("access").is_err());
        assert_eq!(parsed(""), Ok(Command::Help));
    }
}
