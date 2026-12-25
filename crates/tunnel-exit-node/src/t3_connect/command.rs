//! The part of `cloudflared tunnel`'s command line T3 Code uses.

use std::net::SocketAddr;

/// Options T3 Code passes that have no meaning here.  They are accepted and
/// ignored; anything else is refused, so a typing error is not silent.
const IGNORED_WITH_VALUE: &[&str] = &["--loglevel", "--output", "--protocol", "--edge-ip-version"];
const IGNORED_FLAGS: &[&str] = &["--no-autoupdate", "--post-quantum"];

/// What follows `tunnel` in `tunnel [options] run`: the address of the
/// metrics listener, by default a free loopback port.
///
/// # Errors
/// A message naming the argument that is not understood.
pub fn parse_tunnel_command<'a>(
    arguments: impl IntoIterator<Item = &'a str>,
) -> Result<SocketAddr, String> {
    let mut arguments = arguments.into_iter();
    let mut metrics = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut run = false;
    while let Some(argument) = arguments.next() {
        let (name, inline) = match argument.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (argument, None),
        };
        if name == "run" && !run {
            run = true;
        } else if name == "--metrics" {
            metrics = inline
                .or_else(|| arguments.next())
                .and_then(|value| value.parse().ok())
                .ok_or("tunnel: --metrics needs an IP address and port")?;
            if !metrics.ip().is_loopback() {
                return Err("tunnel: --metrics must be a loopback address".into());
            }
        } else if IGNORED_WITH_VALUE.contains(&name) {
            if inline.is_none() && arguments.next().is_none() {
                return Err(format!("tunnel: {name} needs a value"));
            }
        } else if !IGNORED_FLAGS.contains(&name) {
            // The argument may hold a token, as in cloudflared's `--token`.
            return Err(format!("tunnel: unknown argument {name}"));
        }
    }
    if run {
        Ok(metrics)
    } else {
        Err("only `tunnel run` is supported".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Result<SocketAddr, String> {
        parse_tunnel_command(line.split_whitespace())
    }

    #[test]
    fn t3_codes_command_lines_are_accepted() {
        // apps/server/src/cloud/ManagedEndpointRuntime.ts.
        let metrics = SocketAddr::from(([127, 0, 0, 1], 0));
        let options = "--no-autoupdate --loglevel info --output default --metrics 127.0.0.1:0";
        assert_eq!(parsed(&format!("{options} run")), Ok(metrics));
        assert_eq!(
            parsed(&format!("{options} --protocol http2 run")),
            Ok(metrics)
        );
        assert_eq!(parsed("run"), Ok(metrics));
    }

    #[test]
    fn other_command_lines_are_named() {
        for (line, named) in [
            ("--token abc run", "--token"),
            ("--token=abc run", "--token"),
            ("login", "login"),
            ("run run", "run"),
            ("--metrics 0.0.0.0:1 run", "loopback"),
            ("--metrics", "--metrics"),
            ("--protocol", "--protocol"),
            ("", "tunnel run"),
        ] {
            let error = parsed(line).expect_err(line);
            assert!(error.contains(named), "{line}: {error}");
            assert!(!error.contains("abc"), "{line}: {error}");
        }
    }
}
