//! The host side of a T3 Connect tunnel over Agent Uplink
//! (docs/t3-connect.md).
//!
//! T3 Code starts a connector process for its managed endpoint and knows only
//! one: `cloudflared`.  It lets the operator name another executable with
//! `T3CODE_CLOUDFLARED_PATH`, and `tunnel-exit-node` can be that executable.
//! It accepts the command line T3 Code uses (`version`, and `tunnel … run`),
//! reads the token from `TUNNEL_TOKEN`, and reports what T3 Code reads from
//! `cloudflared`: the version, a few log lines, and `/ready` and `/config` on
//! a loopback metrics listener.
//!
//! Behind that it is an exit node with one export and no profile.  The token
//! takes the place of the profile: the device key is derived from it, and the
//! server answers it with a short-lived certificate, the relay to connect to
//! and the one loopback origin to dial.

mod command;
mod enroll;
mod handler;
mod log;
mod metrics;
mod program;
mod session;
mod state;

pub use command::parse_tunnel_command;
pub use enroll::EnrollError;
pub use log::{Level, Log};
pub use program::run_from_environment;
pub use session::{ConnectorOptions, run};
pub use state::ConnectorState;

/// The `cloudflared` release whose command line and output this mode
/// reproduces.  T3 Code refuses a connector older than its own minimum.
pub const CLOUDFLARED_COMPAT_VERSION: &str = "2026.12.2";

/// What `tunnel-exit-node version` prints.  T3 Code takes the first number
/// with a four-digit year from it; `--version` is this program's own.
#[must_use]
pub fn version_line() -> String {
    format!(
        "tunnel-exit-node {}, compatible with cloudflared {CLOUDFLARED_COMPAT_VERSION} for T3 Code",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn t3_code_reads_only_the_compatible_version() {
        // `VERSION_PATTERN` in T3 Code's packages/shared/src/relayClient.ts
        // is \b(\d{4})\.(\d{1,2})\.(\d+)\b.
        let line = super::version_line();
        let dated: Vec<&str> = line
            .split([' ', ','])
            .filter(|word| {
                word.split('.').count() == 3
                    && word
                        .split('.')
                        .next()
                        .is_some_and(|year| year.len() == 4 && year.parse::<u16>().is_ok())
            })
            .collect();
        assert_eq!(dated, [super::CLOUDFLARED_COMPAT_VERSION]);
    }
}
