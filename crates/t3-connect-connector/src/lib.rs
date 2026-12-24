#![forbid(unsafe_code)]
//! The host side of a T3 Connect tunnel over Agent Uplink
//! (docs/t3-connect.md).
//!
//! T3 Code starts a connector process for its managed endpoint and knows only
//! one: `cloudflared`.  It lets the operator name another executable with
//! `T3CODE_CLOUDFLARED_PATH`.  This crate is such an executable.  It accepts
//! the command line T3 Code uses, reads the token from `TUNNEL_TOKEN`, and
//! reports what T3 Code reads from `cloudflared`: the version, a few log
//! lines, and `/ready` and `/config` on a loopback metrics listener.  Behind
//! that it holds one outbound Agent Uplink session and dials only the
//! loopback origin its server configured.

pub mod command;
mod enroll;
mod handler;
mod log;
mod metrics;
mod session;
mod state;

pub use enroll::EnrollError;
pub use log::{Level, Log};
pub use session::{ConnectorOptions, run};
pub use state::ConnectorState;

/// The `cloudflared` release whose command line and output this connector
/// reproduces.  T3 Code refuses a connector older than its own minimum.
pub const CLOUDFLARED_COMPAT_VERSION: &str = "2026.12.2";

/// What `version` prints.
#[must_use]
pub fn version_line() -> String {
    format!(
        "t3-connect-connector version {CLOUDFLARED_COMPAT_VERSION} (agentuplink {})",
        env!("CARGO_PKG_VERSION")
    )
}
