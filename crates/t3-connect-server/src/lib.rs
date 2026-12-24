#![forbid(unsafe_code)]
//! A T3 Connect server for one operator's own machines and people
//! (docs/t3-connect.md).
//!
//! T3 Connect's hosted relay is a control plane beside Cloudflare's
//! tunnels.  This server is both halves:
//!
//! * the **relay API** ([`api`]) links environments to accounts, tells
//!   clients which are online and has environments mint credentials;
//! * the **edge** ([`edge`]) serves `t3-<key>.<tunnel domain>` and carries
//!   each connection to T3 Code through an embedded Agent Uplink relay;
//! * **`/agentuplink`** is where the connector on a host enrolls and keeps
//!   its session.
//!
//! One listener serves all three and tells them apart by host name and path.

mod activity;
mod api;
mod config;
mod edge;
mod environment;
mod hooks;
mod host_requests;
mod https;
mod identity;
mod keys;
mod link;
mod openapi;
mod serve;
mod share;
mod tokens;
mod tunnels;

pub use config::{Config, ConfigError};
pub use keys::{Keys, KeysError};
pub use serve::{Server, StartError, accept_redis_restart, initialize};
