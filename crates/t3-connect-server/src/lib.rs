#![forbid(unsafe_code)]
//! T3 Connect for the people and machines of many tenants, inside an Agent
//! Uplink relay (docs/t3-connect.md).
//!
//! T3 Connect's hosted relay is a control plane beside Cloudflare's
//! tunnels.  Here both are one relay:
//!
//! * a tenant's **address**, `<tenant>.<domain>`, is a T3 Connect server
//!   ([`api`]) and the place its people sign in ([`signin`]), with whatever
//!   provider the tenant has ([`provider`]) or passkeys ([`passkeys`]);
//! * the **edge** ([`edge`]) serves `t3-<tenant tag>-<key>.<domain>` and
//!   carries each connection to T3 Code over the relay;
//! * **`relay.<domain>`** is where the connector on a host keeps its
//!   session, whichever tenant it is of.
//!
//! The crate does not know the relay's crate.  The relay lends it two
//! routers and its catalog ([`RelayAccess`]), and everything else is built
//! on those.

mod activity;
mod api;
mod cached;
mod clerk;
mod config;
mod edge;
mod environment;
mod grants;
mod hooks;
mod host_requests;
mod https;
mod identity;
mod jwks;
mod keys;
mod link;
mod openapi;
mod operator;
mod pages;
mod passkeys;
mod provider;
mod registry;
mod service;
mod share;
mod signin;
mod tenant;
mod tokens;
mod tunnels;

pub use config::{ConfigError, ServiceConfig};
pub use keys::{KeysError, State};
pub use operator::Operator;
pub use service::{RelayAccess, Service, StartError};
pub use t3_connect_store::{Store, StoreError, StoreTls};
pub use tenant::{
    AccessSettings, ClerkSettings, ClientAuth, PasskeySettings, ProviderSettings, TenantSettings,
};
pub use tunnels::{edge_profile, edge_verifier};
