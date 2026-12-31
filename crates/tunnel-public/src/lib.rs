#![forbid(unsafe_code)]
//! Public addresses, sign-in and joining for the tenants of an Agent Uplink
//! relay (docs/public-services.md).
//!
//! * a tenant's own address, `<tenant>.<domain>`, is where its people sign in
//!   ([`signin`]) with whatever provider the tenant has ([`provider`]) or
//!   with passkeys the relay keeps;
//! * the [`edge`] serves `<name>--<tenant>.<domain>` and carries each
//!   connection to a service on a device over the relay;
//! * `relay.<domain>` is where a device that joined by itself keeps its
//!   session, whichever tenant it is of.
//!
//! The crate does not know the relay's crate.  The relay lends it two routers
//! and its catalog ([`RelayAccess`]), and everything else is built on those.
//!
//! An [`Adapter`] serves another program's contract on top of a tenant.  This
//! crate knows none of them.

pub mod adapter;
mod cached;
pub mod cluster;
pub mod config;
pub mod connect;
pub mod digest;
pub mod edge;
mod exchange;
pub mod grants;
pub mod health;
pub mod held;
pub mod https;
pub mod identity;
mod join;
pub mod jwks;
pub mod jwt;
pub mod keys;
pub mod machines;
pub mod managed;
mod moving;
mod operator;
pub mod pages;
mod passkeys;
pub mod provider;
pub mod refusals;
mod registry;
mod routes;
mod service;
pub mod settings;
pub mod share;
pub mod signin;
pub mod store;
pub mod tenant;
pub mod tunnels;
mod unread;
mod visit;

pub use adapter::{
    Adapter, NativeEnrollmentAuthorization, NativeEnrollmentError, NativeEnrollmentPolicy,
    NativeEnrollmentRequest, Opened,
};
pub use cluster::{Whereabouts, process_name};
pub use config::{ConfigError, Connect, HttpForward, ServiceConfig};
pub use identity::Person;
pub use keys::{KeysError, State};
pub use operator::Operator;
pub use service::{RelayAccess, Service, StartError};
pub use settings::{
    AccessSettings, ClientAuth, HttpProxySettings, MachineSettings, ManagedDeviceSettings,
    PasskeySettings, ProviderSettings, TenantSettings,
};
pub use store::{Store, StoreError, StoreTls};
pub use tenant::Tenant;
pub use tunnel_catalog::AddressAccess;
pub use tunnels::{edge_profile, edge_user, edge_verifier, proxy_profile};
