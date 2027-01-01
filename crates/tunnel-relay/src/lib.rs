//! The `tunnel-relay` program as a library: its configuration, startup and
//! catalog commands around the relay of `tunnel-relay-engine`.
//!
//! The engine has the session actor, the routes and the embedded ingress, and
//! everything of it is re-exported here.  This crate adds what only the
//! program needs: the TOML configuration, the bootstrap of catalog, identity
//! and membership, provisioning, and the public addresses of `tunnel-public`
//! and T3 Connect.

#![deny(unsafe_code)]
// Exercise the public adapter example as an external crate in workspace tests.
#![cfg_attr(doctest, doc = include_str!("../../../docs/caller-auth.md"))]

pub mod caller_verification;
pub mod catalog_changes;
mod cloudfront;
mod config;
pub mod device_credentials;
mod extension;
pub mod managed;
mod protected_proxy;
pub mod provisioning;
#[cfg(feature = "public")]
pub mod public;
pub mod startup;
pub mod threads;

pub use cloudfront::CloudFrontConfig;
pub use config::{
    EmbeddedConfig, EmbeddedRedisClusterBuilder, HttpForwardServeConfig, HttpProxyMountServeConfig,
    OidcJwksSource, ProxyTerminatedConfig, RecoveryConfig, ServeConfig, ServeFile,
    TrustedProxyCidr,
};
pub use protected_proxy::ProtectedProxyConfig;
pub use tunnel_relay_engine::*;
pub use tunnel_transport::{
    PeerDestination, PeerTransportError, PeerTunnelConnectFuture, PeerTunnelConnector,
    PeerTunnelRoute, connect_wss_peer_tunnel,
};

/// Shared, bounded host measurements.
pub use tunnel_core::observation;
