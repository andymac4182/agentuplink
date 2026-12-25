//! T3 Connect in a relay, end to end over real sockets.  T3 Code's side is a
//! stand-in here; `scripts/t3-connect` runs the same flows with T3 Code
//! itself.
#![cfg(feature = "t3-connect")]

#[path = "t3_connect/beside.rs"]
mod beside;
#[path = "t3_connect/cloudfront.rs"]
mod cloudfront;
#[path = "t3_connect/cluster.rs"]
mod cluster;
#[path = "t3_connect/config.rs"]
mod config;
#[path = "t3_connect/links.rs"]
mod links;
#[path = "t3_connect/passkeys.rs"]
mod passkeys;
#[path = "t3_connect/provider.rs"]
mod provider;
#[path = "t3_connect/sign_in.rs"]
mod sign_in;
#[path = "t3_connect/support.rs"]
mod support;
#[path = "t3_connect/tenants.rs"]
mod tenants;
