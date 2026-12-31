//! Public addresses, sign-in and T3 Connect in a relay, end to end over real
//! sockets.  T3 Code's side is a
//! stand-in here; `scripts/t3-connect` runs the same flows with T3 Code
//! itself.
#![cfg(feature = "t3-connect")]

#[path = "public/addresses.rs"]
mod addresses;
#[path = "public/beside.rs"]
mod beside;
#[path = "public/cloudfront.rs"]
mod cloudfront;
#[cfg(feature = "http3")]
#[path = "public/cluster.rs"]
mod cluster;
#[path = "public/config.rs"]
mod config;
#[path = "public/connect.rs"]
mod connect;
#[path = "public/failures.rs"]
mod failures;
#[path = "public/forwarding.rs"]
mod forwarding;
#[path = "public/gaps.rs"]
mod gaps;
#[path = "public/http_proxy.rs"]
mod http_proxy;
#[path = "public/links.rs"]
mod links;
#[path = "public/load.rs"]
mod load;
#[path = "public/machine_ai.rs"]
mod machine_ai;
#[path = "public/machines.rs"]
mod machines;
#[path = "public/managed.rs"]
mod managed;
#[path = "public/many_machines.rs"]
mod many_machines;
#[path = "public/passkeys.rs"]
mod passkeys;
#[path = "public/provider.rs"]
mod provider;
#[cfg(feature = "http3")]
#[path = "public/races.rs"]
mod races;
#[cfg(unix)]
#[path = "public/restart.rs"]
mod restart;
#[path = "public/sealed.rs"]
mod sealed;
#[path = "public/sealed_push.rs"]
mod sealed_push;
#[path = "public/shards.rs"]
mod shards;
#[path = "public/sign_in.rs"]
mod sign_in;
#[path = "public/slow_link.rs"]
mod slow_link;
#[path = "public/stalled.rs"]
mod stalled;
#[path = "public/support.rs"]
mod support;
#[path = "public/tenants.rs"]
mod tenants;
#[path = "public/tickets.rs"]
mod tickets;
