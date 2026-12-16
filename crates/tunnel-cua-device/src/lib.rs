#![forbid(unsafe_code)]
//! Reusable device-side `computer.v1` dispatch.
//!
//! The policy and wire types live in [`tunnel_cua`]. This crate owns the
//! transport that talks to a loopback CUA backend, the per-device registries,
//! and the session facade that combines them. The synthetic backend remains
//! in `tunnel-cua-fixture`; the process lifecycle and health supervisor remain
//! in `tunnel-cua-export`.

pub mod client;
mod registries;

/// The backend's command endpoint, as pinned by the CUA integration profile.
pub const CMD_PATH: &str = "/cmd";
/// The backend's command-listing endpoint, as pinned by the CUA profile.
pub const COMMANDS_PATH: &str = "/commands";

pub use client::{
    DEFAULT_DEADLINE, DeviceState, Dispatcher, SessionFacade, operation_of, read_commands,
    request_body,
};
