//! Configuration and observation contracts for tunnel hosts.
//!
//! The planned transport has one control WebSocket and one data WebSocket in
//! steady state. Replacing the data socket can briefly add one socket. This
//! crate does not establish any connections.

pub mod config;
pub mod observation;

pub use config::{ConfigError, RotationConfig};
