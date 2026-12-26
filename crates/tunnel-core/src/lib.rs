//! Configuration contracts for the proposed tunnel.
//!
//! The planned transport has one control WebSocket and one data WebSocket in
//! steady state. Replacing the data socket can briefly add one socket. This
//! crate validates configuration only; it does not establish any connections.

pub mod config;

pub use config::{ClientConfig, ConfigError, RelayConfig, RotationConfig};
