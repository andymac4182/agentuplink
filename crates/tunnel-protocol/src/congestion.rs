//! The HTTP/3 MASQUE congestion controller. Each peer chooses how it sends,
//! so the relay and the exit can be configured independently.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MasqueCongestion {
    /// Back off on every lost packet. The release default.
    #[default]
    Cubic,
    /// Estimate bandwidth and round trip instead. Keeps more throughput on a
    /// long link with random loss. Quinn's implementation is experimental.
    Bbr,
}
