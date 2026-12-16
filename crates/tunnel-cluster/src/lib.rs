//! Bounded cluster policy and transport contracts.
//!
//! Redis remains the catalog and coordination authority. Membership trust is
//! verified against operator-provisioned keys, never bootstrapped from Redis.

#![forbid(unsafe_code)]

pub mod envelope;
pub mod error;
pub mod membership;
pub mod peer_frame;
/// Offline recovery approval contracts shared with the catalog.
pub mod recovery {
    pub use tunnel_authority_core::recovery::*;
}
