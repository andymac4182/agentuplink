//! The JWTs of the contract: Ed25519, as `relayJwt.ts` signs and verifies
//! them.  T3's own relay can also sign with ML-DSA-65 for environments that
//! say they can pin it; this server hands out one Ed25519 key, which every
//! released environment accepts.

pub use tunnel_public::jwt::*;

pub const LINK_PROOF_TYP: &str = "t3-env-link+jwt";
pub const MINT_REQUEST_TYP: &str = "t3-cloud-mint+jwt";
pub const HEALTH_REQUEST_TYP: &str = "t3-cloud-health+jwt";
pub const MINT_RESPONSE_TYP: &str = "t3-env-mint+jwt";
pub const HEALTH_RESPONSE_TYP: &str = "t3-env-health+jwt";
pub const ACTIVITY_PUBLISH_TYP: &str = "t3-env-activity+jwt";
pub const TUNNEL_RECOVERY_TYP: &str = "t3-env-managed-tunnel-recovery+jwt";
pub const HOOK_DELIVERY_TYP: &str = "t3-relay-hook-delivery+jwt";
pub const HOST_REQUEST_TYP: &str = "t3-env-host-request+jwt";
/// Issued and verified only by this server.
pub const LINK_CHALLENGE_TYP: &str = "t3-link-challenge+jwt";
/// Issued and verified only by this server.
pub const ACCESS_TOKEN_TYP: &str = "t3-relay-dpop-access+jwt";
