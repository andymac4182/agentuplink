#![forbid(unsafe_code)]
//! The T3 Connect relay contract without any I/O (docs/t3-connect.md).
//!
//! The authority for every name and shape here is T3 Code's
//! `packages/contracts/src/relay.ts` and `packages/shared/src/relayJwt.ts`
//! and `dpop.ts`.  This crate restates them so that a server can be tested
//! against the original instead of against itself: `scripts/t3-connect`
//! drives a server built from it with T3 Code's own client and host code.
//!
//! * [`wire`]: request and response bodies.
//! * [`error`]: the tagged error bodies and their statuses.
//! * [`jwt`]: Ed25519 JWTs that relay and environments exchange.
//! * [`claims`]: the claims those JWTs carry.
//! * [`dpop`]: DPoP proof checks for client requests.
//! * [`host_request`]: the arithmetic of host enrolment.
//! * [`activity`]: the aggregate a phone shows.

pub mod activity;
pub mod claims;
pub mod dpop;
pub mod error;
pub mod host_request;
pub mod jwt;
pub mod text;
pub mod time;
pub mod wire;

mod digest;

pub use digest::{base64url, from_base64url, sha256};
