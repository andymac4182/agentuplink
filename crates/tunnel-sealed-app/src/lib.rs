#![forbid(unsafe_code)]
//! The app's end of sealed connections (docs/end-to-end-encryption.md) for an
//! app whose own code speaks plain HTTP, such as a phone's.
//!
//! For each machine there is an address on the device itself, and whatever the
//! app asks there goes to the machine over connections that the relay between
//! cannot read ([`gateway`]).  [`App`] keeps those of all machines.
//!
//! Every other program on the device can reach such an address too, so it
//! begins with a secret that only this app knows ([`door`]).

mod dial;
mod door;
mod gateway;
mod machines;
mod tickets;

pub use machines::{Answer, App, Call, Config, Failure, Machine, Open};
