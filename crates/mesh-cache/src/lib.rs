#![cfg_attr(feature = "store", doc = include_str!("../README.md"))]
#![cfg_attr(
    not(feature = "store"),
    doc = "Bounded cache components. Enable the store feature for the memory cache and its byte-store interface."
)]
#![forbid(unsafe_code)]

pub mod admission;
pub mod budget;
#[cfg(feature = "disk")]
pub mod disk;
pub mod expiry;
#[cfg(feature = "tables")]
pub mod flights;
#[cfg(feature = "tables")]
pub mod front;
#[cfg(feature = "store")]
pub mod key;
#[cfg(feature = "store")]
pub mod memory;
#[cfg(feature = "pending")]
pub mod pending;
#[cfg(feature = "store")]
pub mod store;

#[cfg(feature = "turn")]
pub mod turn;
