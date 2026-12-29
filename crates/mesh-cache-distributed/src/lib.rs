#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#[cfg(feature = "coordination")]
pub mod coordination;
pub mod engine;
pub mod layers;
pub mod maintenance;
pub mod peers;
pub mod read;
#[cfg(feature = "redis")]
pub mod redis;
#[cfg(feature = "coordination")]
pub mod reference;
pub mod stream;
#[cfg(feature = "disk")]
pub use mesh_cache::disk;
pub use mesh_cache::{
    memory::MemoryStore,
    store::{Hit, Observation, Store},
};
