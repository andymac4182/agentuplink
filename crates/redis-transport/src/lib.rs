//! One bounded RESP2 transport for Redis and Valkey.
//!
//! The crate knows whether a command has left and what Redis answered.  What
//! that means, for example whether a caller is authorized or a lease still
//! holds, is its user's to decide.  It never sends a command twice by itself.
//!
//! Under construction: nothing uses it yet.
#![forbid(unsafe_code)]

mod error;
mod reply;
mod request;
mod shared;

pub use error::{Error, ErrorLine, Kind, Sent, ServerError, Stage, Violation};
pub use reply::{ReplyLimits, Value, Values};
pub use request::{Place, Reply, Request};
pub use shared::{Script, Shared, SharedConfig};

/// Share a stream whose server the caller has already verified.  For tests
/// and measurements; a connection factory comes next.
#[doc(hidden)]
pub fn share_verified<S>(stream: S, config: SharedConfig) -> Shared
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    Shared::start(stream, config)
}
