//! The closed `http-forward/1` profile that carries byte streams.

use std::time::Duration;

use tunnel_http_bridge::{BridgeConfig, ProgressBudgets};
use tunnel_http_forward::{
    HttpVersion, MAX_BODY_LIMIT, Method, Occurrence, PolicyError, Profile, RequestPolicy,
    ResponsePolicy,
};

use crate::connect::{CONNECT_PATH, TARGET_HEADER};

/// The value of a service's `http_forward_profile` capability.
pub const PROFILE_ID: &str = "byte-stream-v1";

/// `POST` opens one byte stream to the service.  `200` means the
/// connector reached the origin, `502` that it could not.
pub const STREAM_PATH: &str = "/stream";

/// `POST` replaces the loopback origin the connector dials.  The body is one
/// [`crate::LoopbackOrigin`].
pub const ORIGIN_PATH: &str = "/origin";

/// The largest accepted [`ORIGIN_PATH`] body.
pub const MAX_ORIGIN_BYTES: usize = 256;

/// The longest one stream lives.  `http-forward/1` has no unlimited value; a
/// WebSocket that reaches this is closed and its client reconnects.
pub const STREAM_DEADLINE: Duration = Duration::from_secs(if cfg!(feature = "short-limits") {
    90
} else {
    24 * 60 * 60
});

/// How long a stream may wait for a peer that stopped reading, such as a
/// suspended browser tab, before it is closed.
const STALL_BUDGET: Duration = Duration::from_secs(10 * 60);

/// The policies both ends validate against.
///
/// # Errors
/// Never for these constants; the policy constructors are fallible.
pub fn profile() -> Result<Profile, PolicyError> {
    let mut request = RequestPolicy::new(MAX_BODY_LIMIT)?;
    request.allow_route(Method::Post, STREAM_PATH)?;
    request.allow_route(Method::Post, ORIGIN_PATH)?;
    request.allow_route(Method::Post, CONNECT_PATH)?;
    request
        .headers
        .allow(TARGET_HEADER, Occurrence::Singleton)?;
    request.allow_http_version(HttpVersion::Http11);
    Ok(Profile {
        request,
        response: ResponsePolicy::new(MAX_BODY_LIMIT)?,
    })
}

/// The bridge limits both ends run with.
///
/// # Errors
/// Never for these constants; the setters are fallible.
pub fn bridge_config() -> Result<BridgeConfig, tunnel_http_bridge::ConfigError> {
    let budgets = ProgressBudgets::default()
        .with_record(Duration::from_secs(60))?
        .with_credit_stall(STALL_BUDGET)?;
    BridgeConfig::default()
        .with_progress(budgets)
        .with_deadline(STREAM_DEADLINE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_and_limits_are_valid() {
        let profile = profile().expect("profile");
        assert_eq!(profile.request.body_limit(), MAX_BODY_LIMIT);
        assert_eq!(bridge_config().expect("limits").deadline(), STREAM_DEADLINE);
    }
}
