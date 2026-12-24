#![forbid(unsafe_code)]
//! What the T3 Connect edge and the connector on a T3 Code host share
//! (docs/t3-connect.md).
//!
//! T3 Code speaks HTTP/1.1 and WebSockets to its clients.  `http-forward/1`
//! carries neither upgrades nor credentials by design, so the edge does not
//! forward T3 Code's requests as `http-forward` requests.  It opens one
//! exchange per upstream connection and uses the two bodies as the two
//! directions of a byte stream ([`TunnelIo`]).  The HTTP that T3 Code sees is
//! inside that stream, untouched by any allowlist.
//!
//! * [`profile`] is the closed `http-forward/1` profile both ends select:
//!   two routes, no headers and no query.
//! * [`ConnectorToken`] is the `TUNNEL_TOKEN` a host's connector starts from.
//! * [`TunnelIo`] turns a body pair into an async byte stream.

mod identity;
mod io;
mod profile;
mod token;

pub use identity::{certificate_pem, device_key_pem, enrollment_bearer};
pub use io::{BoxError, ReadBody, TunnelIo, WriteBody, reader_body, write_channel};
pub use profile::{
    MAX_ORIGIN_BYTES, ORIGIN_PATH, PROFILE_ID, STREAM_DEADLINE, STREAM_PATH, bridge_config, profile,
};
pub use token::{ConnectorToken, ConnectorTokenError, LoopbackOrigin, OriginError, SECRET_LEN};

/// Prefix of the routes a connector uses to reach its server.  Everything
/// below it belongs to Agent Uplink; T3 Connect defines nothing there.
pub const SERVER_PATH_PREFIX: &str = "/agentuplink";

/// `POST`: a connector exchanges its enrollment credential for
/// [`ConnectorConfiguration`].  `{tunnel_id}` follows.
pub const ENROLL_PATH: &str = "/agentuplink/connectors";

/// What a server tells an enrolled connector.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorConfiguration {
    /// The device identity in the relay catalog.
    pub device_id: uuid::Uuid,
    /// The one exported service.
    pub service_id: uuid::Uuid,
    /// The device certificate chain for the key both ends derive.
    pub certificate_pem: String,
    /// The path of the relay's control endpoint on the server's origin.
    pub control_path: String,
    /// The public hostname this tunnel serves.
    pub hostname: String,
    pub origin: LoopbackOrigin,
}
