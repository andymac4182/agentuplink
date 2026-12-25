#![forbid(unsafe_code)]
//! What a relay and a device that joined it by itself share
//! (docs/public-services.md).
//!
//! * [`ConnectorToken`] is what a device joins with.
//! * [`DeviceRequest`] is how it shows the key it made.
//! * [`profile`] is the closed `http-forward/1` profile that carries byte
//!   streams.  `http-forward/1` has neither upgrades nor credentials by
//!   design, so a public request is not forwarded as one.  The relay opens an
//!   exchange for each connection and uses the two bodies as the two
//!   directions of a byte stream ([`TunnelIo`]).  The HTTP a service sees is
//!   inside that stream, untouched by any allowlist.

mod identity;
mod io;
mod profile;
mod token;

pub use identity::{
    DeviceRequest, DeviceRequestError, MAX_REQUEST_BYTES, certificate_pem, enrollment_bearer,
};
pub use io::{BoxError, ReadBody, TunnelIo, WriteBody, reader_body, write_channel};
pub use profile::{
    MAX_ORIGIN_BYTES, ORIGIN_PATH, PROFILE_ID, STREAM_DEADLINE, STREAM_PATH, bridge_config, profile,
};
pub use token::{ConnectorToken, ConnectorTokenError, LoopbackOrigin, OriginError, SECRET_LEN};

/// `POST`: a connector joins with [`EnrollRequest`] and its token's
/// credential, and gets [`ConnectorConfiguration`].  `{tunnel_id}` follows.
pub const ENROLL_PATH: &str = "/agentuplink/connectors";

/// What a connector sends when it joins.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct EnrollRequest {
    /// PEM, signed with the device's own key.
    pub csr: String,
}

/// What a relay tells a connector that joined.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorConfiguration {
    /// The device identity in the relay catalog.
    pub device_id: uuid::Uuid,
    /// The one exported service.
    pub service_id: uuid::Uuid,
    /// The certificate for the key in the request.
    pub certificate_pem: String,
    /// The relay's control endpoint, a `wss` URL.
    pub control_url: String,
    /// The public hostname this device serves.
    pub hostname: String,
    pub origin: LoopbackOrigin,
}
