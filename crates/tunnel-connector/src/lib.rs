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
#[serde(rename_all = "camelCase")]
pub struct EnrollRequest {
    /// PEM, signed with the device's own key.
    pub csr: String,
    /// The newest kind of [`HttpProxyService`] the device can export.  One
    /// that sends none only carries byte streams; a relay that knows none
    /// ignores it.
    #[serde(default, skip_serializing_if = "is_none")]
    pub http_proxy: u32,
}

/// The kind of [`HttpProxyService`] that this version knows.
pub const HTTP_PROXY: u32 = 1;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_none(version: &u32) -> bool {
    *version == 0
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
    /// Export the same origin as an HTTP proxy service too.  Only for a
    /// device that offered it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<HttpProxyService>,
}

/// An `http-proxy-v1` service for the origin of a device that joined, with
/// the settings any other such service can have.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpProxyService {
    pub service_id: uuid::Uuid,
    /// What the service's record in the relay's catalog says.
    pub options: tunnel_http_forward::proxy::Options,
}

/// `POST`: a device asks a person for an address with [`JoinRequest`].  The
/// answer is an RFC 8628 device authorization and the key's `fingerprint`.
pub const JOINS_PATH: &str = "/agentuplink/joins";
/// `POST` `{"device_code": …}`: what the person said, a [`JoinAnswer`].
pub const JOIN_RESULT_PATH: &str = "/agentuplink/joins/result";

/// What a device that has no token yet wants.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinRequest {
    /// Chosen by the device, at random.
    pub device_id: uuid::Uuid,
    /// PEM, signed with the device's own key.
    pub csr: String,
    /// The name its service gets.
    pub name: String,
    pub origin: LoopbackOrigin,
    /// `owner`, `members` or `service`.
    pub access: String,
    /// A path anyone may send webhooks to, kept while the device is away.
    #[serde(default)]
    pub webhooks: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum JoinAnswer {
    Pending,
    Approved {
        /// An encoded [`ConnectorToken`].
        token: String,
        hostname: String,
    },
    Denied,
    /// Approved, and the address cannot be had.
    Refused {
        problem: String,
    },
    Expired,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_from_before_the_proxy_service_still_understand_each_other() {
        let old: EnrollRequest = serde_json::from_str(r#"{"csr":"pem"}"#).expect("request");
        assert_eq!(old.http_proxy, 0);
        let new = EnrollRequest {
            http_proxy: HTTP_PROXY,
            ..old
        };
        let sent = serde_json::to_value(&new).expect("JSON");
        assert_eq!(sent, serde_json::json!({"csr": "pem", "httpProxy": 1}));

        let id = uuid::Uuid::nil();
        let answer = serde_json::json!({
            "deviceId": id, "serviceId": id, "certificatePem": "", "controlUrl": "",
            "hostname": "", "origin": LoopbackOrigin::new("127.0.0.1", 1).unwrap(),
        });
        let read: ConnectorConfiguration = serde_json::from_value(answer.clone()).expect("answer");
        assert_eq!(read.http_proxy, None);
        // What an older device gets is what it always got.
        assert_eq!(serde_json::to_value(&read).expect("JSON"), answer);
    }
}
