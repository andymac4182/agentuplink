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

mod capsule;
mod connect;
mod identity;
mod io;
mod profile;
mod ticket;
mod token;

pub use capsule::{CapsuleError, CapsuleIo, Capsules, MAX_DATAGRAM, Piece, datagram};
pub use connect::{
    CONNECT_CLIENT_ID, CONNECT_PATH, Protocol, TARGET_HEADER, TEMPLATE, THIS_DEVICE, Target,
    TargetError, TargetHost, is_never_opened,
};
pub use identity::{
    DeviceRequest, DeviceRequestError, MAX_REQUEST_BYTES, certificate_pem, enrollment_bearer,
};
pub use io::{BoxError, ReadBody, TunnelIo, WriteBody, reader_body, write_channel};
pub use profile::{
    MAX_ORIGIN_BYTES, ORIGIN_PATH, PROFILE_ID, STREAM_DEADLINE, STREAM_PATH, bridge_config, profile,
};
pub use ticket::{Door, DoorKey, MOST_REFUSED, TICKET_DAYS, TICKET_HEADER, TICKET_LEN, Ticket};
pub use token::{ConnectorToken, ConnectorTokenError, LoopbackOrigin, OriginError, SECRET_LEN};

/// Have the system ask whether whoever is at the other end is still there.  A
/// connection can be silent for a day, and nothing else tells of a machine that
/// went to sleep or was unplugged in the middle of one.
pub fn keep_asking(socket: &tokio::net::TcpStream) {
    let asks = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(10));
    let _ = socket2::SockRef::from(socket).set_tcp_keepalive(&asks);
}

/// Bind a UDP socket for either end of a CONNECT-UDP forwarding path.
/// On Apple platforms the default send buffer can be smaller than one
/// legal datagram. Keep any larger caller or system default intact.
pub async fn bind_udp(address: std::net::SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let socket = tokio::net::UdpSocket::bind(address).await?;
    #[cfg(target_vendor = "apple")]
    {
        let options = socket2::SockRef::from(&socket);
        if options.send_buffer_size()? < MAX_DATAGRAM {
            options.set_send_buffer_size(MAX_DATAGRAM)?;
        }
    }
    Ok(socket)
}

#[cfg(all(test, target_os = "macos"))]
#[tokio::test]
async fn a_full_ipv4_datagram_fits_the_forwarding_socket() {
    let socket = bind_udp((std::net::Ipv4Addr::LOCALHOST, 0).into())
        .await
        .unwrap();
    let data = vec![0x3a; 65_507];
    let address = socket.local_addr().unwrap();
    assert_eq!(socket.send_to(&data, address).await.unwrap(), data.len());
    let mut received = vec![0; MAX_DATAGRAM];
    let (count, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        socket.recv_from(&mut received),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(peer, address);
    assert_eq!(&received[..count], data);
}

/// `POST`: a connector joins with [`EnrollRequest`] and its token's
/// credential, and gets [`ConnectorConfiguration`].  `{tunnel_id}` follows.
pub const ENROLL_PATH: &str = "/agentuplink/connectors";

/// `PUT`, after [`ENROLL_PATH`] and `{tunnel_id}`, with the same credential
/// and a [`Door`]: what the relay is to know the tickets of this
/// device's apps by ([`Ticket`]).  Not a part of joining, which ends what is
/// open.  A relay that knows no tickets has no such path.
pub const DOOR_KEY_PATH: &str = "/door-key";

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
    /// Whether the device can export a service that connects through it.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub connect: bool,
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
    /// Export a service of its own that opens connections, as far as the
    /// device's owner allows (docs/connect.md).  Only for a device that
    /// offered it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<HttpProxyService>,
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
/// `POST` with a bearer: directly ask a trusted tenant policy to authorize a
/// device and issue its connector token.
pub const NATIVE_JOINS_PATH: &str = "/agentuplink/joins/native";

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
        assert_eq!((old.http_proxy, old.connect), (0, false));
        let new = EnrollRequest {
            http_proxy: HTTP_PROXY,
            connect: true,
            ..old
        };
        let sent = serde_json::to_value(&new).expect("JSON");
        assert_eq!(
            sent,
            serde_json::json!({"csr": "pem", "httpProxy": 1, "connect": true})
        );

        let id = uuid::Uuid::nil();
        let answer = serde_json::json!({
            "deviceId": id, "serviceId": id, "certificatePem": "", "controlUrl": "",
            "hostname": "", "origin": LoopbackOrigin::new("127.0.0.1", 1).unwrap(),
        });
        let read: ConnectorConfiguration = serde_json::from_value(answer.clone()).expect("answer");
        assert_eq!((&read.http_proxy, &read.connect), (&None, &None));
        // What an older device gets is what it always got.
        assert_eq!(serde_json::to_value(&read).expect("JSON"), answer);
    }
}
