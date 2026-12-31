//! The way to a relay up to the point where a request can be sent (task row
//! M7-C260).
//!
//! A data connection that is opened again after its relay was lost can be led
//! to that same relay for some seconds, until the load balancer drops it.
//! Such a dial ends in the TCP connect or the TLS handshake, before the
//! request and its single-use ticket were sent. So nothing attached, and the
//! same ticket can be presented again. This stage is apart from the request
//! so that a caller can tell the two.

use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, tungstenite::Error as WsError};
use tunnel_tcp_start::StartStream;
use url::{Host, Url};

use crate::{
    ClientError, GatewayHandshakeRole, device_transport::DeviceTransport, m2_runtime::NotOpened,
};

/// What a dial may take to reach the relay, and what became of it.
#[derive(Debug, Default)]
pub(crate) struct Dial {
    /// The longest the TCP connect and the TLS handshake may take together.
    /// `None` leaves both to the limit of the whole handshake.
    pub(crate) reach_within: Option<Duration>,
    /// Why the socket did not open, when nothing can have attached.
    pub(crate) not_opened: Option<NotOpened>,
}

/// Connect to the relay and finish TLS. Nothing of the request is sent.
///
/// The outer error is one that is already worded for the caller. The inner
/// one is what the WebSocket library would have answered.
pub(crate) async fn reach(
    url: &Url,
    transport: &DeviceTransport,
    role: GatewayHandshakeRole,
    dial: &mut Dial,
) -> Result<Result<MaybeTlsStream<StartStream>, WsError>, ClientError> {
    let connecting = connect(url, transport, role);
    let reached = match dial.reach_within {
        Some(limit) => tokio::time::timeout(limit, connecting)
            .await
            .unwrap_or(Err(ClientError::HandshakeTimeout)),
        None => connecting.await,
    };
    let nothing_was_said = match &reached {
        Ok(Ok(_)) | Err(ClientError::Invalid(_)) => false,
        Ok(Err(error)) => is_silence(error),
        Err(_) => true,
    };
    if nothing_was_said {
        dial.not_opened = Some(NotOpened::Unreached);
    }
    reached
}

/// Whether the network failed, and not a TLS peer that answered. An alert or
/// a certificate that is refused says something about the relay or this
/// device, and asking again at once would not change it.
fn is_silence(error: &WsError) -> bool {
    match error {
        WsError::Io(error) => !error
            .get_ref()
            .is_some_and(|inner| inner.is::<rustls::Error>()),
        _ => false,
    }
}

async fn connect(
    url: &Url,
    transport: &DeviceTransport,
    role: GatewayHandshakeRole,
) -> Result<Result<MaybeTlsStream<StartStream>, WsError>, ClientError> {
    let host = url
        .host()
        .ok_or(ClientError::Invalid("relay_url has no host"))?;
    let port = url
        .port_or_known_default()
        .ok_or(ClientError::Invalid("relay_url has no port"))?;
    let tcp = match transport.dial_through_proxy(url).await? {
        // Through a proxy the tunnel is already up, with TCP_NODELAY set.
        Some(stream) => stream,
        None => {
            let connected = match &host {
                Host::Domain(name) => TcpStream::connect((*name, port)).await,
                #[cfg(feature = "fleet-loopback")]
                Host::Ipv4(address) => crate::fleet_loopback::connect(*address, port).await,
                #[cfg(not(feature = "fleet-loopback"))]
                Host::Ipv4(address) => TcpStream::connect((*address, port)).await,
                Host::Ipv6(address) => TcpStream::connect((*address, port)).await,
            };
            // TCP_NODELAY on the control and data sockets, which carry small
            // frames that wait for replies (task row M6-C124;
            // `open_socket_sets_tcp_nodelay` is the gate).
            match connected.and_then(|stream| stream.set_nodelay(true).map(|()| stream)) {
                Ok(stream) => stream,
                Err(error) => return Ok(Err(WsError::Io(error))),
            }
        }
    };
    // First: `tcp_slow_start` acts only on a socket that uses `cubic`.
    crate::choose_tcp_congestion(&tcp, transport.tcp_congestion);
    // Both ways, and before TLS (M6-C846).
    let tcp = transport.tcp_start.wrap(tcp);
    match url.scheme() {
        "ws" => return Ok(Ok(MaybeTlsStream::Plain(tcp))),
        "wss" => {}
        _ => return Err(ClientError::Invalid("relay_url is not a WebSocket URL")),
    }
    let name = match host {
        Host::Domain(name) => ServerName::try_from(name.to_owned())
            .map_err(|_| ClientError::Invalid("relay_url has no usable host name"))?,
        Host::Ipv4(address) => ServerName::from(std::net::IpAddr::from(address)),
        Host::Ipv6(address) => ServerName::from(std::net::IpAddr::from(address)),
    };
    let connector = tokio_rustls::TlsConnector::from(transport.tls_for_url(url, role)?);
    Ok(connector
        .connect(name, tcp)
        .await
        .map(MaybeTlsStream::Rustls)
        .map_err(WsError::Io))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
    };
    use tokio_util::sync::CancellationToken;

    const WITHIN: Duration = Duration::from_millis(300);

    /// What stands at the relay's address.
    enum Relay {
        /// Nothing listens.
        Gone,
        /// The balancer accepts, finds its relay dead and closes.
        Closes,
        /// The packets go nowhere.
        Swallows,
        /// The TLS handshake is refused with this alert.
        Alerts(u8),
        /// The request is read, and no answer comes.
        TakesTheRequest,
    }

    fn client() -> Arc<rustls::ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        Arc::new(config)
    }

    /// Dial it once. Answers what was noted, and what the relay had read.
    async fn dial_once(relay: Relay) -> (Option<NotOpened>, ClientError, Vec<u8>) {
        dial_with(DeviceTransport::from(client()), relay).await
    }

    async fn dial_with(
        transport: DeviceTransport,
        relay: Relay,
    ) -> (Option<NotOpened>, ClientError, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let address = listener.local_addr().expect("address");
        let scheme = if matches!(relay, Relay::TakesTheRequest) {
            "ws"
        } else {
            "wss"
        };
        let url = Url::parse(&format!("{scheme}://{address}/v1/tunnel/data")).expect("url");
        let server = match relay {
            Relay::Gone => {
                drop(listener);
                None
            }
            relay => Some(tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut read = vec![0; 4_096];
                let length = match relay {
                    Relay::Closes => 0,
                    _ => stream.read(&mut read).await.expect("read"),
                };
                read.truncate(length);
                match relay {
                    Relay::Alerts(description) => {
                        let fatal_alert = [21, 3, 3, 0, 2, 2, description];
                        stream.write_all(&fatal_alert).await.expect("alert");
                    }
                    Relay::Swallows => tokio::time::sleep(WITHIN * 4).await,
                    _ => {}
                }
                read
            })),
        };
        let mut dial = Dial {
            reach_within: Some(WITHIN),
            not_opened: None,
        };
        let error = crate::open_socket_noting_refusal(
            &url,
            transport,
            Some("synthetic-ticket"),
            crate::DATA_SUBPROTOCOL,
            tunnel_protocol::MAX_FRAME_LEN,
            &CancellationToken::new(),
            &mut dial,
        )
        .await
        .expect_err("no relay answers here");
        let read = match server {
            Some(server) => server.await.expect("server"),
            None => Vec::new(),
        };
        (dial.not_opened, error, read)
    }

    /// Task row M7-C260: the ticket can be used again only where it was never
    /// sent.
    #[tokio::test]
    async fn a_lost_relay_is_told_from_one_that_answered() {
        for relay in [Relay::Gone, Relay::Closes, Relay::Swallows] {
            let (noted, error, read) = dial_once(relay).await;
            assert_eq!(noted, Some(NotOpened::Unreached), "{error:?}");
            assert!(error.retryable(), "{error:?}");
            assert!(!String::from_utf8_lossy(&read).contains("synthetic-ticket"));
        }

        // The request was read, so a candidate may have attached.
        let (noted, error, read) = dial_once(Relay::TakesTheRequest).await;
        assert!(String::from_utf8_lossy(&read).contains("synthetic-ticket"));
        assert_eq!(noted, None, "{error:?}");
    }

    /// The same over HTTP/2 and HTTP/3. There the time to reach a relay is set
    /// by the transport itself.
    #[cfg(feature = "masque")]
    #[tokio::test]
    async fn a_lost_relay_is_told_apart_over_masque_too() {
        use crate::config::ConnectionTransport;

        let over = |transport| DeviceTransport::from(client()).over(transport);
        for (transport, relay) in [
            (ConnectionTransport::MasqueH2, Relay::Gone),
            (ConnectionTransport::MasqueH2, Relay::Closes),
            (ConnectionTransport::Masque, Relay::Gone),
        ] {
            let (noted, error, _) = dial_with(over(transport), relay).await;
            assert_eq!(
                noted,
                Some(NotOpened::Unreached),
                "{transport:?}: {error:?}"
            );
        }
        let revoked = Relay::Alerts(44);
        let (noted, error, _) = dial_with(over(ConnectionTransport::MasqueH2), revoked).await;
        assert_eq!(noted, None, "{error:?}");
    }

    /// Task row LOSS-01: the socket has its controller before anything is
    /// written, because `tcp_slow_start` looks at it from the first write.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_way_to_a_relay_has_the_chosen_tcp_congestion() {
        use tunnel_protocol::congestion::{TcpCongestion, tcp_warning};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let address = listener.local_addr().expect("address");
        let url = Url::parse(&format!("ws://{address}/v1/tunnel/data")).expect("url");
        for choice in [TcpCongestion::Cubic, TcpCongestion::Bbr] {
            if tcp_warning("test", choice).is_some() {
                continue; // this host doesn't offer it
            }
            let mut transport = DeviceTransport::from(client());
            transport.tcp_congestion = choice;
            let reached = reach(
                &url,
                &transport,
                GatewayHandshakeRole::Control,
                &mut Dial::default(),
            )
            .await;
            let Ok(Ok(MaybeTlsStream::Plain(stream))) = reached else {
                panic!("a listener that accepts is reached");
            };
            let name = socket2::SockRef::from(stream.get_ref())
                .tcp_congestion()
                .expect("name");
            let name = String::from_utf8_lossy(&name);
            assert_eq!(Some(name.trim_end_matches('\0')), choice.kernel_name());
        }
    }

    /// A device whose certificate was revoked, has expired or isn't known is
    /// told so, and doesn't dial again for this.
    #[tokio::test]
    async fn a_refused_certificate_is_not_a_lost_relay() {
        for description in [42, 44, 45, 46, 48, 49] {
            let (noted, error, _) = dial_once(Relay::Alerts(description)).await;
            assert_eq!(noted, None, "alert {description}: {error:?}");
        }
    }
}
