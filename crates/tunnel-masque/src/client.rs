//! HTTP/3 endpoint for one device carrier. An unsupported endpoint can be
//! negotiated away only before an extended CONNECT has been attempted.

use crate::{
    Error, HEADER_LIMIT, QuicProfile, Role, SETUP, Socket, WindowProfile, apply_quic_window,
    handshake, quic_config, udp,
};
use bytes::Bytes;
use h3::ConnectionState;
use quinn::{ConnectionError, Endpoint, crypto::rustls::QuicClientConfig};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;
use tunnel_protocol::network;

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

pub(crate) struct ClientGuard {
    _endpoint: Endpoint,
    _sender: Sender,
    _driver: AbortOnDropHandle<()>,
    _follow: Option<AbortOnDropHandle<()>>,
}

fn connection_error(error: ConnectionError) -> Error {
    match error {
        ConnectionError::ConnectionClosed(close) => {
            let code = u64::from(close.error_code);
            if let Some(alert) = code
                .checked_sub(0x100)
                .and_then(|code| u8::try_from(code).ok())
            {
                return Error::Tls(rustls::Error::AlertReceived(
                    rustls::AlertDescription::from(alert),
                ));
            }
            Error::Transport
        }
        // A local crypto error includes server verification failure. Never
        // reinterpret it as evidence that UDP is blocked.
        ConnectionError::TransportError(error)
            if (0x100..=0x1ff).contains(&u64::from(error.code)) =>
        {
            Error::Tls(rustls::Error::General(
                "QUIC TLS verification failed".into(),
            ))
        }
        ConnectionError::TimedOut | ConnectionError::VersionMismatch => Error::Unavailable,
        _ => Error::Transport,
    }
}

fn setup_error(connection: &quinn::Connection) -> Error {
    connection
        .close_reason()
        .map(connection_error)
        .unwrap_or(Error::Transport)
}

/// The relay is there and has no place for one more connection just now.
fn is_refused(error: &ConnectionError) -> bool {
    matches!(error, ConnectionError::ConnectionClosed(close)
        if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED)
}

/// Between two tries at a full relay, at first and at most. The places are
/// for connections that are being set up, so one is free again soon.
const FULL: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(1));

/// Between half of it and all of it, so that a crowd spreads.
fn spread(delay: Duration) -> Duration {
    let mut random = [0];
    // Without randomness the whole delay is as good.
    let part = match aws_lc_rs::rand::fill(&mut random) {
        Ok(()) => f64::from(random[0]) / 255.0,
        Err(_) => 1.0,
    };
    delay.mul_f64(0.5 + part / 2.0)
}

// Bound the UDP probe even for dual-stack names. Try one address per
// family sequentially to preserve the socket budget during rotation.
// Stop immediately on authentication or protocol errors. A replacement
// request must never be sent just because a response was lost.
async fn open_quic(
    host: &str,
    port: u16,
    config: quinn::ClientConfig,
) -> Result<(Endpoint, SocketAddr, quinn::Connection), Error> {
    let mut addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| Error::Transport)?;
    let first = addresses.next().ok_or(Error::Transport)?;
    let alternate = addresses.find(|address| address.is_ipv4() != first.is_ipv4());
    // Give a silent first family a head start within a single two-second
    // budget. Short rotation deadlines still get a chance to try the other
    // family, including localhost when only one loopback listener is bound.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    for address in std::iter::once(first).chain(alternate) {
        let interval = if address == first && alternate.is_some() {
            Duration::from_millis(350)
        } else {
            deadline.saturating_duration_since(tokio::time::Instant::now())
        };
        let bind: SocketAddr = if address.is_ipv4() {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let endpoint = match udp::client(bind) {
            Ok(endpoint) => endpoint,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                ) =>
            {
                continue;
            }
            Err(_) => return Err(Error::Transport),
        };
        let local = endpoint.local_addr().map_err(|_| Error::Transport)?;
        let mut full = FULL.0;
        loop {
            let mut connecting = endpoint
                .connect_with(config.clone(), address, host)
                .map_err(|_| Error::Transport)?;
            // The budget is for silence. A relay that has answered is there, and
            // giving up on it now would waste the work that both have done.
            // `SETUP` bounds the rest.
            if timeout(interval, connecting.handshake_data())
                .await
                .is_err()
            {
                break;
            }
            match connecting.await {
                Ok(connection) => return Ok((endpoint, local, connection)),
                // No request has been sent. A device whose second connection
                // is refused would otherwise lose the session that its first
                // one was just admitted to, and find it in its way.
                Err(error) if is_refused(&error) => {
                    tokio::time::sleep(spread(full)).await;
                    full = FULL.1.min(full * 2);
                }
                Err(error) => match connection_error(error) {
                    Error::Unavailable => break,
                    other => return Err(other),
                },
            }
        }
    }
    Err(Error::Unavailable)
}

/// Keep every connection of `endpoint` on this host's current network. QUIC
/// names a connection by its identifiers, not by its addresses, so the relay
/// keeps it while this address changes ([RFC 9000, section
/// 9](https://www.rfc-editor.org/rfc/rfc9000#section-9)). It has to hear from
/// the new address first. A new socket sends at once.
async fn follow(
    endpoint: Endpoint,
    remote: SocketAddr,
    probe: impl FnMut(SocketAddr) -> io::Result<IpAddr>,
) {
    // Until this works the endpoint keeps its socket, which is bound to no
    // address and so already sends by the new route.
    let rebind = || {
        let local = endpoint.local_addr()?;
        endpoint.rebind(udp::client_socket(SocketAddr::new(local.ip(), 0))?)
    };
    network::follow(remote, probe, rebind).await;
    // Not reachable from here at this address. End the session, so that the
    // next one looks the relay's name up again.
    endpoint.close(0_u32.into(), b"network changed");
}

/// Establish one H3 CONNECT-UDP request. For a data carrier the attachment
/// ticket is sent only in the extended CONNECT headers over authenticated TLS.
pub async fn connect(
    host: &str,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
    role: Role,
    ticket: Option<&str>,
    max_message: usize,
) -> Result<Socket, Error> {
    connect_with_profile(
        host,
        port,
        tls,
        role,
        ticket,
        max_message,
        WindowProfile::Standard,
    )
    .await
}

/// Establish one H3 CONNECT-UDP request with an explicit flow-control
/// profile. `Large` falls back to the standard profile when the peer does not
/// acknowledge the exact large-flow header.
pub async fn connect_with_profile(
    host: &str,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
    role: Role,
    ticket: Option<&str>,
    max_message: usize,
    profile: impl Into<QuicProfile>,
) -> Result<Socket, Error> {
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty()
        || port == 0
        || host.contains(['/', '@', '#', '?', '[', ']'])
        || (host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err())
    {
        return Err(Error::Protocol);
    }
    role.check_limit(max_message)?;
    timeout(
        SETUP,
        dial(host, port, tls, role, ticket, max_message, profile.into()),
    )
    .await
    .map_err(|_| Error::Transport)?
}

async fn dial(
    host: &str,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
    role: Role,
    ticket: Option<&str>,
    limit: usize,
    quic: QuicProfile,
) -> Result<Socket, Error> {
    let profile = quic.windows;
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    let crypto = QuicClientConfig::try_from(tls).map_err(|_| Error::Protocol)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(quic_config(quic));
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let (endpoint, local, connection) = open_quic(host, port, config).await?;
    let remote = connection.remote_address();
    let follow = quic
        .follow_network
        .then(|| follow(endpoint.clone(), remote, network::source))
        .map(|follow| AbortOnDropHandle::new(tokio::spawn(follow)));
    let conn = h3_quinn::Connection::new(connection.clone());
    let (mut driver, mut sender) = h3::client::builder()
        .send_grease(false)
        .max_field_section_size(HEADER_LIMIT)
        .build::<_, _, Bytes>(conn)
        .await
        .map_err(|_| setup_error(&connection))?;
    let task = AbortOnDropHandle::new(tokio::spawn(async move {
        driver.wait_idle().await;
    }));
    let mut offer = sender
        .send_request(handshake::offer_request(&authority)?)
        .await
        .map_err(|_| setup_error(&connection))?;
    offer.finish().await.map_err(|_| setup_error(&connection))?;
    let response = offer
        .recv_response()
        .await
        .map_err(|_| setup_error(&connection))?;
    let target = handshake::parse_offer(&response)?;
    if offer
        .recv_data()
        .await
        .map_err(|_| Error::Protocol)?
        .is_some()
    {
        return Err(Error::Protocol);
    }
    drop(offer);
    // SETTINGS may arrive after the response if the control stream's
    // packet was delayed. Never send Extended CONNECT speculatively.
    timeout(Duration::from_secs(1), async {
        loop {
            if sender.settings().enable_extended_connect() {
                return Ok(());
            }
            if let Some(error) = connection.close_reason() {
                return Err(connection_error(error));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    let mut request = handshake::request_with_profile(&authority, target, role, ticket, profile)?;
    request
        .extensions_mut()
        .insert(h3::ext::Protocol::CONNECT_UDP);
    let mut stream = sender
        .send_request(request)
        .await
        .map_err(|_| Error::Transport)?;
    let response = stream.recv_response().await.map_err(|_| Error::Transport)?;
    let large = profile.is_large() && handshake::large_flow_acknowledged(&response);
    handshake::accepted(&response, role)?;
    if large {
        apply_quic_window(&connection, profile, role);
    }
    let mut socket = Socket::client(
        stream,
        role,
        limit,
        local,
        ClientGuard {
            _endpoint: endpoint,
            _sender: sender,
            _driver: task,
            _follow: follow,
        },
    );
    if large {
        socket.set_window_profile(profile);
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The new socket is bound before anything is sent, so the endpoint's
    /// port shows the move.
    #[tokio::test]
    async fn an_endpoint_follows_a_change_of_address() {
        let remote: SocketAddr = (std::net::Ipv4Addr::LOCALHOST, 9).into();
        let endpoint = udp::client((std::net::Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
        let before = endpoint.local_addr().unwrap();
        let start = |mut answers: std::vec::IntoIter<&'static str>| {
            let probe = move |_| Ok(answers.next().unwrap_or("192.0.2.2").parse().unwrap());
            AbortOnDropHandle::new(tokio::spawn(follow(endpoint.clone(), remote, probe)))
        };
        let stays = start(vec!["192.0.2.2"].into_iter());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(endpoint.local_addr().unwrap(), before, "nothing changed");
        drop(stays);
        let _moves = start(vec!["192.0.2.1"].into_iter());
        timeout(Duration::from_secs(5), async {
            while endpoint.local_addr().unwrap() == before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a new socket");
        assert!(endpoint.local_addr().unwrap().ip().is_unspecified());
    }
}
