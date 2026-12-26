//! The HTTP/3 socket. One UDP socket carries every association on it, and
//! the kernel drops what does not fit while its reader is busy.

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{io, net::SocketAddr, sync::Arc};

/// Room for about a third of a second at 100 Mbit/s. The kernel caps this at
/// its own ceiling, `net.core.rmem_max` on Linux.
const BUFFER: usize = 4 * 1024 * 1024;

/// Ask for a larger buffer in each direction. A smaller one still works, so a
/// refusal is not an error. macOS refuses a request above its ceiling and
/// Linux reduces it, so step down until one is accepted.
fn grow(socket: &std::net::UdpSocket) {
    let socket = SockRef::from(socket);
    let sizes = || std::iter::successors(Some(BUFFER), |n| (*n > 512 * 1024).then_some(n / 2));
    if socket.recv_buffer_size().is_ok_and(|now| now < BUFFER) {
        let _ = sizes().any(|size| socket.set_recv_buffer_size(size).is_ok());
    }
    if socket.send_buffer_size().is_ok_and(|now| now < BUFFER) {
        let _ = sizes().any(|size| socket.set_send_buffer_size(size).is_ok());
    }
}

fn endpoint(
    socket: std::net::UdpSocket,
    server: Option<quinn::ServerConfig>,
) -> io::Result<quinn::Endpoint> {
    grow(&socket);
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        server,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

/// Like the socket of [`quinn::Endpoint::client`], dual-stack for IPv6.
pub(crate) fn client_socket(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into())?;
    let socket = socket.into();
    grow(&socket);
    Ok(socket)
}

pub(crate) fn client(addr: SocketAddr) -> io::Result<quinn::Endpoint> {
    endpoint(client_socket(addr)?, None)
}

pub(crate) fn server(config: quinn::ServerConfig, addr: SocketAddr) -> io::Result<quinn::Endpoint> {
    endpoint(std::net::UdpSocket::bind(addr)?, Some(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growing_never_shrinks_a_buffer() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sizes = || {
            let socket = SockRef::from(&socket);
            (
                socket.recv_buffer_size().unwrap(),
                socket.send_buffer_size().unwrap(),
            )
        };
        let before = sizes();
        grow(&socket);
        let after = sizes();
        assert!(after.0 >= before.0 && after.1 >= before.1);
        assert!(after.0 >= 256 * 1024, "{after:?}");
    }
}
