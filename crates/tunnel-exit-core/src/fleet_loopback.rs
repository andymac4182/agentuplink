//! Device sockets for the opt-in, single-host fleet fixture. A large
//! WebSocket trial needs two source ports per exit, more than the default
//! ephemeral range on macOS. Bind only on loopback, for the fixture's exact
//! numeric loopback destination. Neither host settings nor TLS change.

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::net::{TcpSocket, TcpStream};

// Default ephemeral ports start at 49152 on macOS. Leave low service
// ports out, and never take a port already in use.
const FIRST: u16 = 4096;
const COUNT: usize = 49152 - FIRST as usize;
static FLEET: OnceLock<Ports> = OnceLock::new();

struct Ports {
    relay: u16,
    next: AtomicUsize,
}

/// Set once in a synthetic exit worker, before opening any WebSockets.
/// Consecutive workers start in separate parts of the port range.
pub fn configure(relay: u16, first_exit: usize) -> io::Result<()> {
    FLEET
        .set(Ports {
            relay,
            next: AtomicUsize::new(first_exit.wrapping_mul(2)),
        })
        .map_err(|_| io::Error::other("fleet source ports already configured"))
}

impl Ports {
    fn bind(&self) -> io::Result<TcpSocket> {
        let socket = TcpSocket::new_v4()?;
        for _ in 0..COUNT {
            let index = self.next.fetch_add(1, Ordering::Relaxed) % COUNT;
            let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, FIRST + index as u16);
            match socket.bind(source.into()) {
                Ok(()) => return Ok(socket),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "fleet source ports exhausted",
        ))
    }
}

pub(super) async fn connect(addr: Ipv4Addr, port: u16) -> io::Result<TcpStream> {
    let dest = SocketAddrV4::new(addr, port);
    match FLEET.get() {
        Some(ports) if addr == Ipv4Addr::LOCALHOST && port == ports.relay => {
            ports.bind()?.connect(dest.into()).await
        }
        _ => TcpStream::connect(dest).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn skips_ports_in_use_without_reusing_the_bound_socket() {
        let ports = Ports {
            relay: 0,
            next: AtomicUsize::new(COUNT - 1),
        };
        let held = ports.bind().unwrap();
        let taken = held.local_addr().unwrap();
        ports
            .next
            .store(usize::from(taken.port() - FIRST), Ordering::Relaxed);
        let next = ports.bind().unwrap().local_addr().unwrap();
        assert_eq!(next.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(taken, next);
        assert!((FIRST..49152).contains(&next.port()));
    }
}
