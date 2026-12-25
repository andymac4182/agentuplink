//! The Linux system calls, all through safe `rustix` functions.

use std::{io, net::Ipv4Addr, os::fd::AsFd};

use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType,
    netlink::{self, SocketAddrNetlink},
    recvfrom, send, socket_with, sockopt,
};
use tokio::net::TcpStream;

use crate::{
    control::{Algorithm, Link},
    state::Sample,
    wire::{NOT_FOUND, ReplyError, Request},
};

const CUBIC: &str = "cubic";
const RENO: &str = "reno";

/// Check on a spare socket that this process may set both algorithms, and
/// that the kernel answers lookups. A live socket is not used, because it
/// could not get back if CUBIC is refused.
pub(crate) fn probe() -> io::Result<()> {
    let spare = socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    sockopt::set_tcp_congestion(&spare, RENO)?;
    sockopt::set_tcp_congestion(&spare, CUBIC)?;
    if !is_cubic(&spare)? {
        return Err(io::Error::other("CUBIC could not be set again"));
    }
    // No socket has port 0, so the right answer is "not found".
    let nobody = (Ipv4Addr::LOCALHOST, 0).into();
    match Request::new(nobody, nobody, 0).map(|request| exchange(&request)) {
        Some(Ok(Err(ReplyError::Kernel(NOT_FOUND)))) => Ok(()),
        Some(Err(error)) => Err(error),
        _ => Err(io::Error::other("unexpected answer to a TCP state lookup")),
    }
}

impl Link for TcpStream {
    fn is_cubic(&self) -> io::Result<bool> {
        is_cubic(self)
    }

    fn set(&self, algorithm: Algorithm) -> io::Result<()> {
        let name = match algorithm {
            Algorithm::Cubic => CUBIC,
            Algorithm::Reno => RENO,
        };
        Ok(sockopt::set_tcp_congestion(self, name)?)
    }

    fn lookup(&self, request: &mut Option<Request>) -> io::Result<Sample> {
        let request = match request {
            Some(request) => request,
            None => {
                let cookie = sockopt::socket_cookie(self)?;
                let new = Request::new(self.local_addr()?, self.peer_addr()?, cookie)
                    .ok_or(io::ErrorKind::InvalidInput)?;
                request.insert(new)
            }
        };
        exchange(request)?.map_err(|error| match error {
            ReplyError::Kernel(number) => io::Error::from_raw_os_error(number),
            ReplyError::Short => io::Error::other("short reply"),
            ReplyError::Malformed => io::Error::other("malformed reply"),
            ReplyError::Other => io::Error::other("reply for another socket"),
        })
    }
}

fn is_cubic(socket: impl AsFd) -> io::Result<bool> {
    Ok(sockopt::tcp_congestion(socket)? == CUBIC)
}

/// One request and one reply on a new netlink socket. The kernel answers
/// before `send` returns, so nothing here waits.
fn exchange(request: &Request) -> io::Result<Result<Sample, ReplyError>> {
    let socket = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        Some(netlink::SOCK_DIAG),
    )?;
    if send(&socket, request.bytes(), SendFlags::DONTWAIT)? != request.bytes().len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    // One reply is about 400 bytes. A longer one is cut and then refused.
    let mut reply = [0; 2048];
    let (length, _, sender) = recvfrom(&socket, &mut reply, RecvFlags::DONTWAIT)?;
    // Port 0 is the kernel.
    if !sender.is_some_and(|sender| {
        SocketAddrNetlink::try_from(sender).is_ok_and(|sender| sender.pid() == 0)
    }) {
        return Err(io::Error::other("reply from another process"));
    }
    Ok(request.parse(&reply[..length]))
}

#[cfg(test)]
#[path = "linux_tests.rs"]
mod tests;
