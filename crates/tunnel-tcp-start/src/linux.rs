//! The Linux system calls, all through safe `rustix` functions.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    os::fd::AsFd,
    time::Duration,
};

use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType,
    netlink::{self, SocketAddrNetlink},
    recvfrom, send, socket_with, sockopt,
};
use tokio::net::TcpStream;

use crate::{
    control::{Algorithm, Link},
    state::Sample,
    wire::{ReplyError, Request},
};

const CUBIC: &str = "cubic";
const RENO: &str = "reno";

/// Check on a spare loopback connection that this process may set both
/// algorithms, and that the kernel reports the state of a real socket. A
/// device socket is not used, because it could not get back if CUBIC is
/// refused.
pub(crate) fn probe() -> io::Result<()> {
    probe_with(exchange)
}

fn probe_with(
    ask: impl FnOnce(&Request) -> io::Result<Result<Sample, ReplyError>>,
) -> io::Result<()> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    // The kernel completes this alone. The limit is for a host that filters
    // loopback.
    let spare =
        std::net::TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(1))?;
    sockopt::set_tcp_congestion(&spare, RENO)?;
    sockopt::set_tcp_congestion(&spare, CUBIC)?;
    if !is_cubic(&spare)? {
        return Err(io::Error::other("CUBIC could not be set again"));
    }
    // A kernel without TCP diagnostics says "not found" for every socket, so
    // only the state of a socket that exists proves anything.
    let request = request_for(&spare, spare.local_addr()?, spare.peer_addr()?)?;
    ask(&request)?.map(drop).map_err(reply_error)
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
            None => request.insert(path_request(self)?),
        };
        ask(request)
    }
}

/// Build a name without querying netlink on the connection setup path.
pub(crate) fn path_request(stream: &TcpStream) -> io::Result<Request> {
    request_for(stream, stream.local_addr()?, stream.peer_addr()?)
}

/// Ask about a connection by its name alone.
pub(crate) fn ask(request: &Request) -> io::Result<Sample> {
    exchange(request)?.map_err(reply_error)
}

fn request_for(socket: impl AsFd, local: SocketAddr, peer: SocketAddr) -> io::Result<Request> {
    let cookie = sockopt::socket_cookie(socket)?;
    Request::new(local, peer, cookie).ok_or(io::ErrorKind::InvalidInput.into())
}

fn reply_error(error: ReplyError) -> io::Error {
    match error {
        ReplyError::Kernel(number) => io::Error::from_raw_os_error(number),
        ReplyError::Short => io::Error::other("short reply"),
        ReplyError::Malformed => io::Error::other("malformed reply"),
        ReplyError::Other => io::Error::other("reply for another socket"),
    }
}

fn is_cubic(socket: impl AsFd) -> io::Result<bool> {
    Ok(sockopt::tcp_congestion(socket)? == CUBIC)
}

/// One request and one reply on a new netlink socket. The kernel answers
/// before `send` returns, so there is no wait for the reply.
///
/// `send` itself can wait on kernels before about 6.9. There a lookup takes a
/// lock of the whole host, and a dump of every socket, such as `ss -ta`, can
/// hold it. No flag prevents that.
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
