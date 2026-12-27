//! Systems without per-socket algorithms and `sock_diag`.

use std::io;

use tokio::net::TcpStream;

use crate::{
    control::{Algorithm, Link},
    state::Sample,
    wire::Request,
};

pub(crate) fn probe() -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(crate) fn path_request(_: &TcpStream) -> io::Result<Request> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(crate) fn ask(_: &Request) -> io::Result<Sample> {
    Err(io::ErrorKind::Unsupported.into())
}

impl Link for TcpStream {
    fn is_cubic(&self) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn set(&self, _: Algorithm) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn lookup(&self, _: &mut Option<Request>) -> io::Result<Sample> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
