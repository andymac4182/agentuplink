use std::{
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

use crate::control::Control;

/// A [`TcpStream`] that watches its own slow start. Every read, write, flush
/// and shutdown goes straight to the socket. It keeps no data, no second
/// descriptor and no task.
#[derive(Debug)]
pub struct StartStream {
    inner: TcpStream,
    /// `None` once there is nothing left to decide.
    control: Option<Box<Control>>,
}

impl StartStream {
    pub(crate) fn new(inner: TcpStream, control: Option<Box<Control>>) -> Self {
        Self { inner, control }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }

    /// The socket itself, for its options. Do not write to it.
    pub fn get_ref(&self) -> &TcpStream {
        &self.inner
    }

    /// The wrapper may still read or change the socket's algorithm. It is
    /// false from the start with [`crate::Mode::System`].
    pub fn is_watched(&self) -> bool {
        self.control.is_some()
    }

    fn write_with(
        &mut self,
        write: impl FnOnce(Pin<&mut TcpStream>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let Some(control) = &mut self.control
            && !control.before_write(&self.inner)
        {
            self.control = None;
        }
        let result = write(Pin::new(&mut self.inner));
        if let (Some(control), Poll::Ready(Ok(count))) = (&mut self.control, &result) {
            control.written += *count as u64;
        }
        result
    }
}

impl AsyncRead for StartStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Some(control) = &mut this.control {
            control.heard |= buf.filled().len() > before;
        }
        result
    }
}

impl AsyncWrite for StartStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().write_with(|inner| inner.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .write_with(|inner| inner.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "stream_tests.rs"]
mod tests;
