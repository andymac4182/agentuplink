//! A local multiplexed caller can briefly exhaust the Mac's network buffers
//! (M6-C513). Wait only after a refused raw TCP write. TLS owns every unsent
//! byte. This adapter never buffers or replays a record or a request.

use std::{
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use rustix::io::Errno;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Sleep, sleep},
};

pub(super) fn is_consumer(listener: &str, peer: SocketAddr) -> bool {
    listener == "consumer" && peer.ip().to_canonical().is_loopback()
}

pub(super) struct Loopback<S> {
    io: S,
    state: WriteState,
}

enum WriteState {
    Ready { waits: u8 },
    Waiting { waits: u8, timer: Pin<Box<Sleep>> },
}

impl<S: Unpin> Loopback<S> {
    pub(super) fn new(io: S) -> Self {
        Self {
            io,
            state: WriteState::Ready { waits: 0 },
        }
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        mut send: impl FnMut(Pin<&mut S>, &mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        loop {
            match &mut self.state {
                WriteState::Waiting { waits, timer } => {
                    ready!(timer.as_mut().poll(cx));
                    self.state = WriteState::Ready { waits: *waits };
                }
                WriteState::Ready { waits } => {
                    // Ordinary socket backpressure keeps the wait count. Report
                    // even a partial write immediately and start fresh on progress.
                    let result = ready!(send(Pin::new(&mut self.io), cx));
                    if let Err(error) = &result
                        && Errno::from_io_error(error) == Some(Errno::NOBUFS)
                        && *waits < 4
                    {
                        // 1, 2, 4, 8 ms. Only allocate a timer on ENOBUFS.
                        let delay = Duration::from_millis(1 << *waits);
                        self.state = WriteState::Waiting {
                            waits: *waits + 1,
                            timer: Box::pin(sleep(delay)),
                        };
                    } else {
                        if *waits != 0 {
                            tracing::debug!(
                                waits = *waits,
                                progressed = matches!(result, Ok(n) if n > 0),
                                "loopback TCP write after buffer pressure"
                            );
                        }
                        self.state = WriteState::Ready { waits: 0 };
                        return Poll::Ready(result);
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Loopback<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Loopback<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, |io, cx| io.poll_write(cx, buf))
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, |io, cx| io.poll_write_vectored(cx, bufs))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::{Instant, timeout},
    };

    #[test]
    fn only_loopback_consumer_peers_are_eligible() {
        for (listener, addr, expected) in [
            ("consumer", "127.0.0.1:443", true),
            ("consumer", "[::1]:443", true),
            ("consumer", "[::ffff:127.0.0.1]:443", true),
            ("consumer", "[::ffff:192.0.2.1]:443", false),
            ("consumer", "192.0.2.1:443", false),
            ("device", "127.0.0.1:443", false),
            ("unnamed", "[::1]:443", false),
        ] {
            assert_eq!(is_consumer(listener, addr.parse().unwrap()), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_four_timed_waits_and_no_extra_attempt_on_pending() {
        for (refusals, expected_ms) in [(0, 0), (1, 1), (2, 3), (3, 7), (4, 15), (5, 15)] {
            let mut socket = Loopback::new(());
            let start = Instant::now();
            let mut attempts = 0;
            let mut pending = false;
            let result = std::future::poll_fn(|cx| {
                socket.poll_send(cx, |_, cx| {
                    // Exercise Pending between attempts. It must neither
                    // reset the limit nor consume a retry.
                    pending = !pending;
                    if pending {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    attempts += 1;
                    if attempts <= refusals {
                        Poll::Ready(Err(Errno::NOBUFS.into()))
                    } else {
                        Poll::Ready(Ok(1))
                    }
                })
            })
            .await;
            assert_eq!(start.elapsed(), Duration::from_millis(expected_ms));
            assert_eq!(attempts, (refusals + 1).min(5));
            if refusals == 5 {
                assert_eq!(
                    Errno::from_io_error(&result.unwrap_err()),
                    Some(Errno::NOBUFS)
                );
            } else {
                assert_eq!(result.unwrap(), 1);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_write_keeps_no_bytes_and_reads_continually_progress() {
        let (io, mut peer) = tokio::io::duplex(8);
        let mut socket = Loopback::new(io);
        let mut attempts = 0;
        let refused = std::future::poll_fn(|cx| {
            socket.poll_send(cx, |_, _| {
                attempts += 1;
                Poll::Ready(Err(Errno::NOBUFS.into()))
            })
        });
        assert!(timeout(Duration::from_millis(2), refused).await.is_err());
        assert_eq!(attempts, 2);
        peer.write_all(b"a").await.unwrap();
        assert_eq!(socket.read_u8().await.unwrap(), b'a');
        assert!(matches!(socket.state, WriteState::Waiting { waits: 2, .. }));
        // A different buffer can be presented on the next poll.
        let data = [IoSlice::new(b"x"), IoSlice::new(b"y")];
        assert_eq!(socket.is_write_vectored(), socket.io.is_write_vectored());
        assert_eq!(socket.write_vectored(&data).await.unwrap(), 2);
        assert!(matches!(socket.state, WriteState::Ready { waits: 0 }));
        socket.write_all(b"z").await.unwrap();
        socket.flush().await.unwrap();
        socket.shutdown().await.unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"xyz");
    }

    #[tokio::test(start_paused = true)]
    async fn partial_progress_resets_budget_and_other_errors_propagate() {
        let mut socket = Loopback::new(());
        for end in [Ok(2), Err(Errno::PIPE)] {
            let mut count = 0;
            let started = Instant::now();
            let result = std::future::poll_fn(|cx| {
                socket.poll_send(cx, |_, _| {
                    count += 1;
                    match count {
                        1..=4 => Poll::Ready(Err(Errno::NOBUFS.into())),
                        5 => Poll::Ready(end.map_err(Into::into)),
                        _ => panic!("repeated a partial write or fatal error"),
                    }
                })
            })
            .await;
            assert_eq!(started.elapsed(), Duration::from_millis(15));
            assert_eq!(result.map_err(|e| Errno::from_io_error(&e).unwrap()), end);
        }
    }
}
