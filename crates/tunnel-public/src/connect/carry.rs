//! The bytes of an open connection, both ways, until it ends.

use std::{
    io,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::Sleep,
};

const BUFFER: usize = 32 * 1024;
/// How long a client that is done sending waits for more to come.
const QUIET_END: Duration = Duration::from_secs(5 * 60);
/// While nothing comes, how often to look whether there is still someone to
/// give it to.  A stream of HTTP/2 that was cancelled ends like one that is
/// done sending, and only writing tells them apart.
const LOOK: Duration = Duration::from_secs(15);
/// What a client still sends when the target has closed would reset its
/// connection, and the end of what it was sent could be lost on its way.  So
/// it is read for a while and thrown away.
const LINGER: Duration = Duration::from_secs(10);
/// For the writing half to learn that a stream was cancelled.  Both halves are
/// told at once, and each by a task of its own.
const TOLD_WITHIN: Duration = Duration::from_millis(20);

const TARGET_CLOSED: &str = "the target closed it";
const BOTH_CLOSED: &str = "the client closed it";

pub(super) struct Carried {
    pub sent: u64,
    pub received: u64,
    pub why: &'static str,
    /// Whether both sides were done.
    pub done: bool,
}

async fn one_way(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    count: &AtomicU64,
) -> io::Result<()> {
    let mut buffer = vec![0; BUFFER];
    loop {
        let Ok(length) = tokio::time::timeout(LOOK, from.read(&mut buffer)).await else {
            to.flush().await?;
            continue;
        };
        let length = length?;
        if length == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..length]).await?;
        to.flush().await?;
        count.fetch_add(length as u64, Ordering::Relaxed);
    }
}

/// Returns once `count` has not changed for a while.
async fn quiet(count: &AtomicU64) {
    let mut before = count.load(Ordering::Relaxed);
    loop {
        tokio::time::sleep(QUIET_END).await;
        let now = count.load(Ordering::Relaxed);
        if now == std::mem::replace(&mut before, now) {
            return;
        }
    }
}

/// A client whose stream of HTTP/2 is an error when it was cancelled, and not
/// the end: what came of it may be half a file.
struct Whole<C> {
    client: C,
    end: End,
}

enum End {
    NotYet,
    /// Until the writing half has been told.
    Seen(Pin<Box<Sleep>>),
    Meant,
}

impl<C: AsyncRead + AsyncWrite + Unpin> AsyncRead for Whole<C> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.end {
                End::NotYet => {
                    let before = buf.filled().len();
                    ready!(Pin::new(&mut self.client).poll_read(cx, buf))?;
                    if buf.filled().len() > before || buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    self.end = End::Seen(Box::pin(tokio::time::sleep(TOLD_WITHIN)));
                }
                End::Seen(told) => {
                    ready!(told.as_mut().poll(cx));
                    self.end = End::Meant;
                    if let Poll::Ready(Err(left)) = Pin::new(&mut self.client).poll_flush(cx) {
                        return Poll::Ready(Err(left));
                    }
                }
                End::Meant => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Whole<C> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.client).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_shutdown(cx)
    }
}

pub(super) async fn carry(
    client: impl AsyncRead + AsyncWrite,
    device: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ends: impl Future<Output = &'static str>,
) -> Carried {
    let (sent, received) = (AtomicU64::new(0), AtomicU64::new(0));
    let client = std::pin::pin!(client);
    let client = Whole {
        client,
        end: End::NotYet,
    };
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_device, mut to_device) = tokio::io::split(device);
    let both = async {
        let up = one_way(&mut from_client, &mut to_device, &sent);
        let down = one_way(&mut from_device, &mut to_client, &received);
        tokio::pin!(up, down);
        tokio::select! {
            // The device ends both ways when its target closes one.
            down = &mut down => match down {
                Ok(()) => TARGET_CLOSED,
                Err(_) => "it broke",
            },
            up = &mut up => match up {
                Err(_) => "the client left",
                Ok(()) => tokio::select! {
                    down = &mut down => match down {
                        Ok(()) => BOTH_CLOSED,
                        Err(_) => "the client left",
                    },
                    () = quiet(&received) => "the client closed it and nothing came",
                },
            },
        }
    };
    let why = tokio::select! {
        why = both => why,
        why = ends => why,
    };
    if why == TARGET_CLOSED {
        let mut unread = vec![0; BUFFER];
        let rest = async { while matches!(from_client.read(&mut unread).await, Ok(1..)) {} };
        let _ = tokio::time::timeout(LINGER, rest).await;
    }
    Carried {
        sent: sent.into_inner(),
        received: received.into_inner(),
        why,
        done: matches!(why, TARGET_CLOSED | BOTH_CLOSED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    /// One that ends its stream has sent all.  One that cancels it has not, and
    /// the target must not be told that it has.
    #[tokio::test]
    async fn a_cancelled_stream_of_http2_is_not_the_end_of_an_upload() {
        for cancelled in [false, true] {
            let (near, far) = tokio::io::duplex(64 * 1024);
            let (mut device, mut target) = tokio::io::duplex(1024);
            let (upgrades, mut opened) = tokio::sync::mpsc::unbounded_channel();
            let service = hyper::service::service_fn(move |request: hyper::Request<_>| {
                let _ = upgrades.send(hyper::upgrade::on(request));
                let body = http_body_util::Empty::<Bytes>::new();
                std::future::ready(Ok::<_, std::convert::Infallible>(hyper::Response::new(
                    body,
                )))
            });
            let server = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            tokio::spawn(server.serve_connection(TokioIo::new(near), service));
            let (mut requests, connection) = h2::client::handshake(far).await.unwrap();
            tokio::spawn(connection);
            let request = hyper::Request::connect("files.test:22").body(()).unwrap();
            let (answer, mut stream) = requests.send_request(request, false).unwrap();
            assert!(answer.await.unwrap().status().is_success());
            let client = TokioIo::new(opened.recv().await.unwrap().await.unwrap());
            let carried = tokio::spawn(async move {
                carry(client, &mut device, std::future::pending()).await.why
            });
            stream.send_data("half".into(), false).unwrap();
            let mut got = [0; 4];
            target.read_exact(&mut got).await.unwrap();
            if cancelled {
                stream.send_reset(h2::Reason::CANCEL);
                let carried = tokio::time::timeout(Duration::from_secs(10), carried);
                assert_eq!(carried.await.unwrap().unwrap(), "the client left");
            } else {
                stream.send_data(Bytes::new(), true).unwrap();
                assert_eq!(target.read(&mut got).await.unwrap(), 0);
                drop(target);
                assert_eq!(carried.await.unwrap(), BOTH_CLOSED);
            }
        }
    }

    #[tokio::test]
    async fn a_client_that_is_done_still_gets_its_answer() {
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, mut target) = tokio::io::duplex(64);
        let client = async {
            client.write_all(b"question").await.unwrap();
            client.shutdown().await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            answer
        };
        let target = async {
            let mut question = Vec::new();
            target.read_to_end(&mut question).await.unwrap();
            assert_eq!(question, b"question");
            target.write_all(&[1; 1000]).await.unwrap();
            drop(target);
        };
        let carried = carry(near, &mut far, std::future::pending());
        let (answer, (), carried) = tokio::join!(client, target, carried);
        assert_eq!(answer.len(), 1000);
        assert_eq!((carried.sent, carried.received), (8, 1000));
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_client_still_sends_is_read_after_the_target_closed() {
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, target) = tokio::io::duplex(64);
        drop(target);
        let carried =
            tokio::spawn(async move { carry(near, &mut far, std::future::pending()).await });
        assert_eq!(client.read(&mut [0; 8]).await.unwrap(), 0);
        client.write_all(&[1; 1000]).await.unwrap();
        drop(client);
        assert_eq!(carried.await.unwrap().why, TARGET_CLOSED);
    }

    #[tokio::test(start_paused = true)]
    async fn it_ends_when_it_must() {
        let (_client, near) = tokio::io::duplex(64);
        let (mut far, _target) = tokio::io::duplex(64);
        let ends = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            "over"
        };
        assert_eq!(carry(near, &mut far, ends).await.why, "over");
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_ever_for_a_target_that_does_not_end() {
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, _target) = tokio::io::duplex(64);
        client.shutdown().await.unwrap();
        let carried = carry(near, &mut far, std::future::pending()).await;
        assert_eq!(carried.why, "the client closed it and nothing came");
    }
}
