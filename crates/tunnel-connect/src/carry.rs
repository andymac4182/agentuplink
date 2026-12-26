//! The bytes of an open connection, both ways, until it ends.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::watch,
    time::{Instant, Sleep, sleep_until, timeout},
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
/// told at once, and that one through a task of its own.  A client that ends its
/// upload and cancels the stream within this time is taken for one that broke
/// it off, so it is short.
const TOLD_WITHIN: Duration = Duration::from_millis(5);
/// How often the tasks that are due run first, on a relay that is busy.
const TURNS: u8 = 3;

/// How long either end may take nothing of what is there for it.  It may only
/// be slow, or a laptop that sleeps; but nobody else gets its place meanwhile.
/// The tunnel waits as long for the device.
const STALL: Duration = Duration::from_secs(10 * 60);

const TARGET_CLOSED: &str = "the target closed it";
const BOTH_CLOSED: &str = "the client closed it";
const STALLED: &str = "one end took nothing for too long";

/// One way of a connection, as it goes.
struct Way {
    bytes: u64,
    /// Since when there has been nothing to carry; `None` while there is.
    waits: Option<Instant>,
}

impl Way {
    fn begin() -> watch::Sender<Self> {
        watch::Sender::new(Self {
            bytes: 0,
            waits: Some(Instant::now()),
        })
    }
}

/// How a connection went.
pub struct Carried {
    pub sent: u64,
    pub received: u64,
    pub why: &'static str,
    /// Whether both sides were done.
    pub done: bool,
}

/// Give the other end [`STALL`] for one step.
async fn taken<T>(step: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(STALL, step).await?
}

async fn one_way(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    way: &watch::Sender<Way>,
) -> io::Result<()> {
    let mut buffer = vec![0; BUFFER];
    loop {
        let Ok(length) = timeout(LOOK, from.read(&mut buffer)).await else {
            // Time that the other end takes is not time without anything new.
            let since = way.borrow().waits.unwrap_or_else(Instant::now);
            let began = Instant::now();
            way.send_modify(|way| way.waits = None);
            taken(to.flush()).await?;
            way.send_modify(|way| way.waits = Some(since + began.elapsed()));
            continue;
        };
        let mut left = &buffer[..length?];
        // Also for the end: it, and what still goes before it, may wait for
        // the other end to take it.
        way.send_modify(|way| way.waits = None);
        if left.is_empty() {
            return taken(to.shutdown()).await;
        }
        while !left.is_empty() {
            let length = taken(to.write(left)).await?;
            if length == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            left = &left[length..];
            way.send_modify(|way| way.bytes += length as u64);
        }
        taken(to.flush()).await?;
        way.send_modify(|way| way.waits = Some(Instant::now()));
    }
}

/// Returns once a way has waited [`QUIET_END`] for something to carry, counted
/// from now at the earliest.  While what came is still on its way to the other
/// end, that end has its own time, [`STALL`].
async fn quiet(way: &watch::Sender<Way>) {
    let began = Instant::now();
    let mut way = way.subscribe();
    loop {
        let waits = way.borrow_and_update().waits;
        let end = async {
            match waits {
                Some(since) => sleep_until(since.max(began) + QUIET_END).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = end => return,
            _ = way.changed() => {}
        }
    }
}

/// What an error says about a connection.
fn broken(error: &io::Error, otherwise: &'static str) -> &'static str {
    if error.kind() == io::ErrorKind::TimedOut {
        STALLED
    } else {
        otherwise
    }
}

/// A client over plain HTTP/2, whose stream is an error when it was cancelled,
/// and not the end: what came of it may be half a file.  hyper reads both as the
/// end.  In every other form a stream that breaks off is an error already.
pub(crate) struct Whole<C> {
    client: C,
    end: End,
}

impl<C> Whole<C> {
    pub(crate) const fn new(client: C) -> Self {
        Self {
            client,
            end: End::NotYet,
        }
    }
}

/// Whether the client cancelled its stream.  When its connection is lost, the
/// reading half says so by itself.
fn is_cancelled(error: &io::Error) -> bool {
    let mut cause = error
        .get_ref()
        .map(|error| error as &(dyn std::error::Error + 'static));
    while let Some(error) = cause {
        if let Some(error) = error.downcast_ref::<h2::Error>() {
            // The two that hyper reads as the end.
            return matches!(
                error.reason(),
                Some(h2::Reason::CANCEL | h2::Reason::NO_ERROR)
            );
        }
        cause = error.source();
    }
    false
}

enum End {
    NotYet,
    /// Until the writing half has been told.
    Seen(Pin<Box<Sleep>>, u8),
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
                    self.end = End::Seen(Box::pin(tokio::time::sleep(TOLD_WITHIN)), TURNS);
                }
                End::Seen(told, turns) => {
                    ready!(told.as_mut().poll(cx));
                    if *turns > 0 {
                        *turns -= 1;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    self.end = End::Meant;
                    if let Poll::Ready(Err(left)) = Pin::new(&mut self.client).poll_flush(cx)
                        && is_cancelled(&left)
                    {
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

/// Carry a client's bytes to the device and back until one of them, or
/// `ends`, is the end.  A stream that is not [`Carried::done`] has to be
/// [aborted](tunnel_connector::TunnelIo::abort).
pub async fn carry(
    client: impl AsyncRead + AsyncWrite,
    device: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ends: impl Future<Output = &'static str>,
) -> Carried {
    let (sent, received) = (Way::begin(), Way::begin());
    let client = std::pin::pin!(client);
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
                Err(error) => broken(&error, "it broke"),
            },
            up = &mut up => match up {
                Err(error) => broken(&error, "the client left"),
                Ok(()) => tokio::select! {
                    down = &mut down => match down {
                        Ok(()) => BOTH_CLOSED,
                        Err(error) => broken(&error, "the client left"),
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
        sent: sent.borrow().bytes,
        received: received.borrow().bytes,
        why,
        done: matches!(why, TARGET_CLOSED | BOTH_CLOSED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    /// A device that notes whether its target was told of an end.
    struct Told(tokio::io::DuplexStream, Arc<AtomicBool>);

    impl AsyncRead for Told {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Told {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.1.store(true, Ordering::SeqCst);
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    enum Leaves {
        ByCancelling,
        ByClosing,
    }

    /// Whether the target of an upload over HTTP/2 is told that it is whole.
    /// The client `ends` its stream or not, and leaves at once.
    async fn is_told_of_the_end(ends: bool, leaves: Leaves) -> bool {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (device, mut target) = tokio::io::duplex(1024);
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
        let (mut requests, mut connection) = h2::client::handshake(far).await.unwrap();
        let (close, mut closing) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            tokio::select! {
                _ = &mut connection => {}
                _ = &mut closing => {
                    // What was said before goes out first.
                    let sent = &mut std::task::Context::from_waker(std::task::Waker::noop());
                    let _ = Pin::new(&mut connection).poll(sent);
                }
            }
        });
        let request = hyper::Request::connect("files.test:22").body(()).unwrap();
        let (answer, mut stream) = requests.send_request(request, false).unwrap();
        assert!(answer.await.unwrap().status().is_success());
        let client = TokioIo::new(opened.recv().await.unwrap().await.unwrap());
        let told = Arc::new(AtomicBool::new(false));
        let mut device = Told(device, told.clone());
        let carried = tokio::spawn(async move {
            let client = Whole::new(client);
            carry(client, &mut device, std::future::pending()).await.why
        });
        stream.send_data("half".into(), false).unwrap();
        let mut got = [0; 4];
        target.read_exact(&mut got).await.unwrap();
        if ends {
            stream.send_data(Bytes::new(), true).unwrap();
        }
        match leaves {
            Leaves::ByCancelling => stream.send_reset(h2::Reason::CANCEL),
            Leaves::ByClosing => close.send(()).unwrap(),
        }
        // An end for it, in either case.
        let end = tokio::time::timeout(Duration::from_secs(10), target.read(&mut got));
        assert_eq!(end.await.unwrap().unwrap(), 0);
        carried.abort();
        told.load(Ordering::SeqCst)
    }

    /// One that cancels its stream has not sent all, and the target must not be
    /// told that it has.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_stream_of_http2_is_not_the_end_of_an_upload() {
        for _ in 0..5 {
            assert!(!is_told_of_the_end(false, Leaves::ByCancelling).await);
        }
    }

    /// One that has ended its upload has sent all, however soon its connection
    /// is gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_upload_that_ended_is_whole_though_its_client_leaves() {
        for _ in 0..20 {
            assert!(is_told_of_the_end(true, Leaves::ByClosing).await);
            assert!(!is_told_of_the_end(false, Leaves::ByClosing).await);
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

    /// It goes on sending, as a client that still answers pings does.
    #[tokio::test(start_paused = true)]
    async fn an_end_that_takes_nothing_loses_its_place_and_no_other_does() {
        let started = tokio::time::Instant::now();
        let (stalled, near) = tokio::io::duplex(64);
        let (mut far, target) = tokio::io::duplex(64);
        let (_unread, mut sending) = tokio::io::split(stalled);
        let (mut reading, mut endless) = tokio::io::split(target);
        tokio::spawn(async move { while endless.write_all(&[1; 64]).await.is_ok() {} });
        tokio::spawn(async move { while matches!(reading.read(&mut [0; 64]).await, Ok(1..)) {} });
        tokio::spawn(async move {
            while sending.write_all(b"still here").await.is_ok() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        let (mut client, other) = tokio::io::duplex(64);
        let (mut its_far, mut its_target) = tokio::io::duplex(64);
        let healthy =
            tokio::spawn(async move { carry(other, &mut its_far, std::future::pending()).await });

        let carried = timeout(2 * STALL, carry(near, &mut far, std::future::pending()))
            .await
            .expect("it ends");
        assert_eq!((carried.why, carried.done), (STALLED, false));
        let lasted = started.elapsed();
        assert!(lasted >= STALL && lasted < STALL + LOOK, "{lasted:?}");

        client.write_all(b"question").await.unwrap();
        let mut question = [0; 8];
        its_target.read_exact(&mut question).await.unwrap();
        assert_eq!(&question, b"question");
        assert!(!healthy.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_that_takes_nothing_ends_it_too() {
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, _target) = tokio::io::duplex(64);
        tokio::spawn(async move { while client.write_all(&[1; 64]).await.is_ok() {} });
        let carried = timeout(2 * STALL, carry(near, &mut far, std::future::pending()))
            .await
            .expect("it ends");
        assert_eq!((carried.sent, carried.why), (64, STALLED));
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_more_starts_again_with_what_comes() {
        let started = tokio::time::Instant::now();
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, mut target) = tokio::io::duplex(64);
        client.shutdown().await.unwrap();
        let answer = Duration::from_secs(4 * 60);
        tokio::spawn(async move {
            tokio::time::sleep(answer).await;
            target.write_all(b"more").await.unwrap();
            std::future::pending::<()>().await;
        });
        let carried = carry(near, &mut far, std::future::pending()).await;
        assert_eq!(carried.received, 4);
        let lasted = started.elapsed();
        assert!(lasted >= answer + QUIET_END && lasted < answer + QUIET_END + LOOK);
    }

    /// Its answer is there and it is only slow to take it.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_is_done_may_take_its_answer_slowly() {
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, mut target) = tokio::io::duplex(64);
        client.shutdown().await.unwrap();
        let sent: Vec<u8> = (0..200 * 1024_u32).map(|at| at as u8).collect();
        let answer = sent.clone();
        tokio::spawn(async move { target.write_all(&answer).await });
        let carried =
            tokio::spawn(async move { carry(near, &mut far, std::future::pending()).await });
        let mut received = Vec::new();
        for part in [1, 100 * 1024] {
            tokio::time::sleep(QUIET_END + Duration::from_secs(1)).await;
            let mut taken = vec![0; part];
            client.read_exact(&mut taken).await.unwrap();
            received.extend(taken);
        }
        client.read_to_end(&mut received).await.unwrap();
        assert!(received == sent, "{} bytes", received.len());
        let carried = carried.await.unwrap();
        assert_eq!((carried.why, carried.done), (BOTH_CLOSED, true));
    }

    /// A client over HTTP/2 that is done sending and gives no credit yet.  What
    /// came for it has left the relay as far as the relay can see, and is not
    /// with it: the end can only be told once it is.
    #[tokio::test(start_paused = true)]
    async fn an_answer_and_its_end_wait_for_a_client_without_credit() {
        for late in [QUIET_END, STALL] {
            for credit_at in [late - Duration::from_secs(1), late + Duration::from_secs(1)] {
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
                let (mut requests, mut connection) = h2::client::Builder::new()
                    .initial_window_size(0)
                    .handshake::<_, Bytes>(far)
                    .await
                    .unwrap();
                let (credit, credited) = tokio::sync::oneshot::channel::<()>();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = &mut connection => return,
                        _ = credited => connection.set_initial_window_size(1024).unwrap(),
                    }
                    let _ = connection.await;
                });
                let request = hyper::Request::connect("files.test:22").body(()).unwrap();
                let (answer, mut stream) = requests.send_request(request, false).unwrap();
                let mut answer = answer.await.unwrap().into_body();
                let client = TokioIo::new(opened.recv().await.unwrap().await.unwrap());
                let carried = tokio::spawn(async move {
                    carry(Whole::new(client), &mut device, std::future::pending()).await
                });
                stream.send_data("ask".into(), true).unwrap();
                let mut asked = Vec::new();
                target.read_to_end(&mut asked).await.unwrap();
                target.write_all(b"yes").await.unwrap();
                drop(target);
                tokio::time::sleep(credit_at).await;
                if credit_at > STALL {
                    let carried = carried.await.unwrap();
                    assert_eq!((carried.why, carried.done), (STALLED, false));
                    continue;
                }
                assert!(!carried.is_finished(), "ended before {credit_at:?}");
                credit.send(()).unwrap();
                let mut got = Vec::new();
                while let Some(part) = answer.data().await {
                    got.extend_from_slice(&part.unwrap());
                }
                assert_eq!(got, b"yes");
                let carried = carried.await.unwrap();
                assert_eq!((carried.why, carried.done), (BOTH_CLOSED, true));
                assert_eq!((carried.sent, carried.received), (3, 3));
            }
        }
    }

    /// One whose end takes a while to be taken.
    struct Closes(tokio::io::DuplexStream, Pin<Box<Sleep>>);

    impl AsyncRead for Closes {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Closes {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.1.as_mut().poll(cx));
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    /// In either direction, telling the end has the time of a write.
    #[tokio::test(start_paused = true)]
    async fn an_end_has_as_long_as_a_write() {
        let second = Duration::from_secs(1);
        for (takes, done) in [
            (QUIET_END + second, true),
            (STALL - second, true),
            (STALL + second, false),
        ] {
            // The client's end, for a target that said nothing at all.
            let (mut client, near) = tokio::io::duplex(64);
            let near = Closes(near, Box::pin(tokio::time::sleep(takes)));
            let (mut far, target) = tokio::io::duplex(64);
            client.shutdown().await.unwrap();
            drop(target);
            let carried = carry(near, &mut far, std::future::pending()).await;
            assert_eq!(carried.done, done, "{takes:?}: {}", carried.why);
            // The target's, for a client that is done.
            let (mut client, near) = tokio::io::duplex(64);
            let (far, mut target) = tokio::io::duplex(64);
            let mut far = Closes(far, Box::pin(tokio::time::sleep(takes)));
            client.shutdown().await.unwrap();
            let target = tokio::spawn(async move {
                let end = target.read(&mut [0; 8]).await;
                drop(target);
                end.unwrap()
            });
            let carried = carry(near, &mut far, std::future::pending()).await;
            assert_eq!(carried.done, done, "{takes:?}: {}", carried.why);
            drop(far);
            assert_eq!(target.await.unwrap(), 0);
        }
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
