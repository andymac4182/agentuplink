//! What an app may have open at the service.  Each request that is being
//! answered is a connection there, and a file of this program, of which the
//! system allows it only so many.  The way by the relay needs some of the
//! same, so an app whose answers never end is to hold up only itself.

use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll, ready},
    time::Duration,
};

use http::{Extensions, Uri};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::{
    client::legacy::connect::{CaptureConnection, Connected, Connection, HttpConnector},
    rt::TokioIo,
};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::timeout,
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tower_service::Service;

use crate::Fingerprint;

/// What macOS allows a program that did not ask for more.
pub(crate) const FEW_FILES: usize = 256;
/// Where the system has no such limit, or a far larger one.
const MOST_FILES: usize = 8192;

/// Of all apps together, when the program may open `files`.
pub(crate) const fn of_all(files: usize) -> usize {
    let files = if files > MOST_FILES {
        MOST_FILES
    } else {
        files
    };
    let share = files / 8 * 3;
    if share > 2 { share } else { 2 }
}

/// Of one app, over all of its connections.
pub(crate) const fn of_one_app(files: usize) -> usize {
    of_all(files) / 2
}

/// For a request to wait until another of its app is done.  Longer than a
/// connection is kept that no request uses.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });

/// So many of each app, whichever of its connections asks.
#[derive(Debug)]
pub(crate) struct Each {
    most: usize,
    /// Only of those that hold theirs.
    of: watch::Sender<HashMap<Fingerprint, Weak<Semaphore>>>,
}

impl Each {
    pub(crate) fn new(most: usize) -> Self {
        Self {
            most,
            of: watch::Sender::default(),
        }
    }

    pub(crate) fn of(&self, app: Fingerprint) -> Arc<Semaphore> {
        let mut its = Arc::new(Semaphore::new(self.most));
        self.of.send_modify(|of| {
            of.retain(|_, held| held.strong_count() > 0);
            match of.get(&app).and_then(Weak::upgrade) {
                Some(held) => its = held,
                None => drop(of.insert(app, Arc::downgrade(&its))),
            }
        });
        its
    }
}

#[derive(Debug)]
pub(crate) struct Shares {
    all: Arc<Semaphore>,
    each: Each,
}

impl Shares {
    /// For a program that may open `files`.
    pub(crate) fn new(files: usize) -> Self {
        Self {
            all: Arc::new(Semaphore::new(of_all(files))),
            each: Each::new(of_one_app(files)),
        }
    }

    /// The same for every connection of `app`.
    pub(crate) fn of(&self, app: Fingerprint) -> Share {
        Share {
            of_one: self.each.of(app),
            of_all: self.all.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Share {
    of_one: Arc<Semaphore>,
    of_all: Arc<Semaphore>,
}

impl Share {
    /// The app's own comes first, so whoever has all of that takes nothing from
    /// the others while it waits.
    async fn take(&self) -> Option<[OwnedSemaphorePermit; 2]> {
        let both = async {
            let of_one = self.of_one.clone().acquire_owned().await.ok()?;
            let of_all = self.of_all.clone().acquire_owned().await.ok()?;
            Some([of_one, of_all])
        };
        timeout(PATIENCE, both).await.ok()?
    }
}

/// No connection was free in time.
#[derive(Debug)]
pub(crate) struct Full;

impl std::fmt::Display for Full {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the app has too much open at once")
    }
}

impl std::error::Error for Full {}

/// Whether that is why a request failed.
pub(crate) fn is_full(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut next = Some(error);
    while let Some(error) = next {
        if error.is::<Full>() {
            return true;
        }
        next = error.source();
    }
    false
}

/// Connects to the service, as far as the app's share goes.
#[derive(Clone)]
pub(crate) struct Connector {
    pub(crate) http: HttpConnector,
    pub(crate) share: Share,
}

impl Service<Uri> for Connector {
    type Response = Held;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Held, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let (mut http, share) = (self.http.clone(), self.share.clone());
        Box::pin(async move {
            let taken = share.take().await.ok_or(Full)?;
            std::future::poll_fn(|cx| http.poll_ready(cx)).await?;
            let io = http.call(uri).await?;
            let stop = CancellationToken::new();
            // This HTTP/1 socket serves at most one request at a time.
            let (after, flush) = mpsc::channel(1);
            Ok(Held {
                io,
                _taken: taken,
                stopped: Box::pin(stop.clone().cancelled_owned()),
                upload: StopUpload { stop, after },
                flush,
            })
        })
    }
}

/// Only this connector puts this handle in the connection metadata.
#[derive(Clone, Debug)]
struct StopUpload {
    stop: CancellationToken,
    after: mpsc::Sender<oneshot::Sender<()>>,
}

/// Acknowledge the end of the request only after the HTTP/1 buffer drains.
pub(crate) fn after_flush(capture: &CaptureConnection, flushed: oneshot::Sender<()>) {
    if let Some(connection) = capture.connection_metadata().as_ref() {
        let mut extras = Extensions::new();
        connection.get_extras(&mut extras);
        if let Some(upload) = extras.get::<StopUpload>()
            && upload.after.try_send(flushed).is_err()
        {
            connection.poison();
            upload.stop.cancel();
        }
    }
}

/// The HTTP/1 driver can still be flushing a request to a stopped reader
/// after the app has cancelled it. Wake that socket even if the service
/// never reads again. A request waiting for a slot has no socket to stop.
pub(crate) fn cancel_upload(capture: &CaptureConnection) {
    if let Some(connection) = capture.connection_metadata().as_ref() {
        connection.poison();
        let mut extras = Extensions::new();
        connection.get_extras(&mut extras);
        if let Some(upload) = extras.get::<StopUpload>() {
            upload.stop.cancel();
        }
    }
}

/// A connection to the service, which gives its place back once it is closed.
#[derive(Debug)]
pub(crate) struct Held {
    io: TokioIo<TcpStream>,
    _taken: [OwnedSemaphorePermit; 2],
    upload: StopUpload,
    flush: mpsc::Receiver<oneshot::Sender<()>>,
    stopped: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl Held {
    fn writer(&mut self, cx: &mut Context<'_>) -> io::Result<Pin<&mut TokioIo<TcpStream>>> {
        if self.stopped.as_mut().poll(cx).is_ready() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(Pin::new(&mut self.io))
    }
}

impl Connection for Held {
    fn connected(&self) -> Connected {
        self.io.connected().extra(self.upload.clone())
    }
}

impl Read for Held {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl Write for Held {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        some: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer(cx)?.poll_write(cx, some)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pieces: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.writer(cx)?.poll_write_vectored(cx, pieces)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        if let Ok(flushed) = self.flush.try_recv()
            && flushed.send(()).is_err()
        {
            // The response ended first. Never pool this socket.
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
