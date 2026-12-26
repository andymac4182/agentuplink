//! Bounded HTTP/1 idle senders owned by one configured HTTP export.
//! There is no request queue here. A miss or busy actor just means dialing.
//! No request, header, credential, or body is retained in an idle entry.
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper::{body::Incoming, client::conn::http1::SendRequest};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::Instant,
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tunnel_http_bridge::ChannelBody;

use super::destination::ApprovedAddresses;
use crate::m2_runtime::HttpPoolScope;

const MAX_IDLE: usize = 64;
const IDLE_FOR: Duration = Duration::from_secs(2);
const MAX_AGE: Duration = Duration::from_secs(60);
const MAX_EXCHANGES: usize = 8_192;

/// The scope binds session, grant revision, tenant, caller, device and
/// service. An export's candidate table and configured Host are immutable.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Key {
    pub scope: HttpPoolScope,
    pub candidate: usize,
}

/// A sender has exactly one owner. Dropping an incomplete exchange aborts
/// its HTTP driver too, including when the bridge abandons the handler.
pub(super) struct Connection {
    pub sender: SendRequest<ChannelBody>,
    pub address: SocketAddr,
    pub driver: AbortOnDropHandle<()>,
    pub created: Instant,
    pub exchanges: usize,
    /// How many bytes the service has sent on it.
    pub received: Received,
}

/// A count that only its connection adds to.
#[derive(Clone, Default)]
pub(super) struct Received(Arc<AtomicU64>);

impl Received {
    pub(super) fn bytes(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    pub(super) fn on<S>(&self, stream: S) -> Counted<S> {
        Counted {
            stream,
            received: self.clone(),
        }
    }
}

/// A stream that counts what is read from it.
pub(super) struct Counted<S> {
    stream: S,
    received: Received,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        let bytes = (buf.filled().len() - before) as u64;
        self.received.0.fetch_add(bytes, Ordering::Release);
        read
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Connection {
    fn viable(&self, now: Instant) -> bool {
        self.exchanges < MAX_EXCHANGES
            && now < self.created + MAX_AGE
            && !self.driver.is_finished()
            && !self.sender.is_closed()
    }
}

struct Idle {
    key: Key,
    connection: Connection,
    expires: Instant,
    // Count returned connections waiting in the mailbox too.
    _slot: OwnedSemaphorePermit,
}

enum Command {
    Return(Idle),
    Take(Key, oneshot::Sender<Option<Connection>>),
}

pub(super) struct Pool {
    slots: Arc<Semaphore>,
    actor: OnceLock<mpsc::Sender<Command>>,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(MAX_IDLE)),
            actor: OnceLock::new(),
        }
    }
}

impl Pool {
    pub(super) async fn take(&self, key: Key, approved: &ApprovedAddresses) -> Option<Connection> {
        let actor = self.actor.get()?;
        let (tx, rx) = oneshot::channel();
        actor.try_send(Command::Take(key, tx)).ok()?;
        let connection = rx.await.ok()??;
        // DNS may have changed while the connection was idle.
        (approved.contains(connection.address)
            && connection.viable(Instant::now())
            && connection.sender.is_ready())
        .then_some(connection)
    }

    fn put(&self, key: Key, mut connection: Connection) {
        connection.exchanges += 1;
        let now = Instant::now();
        // An early response can finish while hyper is still streaming the
        // upload. Do not park a connection with a live request body.
        if !connection.viable(now) || !connection.sender.is_ready() {
            return;
        }
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            return;
        };
        let actor = self.actor.get_or_init(|| {
            let (tx, rx) = mpsc::channel(MAX_IDLE * 2);
            tokio::spawn(own_idle(rx));
            tx
        });
        let _ = actor.try_send(Command::Return(Idle {
            key,
            expires: (now + IDLE_FOR).min(connection.created + MAX_AGE),
            connection,
            _slot: slot,
        }));
    }
}

async fn own_idle(mut rx: mpsc::Receiver<Command>) {
    let mut idle = Vec::<Idle>::with_capacity(MAX_IDLE);
    loop {
        let next = idle.iter().map(|entry| entry.expires).min();
        let message = if let Some(at) = next {
            tokio::time::timeout_at(at, rx.recv()).await
        } else {
            Ok(rx.recv().await)
        };
        let now = Instant::now();
        idle.retain(|entry| now < entry.expires && entry.connection.viable(now));
        match message {
            Err(_) => continue,
            Ok(None) => return,
            Ok(Some(Command::Take(key, reply))) => {
                let found = idle
                    .iter()
                    .rposition(|entry| entry.key == key && entry.connection.sender.is_ready());
                let _ = reply.send(found.map(|index| idle.swap_remove(index).connection));
            }
            Ok(Some(Command::Return(entry))) => {
                if now < entry.expires && entry.connection.viable(now) {
                    idle.push(entry);
                }
            }
        }
    }
}

/// Do not make the sender available at response head. Wait for clean EOF
/// and let hyper's readiness check fence the upload direction as well.
pub(super) struct ResponseBody {
    body: Incoming,
    connection: Option<Connection>,
    destination: Option<(Arc<Pool>, Key)>,
    cancelled: CancellationToken,
}

impl ResponseBody {
    pub(super) fn new(
        body: Incoming,
        connection: Connection,
        destination: Option<(Arc<Pool>, Key)>,
        cancelled: CancellationToken,
    ) -> Self {
        Self {
            body,
            connection: Some(connection),
            destination,
            cancelled,
        }
    }

    fn complete(&mut self) {
        if let Some(connection) = self.connection.take()
            && let Some((pool, key)) = self.destination.take()
            && !self.cancelled.is_cancelled()
        {
            pool.put(key, connection);
        }
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let frame = Pin::new(&mut this.body).poll_frame(cx);
        match &frame {
            Poll::Ready(None) => this.complete(),
            Poll::Ready(Some(Err(_))) => {
                this.connection.take();
            }
            Poll::Ready(Some(Ok(frame))) if !frame.is_data() => this.destination = None,
            _ => {}
        }
        frame
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

impl Drop for ResponseBody {
    fn drop(&mut self) {
        // A caller may stop polling at a known length, including a 204.
        if self.body.is_end_stream() {
            self.complete();
        }
    }
}
