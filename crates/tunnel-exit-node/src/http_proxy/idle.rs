//! Bounded HTTP/1 idle senders owned by one configured HTTP export.
//! There is no request queue here. A miss or busy actor just means dialing.
//! No request, header, credential, or body is retained in an idle entry.
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use hyper::{body::Incoming, client::conn::http1::SendRequest};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    time::Instant,
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tunnel_http_bridge::ChannelBody;

use super::destination::ApprovedAddresses;
use crate::m2_runtime::HttpPoolScope;

const MAX_IDLE: usize = 64;
/// How long a connection is kept when nobody says how long.
const IDLE_FOR: Duration = Duration::from_secs(2);
/// The longest that a service can be asked, or can ask, to be kept.
pub(super) const MAX_KEEP_SECONDS: u8 = 60;
const MAX_AGE: Duration = Duration::from_secs(MAX_KEEP_SECONDS as u64);
const MAX_EXCHANGES: usize = 8_192;

/// How long the exit keeps a connection after this answer. The owner's
/// `setting` holds, but not past what the service says in `Keep-Alive`. Zero
/// keeps none.
///
/// A service closes at the end of its time without asking, and a request that
/// is on its way then is lost. So the exit stops a second earlier.
pub(super) fn keep_for(setting: Option<u8>, headers: &HeaderMap) -> Duration {
    let service = service_keeps(headers).map(|kept| kept - Duration::from_secs(1));
    match (
        setting.map(|seconds| Duration::from_secs(seconds.into())),
        service,
    ) {
        (Some(setting), Some(service)) => setting.min(service),
        (Some(setting), None) => setting,
        (None, Some(service)) => service,
        (None, None) => IDLE_FOR,
    }
    .min(MAX_AGE)
}

/// The `timeout` of one `Keep-Alive` header, in whole seconds from 1 up to a
/// day. It is a hint: one that is missing, doubled or anything else says
/// nothing.
fn service_keeps(headers: &HeaderMap) -> Option<Duration> {
    let mut values = headers.get_all("keep-alive").iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let mut timeouts = value.split(',').filter_map(|part| {
        let (name, seconds) = part.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("timeout")
            .then_some(seconds.trim())
    });
    let seconds = timeouts.next()?;
    if timeouts.next().is_some() || !seconds.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let seconds = seconds.parse::<u32>().ok()?;
    (1..=86_400)
        .contains(&seconds)
        .then(|| Duration::from_secs(seconds.into()))
}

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

/// What only its connection writes: how much came from the service, and when.
#[derive(Clone)]
pub(super) struct Received(Arc<Arrivals>);

struct Arrivals {
    bytes: AtomicU64,
    dialed: Instant,
    /// Milliseconds after `dialed`.
    latest: AtomicU64,
}

impl Default for Received {
    fn default() -> Self {
        Self(Arc::new(Arrivals {
            bytes: AtomicU64::new(0),
            dialed: Instant::now(),
            latest: AtomicU64::new(0),
        }))
    }
}

impl Received {
    pub(super) fn bytes(&self) -> u64 {
        self.0.bytes.load(Ordering::Acquire)
    }

    /// A time before which the service has not sent its last byte, and the
    /// latest that is known. Bytes that are read without a wait may have lain
    /// in the socket since the first of them, while a slow caller read on.
    fn latest(&self) -> Instant {
        self.0.dialed + Duration::from_millis(self.0.latest.load(Ordering::Acquire))
    }

    pub(super) fn on<S>(&self, stream: S) -> Counted<S> {
        Counted {
            stream,
            received: self.clone(),
            waited: true,
        }
    }
}

/// A stream that notes what is read from it.
pub(super) struct Counted<S> {
    stream: S,
    received: Received,
    /// There was nothing to read the last time.
    waited: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        if read.is_pending() {
            self.waited = true;
            return read;
        }
        let bytes = (buf.filled().len() - before) as u64;
        let arrivals = &self.received.0;
        if self.waited && bytes > 0 {
            let latest = u64::try_from(arrivals.dialed.elapsed().as_millis()).unwrap_or(u64::MAX);
            arrivals.latest.store(latest, Ordering::Release);
        }
        arrivals.bytes.fetch_add(bytes, Ordering::Release);
        self.waited = false;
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
    since: Instant,
    expires: Instant,
}

impl Idle {
    fn kept(&self, now: Instant) -> bool {
        now < self.expires && self.connection.viable(now)
    }
}

/// The parked connections, each taken and returned in one step by the
/// exchange itself. They had a task of their own before, which every call
/// woke twice and waited for once.
#[derive(Default)]
struct Parked {
    idle: Vec<Idle>,
    /// A task drops what expires. It runs only while something is parked.
    swept: bool,
}

pub(super) struct Pool {
    parked: Arc<watch::Sender<Parked>>,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            parked: Arc::new(watch::Sender::new(Parked::default())),
        }
    }
}

impl Pool {
    pub(super) fn take(&self, key: Key, approved: &ApprovedAddresses) -> Option<Connection> {
        let now = Instant::now();
        let mut found = None;
        self.parked.send_if_modified(|parked| {
            found = parked
                .idle
                .iter()
                .rposition(|entry| {
                    entry.key == key && entry.kept(now) && entry.connection.sender.is_ready()
                })
                .map(|index| parked.idle.swap_remove(index).connection);
            // Nobody watches: this only changes the list.
            false
        });
        // DNS may have changed while the connection was idle.
        found.filter(|connection| approved.contains(connection.address))
    }

    fn put(&self, key: Key, mut connection: Connection, keep: Duration) {
        connection.exchanges += 1;
        let now = Instant::now();
        // An early response can finish while hyper is still streaming the
        // upload. Do not park a connection with a live request body.
        // The service counts from its last byte, not from when it was read.
        let expires = (connection.received.latest() + keep).min(connection.created + MAX_AGE);
        if now >= expires || !connection.viable(now) || !connection.sender.is_ready() {
            return;
        }
        let entry = Idle {
            key,
            since: now,
            expires,
            connection,
        };
        let mut sweep = false;
        let mut dropped = Vec::new();
        self.parked.send_if_modified(|parked| {
            if parked.idle.len() >= MAX_IDLE {
                dropped.extend(parked.idle.extract_if(.., |entry| !entry.kept(now)));
            }
            if parked.idle.len() >= MAX_IDLE
                && let Some(oldest) =
                    (0..parked.idle.len()).min_by_key(|&index| parked.idle[index].since)
            {
                // Callers who left must not keep out those who come back.
                dropped.push(parked.idle.swap_remove(oldest));
            }
            parked.idle.push(entry);
            sweep = !std::mem::replace(&mut parked.swept, true);
            false
        });
        if sweep {
            tokio::spawn(sweep_idle(Arc::downgrade(&self.parked)));
        }
    }
}

/// Drop each parked connection within two seconds of its end, and end with
/// the last one or with the export.
async fn sweep_idle(parked: Weak<watch::Sender<Parked>>) {
    while let Some(pool) = parked.upgrade() {
        let now = Instant::now();
        let mut dropped = Vec::new();
        let mut next = None;
        pool.send_if_modified(|parked| {
            dropped.extend(parked.idle.extract_if(.., |entry| !entry.kept(now)));
            next = parked.idle.iter().map(|entry| entry.expires).min();
            parked.swept = next.is_some();
            false
        });
        drop((dropped, pool));
        let Some(next) = next else {
            return;
        };
        // One that is parked meanwhile may end before this one, and a service
        // may close any of them.
        tokio::time::sleep_until(next.min(now + IDLE_FOR)).await;
    }
}

/// Do not make the sender available at response head. Wait for clean EOF
/// and let hyper's readiness check fence the upload direction as well.
pub(super) struct ResponseBody {
    body: Incoming,
    connection: Option<Connection>,
    destination: Option<(Arc<Pool>, Key)>,
    keep: Duration,
    cancelled: CancellationToken,
}

impl ResponseBody {
    pub(super) fn new(
        body: Incoming,
        connection: Connection,
        destination: Option<(Arc<Pool>, Key)>,
        keep: Duration,
        cancelled: CancellationToken,
    ) -> Self {
        Self {
            body,
            connection: Some(connection),
            destination: destination.filter(|_| !keep.is_zero()),
            keep,
            cancelled,
        }
    }

    fn complete(&mut self) {
        if let Some(connection) = self.connection.take()
            && let Some((pool, key)) = self.destination.take()
            && !self.cancelled.is_cancelled()
        {
            pool.put(key, connection, self.keep);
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
