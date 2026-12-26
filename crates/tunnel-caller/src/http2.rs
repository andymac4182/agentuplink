//! Reusable HTTP/2 transport for the bounded HTTP proxy profile.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use http::Version;
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use thiserror::Error;
use tokio::{sync::Semaphore, task::JoinSet};
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;

use super::{
    CallRequest, CallResponse, Caller, CallerConfig, CallerError, Origin, Target, collect_response,
    connect_tls, with_timeout,
};

const H2_ALPN: &[u8] = b"h2";
const HTTP2_STREAM_WINDOW_BYTES: u32 = 5 * 1024 * 1024;
const HTTP2_CONNECTION_WINDOW_BYTES: u32 = 16 * 1024 * 1024;
const HTTP2_MAX_HEADER_LIST_BYTES: u32 = 32 * 1024;

/// Default for [`CallerConfig::http2_max_in_flight`], and the most connections
/// one reusable caller may open.
pub const HTTP2_MAX_IN_FLIGHT: usize = 16;
/// The largest accepted [`CallerConfig::http2_max_in_flight`].
pub const HTTP2_MAX_IN_FLIGHT_CEILING: usize = 1_024;
/// Streams a connection may open before it has read the relay's own limit.
/// Every relay allows at least this many.
const HTTP2_INITIAL_STREAMS: usize = 16;

/// Errors returned by a reusable HTTP/2 proxy caller.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Http2CallError {
    /// The caller has already admitted its maximum number of calls.
    #[error("HTTP/2 caller is busy")]
    Busy,
    /// The call failed without being retried.
    #[error(transparent)]
    Call(#[from] CallerError),
}

/// A cloneable, bounded HTTP/2 proxy caller.
///
/// Clones share the same connections, HTTPS origin, trust scope and
/// [`CallerConfig::http2_max_in_flight`] admission budget. Keep separate callers for
/// different tenants. A timeout or transport failure can leave a service
/// side effect uncertain. Only [`Http2CallError::Busy`] specifically
/// indicates that admission was refused before dispatch.
#[derive(Clone)]
pub struct Http2Caller {
    inner: Arc<Http2Inner>,
}

struct Http2Inner {
    origin: Origin,
    config: CallerConfig,
    connections: Box<[Connection]>,
    next: AtomicUsize,
    in_flight: Arc<Semaphore>,
}

struct Connection {
    sender: http2::SendRequest<Full<Bytes>>,
    // Abort the connection task when the last clone is dropped.
    _driver: AbortOnDropHandle<()>,
}

impl fmt::Debug for Http2Caller {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Http2Caller")
            .field("origin", &self.inner.origin)
            .field("config", &self.inner.config)
            .field("active_connections", &self.active_connections())
            .finish()
    }
}

async fn connect(origin: Origin, config: Arc<ClientConfig>) -> Result<Connection, CallerError> {
    let tls = connect_tls(&origin, config).await?;
    if tls.get_ref().1.alpn_protocol() != Some(H2_ALPN) {
        return Err(CallerError::Transport);
    }

    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(HTTP2_CONNECTION_WINDOW_BYTES)
        .initial_max_send_streams(HTTP2_INITIAL_STREAMS)
        .max_header_list_size(HTTP2_MAX_HEADER_LIST_BYTES);
    let (sender, connection) = builder
        .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
        .await
        .map_err(|_| CallerError::Transport)?;
    let driver = AbortOnDropHandle::new(tokio::spawn(async move {
        let _ = connection.await;
    }));
    Ok(Connection {
        sender,
        _driver: driver,
    })
}

impl Caller {
    /// Establish one reusable HTTP/2 connection to this caller's origin.
    ///
    /// Equivalent to [`Self::connect_http2_pool`] with one connection.
    pub async fn connect_http2(&self) -> Result<Http2Caller, CallerError> {
        self.connect_http2_pool(1).await
    }

    /// Open a fixed set of HTTP/2 connections for concurrent proxy calls.
    ///
    /// Use one for small calls. Additional connections can help when bulk
    /// transfers share a connection's flow-control window. Choose between
    /// one and [`HTTP2_MAX_IN_FLIGHT`] connections. They share the one
    /// [`CallerConfig::http2_max_in_flight`] limit. All TCP and TLS handshakes run concurrently under
    /// one [`CallerConfig::timeout`] and must negotiate `h2` via ALPN.
    /// Failure or cancellation drops the entire set. There is no automatic
    /// reconnect, fallback or replay.
    pub async fn connect_http2_pool(&self, connections: usize) -> Result<Http2Caller, CallerError> {
        if !(1..=HTTP2_MAX_IN_FLIGHT).contains(&connections) {
            return Err(CallerError::InvalidRequest);
        }
        with_timeout(self.config.timeout, async {
            // Only change ALPN. Reuse the TLS 1.3 policy, roots, hybrid
            // setting and disabled resumption and early data.
            let mut tls = self.tls.as_ref().clone();
            tls.alpn_protocols = vec![H2_ALPN.to_vec()];
            let tls = Arc::new(tls);
            let mut handshakes = JoinSet::new();
            for _ in 0..connections {
                handshakes.spawn(connect(self.origin.clone(), Arc::clone(&tls)));
            }
            let mut ready = Vec::with_capacity(connections);
            while let Some(result) = handshakes.join_next().await {
                ready.push(result.map_err(|_| CallerError::Transport)??);
            }
            if ready.iter().any(|c| c.sender.is_closed()) {
                return Err(CallerError::Transport);
            }
            Ok(Http2Caller {
                inner: Arc::new(Http2Inner {
                    origin: self.origin.clone(),
                    config: self.config.clone(),
                    connections: ready.into_boxed_slice(),
                    next: AtomicUsize::new(0),
                    in_flight: Arc::new(Semaphore::new(self.config.http2_max_in_flight)),
                }),
            })
        })
        .await
    }
}

impl Http2Caller {
    /// Count connections whose drivers have not reported closure. This
    /// snapshot cannot guarantee that the next call will succeed.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.live().count()
    }

    fn live(&self) -> impl Iterator<Item = &Connection> {
        self.inner
            .connections
            .iter()
            .filter(|c| !c.sender.is_closed())
    }

    fn next_connection(&self) -> Result<&Connection, CallerError> {
        let count = self.active_connections();
        if count == 0 {
            return Err(CallerError::Transport);
        }
        // Rotate among live connections only. Otherwise the first healthy
        // connection after a gap would inherit every closed socket's turn.
        let index = self.inner.next.fetch_add(1, Ordering::Relaxed) % count;
        self.live()
            .nth(index)
            // A driver may have closed since the count. Nothing sent yet.
            .or_else(|| self.live().next())
            .ok_or(CallerError::Transport)
    }

    /// Send one proxy call on the next available HTTP/2 connection.
    ///
    /// Admission is nonblocking and shared across all clones. A saturated
    /// caller returns [`Http2CallError::Busy`] before Hyper dispatch.
    /// Cancellation and timeout retain the admission permit in the queued
    /// request until Hyper drops that request. No result is retried or
    /// downgraded to HTTP/1.1.
    pub async fn call(
        &self,
        target: Target,
        service_id: Uuid,
        request: CallRequest,
    ) -> Result<CallResponse, Http2CallError> {
        let mut outbound = request.for_proxy(target, service_id)?.prepare(
            &self.inner.origin,
            self.inner.config.request_body_bytes,
            Version::HTTP_2,
        )?;
        let permit = self
            .inner
            .in_flight
            .clone()
            .try_acquire_owned()
            .map_err(|_| Http2CallError::Busy)?;
        let permit = Arc::new(permit);
        // Hyper's HTTP/2 dispatcher uses an unbounded request channel. This
        // extension retains the slot even if the response future is canceled
        // while the request is still queued there.
        outbound.extensions_mut().insert(Arc::clone(&permit));
        // Choose only before dispatch. A connection that closes after
        // selection may already have received a non-idempotent request.
        let mut sender = self.next_connection()?.sender.clone();
        let timeout = self.inner.config.timeout;
        let response_limit = self.inner.config.response_body_bytes;
        with_timeout(timeout, async move {
            let response = sender
                .send_request(outbound)
                .await
                .map_err(|_| CallerError::Transport)?;
            collect_response(response, response_limit).await
        })
        .await
        .map_err(Http2CallError::Call)
    }
}
