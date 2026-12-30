//! Pool facade. The caller supplies destinations, trust and the TLS configuration.
use crate::{DIAL_TIMEOUT, FixtureError, FixtureResult, MAX_STREAMS, tls::Credential};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use mesh_transport::{
    http2::{self, ClientTls, Limits, PeerIdentity},
    pins::{PinSet, PinUpdates},
    pool::{
        Admission, Dial, LinkKey, LinkUsage, Pool, PoolAdapter, PoolLimits, PoolLink,
        Request as PoolRequest,
    },
};
use rustls::{ClientConfig, pki_types::ServerName};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinHandle,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct PeerDestination {
    pub(super) id: &'static str,
    pub(super) server_name: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct PeerPolicy {
    trust_domain: &'static str,
    local_identity: &'static str,
}

pub(super) struct Http2Adapter;

impl PoolAdapter for Http2Adapter {
    type Destination = PeerDestination;
    type Policy = PeerPolicy;
    type Link = Http2Link;
    type Admission = TrustAdmission;
}

#[derive(Clone)]
pub(super) struct TrustAdmission {
    pins: PinUpdates<Vec<u8>>,
}

impl Admission<Http2Link> for TrustAdmission {
    fn admits(&self, link: &Http2Link) -> bool {
        self.pins
            .snapshot()
            .contains(link.identity.leaf().as_ref().to_vec())
    }

    fn epoch(&self) -> u64 {
        self.pins.snapshot().revision()
    }
}

pub(super) struct Http2Link {
    client: http2::Client,
    identity: PeerIdentity,
    server_name: &'static str,
    pins: PinUpdates<Vec<u8>>,
    usage: LinkUsage,
    cancel: CancellationToken,
    finished: watch::Receiver<bool>,
    driver: JoinHandle<()>,
    epoch: u64,
    _permit: OwnedSemaphorePermit,
}

impl PoolLink for Http2Link {
    type Error = &'static str;

    fn usage(&self) -> &LinkUsage {
        &self.usage
    }

    fn cancelled(&self) -> &CancellationToken {
        &self.cancel
    }

    fn is_closed(&self) -> bool {
        self.driver.is_finished() || self.client.is_going_away()
    }

    fn permits_installation(&self) -> bool {
        self.pins
            .snapshot()
            .contains(self.identity.leaf().as_ref().to_vec())
    }

    fn close(&self) {
        self.cancel.cancel();
    }

    async fn shutdown(&self, deadline: Instant) -> Result<(), Self::Error> {
        self.close();
        let mut finished = self.finished.clone();
        match timeout_at(deadline, finished.wait_for(|done| *done)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err("driver_join"),
            Err(_) => {
                self.driver.abort();
                Err("driver_shutdown_timeout")
            }
        }
    }

    fn epoch(&self) -> u64 {
        self.epoch
    }
}

impl Drop for Http2Link {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[derive(Clone)]
pub(super) struct Route {
    endpoints: Arc<[SocketAddr]>,
    current: Arc<AtomicUsize>,
}

impl Route {
    pub(super) fn new(endpoints: Vec<SocketAddr>) -> Self {
        Self {
            endpoints: endpoints.into(),
            current: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn endpoint(&self) -> FixtureResult<SocketAddr> {
        self.endpoints
            .get(self.current.load(Ordering::Acquire))
            .copied()
            .ok_or(FixtureError::Code("route_index"))
    }

    pub(super) fn select(&self, index: usize) {
        self.current.store(index, Ordering::Release);
    }
}

pub(super) type Routes = Arc<HashMap<&'static str, Route>>;

async fn dial_link(
    dial: Dial<Http2Adapter>,
    routes: Routes,
    tls_config: Arc<ClientConfig>,
    pins: PinUpdates<Vec<u8>>,
) -> FixtureResult<Arc<Http2Link>> {
    let Dial {
        key,
        epoch,
        deadline,
        permit,
        ..
    } = dial;
    let route = routes
        .get(key.destination.id)
        .ok_or(FixtureError::Code("missing_route"))?;
    let socket = timeout_at(deadline, TcpStream::connect(route.endpoint()?))
        .await
        .map_err(|_| FixtureError::Code("tcp_dial_timeout"))??;
    let server_name = ServerName::try_from(key.destination.server_name.to_owned())
        .map_err(|_| FixtureError::Code("invalid_server_name"))?;
    let (identity, tls) = ClientTls::new(tls_config, server_name)
        .connect(socket, deadline)
        .await?;
    if !pins.snapshot().contains(identity.leaf().as_ref().to_vec()) {
        return Err(FixtureError::Code("server_pin_rejected"));
    }
    let handshake = http2::client_handshake(tls, identity, limits(), deadline).await?;
    let identity = handshake.peer_identity.clone();
    let cancel = CancellationToken::new();
    let driver_cancel = cancel.clone();
    let (done, finished) = watch::channel(false);
    let driver = tokio::spawn(async move {
        tokio::select! {
            biased;
            () = driver_cancel.cancelled() => {}
            _ = handshake.driver => {}
        }
        done.send_replace(true);
    });
    Ok(Arc::new(Http2Link {
        client: handshake.client,
        identity,
        server_name: key.destination.server_name,
        pins,
        usage: LinkUsage::new(MAX_STREAMS),
        cancel,
        finished,
        driver,
        epoch,
        _permit: permit,
    }))
}

fn pool_limits() -> PoolLimits {
    PoolLimits {
        max_destinations: 16,
        max_links: 8,
        reserved_links: 2,
        max_streams_per_link: MAX_STREAMS,
        max_waiters: 16,
        max_draining: 4,
        spread: false,
        permit_grace: Duration::from_millis(50),
        drain_timeout: Duration::from_secs(2),
    }
}

pub(super) fn start_pool() -> FixtureResult<Pool<Http2Adapter>> {
    Pool::start(
        pool_limits(),
        Arc::new(Semaphore::new(8)),
        CancellationToken::new(),
        Http2Adapter,
    )
    .map_err(FixtureError::from)
}

pub(super) fn pin_updates(credentials: &[&Credential]) -> FixtureResult<PinUpdates<Vec<u8>>> {
    let pins = credentials.iter().map(|credential| credential.pin());
    PinUpdates::new(PinSet::nonempty(pins)).map_err(|_| FixtureError::Code("pin_set_limit"))
}

pub(super) async fn checkout(
    pool: &Pool<Http2Adapter>,
    destination: PeerDestination,
    link: usize,
    pins: PinUpdates<Vec<u8>>,
    routes: Routes,
    tls_config: Arc<ClientConfig>,
    deadline: Instant,
) -> FixtureResult<mesh_transport::pool::Checkout<Http2Link>> {
    let key = LinkKey {
        destination,
        policy: PeerPolicy {
            trust_domain: "synthetic-fixture",
            local_identity: "fixture-client",
        },
        link,
    };
    let request = PoolRequest {
        key,
        any_link: false,
        admission: TrustAdmission { pins: pins.clone() },
        deadline,
    };
    pool.checkout(request, move |dial| {
        dial_link(dial, routes, tls_config, pins)
    })
    .await
}

pub(super) async fn open_pool_stream(
    handle: &mesh_transport::pool::Handle<Http2Link>,
    method: Method,
    path: &'static str,
) -> FixtureResult<(http2::ClientStream, OwnedSemaphorePermit)> {
    let link = handle.link();
    let deadline = Instant::now() + DIAL_TIMEOUT;
    let stream_slot = timeout_at(deadline, Arc::clone(link.usage.streams()).acquire_owned())
        .await
        .map_err(|_| FixtureError::Code("stream_capacity_timeout"))?
        .map_err(|_| FixtureError::Code("stream_capacity_closed"))?;
    // Trust belongs to the gateway. A handle can outlive a pin change,
    // including one published while this operation waited for a stream.
    if !link.permits_installation() {
        return Err(FixtureError::Code("withdrawn_peer"));
    }
    if !link.usage.try_admit_open() || link.is_closed() {
        return Err(FixtureError::Code("link_not_admitted"));
    }
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{}{}", link.server_name, path))
        .body(())
        .map_err(|_| FixtureError::Code("request_build"))?;
    let stream = timeout_at(deadline, link.client.open(request))
        .await
        .map_err(|_| FixtureError::Code("request_open_timeout"))??;
    Ok((stream, stream_slot))
}

pub(super) async fn exchange(
    handle: &mesh_transport::pool::Handle<Http2Link>,
    method: Method,
    path: &'static str,
    body: &'static [u8],
) -> FixtureResult<Vec<u8>> {
    let deadline = Instant::now() + DIAL_TIMEOUT;
    let (stream, stream_slot) = open_pool_stream(handle, method, path).await?;
    let _stream_slot = stream_slot;
    let (mut send, mut recv) = stream.split();
    if !body.is_empty() {
        send.send_chunk_until(Bytes::from_static(body), deadline)
            .await?;
    }
    send.finish().await?;
    let response = timeout_at(deadline, recv.recv_response())
        .await
        .map_err(|_| FixtureError::Code("response_head_timeout"))??;
    ensure!(response.status() == StatusCode::OK, "response_status");
    let mut response_body = Vec::new();
    while let Some(chunk) = recv.recv_chunk_until(deadline).await? {
        if response_body.len().saturating_add(chunk.len()) > 64 * 1024 {
            return Err(FixtureError::Code("response_body_bound"));
        }
        response_body.extend_from_slice(&chunk);
    }
    Ok(response_body)
}

pub(super) fn limits() -> Limits {
    Limits {
        max_concurrent_streams: u32::try_from(MAX_STREAMS).unwrap_or(16),
        max_header_list_bytes: 8 * 1024,
        stream_window_bytes: 8 * 1024,
        connection_window_bytes: 64 * 1024,
        max_send_buffer_bytes: 8 * 1024,
        max_chunk_bytes: 4 * 1024,
        stream_idle_timeout: Duration::from_secs(3),
    }
}
