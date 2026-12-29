//! One listener inside a relay for every tenant's own address, every public
//! address and the sockets of devices that joined.

use std::{
    convert::Infallible,
    fmt,
    io::IoSlice,
    net::SocketAddr,
    path::Path,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    response::{IntoResponse, Json, Response},
};
use http::{Method, Request, StatusCode, header};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde_json::json;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, watch},
    time::Instant,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tower::ServiceExt;
use tunnel_catalog::{AddressAccess, RedisCatalog};
use tunnel_connector::{TICKET_HEADER, Ticket};
use tunnel_identity::OnKeyProven;
use tunnel_rush::HANDSHAKES;
use zeroize::Zeroizing;

use crate::{
    adapter::Adapter,
    cluster::{Cluster, Whereabouts},
    config::{Place, ServiceConfig},
    connect,
    edge::unavailable,
    health, held,
    keys::State,
    machines::Machines,
    registry::{Found, Registry},
    share::{DeviceSocket, Held, PROOF_TIME, Shares},
    store::{Store, StoreError},
    tenant::{ClientAddress, Tenant, TraceId},
    tunnels::{DEVICE_SOCKETS, Relay, TunnelError},
    unread::lingering,
    visit,
};

/// Connections of clients, and of connectors that have not proved their key.
/// The sockets of connectors that have are bounded by their own share.
pub(crate) const MAX_CONNECTIONS: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// For a handshake to start, after a place was found for its connection.
const HANDSHAKE_PATIENCE: Duration = tunnel_rush::PATIENCE;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Requests still running when the relay stops get this long.
const DRAIN: Duration = Duration::from_secs(5);
/// How often renewed certificate files are picked up.
const CERTIFICATE_CHECK: Duration = Duration::from_secs(60 * 60);

#[derive(Debug)]
pub enum StartError {
    /// Redis cannot be used now.
    Redis(StoreError),
    Failed(String),
}

impl fmt::Display for StartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Redis(error) => write!(formatter, "public addresses: {error}"),
            Self::Failed(why) => write!(formatter, "public addresses: {why}"),
        }
    }
}

impl std::error::Error for StartError {}

fn failed(what: &str, error: impl fmt::Display) -> StartError {
    StartError::Failed(format!("{what}: {error}"))
}

fn read(path: &Path) -> Result<Vec<u8>, StartError> {
    std::fs::read(path).map_err(|error| failed(&path.display().to_string(), error))
}

/// What the relay lends to this crate.
pub struct RelayAccess {
    pub catalog: Arc<RedisCatalog>,
    /// Consumer routes that verify tokens with [`crate::edge_verifier`] and
    /// serve [`crate::edge_profile`].  Never reachable from outside.
    pub consumer: Router,
    /// The routes of a relay's dedicated HTTP proxy, with the same verifier
    /// and [`crate::proxy_profile`].  Never reachable from outside.
    pub proxy: Router,
    /// Device sockets that take key proofs under
    /// [`State::device_ca_pem`] for [`ServiceConfig::relay_host`].
    pub devices: Router,
    /// For a relay of a cluster: its own name, and where devices are.
    pub cluster: Option<(String, Arc<dyn Whereabouts>)>,
    /// How many of the relay's devices may join here.
    pub max_devices: usize,
    /// How many streams [`Self::consumer`] admits.
    pub max_streams: usize,
}

/// What every tenant shares.
pub struct Shared {
    pub config: ServiceConfig,
    pub state: State,
    pub shares: Shares,
    pub relay: Arc<Relay>,
    /// The machine manager, if there is one.
    pub machines: Option<Machines>,
}

/// The listener and every connection use the same shutdown deadline,
/// even if a busy task does not see the signal until much later.
#[derive(Default)]
struct ListenerStop {
    signal: CancellationToken,
    deadline: OnceLock<Instant>,
}

impl ListenerStop {
    fn cancel(&self) {
        self.deadline.get_or_init(|| Instant::now() + DRAIN);
        self.signal.cancel();
    }

    async fn drain(&self, work: impl Future) {
        // An idle HTTP/2 connection can also drain while the listener runs.
        let deadline = self
            .deadline
            .get()
            .copied()
            .unwrap_or_else(|| Instant::now() + DRAIN);
        if Instant::now() >= deadline {
            return;
        }
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {}
            _ = work => {}
        }
    }
}

/// The public listener while it runs.
pub struct Service {
    address: SocketAddr,
    left_out: Vec<String>,
    stop: Arc<ListenerStop>,
    tasks: TaskTracker,
}

impl fmt::Debug for Service {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Service")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Service {
    /// Serve every tenant in `store`'s directory.
    ///
    /// # Errors
    /// Files, keys, Redis or an address that cannot be used.  A tenant that
    /// cannot be opened is left out and tried again.
    pub async fn start(
        config: ServiceConfig,
        state: State,
        store: Store,
        relay: RelayAccess,
        adapters: Vec<Arc<dyn Adapter>>,
    ) -> Result<Self, StartError> {
        config.validate().map_err(|error| failed("config", error))?;
        let certificates = certificates(&config, Listens::ToAll)?;
        let direct = match config.connect.and_then(|connect| connect.bind) {
            Some(bind) => {
                let certificates = self::certificates(&config, Listens::ToConnect)?;
                Some((bind_to(bind)?, certificates))
            }
            None => None,
        };
        let edge_key = state.edge_key().map_err(|error| failed("keys", error))?;
        let machines = config
            .machines
            .as_ref()
            .map(Machines::load)
            .transpose()
            .map_err(|error| failed("public.machines.secret_file", error))?;
        let RelayAccess {
            catalog,
            consumer,
            proxy,
            devices,
            cluster,
            max_devices,
            max_streams,
        } = relay;
        let listener = bind(&config)?;
        let address = listener
            .local_addr()
            .map_err(|error| failed("listener", error))?;
        let cluster = cluster
            .map(|(name, whereabouts)| Arc::new(Cluster::new(store.clone(), name, whereabouts)));
        let shared = Arc::new(Shared {
            relay: Arc::new(Relay {
                catalog,
                consumer,
                proxy,
                edge_key,
                open_timeout: config.http_forward.open_timeout(),
                cluster: cluster.clone(),
            }),
            shares: Shares::new(max_devices, max_streams),
            machines,
            config,
            state,
        });

        let stop = CancellationToken::new();
        // However the start ends early, nothing it began goes on.
        let guard = stop.clone().drop_guard();
        let tasks = TaskTracker::new();
        let checked = store.clone();
        let registry = Arc::new(Registry::new(
            shared.clone(),
            store,
            adapters,
            tasks.clone(),
            stop.clone(),
        ));
        if let Some(cluster) = cluster {
            // Before a device can connect here.
            cluster.say().await.map_err(StartError::Redis)?;
            tasks.spawn(until(&stop, cluster.keep_saying()));
        }
        let (revision, left_out) = registry.refresh().await.map_err(|error| match error {
            error @ StoreError::Redis(_) => StartError::Redis(error),
            error => failed("Redis", error),
        })?;
        tasks.spawn(until(
            &stop,
            registry.clone().follow(Some(revision), left_out.is_empty()),
        ));
        let tls = certificates.map(|(config, reload)| {
            tasks.spawn(until(&stop, reload));
            config
        });
        let direct = direct.and_then(|(listener, certificates)| {
            let (config, reload) = certificates?;
            tasks.spawn(until(&stop, reload));
            Some((listener, config))
        });
        let trouble = watch::Sender::new(None);
        let health = trouble.subscribe();
        tasks.spawn(until(
            &stop,
            health::follow(shared.relay.catalog.clone(), checked, trouble),
        ));
        let front = Front {
            health,
            relay_host: shared.config.relay_host(),
            registry,
            service: shared,
            devices,
        };
        let front = Arc::new(front);
        let stop = Arc::new(ListenerStop {
            signal: stop,
            deadline: OnceLock::new(),
        });
        if let Some((listener, tls)) = direct {
            tasks.spawn(accept(
                listener,
                Some(tls),
                Listens::ToConnect,
                front.clone(),
                tasks.clone(),
                stop.clone(),
            ));
        }
        tasks.spawn(accept(
            listener,
            tls,
            Listens::ToAll,
            front,
            tasks.clone(),
            stop.clone(),
        ));
        guard.disarm();
        Ok(Self {
            address,
            left_out,
            stop,
            tasks,
        })
    }

    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The tenants that this version could not open when the service started.
    #[must_use]
    pub fn left_out(&self) -> &[String] {
        &self.left_out
    }

    /// Stop accepting and let requests end.  The relay closes the tunnels'
    /// sessions when it stops itself, after this.
    pub async fn shutdown(self) {
        self.stop.cancel();
        self.tasks.close();
        self.stop.drain(self.tasks.wait()).await;
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Work that ends when `stop` says so.
pub fn until(
    stop: &CancellationToken,
    work: impl Future<Output = ()> + Send + 'static,
) -> impl Future<Output = ()> + Send + 'static {
    let stop = stop.clone();
    async move {
        tokio::select! {
            () = stop.cancelled() => {}
            () = work => {}
        }
    }
}

/// What a listener is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Listens {
    ToAll,
    /// `[public.connect] bind`: CONNECT and nothing else, from anyone, also
    /// when the other listener is behind CloudFront.
    ToConnect,
}

/// The name a client asked for in TLS.  A CONNECT names only its target, so
/// this is what says through which device.
#[derive(Clone, Debug)]
struct AskedName(String);

pub(crate) type Tls = watch::Receiver<Arc<rustls::ServerConfig>>;

/// The listener's TLS configuration and the task that follows its files.
#[allow(clippy::type_complexity)]
pub(crate) fn certificates(
    config: &ServiceConfig,
    listens: Listens,
) -> Result<Option<(Tls, impl Future<Output = ()> + Send + 'static)>, StartError> {
    let (Some(chain), Some(key)) = (
        config.tls_cert_chain.clone(),
        config.tls_private_key.clone(),
    ) else {
        return Ok(None);
    };
    let (cloudfront, protocols): (_, &'static [&'static [u8]]) = match listens {
        Listens::ToAll => (config.cloudfront.as_ref(), &[b"http/1.1"]),
        Listens::ToConnect => (None, &[b"h2", b"http/1.1"]),
    };
    let client_ca = cloudfront.map(|cloudfront| cloudfront.origin_client_ca.clone());
    let load = move || -> Result<_, StartError> {
        let (chain, key) = (read(&chain)?, Zeroizing::new(read(&key)?));
        // With an authority, a client without its certificate gets no session.
        let client_ca = client_ca.as_deref().map(read).transpose()?;
        tunnel_identity::load_server_config_from_pem_with_alpn(
            &chain,
            &key,
            client_ca.as_deref(),
            protocols,
        )
        .map_err(|error| failed("listener certificate", error))
    };
    let (sender, receiver) = watch::channel(load()?);
    let reload = async move {
        loop {
            tokio::time::sleep(CERTIFICATE_CHECK).await;
            match load() {
                Ok(config) => {
                    sender.send_replace(config);
                }
                Err(error) => tracing::warn!("public: keeping the old certificate: {error}"),
            }
        }
    };
    Ok(Some((receiver, reload)))
}

/// Connections that wait to be accepted: after a restart every connector
/// returns at once.  Tokio's own number is 1,024, and Linux takes no more than
/// `net.core.somaxconn`.
const BACKLOG: u32 = 4_096;

pub(crate) fn bind(config: &ServiceConfig) -> Result<TcpListener, StartError> {
    bind_to(config.bind)
}

fn bind_to(address: SocketAddr) -> Result<TcpListener, StartError> {
    let listen = || {
        let socket = match address {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        #[cfg(unix)]
        socket.set_reuseaddr(true)?;
        socket.bind(address)?;
        socket.listen(BACKLOG)
    };
    listen().map_err(|error| failed(&address.to_string(), error))
}

async fn accept(
    listener: TcpListener,
    tls: Option<Tls>,
    listens: Listens,
    front: Arc<Front>,
    tasks: TaskTracker,
    stop: Arc<ListenerStop>,
) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        // Waiting for a permit first leaves excess connections in the
        // kernel's queue instead of accepting what cannot be served.
        let permit = tokio::select! {
            () = stop.signal.cancelled() => return,
            permit = connections.clone().acquire_owned() => permit,
        };
        let Ok(permit) = permit else { return };
        let accepted = tokio::select! {
            () = stop.signal.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let (socket, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!("public: accept: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Behind a terminator every connection is the terminator's.  At
        // CloudFront's listener anyone can still ask for a handshake.
        let terminated = match listens {
            Listens::ToAll => front.service.config.client_ip_header.is_some(),
            Listens::ToConnect => false,
        };
        let _ = socket.set_nodelay(true);
        if front.service.config.connect.is_some() {
            tunnel_connector::keep_asking(&socket);
        }
        let front = front.clone();
        let tls = tls.as_ref().map(|tls| tls.borrow().clone());
        let stop = stop.clone();
        tasks.spawn(async move {
            let held = if terminated {
                None
            } else {
                let place = tokio::select! {
                    () = stop.signal.cancelled() => return,
                    place = front.service.shares.connection(peer.ip()) => place,
                };
                let Some(place) = place else { return };
                Some(place)
            };
            let places = Arc::new(Places {
                listener: watch::Sender::new(Some((permit, held))),
                proven: Notify::new(),
                connector: OnceLock::new(),
            });
            match (listens, tls) {
                (Listens::ToConnect, Some(tls)) => {
                    to_connect(socket, peer, tls, front, places, stop).await;
                }
                (_, tls) => connection(socket, peer, tls, front, places, stop).await,
            }
        });
    }
}

/// Whether there is time for one more handshake, or will be soon.
async fn may_start() -> bool {
    let came = tokio::time::Instant::now();
    // How long this takes shows how far behind the relay is.
    tokio::task::yield_now().await;
    HANDSHAKES.may_start(came, HANDSHAKE_PATIENCE).await
}

/// A pending handshake has no application request to drain on shutdown.
async fn accept_tls<S: AsyncRead + AsyncWrite + Unpin>(
    socket: S,
    tls: Arc<rustls::ServerConfig>,
    stop: &CancellationToken,
) -> Option<TlsStream<S>> {
    let open = async {
        if !may_start().await {
            return None;
        }
        let handshake = HANDSHAKES.run(TlsAcceptor::from(tls).accept(socket));
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .ok()?
            .ok()
    };
    tokio::select! {
        biased;
        () = stop.cancelled() => None,
        opened = open => opened,
    }
}

/// A connection to the listener that is for CONNECT alone.
async fn to_connect(
    socket: TcpStream,
    peer: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    front: Arc<Front>,
    places: Arc<Places>,
    stop: Arc<ListenerStop>,
) {
    let Some(stream) = accept_tls(socket, tls, &stop.signal).await else {
        return;
    };
    let Some(AskedName(name)) = asked_name(&stream) else {
        return;
    };
    let multiplexed = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let service = move |request: Request<Incoming>| {
        let (front, name) = (front.clone(), name.clone());
        async move {
            front
                .connect_only(peer, &name, request.map(Body::new))
                .await
        }
    };
    let stream = Guarded {
        stream,
        _guard: places,
    };
    if multiplexed {
        serve_http2(stream, service, stop).await;
    } else {
        serve_http(stream, service, stop).await;
    }
}

fn asked_name(stream: &TlsStream<TcpStream>) -> Option<AskedName> {
    let name = stream.get_ref().1.server_name()?;
    Some(AskedName(name.trim_end_matches('.').to_ascii_lowercase()))
}

async fn connection(
    socket: TcpStream,
    peer: SocketAddr,
    tls: Option<Arc<rustls::ServerConfig>>,
    front: Arc<Front>,
    places: Arc<Places>,
    stop: Arc<ListenerStop>,
) {
    let Some(tls) = tls else {
        return http(socket, peer, None, front, places, stop).await;
    };
    let Some(stream) = accept_tls(socket, tls, &stop.signal).await else {
        return;
    };
    if let Some(cloudfront) = &front.service.config.cloudfront {
        // The authority alone would let in whatever else it signed.
        if !has_pinned_key(&stream, &cloudfront.origin_client_spki_sha256) {
            tracing::debug!("public: a client certificate that is not CloudFront's");
            return;
        }
        // Few addresses carry everyone from here on; requests are counted
        // by the viewer's.
        places.listener.send_modify(|listener| {
            if let Some((_, connection)) = listener {
                *connection = None;
            }
        });
    }
    // CloudFront asks for its own name, and passes no CONNECT on.
    let name = asked_name(&stream).filter(|_| front.service.config.cloudfront.is_none());
    http(stream, peer, name, front, places, stop).await;
}

pub(crate) fn has_pinned_key(stream: &TlsStream<TcpStream>, pins: &[String]) -> bool {
    stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .and_then(|leaf| tunnel_identity::spki_sha256_from_der(leaf).ok())
        .is_some_and(|key| pins.contains(&key.to_hex()))
}

async fn http(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    peer: SocketAddr,
    name: Option<AskedName>,
    front: Arc<Front>,
    places: Arc<Places>,
    stop: Arc<ListenerStop>,
) {
    let held = places.clone();
    let service = move |mut request: Request<Incoming>| {
        let (front, places) = (front.clone(), places.clone());
        if let Some(name) = &name {
            request.extensions_mut().insert(name.clone());
        }
        async move { front.serve(peer, lingering(request), &places).await }
    };
    serve_http(
        Guarded {
            stream,
            _guard: held,
        },
        service,
        stop,
    )
    .await;
}

/// What a connection holds.  It gives the rest back when it closes.
struct Places {
    /// A connector's place, once this is a connector's socket. Drop this
    /// first so an unproven socket loses its extra network allowance
    /// before returning its listener connection to the next waiter.
    connector: OnceLock<Held>,
    /// One of the listener's connections, and one of its client's.  Given
    /// back once a connector has proved its key: a relay holds two sockets
    /// for each of its devices, and those are counted by `connector`.
    listener: watch::Sender<Option<(OwnedSemaphorePermit, Option<Held>)>>,
    /// Tells that the key of this socket was proved.
    proven: Notify,
}

impl Places {
    /// A device request remains an ordinary connection unless the handler
    /// accepts its upgrade.
    async fn upgrade(
        self: &Arc<Self>,
        shares: &Shares,
        client: ClientAddress,
        handler: impl Future<Output = Response>,
    ) -> Response {
        let Some(socket) = shares.reserve_device_socket(client.0).await else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let response = handler.await;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            // No proof can have been seen before this answer is sent.
            self.connector.get_or_init(|| {
                let DeviceSocket { place, unproven } = socket.upgrade();
                // One that closes without a proof keeps its place all the same,
                // or a stranger could have a new one as fast as it closes them.
                tokio::spawn(until_proven(self.clone(), unproven));
                place
            });
        }
        response
    }

    /// The relay's routes have verified this connector's proof.
    fn proven(&self) {
        self.proven.notify_one();
        if self.connector.get().is_some() {
            self.listener.send_replace(None);
        }
    }
}

/// Keep a connector's place among the sockets without a proof until it has one.
async fn until_proven(places: Arc<Places>, unproven: Held) {
    let _ = tokio::time::timeout(PROOF_TIME, places.proven.notified()).await;
    drop(unproven);
}

/// A stream that takes its guard along.  A connection that is upgraded goes
/// on after the server is done with it.
struct Guarded<S, G> {
    stream: S,
    _guard: G,
}

impl<S: AsyncRead + Unpin, G: Unpin> AsyncRead for Guarded<S, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin, G: Unpin> AsyncWrite for Guarded<S, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

async fn serve_http<F: Future<Output = Response> + Send + 'static>(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    service: impl Fn(Request<Incoming>) -> F + Send + 'static,
    stop: Arc<ListenerStop>,
) {
    let service = service_fn(move |request| {
        let response = service(request);
        async move { Ok::<_, Infallible>(response.await) }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    tokio::pin!(connection);
    tokio::select! {
        biased;
        () = stop.signal.cancelled() => {
            connection.as_mut().graceful_shutdown();
            stop.drain(connection).await;
        }
        // A client that goes away mid-request is not worth a line.
        _ = connection.as_mut() => {}
    }
}

/// CONNECTs that share one connection.  The connection's window holds all of
/// theirs, so targets that do not read hold up no other.
const STREAMS_PER_CONNECTION: u32 = 32;
const STREAM_WINDOW: u32 = 256 * 1024;
const CONNECTION_WINDOW: u32 = STREAMS_PER_CONNECTION * STREAM_WINDOW;
const HTTP2_PING: Duration = Duration::from_secs(30);
/// How long a connection stays through which nobody is connected.  Anyone can
/// make one, and answer its pings for ever.
const HTTP2_IDLE: Duration = Duration::from_secs(30);

async fn serve_http2<F: Future<Output = Response> + Send + 'static>(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    service: impl Fn(Request<Incoming>) -> F + Clone + Send + 'static,
    stop: Arc<ListenerStop>,
) {
    let open = connect::Streams::default();
    let streams = open.clone();
    let service = service_fn(move |mut request: Request<Incoming>| {
        request.extensions_mut().insert(streams.clone());
        let response = service(request);
        async move { Ok::<_, Infallible>(response.await) }
    });
    let connection = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .enable_connect_protocol()
        .max_concurrent_streams(STREAMS_PER_CONNECTION)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_send_buf_size(STREAM_WINDOW as usize)
        .keep_alive_interval(HTTP2_PING)
        .keep_alive_timeout(HTTP2_PING)
        .serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    tokio::select! {
        biased;
        () = stop.signal.cancelled() => {}
        _ = connection.as_mut() => return,
        () = open.unused(HTTP2_IDLE) => {}
    }
    connection.as_mut().graceful_shutdown();
    stop.drain(connection).await;
}

/// Decides by host name whose request it is.  Nothing in the request can
/// change that decision later.
struct Front {
    health: watch::Receiver<health::Trouble>,
    relay_host: String,
    registry: Arc<Registry>,
    service: Arc<Shared>,
    devices: Router,
}

impl Front {
    async fn serve(
        &self,
        peer: SocketAddr,
        request: Request<Body>,
        places: &Arc<Places>,
    ) -> Response {
        let client = self.client_address(peer, &request);
        if self.service.config.address_header().is_none() {
            return self.route(client, request, places).await;
        }
        // The proxy's connections say nothing about who holds how many.
        match self.service.shares.connection(client.0).await {
            Some(held) => held.until_sent(self.route(client, request, places).await),
            None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }

    async fn route(
        &self,
        client: ClientAddress,
        mut request: Request<Body>,
        places: &Arc<Places>,
    ) -> Response {
        if request.method() == Method::CONNECT {
            // Its URI is the target's and not ours.
            let name = request.extensions().get::<AskedName>().cloned();
            return match name.filter(|_| self.service.config.connect.is_some()) {
                Some(AskedName(name)) => self.connect(client, &name, request).await,
                // What follows it may be meant for the target, and is no
                // request.
                None => (
                    StatusCode::METHOD_NOT_ALLOWED,
                    [(header::CONNECTION, "close")],
                )
                    .into_response(),
            };
        }
        let host = request
            .uri()
            .host()
            .map(str::to_owned)
            .or_else(|| {
                let host = request.headers().get(header::HOST)?.to_str().ok()?;
                let host: http::uri::Authority = host.parse().ok()?;
                Some(host.host().to_owned())
            })
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host == self.relay_host {
            return self.connector(client, request, places).await;
        }
        let label = match self.service.config.place(&host) {
            None => return StatusCode::MISDIRECTED_REQUEST.into_response(),
            Some(Place::Tenant(label)) => label,
            Some(Place::Address { name, tenant }) => {
                if self.service.config.connect.is_some() {
                    let (parts, body) = request.into_parts();
                    let asked = tunnel_connect::asked(&parts);
                    request = Request::from_parts(parts, body);
                    if asked.is_some() {
                        return self.connect(client, &host, request).await;
                    }
                }
                return match self.registry.by_label(tenant) {
                    Found::Open(open) => self.address(&open.tenant, name, client, request).await,
                    Found::Closed | Found::Unknown => unavailable(TunnelError::Down),
                };
            }
        };
        match self.registry.find(label).await {
            Found::Open(open) => {
                request.extensions_mut().insert(client);
                call(open.router.clone(), request).await
            }
            // A device keeps what it has through a 503.
            Found::Closed => (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                Json(json!({ "error": "tenant_unavailable" })),
            )
                .into_response(),
            Found::Unknown => (
                StatusCode::MISDIRECTED_REQUEST,
                [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                Json(json!({
                    "error": "tenant_unknown",
                    "message": "This relay has no tenant of this name. \
                                Check the address, or ask the operator to add the tenant.",
                })),
            )
                .into_response(),
        }
    }

    /// A request to the listener that takes nothing but CONNECT.
    async fn connect_only(&self, peer: SocketAddr, name: &str, request: Request<Body>) -> Response {
        let (parts, body) = request.into_parts();
        let asks = tunnel_connect::asked(&parts).is_some();
        // A client may use one connection for every name its certificate
        // covers.  Where the request has a name of ours, that one counts.
        let names_us = tunnel_connect::is_connect(&parts) || {
            let written = parts.uri.host().or_else(|| {
                let host = parts.headers.get(header::HOST)?.to_str().ok()?;
                Some(host.split(':').next().unwrap_or(host))
            });
            written.is_some_and(|written| written.eq_ignore_ascii_case(name))
        };
        if !asks {
            let words = "This port takes HTTP CONNECT and nothing else.\n";
            return (StatusCode::NOT_FOUND, words).into_response();
        }
        if !names_us {
            return StatusCode::MISDIRECTED_REQUEST.into_response();
        }
        let request = Request::from_parts(parts, body);
        self.connect(ClientAddress(peer.ip()), name, request).await
    }

    /// Open a connection through the device whose address is `host`.
    async fn connect(&self, client: ClientAddress, host: &str, request: Request<Body>) -> Response {
        let version = request.version();
        let (parts, body) = request.into_parts();
        let Some(asked) = tunnel_connect::asked(&parts) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let request = Request::from_parts(parts, body);
        let found = self
            .service
            .config
            .place(host)
            .and_then(|place| match place {
                Place::Address { name, tenant } => Some((name, self.registry.by_label(tenant))),
                Place::Tenant(_) => None,
            })
            .and_then(|(name, found)| match found {
                Found::Open(open) => Some((name.to_owned(), open.tenant.clone())),
                Found::Closed | Found::Unknown => None,
            });
        // Whose names there are is nobody's business who is not signed in.
        let Some((name, tenant)) = found else {
            return connect::refuse(tunnel_connect::Refusal::SignIn, asked.form, version);
        };
        connect::serve(tenant, &self.service.shares, &name, client, asked, request).await
    }

    /// A connector's sockets.  Which tenant's it is shows when it proves its
    /// key.
    async fn connector(
        &self,
        client: ClientAddress,
        mut request: Request<Body>,
        places: &Arc<Places>,
    ) -> Response {
        if request.uri().path() == health::PATH {
            return health::answer(health::latest(&self.health));
        }
        if !request.uri().path().starts_with(DEVICE_SOCKETS) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let proving = Arc::downgrade(places);
        let service = Arc::downgrade(&self.service);
        request.extensions_mut().insert(OnKeyProven::new(move || {
            // After a restart no network is known, and all of them come back.
            if let Some(service) = service.upgrade() {
                service.shares.enrolled(client.0);
            }
            if let Some(places) = proving.upgrade() {
                places.proven();
            }
        }));
        places
            .upgrade(
                &self.service.shares,
                client,
                call(self.devices.clone(), request),
            )
            .await
    }

    async fn address(
        &self,
        tenant: &Tenant,
        name: &str,
        client: ClientAddress,
        mut request: Request<Body>,
    ) -> Response {
        // An unknown name and a device that is away look the same.
        let address = match tenant.address(name).await {
            Ok(Some(address)) => address,
            Ok(None) => return unavailable(TunnelError::Down),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        if held::is_webhook(&address, &request) {
            return held::receive_at(tenant, client.0, &address, request).await;
        }
        if address.access != AddressAccess::Service {
            // Without the body, which cannot be shared between threads.
            let (mut parts, body) = request.into_parts();
            if let Err(answer) = visit::admit(tenant, &address, &mut parts).await {
                return answer;
            }
            request = Request::from_parts(parts, body);
        }
        let device = address.device_id;
        // Between the app and this relay, and nobody else's to see.
        let ticket = request.headers_mut().remove(TICKET_HEADER);
        let known = match ticket.and_then(|ticket| Ticket::read(ticket.as_bytes())) {
            Some(ticket) if tenant.store.made_by(device, &ticket).await => Some(ticket),
            _ => None,
        };
        let held = self
            .service
            .shares
            .stream_soon(client.0, tenant.id, &address.account, device, known)
            .await;
        let Some(held) = held else {
            return unavailable(TunnelError::Busy);
        };
        let trace = TraceId::of(request.headers());
        let host = tenant.public_host(name);
        tenant
            .edge
            .forward(device, &host, request, client.0, &trace.0, held)
            .await
    }

    fn client_address(&self, peer: SocketAddr, request: &Request<Body>) -> ClientAddress {
        let told = self
            .service
            .config
            .address_header()
            .and_then(|name| request.headers().get_all(name).iter().next_back())
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit(',').next())
            .and_then(|value| value.trim().parse().ok());
        ClientAddress(told.unwrap_or_else(|| peer.ip()))
    }
}

async fn call(router: Router, request: Request<Body>) -> Response {
    router
        .oneshot(request)
        .await
        .unwrap_or_else(|never| match never {})
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn an_unfinished_handshake_stops_with_the_listener() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let stop = CancellationToken::new();
        let (mut client, server) = tokio::io::duplex(1);
        let opening = accept_tls(server, Arc::new(tls), &stop);
        let stopping = async {
            // With one byte of space the second byte cannot fit until
            // the server has started reading the TLS record.
            client.write_all(&[0x16, 0x03]).await.unwrap();
            stop.cancel();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        };
        let (opened, ()) = tokio::time::timeout(DRAIN, async { tokio::join!(opening, stopping) })
            .await
            .expect("a handshake has no request to drain");
        assert!(opened.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_live_tls_handshake_can_finish_just_before_its_timeout() {
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let stop = CancellationToken::new();
        let (peer, socket) = tokio::io::duplex(32 * 1024);
        let serve = async {
            let mut stream = accept_tls(socket, Arc::new(server), &stop).await.unwrap();
            stream.write_all(b"x").await.unwrap();
            stream.flush().await.unwrap();
        };
        let dial = async {
            tokio::time::sleep(HANDSHAKE_TIMEOUT - Duration::from_millis(100)).await;
            let mut stream = tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect("localhost".try_into().unwrap(), peer)
                .await
                .unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'x');
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async { tokio::join!(serve, dial) })
            .await
            .expect("the listener should still accept a timely handshake");
    }

    async fn delayed_http1_poll(delay: Duration, respond: bool) -> (Duration, Vec<u8>) {
        use futures_util::FutureExt as _;

        let service = Service {
            address: ([127, 0, 0, 1], 0).into(),
            left_out: Vec::new(),
            stop: Default::default(),
            tasks: TaskTracker::new(),
        };
        let tasks = service.tasks.clone();
        let (mut client, server) = tokio::io::duplex(1024);
        let guarded = Guarded {
            stream: server,
            _guard: tasks.token(),
        };
        let started = Arc::new(Notify::new());
        let entered = started.clone();
        let answer = Arc::new(Notify::new());
        let allowed = answer.clone();
        let handler = move |_: Request<Incoming>| {
            entered.notify_one();
            let ready = allowed.clone();
            async move {
                ready.notified().await;
                StatusCode::OK.into_response()
            }
        };
        let mut serving = std::pin::pin!(serve_http(guarded, handler, service.stop.clone()));
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        tokio::select! {
            () = started.notified() => {}
            () = &mut serving => panic!("connection closed before the request"),
            () = tokio::time::sleep(Duration::from_secs(1)) => panic!("request never reached the handler"),
        }

        // Stop the actual listener but deliberately do not poll its
        // connection until some (or all) of the drain period has gone.
        let began = tokio::time::Instant::now();
        let mut shutdown = std::pin::pin!(service.shutdown());
        assert!(shutdown.as_mut().now_or_never().is_none());
        tokio::time::advance(delay).await;
        if respond {
            answer.notify_one();
        }
        tokio::time::timeout(DRAIN + Duration::from_secs(1), serving)
            .await
            .expect("connection never stopped");
        assert!(tasks.is_empty());
        assert!(shutdown.now_or_never().is_some());
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        (began.elapsed(), bytes)
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_http1_poll_cannot_restart_the_listener_drain() {
        let (elapsed, bytes) = delayed_http1_poll(DRAIN - Duration::from_secs(1), false).await;
        assert_eq!(elapsed.as_secs(), DRAIN.as_secs());
        assert!(bytes.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_http1_poll_cannot_send_after_the_listener_deadline() {
        let (_, bytes) = delayed_http1_poll(DRAIN + Duration::from_secs(1), true).await;
        assert!(bytes.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_http1_poll_can_finish_before_the_listener_deadline() {
        let (elapsed, bytes) = delayed_http1_poll(DRAIN - Duration::from_secs(1), true).await;
        assert!(elapsed < DRAIN);
        assert!(bytes.starts_with(b"HTTP/1.1 200"));
    }

    async fn drain_http1(answer_after: Option<Duration>) -> (Duration, Vec<u8>) {
        let (mut client, server) = tokio::io::duplex(1024);
        let held = Arc::new(());
        let guarded = Guarded {
            stream: server,
            _guard: held.clone(),
        };
        let started = Arc::new(Notify::new());
        let waiting = started.clone();
        let handler = move |_: Request<Incoming>| {
            started.notify_one();
            async move {
                let Some(delay) = answer_after else {
                    return std::future::pending().await;
                };
                tokio::time::sleep(delay).await;
                StatusCode::OK.into_response()
            }
        };
        let stop = Arc::new(ListenerStop::default());
        let serving = tokio::spawn(serve_http(guarded, handler, stop.clone()));
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), waiting.notified())
            .await
            .unwrap();
        let began = tokio::time::Instant::now();
        stop.cancel();
        tokio::time::timeout(DRAIN + Duration::from_secs(1), serving)
            .await
            .expect("an unresponsive request must release its connection at shutdown")
            .unwrap();
        assert_eq!(Arc::strong_count(&held), 1);
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        (began.elapsed(), answer)
    }

    #[tokio::test(start_paused = true)]
    async fn http1_allows_the_drain_period_then_releases_the_connection() {
        let (elapsed, answer) = drain_http1(None).await;
        assert!((DRAIN..DRAIN + Duration::from_millis(10)).contains(&elapsed));
        assert!(answer.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn http1_delivers_a_reply_just_before_the_drain_deadline() {
        let delay = DRAIN - Duration::from_millis(100);
        let (elapsed, answer) = drain_http1(Some(delay)).await;
        assert!((delay..DRAIN).contains(&elapsed));
        assert!(answer.starts_with(b"HTTP/1.1 200"));
    }

    async fn check_partial_http1_reply(resume: bool) {
        const ROOM: usize = 8;
        const REPLY: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
        let (mut client, server) = tokio::io::duplex(ROOM);
        let handler = |_: Request<Incoming>| async { Response::new(Body::from(REPLY)) };
        let stop = Arc::new(ListenerStop::default());
        let serving = tokio::spawn(serve_http(server, handler, stop.clone()));

        let exchange = async {
            client
                .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
                .await
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(client.read_u8().await.unwrap());
                assert!(head.len() < 1024);
            }
            assert!(head.starts_with(b"HTTP/1.1 200"));
            let mut seen = vec![client.read_u8().await.unwrap()];
            let began = tokio::time::Instant::now();
            stop.cancel();

            // Make room for one more write just before the deadline.
            tokio::time::sleep(DRAIN - Duration::from_millis(100)).await;
            assert!(!serving.is_finished());
            let mut next = [0; ROOM];
            client.read_exact(&mut next).await.unwrap();
            seen.extend(next);
            if resume {
                client.read_to_end(&mut seen).await.unwrap();
            }
            serving.await.unwrap();
            client.read_to_end(&mut seen).await.unwrap();
            if resume {
                assert!(began.elapsed() < DRAIN);
                assert_eq!(seen, REPLY);
            } else {
                assert!(began.elapsed() >= DRAIN);
                assert_eq!(seen, &REPLY[..1 + 2 * ROOM]);
            }
        };
        tokio::time::timeout(DRAIN + Duration::from_millis(10), exchange)
            .await
            .expect("a partial write must not restart the drain period");
    }

    #[tokio::test(start_paused = true)]
    async fn http1_partial_reply_resumes_without_replaying_the_prefix() {
        check_partial_http1_reply(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn http1_partial_reply_still_ends_at_the_original_deadline() {
        check_partial_http1_reply(false).await;
    }

    async fn check_failed_device_upgrade(cancel: bool) {
        use futures_util::FutureExt as _;

        let shares = Shares::new(100, crate::share::DEFAULT_STREAMS);
        let client = ClientAddress("203.0.113.7".parse().unwrap());
        let places = Arc::new(Places {
            listener: watch::Sender::new(None),
            proven: Notify::new(),
            connector: OnceLock::new(),
        });
        let _full: Vec<_> = (0..256)
            .map(|_| shares.connection(client.0).now_or_never().unwrap().unwrap())
            .collect();
        let mut next = std::pin::pin!(shares.connection(client.0));
        assert!(next.as_mut().now_or_never().is_none());

        let entered = std::cell::Cell::new(false);
        let attempt = places.upgrade(&shares, client, async {
            entered.set(true);
            if cancel {
                std::future::pending::<()>().await;
            }
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        });
        if cancel {
            let mut attempt = Box::pin(attempt);
            assert!(attempt.as_mut().now_or_never().is_none());
            assert!(
                next.as_mut().now_or_never().is_none(),
                "the handler is still deciding"
            );
            drop(attempt);
        } else {
            assert_eq!(attempt.await.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        assert!(entered.get());
        assert!(places.connector.get().is_none());
        assert!(
            next.as_mut().now_or_never().is_none(),
            "an unaccepted upgrade added capacity"
        );

        let accepted = async { StatusCode::SWITCHING_PROTOCOLS.into_response() };
        assert_eq!(
            places.upgrade(&shares, client, accepted).await.status(),
            StatusCode::SWITCHING_PROTOCOLS
        );
        assert!(places.connector.get().is_some());
        assert!(next.as_mut().now_or_never().unwrap().is_some());
        places.proven();
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_device_upgrade_cannot_open_an_extra_connection() {
        check_failed_device_upgrade(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_device_upgrade_cannot_open_an_extra_connection() {
        check_failed_device_upgrade(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_unproven_upgrade_cannot_grant_an_extra_connection() {
        use futures_util::FutureExt as _;

        let shares = Shares::new(100, crate::share::DEFAULT_STREAMS);
        let client = ClientAddress("203.0.113.7".parse().unwrap());
        let mut ordinary: Vec<_> = (0..255)
            .map(|_| shares.connection(client.0).now_or_never().unwrap().unwrap())
            .collect();
        let listener = Arc::new(Semaphore::new(1));
        let permit = listener.clone().try_acquire_owned().unwrap();
        let connection = shares.connection(client.0).await.unwrap();
        let places = Arc::new(Places {
            listener: watch::Sender::new(Some((permit, Some(connection)))),
            proven: Notify::new(),
            connector: OnceLock::new(),
        });
        let mut first = std::pin::pin!(shares.connection(client.0));
        assert!(first.as_mut().now_or_never().is_none());
        let accepted = async { StatusCode::SWITCHING_PROTOCOLS.into_response() };
        assert_eq!(
            places.upgrade(&shares, client, accepted).await.status(),
            StatusCode::SWITCHING_PROTOCOLS
        );
        ordinary.push(first.as_mut().now_or_never().unwrap().unwrap());

        // The socket goes away. Its network place and the extra allowance
        // stay together until the proof timer drops the final reference.
        drop(places);
        tokio::time::sleep(PROOF_TIME - Duration::from_secs(1)).await;
        assert_eq!(listener.available_permits(), 0);
        let mut second = std::pin::pin!(shares.connection(client.0));
        assert!(second.as_mut().now_or_never().is_none());
        let _released = tokio::time::timeout(Duration::from_secs(2), listener.acquire())
            .await
            .expect("the listener permit was released at proof expiry")
            .unwrap();
        assert!(
            second.as_mut().now_or_never().is_none(),
            "connection 257 was granted during teardown"
        );
        drop(ordinary.pop());
        assert!(second.as_mut().now_or_never().unwrap().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_proof_gives_an_unproven_place_back_early() {
        use futures_util::FutureExt as _;
        let shares = Shares::new(10, crate::share::DEFAULT_STREAMS);
        let stranger = "203.0.113.7".parse().unwrap();
        let open = || {
            let places = Arc::new(Places {
                listener: watch::Sender::new(None),
                proven: Notify::new(),
                connector: OnceLock::new(),
            });
            let socket = shares.device_socket(stranger).now_or_never()??;
            let _ = places.connector.set(socket.place);
            tokio::spawn(until_proven(places.clone(), socket.unproven));
            Some(places)
        };
        let mut sockets: Vec<_> = std::iter::from_fn(open).collect();
        assert_eq!(sockets.len(), 8);
        sockets.pop().unwrap().proven();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(open().is_some(), "a proof makes room");
        drop(sockets);
        tokio::time::sleep(PROOF_TIME / 2).await;
        assert!(open().is_none(), "closing without one does not");
        tokio::time::sleep(PROOF_TIME).await;
        assert!(open().is_some());
    }

    /// Exercise the real public HTTP upgrade, including its connection
    /// guard and the WebSocket protocol selected by CONNECT.
    async fn buffered_public_close(
        protocol: tunnel_connector::Protocol,
        capsules: bool,
        device_first: bool,
        ping: bool,
    ) -> Vec<u8> {
        use tokio::io::BufWriter;
        use tunnel_connector::{Protocol, datagram};

        let held = Arc::new(());
        let (mut peer, server) = tokio::io::duplex(1024);
        let guarded = Guarded {
            stream: BufWriter::new(server),
            _guard: held.clone(),
        };
        let (send, mut opened) = tokio::sync::mpsc::channel(1);
        let accept = move |request: Request<Incoming>| {
            let send = send.clone();
            let (parts, _) = request.into_parts();
            tunnel_connect::accept(
                tunnel_connect::Form::WebSocket,
                protocol,
                parts,
                move |client| async move {
                    assert!(send.send(client).await.is_ok());
                },
            )
        };
        let serving = tokio::spawn(serve_http(guarded, accept, Default::default()));
        let mut request = concat!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n",
            "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
            "Sec-WebSocket-Key: AAECAwQFBgcICQoLDA0ODw==\r\n"
        )
        .to_owned();
        if capsules {
            request.push_str("Sec-WebSocket-Protocol: connect-tcp\r\n");
        }
        request.push_str("\r\n");
        peer.write_all(request.as_bytes()).await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            assert_ne!(peer.read_buf(&mut headers).await.unwrap(), 0);
            assert!(headers.len() < 1024);
        }
        assert!(headers.starts_with(b"HTTP/1.1 101 "));
        serving.await.unwrap();
        let mut writer = opened.recv().await.unwrap();
        assert_eq!(Arc::strong_count(&held), 2);

        if capsules {
            // An in-band FINAL_DATA half-closes only the client's stream.
            peer.write_all(&[0x82, 0x82, 1, 2, 3, 4, 8, 2])
                .await
                .unwrap();
            assert_eq!(writer.read(&mut [0]).await.unwrap(), 0);
        }
        if protocol == Protocol::Udp {
            writer.write_all(&datagram(b"x")).await.unwrap();
        } else {
            writer.write_all(b"x").await.unwrap();
        }
        writer.flush().await.unwrap();
        let expected = if capsules {
            &[0x82, 3, 8, 1, b'x'][..]
        } else {
            &[0x82, 1, b'x'][..]
        };
        let mut reply = vec![0; expected.len()];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, expected);
        if capsules {
            writer.shutdown().await.unwrap();
            let mut last = [0; 4];
            peer.read_exact(&mut last).await.unwrap();
            assert_eq!(last, [0x82, 2, 9, 0]);
        }
        if ping {
            peer.write_all(&[0x89, 0x80, 1, 2, 3, 4]).await.unwrap();
            let mut pong = [0; 2];
            peer.read_exact(&mut pong).await.unwrap();
            assert_eq!(pong, [0x8a, 0]);
        }
        if device_first {
            writer.shutdown().await.unwrap();
            let mut close = [0; 2];
            peer.read_exact(&mut close).await.unwrap();
            assert_eq!(close, [0x88, 0]);
        }
        peer.write_all(&[0x88, 0x82, 1, 2, 3, 4, 2, 0xea])
            .await
            .unwrap();
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await.unwrap();
        assert_eq!(Arc::strong_count(&held), 1);
        if !device_first && !capsules {
            writer.shutdown().await.unwrap();
        }
        tail
    }

    #[tokio::test(start_paused = true)]
    async fn a_buffered_public_upgrade_flushes_close_before_releasing_its_place() {
        use tunnel_connector::Protocol::{Tcp, Udp};

        let mut replies = Vec::new();
        for ping in [false, true] {
            for (protocol, capsules) in [(Tcp, false), (Udp, false), (Tcp, true)] {
                let peer_first = buffered_public_close(protocol, capsules, false, ping);
                replies.push(tokio::time::timeout(DRAIN, peer_first).await.unwrap());
                if !capsules {
                    let device_first = buffered_public_close(protocol, false, true, ping);
                    assert!(
                        tokio::time::timeout(DRAIN, device_first)
                            .await
                            .unwrap()
                            .is_empty()
                    );
                }
            }
        }
        assert_eq!(replies, vec![vec![0x88, 2, 3, 0xe8]; 6]);
    }

    #[tokio::test]
    async fn an_upgraded_connection_keeps_its_places() {
        let held = Arc::new(());
        let (mut client, server) = tokio::io::duplex(4096);
        let guarded = Guarded {
            stream: server,
            _guard: held.clone(),
        };
        let upgrade = |request: Request<Incoming>| {
            // As a WebSocket handler takes the connection.
            tokio::spawn(async move {
                let mut stream = TokioIo::new(hyper::upgrade::on(request).await.unwrap());
                let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
            });
            async {
                let headers = [(header::CONNECTION, "upgrade"), (header::UPGRADE, "test")];
                (StatusCode::SWITCHING_PROTOCOLS, headers).into_response()
            }
        };
        let serving = tokio::spawn(serve_http(guarded, upgrade, Default::default()));
        let request = b"GET / HTTP/1.1\r\nhost: x\r\nconnection: upgrade\r\nupgrade: test\r\n\r\n";
        client.write_all(request).await.unwrap();
        let mut answer = [0; 12];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 101");
        serving.await.unwrap();
        assert_eq!(Arc::strong_count(&held), 2, "still open");
        drop(client);
        while Arc::strong_count(&held) > 1 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn an_answer_arrives_though_the_request_goes_on() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let refuse = |request: Request<Incoming>| {
            drop(lingering(request));
            async { (StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response() }
        };
        tokio::spawn(serve_http(server, refuse, Default::default()));
        // Far more than the sockets hold, and read only at the end.
        let size = 32 * 1024 * 1024;
        let head = format!("PUT / HTTP/1.1\r\nhost: x\r\ncontent-length: {size}\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(&vec![0; size]).await.unwrap();
        let mut answer = [0; 12];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 413");
    }
}
