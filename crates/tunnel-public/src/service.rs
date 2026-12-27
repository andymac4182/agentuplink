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
    returning::Returning,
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
    /// From [`HttpForward::returning`].  The relay tells it which devices come
    /// and leave.
    ///
    /// [`HttpForward::returning`]: crate::HttpForward::returning
    pub returning: Option<Arc<Returning>>,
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

/// The public listener while it runs.
pub struct Service {
    address: SocketAddr,
    left_out: Vec<String>,
    stop: CancellationToken,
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
            returning,
            max_devices,
            max_streams,
        } = relay;
        let listener = bind(&config)?;
        let address = listener
            .local_addr()
            .map_err(|error| failed("listener", error))?;
        let cluster = cluster
            .map(|(name, whereabouts)| Arc::new(Cluster::new(store.clone(), name, whereabouts)));
        let stop = CancellationToken::new();
        let shared = Arc::new(Shared {
            relay: Arc::new(Relay {
                catalog,
                consumer,
                proxy,
                edge_key,
                open_timeout: config.http_forward.open_timeout(),
                cluster: cluster.clone(),
                returning,
                stopping: stop.clone(),
            }),
            shares: Shares::new(max_devices, max_streams),
            machines,
            config,
            state,
        });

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
            if let Some(returning) = &shared.relay.returning {
                let reports = returning.reports();
                tasks.spawn(until(&stop, cluster.clone().announce(reports)));
            }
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
        let _ = tokio::time::timeout(DRAIN, self.tasks.wait()).await;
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
    stop: CancellationToken,
) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        // Waiting for a permit first leaves excess connections in the
        // kernel's queue instead of accepting what cannot be served.
        let permit = tokio::select! {
            () = stop.cancelled() => return,
            permit = connections.clone().acquire_owned() => permit,
        };
        let Ok(permit) = permit else { return };
        let accepted = tokio::select! {
            () = stop.cancelled() => return,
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
                    () = stop.cancelled() => return,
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

/// A connection to the listener that is for CONNECT alone.
async fn to_connect(
    socket: TcpStream,
    peer: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    front: Arc<Front>,
    places: Arc<Places>,
    stop: CancellationToken,
) {
    if !may_start().await {
        return;
    }
    let handshake = HANDSHAKES.run(TlsAcceptor::from(tls).accept(socket));
    let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await else {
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
    stop: CancellationToken,
) {
    let Some(tls) = tls else {
        return http(socket, peer, None, front, places, stop).await;
    };
    if !may_start().await {
        return;
    }
    let handshake = HANDSHAKES.run(TlsAcceptor::from(tls).accept(socket));
    let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await else {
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
    stop: CancellationToken,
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
    /// One of the listener's connections, and one of its client's.  Given
    /// back once a connector has proved its key: a relay holds two sockets
    /// for each of its devices, and those are counted by `connector`.
    listener: watch::Sender<Option<(OwnedSemaphorePermit, Option<Held>)>>,
    /// Tells that the key of this socket was proved.
    proven: Notify,
    /// A connector's place, once this is a connector's socket.
    connector: OnceLock<Held>,
}

impl Places {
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
    stop: CancellationToken,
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
        // A client that goes away mid-request is not worth a line.
        _ = connection.as_mut() => {}
        () = stop.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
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
    stop: CancellationToken,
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
        _ = connection.as_mut() => return,
        () = stop.cancelled() => {}
        () = open.unused(HTTP2_IDLE) => {}
    }
    connection.as_mut().graceful_shutdown();
    let _ = tokio::time::timeout(DRAIN, connection).await;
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
        let Some(socket) = self.service.shares.device_socket(client.0).await else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let DeviceSocket { place, unproven } = socket;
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
        let response = call(self.devices.clone(), request).await;
        // Anything else leaves an ordinary connection behind.
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            // The socket is not the relay's before this answer is sent, so
            // no proof can have been seen yet.
            let _ = places.connector.set(place);
            // One that closes without a proof keeps its place all the same,
            // or a stranger could have a new one as fast as it closes them.
            tokio::spawn(until_proven(places.clone(), unproven));
        }
        response
    }

    async fn address(
        &self,
        tenant: &Tenant,
        name: &str,
        client: ClientAddress,
        request: Request<Body>,
    ) -> Response {
        // An unknown name and a device that is away look the same.
        let mut address = match tenant.address(name).await {
            Ok(Some(address)) => address,
            Ok(None) => return unavailable(TunnelError::Down),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        if held::is_webhook(&address, &request) {
            return held::receive_at(tenant, client.0, &address, request).await;
        }
        let (mut parts, body) = request.into_parts();
        let visitor = address.access != AddressAccess::Service;
        if visitor && let Err(answer) = visit::admit(tenant, &address, &parts).await {
            return answer;
        }
        let device = address.device_id;
        // Only an admitted opening may wait. It holds no stream share yet.
        if websocket_opening(&parts) {
            match tenant.edge.wait_for_return(device).await {
                Err(error) => return unavailable(error),
                Ok(false) => {}
                Ok(true) => {
                    // The name may now lead elsewhere, or access may have
                    // changed. Never transfer a held opening to a new address.
                    match tenant.address(name).await {
                        Ok(Some(current)) if crate::edge::same_destination(&address, &current) => {
                            address = current;
                        }
                        Ok(_) => return unavailable(TunnelError::Down),
                        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    }
                    if visitor && let Err(answer) = visit::admit(tenant, &address, &parts).await {
                        return answer;
                    }
                }
            }
        }
        if visitor {
            visit::hide_cookies(&mut parts.headers);
        }
        let mut request = Request::from_parts(parts, body);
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

/// A WebSocket opening carries no request body. Other upgrades and
/// incomplete handshakes use ordinary routing without a place to wait.
fn websocket_opening(parts: &http::request::Parts) -> bool {
    let headers = &parts.headers;
    parts.method == Method::GET
        && parts.version == http::Version::HTTP_11
        && tunnel_http_bridge::websocket::switches(headers)
        && headers
            .get(header::SEC_WEBSOCKET_KEY)
            .is_some_and(|key| !key.is_empty())
        && headers
            .get(header::SEC_WEBSOCKET_VERSION)
            .is_some_and(|version| version == "13")
        && !headers.contains_key(header::TRANSFER_ENCODING)
        && headers
            .get(header::CONTENT_LENGTH)
            .is_none_or(|length| length == "0")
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

    #[test]
    fn only_a_websocket_opening_may_wait_for_a_device() {
        let opening = || {
            Request::get("/ws")
                .header(header::CONNECTION, "keep-alive, Upgrade")
                .header(header::UPGRADE, "WebSocket")
                .header(header::SEC_WEBSOCKET_VERSION, "13")
                .header(header::SEC_WEBSOCKET_KEY, "aGVsbG8gd29ybGQxMjM0NQ==")
                .body(())
                .unwrap()
                .into_parts()
                .0
        };
        assert!(websocket_opening(&opening()));
        for name in [
            header::CONNECTION,
            header::UPGRADE,
            header::SEC_WEBSOCKET_VERSION,
            header::SEC_WEBSOCKET_KEY,
        ] {
            let mut parts = opening();
            parts.headers.remove(name);
            assert!(!websocket_opening(&parts));
        }
        for (name, value) in [
            (header::UPGRADE, "h2c"),
            (header::CONNECTION, "keep-alive"),
            (header::TRANSFER_ENCODING, "chunked"),
            (header::CONTENT_LENGTH, "42"),
            (header::SEC_WEBSOCKET_VERSION, "8"),
        ] {
            let mut parts = opening();
            parts.headers.insert(name, value.parse().unwrap());
            assert!(!websocket_opening(&parts));
        }
        let mut post = opening();
        post.method = Method::POST;
        assert!(!websocket_opening(&post));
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
        let serving = tokio::spawn(serve_http(guarded, upgrade, CancellationToken::new()));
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
        tokio::spawn(serve_http(server, refuse, CancellationToken::new()));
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
