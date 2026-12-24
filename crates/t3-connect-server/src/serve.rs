//! Starting the server and telling its three jobs apart on one listener.

use std::{fmt, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    response::{IntoResponse, Response},
};
use http::{Request, StatusCode, header};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use t3_connect_store::{Store, StoreTls};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore, watch},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tower::ServiceExt;
use tunnel_catalog::{CatalogError, RedisCatalog, RedisTlsOptions};
use tunnel_relay::RunningRelay;
use zeroize::Zeroizing;

use crate::{
    api::{self, App, ClientAddress, TraceId},
    config::{Config, ListenConfig},
    edge::{Edge, unavailable},
    hooks,
    https::HttpsClient,
    identity::Identity,
    keys::{Keys, KeysError},
    share::Shares,
    tunnels::{TunnelError, Tunnels, initial_records},
};

const MAX_CONNECTIONS: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Requests still running when the server stops get this long.
const DRAIN: Duration = Duration::from_secs(5);
/// How often tunnels that wait to be revoked are looked for.
const UPKEEP: Duration = Duration::from_secs(60);
/// How often renewed certificate files are picked up.
const CERTIFICATE_CHECK: Duration = Duration::from_secs(60 * 60);
/// The device sockets of the embedded relay.  Its other routes are for
/// consumers, and the only consumer is the edge in this process.
const DEVICE_SOCKETS: &str = "/agentuplink/v1/tunnel/";
const REDIS_URL_VARIABLE: &str = "T3_CONNECT_REDIS_URL";

#[derive(Debug)]
pub enum StartError {
    Keys(KeysError),
    /// `init` has not run, or this is another server's Redis.
    NotInitialized,
    /// Redis is another run than the one the tunnels were last used with.
    RedisRestarted,
    Failed(String),
}

impl fmt::Display for StartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keys(error) => error.fmt(formatter),
            Self::NotInitialized => formatter.write_str(
                "this server has no keys or no records in this Redis; run `t3-connect-server init` once",
            ),
            Self::RedisRestarted => formatter.write_str(
                "Redis restarted since this server last ran; if it kept all its data, run `t3-connect-server accept-redis-restart` once",
            ),
            Self::Failed(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for StartError {}

impl From<KeysError> for StartError {
    fn from(error: KeysError) -> Self {
        Self::Keys(error)
    }
}

fn failed(what: &str, error: impl fmt::Display) -> StartError {
    StartError::Failed(format!("{what}: {error}"))
}

fn read(path: &Path) -> Result<Vec<u8>, StartError> {
    std::fs::read(path).map_err(|error| failed(&path.display().to_string(), error))
}

fn read_optional(path: Option<&Path>) -> Result<Option<Vec<u8>>, StartError> {
    path.map(read).transpose()
}

struct Redis {
    url: Zeroizing<String>,
    root_ca: Option<Vec<u8>>,
    client: Option<(Vec<u8>, Vec<u8>)>,
}

impl Redis {
    fn read(config: &Config) -> Result<Self, StartError> {
        let url = std::env::var(REDIS_URL_VARIABLE).unwrap_or_else(|_| config.redis.url.clone());
        if url.is_empty() {
            return Err(StartError::Failed(format!(
                "set redis.url or {REDIS_URL_VARIABLE}"
            )));
        }
        let certificate = read_optional(config.redis.client_cert.as_deref())?;
        let key = read_optional(config.redis.client_key.as_deref())?;
        Ok(Self {
            url: Zeroizing::new(url),
            root_ca: read_optional(config.redis.root_ca.as_deref())?,
            client: certificate.zip(key),
        })
    }

    async fn store(&self, config: &Config) -> Result<Store, StartError> {
        Store::connect(
            &self.url,
            &config.redis.namespace,
            StoreTls {
                root_cert_pem: self.root_ca.clone(),
                client_identity_pem: self.client.clone(),
            },
        )
        .await
        .map_err(|error| failed("Redis", error))
    }

    /// The relay's catalog, whatever state its namespace is in.
    async fn catalog(&self, config: &Config, keys: &Keys) -> Result<RedisCatalog, StartError> {
        let namespace = format!("{}-tunnels", config.redis.namespace);
        let mut catalog = if self.root_ca.is_none() && self.client.is_none() {
            RedisCatalog::connect(&self.url, &namespace).await
        } else {
            let mut tls = RedisTlsOptions {
                root_cert_pem: self.root_ca.clone(),
                ..RedisTlsOptions::default()
            };
            if let Some((certificate, key)) = &self.client {
                tls = tls.with_client_identity_pem(certificate.clone(), key.clone());
            }
            RedisCatalog::connect_with_tls(&self.url, &namespace, tls).await
        }
        .map_err(|error| catalog_failed(&error))?;
        catalog
            .configure_deployment_incarnation(&keys.incarnation)
            .map_err(|error| catalog_failed(&error))?;
        Ok(catalog)
    }
}

fn catalog_failed(error: &CatalogError) -> StartError {
    failed("Redis", catalog_reason(error))
}

/// A catalog failure in the catalog's own fixed words, never in Redis's.
fn catalog_reason(error: &CatalogError) -> String {
    let detail = match error {
        CatalogError::Conflict(reason) | CatalogError::InvalidInput(reason) => reason,
        _ => tunnel_catalog::CatalogConnectionFailure::classify(error).as_str(),
    };
    format!("relay catalog: {detail}")
}

/// Create the keys and the relay's records once.  Running it again changes
/// nothing.
pub async fn initialize(config: &Config) -> Result<(), StartError> {
    if !Keys::exist(&config.state_dir) {
        Keys::create(&config.state_dir)?;
    }
    let keys = Keys::load(&config.state_dir)?;
    let redis = Redis::read(config)?;
    redis.store(config).await?;
    let catalog = redis.catalog(config, &keys).await?;
    if catalog.ensure_provisioned().await.is_ok() {
        return Ok(());
    }
    match catalog.activate_first_deployment_incarnation().await {
        // An earlier run stopped between the two steps; or the namespace is
        // someone else's, and then the next step refuses.
        Ok(()) | Err(CatalogError::Conflict(_)) => {}
        Err(error) => return Err(catalog_failed(&error)),
    }
    catalog
        .provision_initial_catalog(&initial_records())
        .await
        .map_err(|error| catalog_failed(&error))
}

/// Vouch that Redis restarted from its own persistence and lost nothing.
/// The relay refuses a Redis that restarted while it was down until then,
/// because a Redis restored from an older copy may hold revoked tunnels.
pub async fn accept_redis_restart(config: &Config) -> Result<(), StartError> {
    let keys = Keys::load(&config.state_dir)?;
    let catalog = Redis::read(config)?.catalog(config, &keys).await?;
    catalog
        .rebind_restarted_redis_run()
        .await
        .map(drop)
        .map_err(|error| catalog_failed(&error))
}

/// A running server.
pub struct Server {
    address: SocketAddr,
    stop: CancellationToken,
    tasks: TaskTracker,
    relay: RunningRelay,
}

impl fmt::Debug for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Server")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Server {
    pub async fn start(config: Config) -> Result<Self, StartError> {
        // The other provider in the graph may be installed already.
        let _ = tunnel_identity::install_process_crypto_provider();
        if !Keys::exist(&config.state_dir) {
            return Err(StartError::NotInitialized);
        }
        let keys = Keys::load(&config.state_dir)?;
        let redis = Redis::read(&config)?;
        let store = redis.store(&config).await?;
        let catalog = redis.catalog(&config, &keys).await?;
        if catalog.ensure_provisioned().await.is_err() {
            return Err(StartError::NotInitialized);
        }
        // An activation that changes nothing is also the check that this
        // incarnation and this run of Redis are the ones the namespace holds.
        if catalog.activate_deployment_incarnation().await.is_err() {
            return Err(StartError::RedisRestarted);
        }
        catalog
            .enable_run_rebinding()
            .map_err(|error| catalog_failed(&error))?;
        let continuity = match config.redis.restart_continuity_seconds {
            Some(seconds) => {
                let interval = Duration::from_secs(seconds);
                catalog
                    .enable_restart_continuity(interval)
                    .await
                    .map_err(|error| failed("Redis restart continuity", catalog_reason(&error)))?;
                Some((catalog.clone(), interval))
            }
            None => None,
        };
        let clerk_secret = config
            .identity
            .clerk_secret_key_file
            .as_deref()
            .map(|path| {
                std::fs::read_to_string(path)
                    .map(|secret| Zeroizing::new(secret.trim().to_owned()))
                    .map_err(|error| failed(&path.display().to_string(), error))
            })
            .transpose()?;
        let ca = read_optional(config.identity.ca_file.as_deref())?;
        let client =
            HttpsClient::new(ca.as_deref()).map_err(|error| failed("trusted CAs", error))?;
        let certificates = certificates(&config.listen)?;
        let (tunnels, relay) = Tunnels::start(Arc::new(catalog), &keys, &config.relay_host())
            .await
            .map_err(|error| failed("embedded relay", error))?;
        let tunnels = Arc::new(tunnels);
        let listener = TcpListener::bind(config.listen.address)
            .await
            .map_err(|error| failed(&config.listen.address.to_string(), error))?;
        let address = listener
            .local_addr()
            .map_err(|error| failed("listener", error))?;
        let app = Arc::new(App {
            identity: Identity::new(config.identity.clone(), clerk_secret, client),
            edge: Edge::new(tunnels.clone()),
            tunnels,
            store,
            keys,
            teardown: Notify::new(),
            shares: Shares::new(),
            config,
        });

        let stop = CancellationToken::new();
        let tasks = TaskTracker::new();
        tasks.spawn(stopping(&stop, upkeep(app.clone())));
        tasks.spawn(stopping(&stop, hooks::keep_draining(app.clone())));
        if let Some((catalog, interval)) = continuity {
            tasks.spawn(stopping(&stop, keep_continuity(catalog, interval)));
        }
        let tls = certificates.map(|(config, reload)| {
            tasks.spawn(stopping(&stop, reload));
            config
        });
        let front = Front {
            relay_host: app.config.relay_host(),
            api: api::router(app.clone()),
            app,
        };
        tasks.spawn(accept(
            listener,
            tls,
            Arc::new(front),
            tasks.clone(),
            stop.clone(),
        ));
        Ok(Self {
            address,
            stop,
            tasks,
            relay,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Stop accepting, let requests end, then close every tunnel session.
    pub async fn shutdown(self) {
        self.stop.cancel();
        self.tasks.close();
        let _ = tokio::time::timeout(DRAIN, self.tasks.wait()).await;
        if let Err(error) = self.relay.shutdown().await {
            eprintln!("t3-connect-server: relay shutdown: {error}");
        }
    }
}

fn stopping(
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

/// Finish what a request left for later, and what an earlier process left.
async fn upkeep(app: Arc<App>) {
    loop {
        match app.store.teardowns().await {
            Ok(tunnels) => {
                for tunnel_id in tunnels {
                    let done = match app.tunnels.revoke(tunnel_id).await {
                        Ok(()) => app.store.teardown_done(tunnel_id).await.is_ok(),
                        Err(_) => false,
                    };
                    if !done {
                        eprintln!("t3-connect-server: tunnel {tunnel_id} is not revoked yet");
                    }
                }
            }
            Err(error) => eprintln!("t3-connect-server: upkeep: {error}"),
        }
        tokio::select! {
            () = app.teardown.notified() => {}
            () = tokio::time::sleep(UPKEEP) => {}
        }
    }
}

async fn keep_continuity(catalog: RedisCatalog, interval: Duration) {
    let mut failing = false;
    loop {
        tokio::time::sleep(interval).await;
        let failed = catalog.advance_restart_continuity().await.is_err();
        if failed != failing {
            eprintln!(
                "t3-connect-server: Redis restart continuity {}",
                if failed { "is failing" } else { "recovered" }
            );
            failing = failed;
        }
    }
}

type Tls = watch::Receiver<Arc<rustls::ServerConfig>>;

/// The listener's TLS configuration and the task that follows its files.
#[allow(clippy::type_complexity)]
fn certificates(
    listen: &ListenConfig,
) -> Result<Option<(Tls, impl Future<Output = ()> + Send + 'static)>, StartError> {
    let (Some(chain), Some(key)) = (
        listen.tls_cert_chain.clone(),
        listen.tls_private_key.clone(),
    ) else {
        return Ok(None);
    };
    let load = move || -> Result<_, StartError> {
        let (chain, key) = (read(&chain)?, Zeroizing::new(read(&key)?));
        tunnel_identity::load_server_config_from_pem_with_alpn(&chain, &key, None, &[b"http/1.1"])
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
                Err(error) => eprintln!("t3-connect-server: keeping the old certificate: {error}"),
            }
        }
    };
    Ok(Some((receiver, reload)))
}

async fn accept(
    listener: TcpListener,
    tls: Option<Tls>,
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
                eprintln!("t3-connect-server: accept: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Behind a terminator every connection is the terminator's.
        let held = match &front.app.config.listen.client_ip_header {
            None => match front.app.shares.connection(peer.ip()) {
                Some(held) => Some(held),
                None => continue,
            },
            Some(_) => None,
        };
        let _ = socket.set_nodelay(true);
        let front = front.clone();
        let tls = tls.as_ref().map(|tls| tls.borrow().clone());
        let stop = stop.clone();
        tasks.spawn(async move {
            connection(socket, peer, tls, front, stop).await;
            drop((permit, held));
        });
    }
}

async fn connection(
    socket: TcpStream,
    peer: SocketAddr,
    tls: Option<Arc<rustls::ServerConfig>>,
    front: Arc<Front>,
    stop: CancellationToken,
) {
    match tls {
        None => http(socket, peer, front, stop).await,
        Some(tls) => {
            let handshake = TlsAcceptor::from(tls).accept(socket);
            if let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
                http(stream, peer, front, stop).await;
            }
        }
    }
}

async fn http(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    peer: SocketAddr,
    front: Arc<Front>,
    stop: CancellationToken,
) {
    let service = service_fn(move |request: Request<Incoming>| {
        let front = front.clone();
        async move { Ok::<_, std::convert::Infallible>(front.serve(peer, request.map(Body::new)).await) }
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

/// Decides by host name and path whose request it is.
struct Front {
    relay_host: String,
    api: Router,
    app: Arc<App>,
}

impl Front {
    async fn serve(&self, peer: SocketAddr, mut request: Request<Body>) -> Response {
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
        let client = self.client_address(peer, &request);
        if host == self.relay_host {
            if request.uri().path().starts_with(DEVICE_SOCKETS) {
                if !self.app.shares.device_socket(client.0) {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                return match self.app.tunnels.ingress().admit_request() {
                    Ok(admitted) => admitted
                        .router()
                        .oneshot(request)
                        .await
                        .unwrap_or_else(|never| match never {}),
                    Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                };
            }
            request.extensions_mut().insert(client);
            return self
                .api
                .clone()
                .oneshot(request)
                .await
                .unwrap_or_else(|never| match never {});
        }
        let Some(endpoint_key) = self.app.endpoint_key_of(&host) else {
            return StatusCode::MISDIRECTED_REQUEST.into_response();
        };
        let found = match self.app.environment_at(endpoint_key).await {
            Ok(found) => found.and_then(|(owner, environment)| {
                let tunnel = environment.tunnel.filter(|tunnel| !tunnel.released)?;
                Some((owner.user_id, tunnel.id))
            }),
            Err(error) => {
                eprintln!("t3-connect-server: edge: {error}");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
        let Some((account, tunnel_id)) = found else {
            return unavailable(TunnelError::Down);
        };
        let Some(held) = self.app.shares.stream(client.0, &account, tunnel_id) else {
            return unavailable(TunnelError::Busy);
        };
        let trace = TraceId::of(request.headers());
        self.app
            .edge
            .forward(tunnel_id, &host, request, client.0, &trace.0, held)
            .await
    }

    fn client_address(&self, peer: SocketAddr, request: &Request<Body>) -> ClientAddress {
        let told = self
            .app
            .config
            .listen
            .client_ip_header
            .as_ref()
            .and_then(|name| request.headers().get_all(name).iter().next_back())
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit(',').next())
            .and_then(|value| value.trim().parse().ok());
        ClientAddress(told.unwrap_or_else(|| peer.ip()))
    }
}
