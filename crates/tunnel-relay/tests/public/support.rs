//! A relay with T3 Connect in this process, on real sockets with TLS; T3
//! Code's side of the contract on a loopback listener; and the connector
//! between them.

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use axum::{
    Router,
    body::Bytes,
    extract::{
        Path, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::HeaderMap,
    response::{IntoResponse, Json, Response},
    routing::{any, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use futures_util::StreamExt;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use t3_connect::contract::{
    base64url,
    jwt::{
        HEALTH_REQUEST_TYP, HEALTH_RESPONSE_TYP, LINK_PROOF_TYP, MINT_REQUEST_TYP,
        MINT_RESPONSE_TYP, SigningKey, decode_unverified,
    },
    sha256,
    time::iso,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{CatalogFixture, RedisCatalog};
use tunnel_exit_node::connector::{self, ConnectorOptions, Event, Observer, Rejection, Sealing};
use tunnel_public::{Operator, Service, Store, StoreTls};
use tunnel_relay::{RunningRelay, ServeConfig, public};
use uuid::Uuid;

use crate::{cloudfront, provider::Provider};

pub const DOMAIN: &str = "t3.test";
/// The domain of a second shard, below the first one's.
pub const SHARD: &str = "south.t3.test";
pub const ENVIRONMENT_ID: &str = "env-one";
/// The settings that T3 Connect gives a tenant's services, for one without it.
pub const HTTP_PROXY: &str = "[http_proxy]\npass_through = true\nwebsockets = true";
/// What turns them off.  `T3_CONNECT_TEST_BYTE_STREAMS=1` does for every
/// tenant of these tests that has T3 Connect.
pub const BYTE_STREAMS: &str = "[http_proxy]\nenabled = false";
pub const INCARNATION: &str = "test-1";

/// Whether tenants get [`BYTE_STREAMS`].
pub fn by_byte_streams() -> bool {
    std::env::var_os("T3_CONNECT_TEST_BYTE_STREAMS").is_some()
}

/// A relay that serves nothing but T3 Connect, and who runs it.
pub struct Deployment {
    pub domain: &'static str,
    pub directory: PathBuf,
    pub provider: Provider,
    pub operator: Operator,
    pub address: SocketAddr,
    /// Leads to the relay whatever name is asked for, so that no test name
    /// has to resolve.
    pub proxy: String,
    running: Option<(Service, RunningRelay)>,
    pub config: ServeConfig,
    pub redis: String,
    client_tls: Arc<rustls::ClientConfig>,
    /// The certificates of the CloudFront in front, if there is one.
    pub edge: Option<cloudfront::Origin>,
    /// Who CloudFront says is asking, instead of who is.
    viewer: watch::Sender<Option<IpAddr>>,
}

/// A port that stays free until a relay binds it, and between two of them.
/// Systems give outgoing connections and port 0 only higher ones.
pub fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(port < 30_000, "no free port");
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// A proxy that leads to each port in turn, as a load balancer does.
pub async fn start_proxy(to: Vec<u16>) -> String {
    let mut ports = to.into_iter().cycle();
    proxy_to(move || ports.next().expect("a port")).await
}

/// A proxy that leads to the port that is wanted when a connection comes.
pub async fn start_steered_proxy(to: watch::Receiver<u16>) -> String {
    proxy_to(move || *to.borrow()).await
}

async fn proxy_to(mut to: impl FnMut() -> u16 + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(proxy_connection(client, to()));
        }
    });
    format!("http://{address}")
}

/// Forward one accepted connector socket. A cluster test holds the data
/// socket here while the relay already owns the control session.
pub(crate) async fn proxy_connection(
    mut client: TcpStream,
    to: u16,
) -> std::io::Result<(u64, u64)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await?);
    }
    assert!(head.starts_with(b"CONNECT "));
    let mut relay = TcpStream::connect(("127.0.0.1", to)).await?;
    client.set_nodelay(true)?;
    relay.set_nodelay(true)?;
    client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
    tokio::io::copy_bidirectional(&mut client, &mut relay).await
}

async fn open(redis: &str, namespace: &str) -> (RedisCatalog, Store) {
    let catalog = RedisCatalog::connect_with_deployment_incarnation(redis, namespace, INCARNATION)
        .await
        .expect("catalog");
    let store = Store::connect(redis, namespace, StoreTls::default())
        .await
        .expect("store");
    (catalog, store)
}

impl Deployment {
    /// With one tenant, `home`, which lets Ann and Bob in.
    pub async fn start() -> Self {
        let deployment = Self::empty().await;
        deployment.add("home", "").await;
        deployment
    }

    pub async fn empty() -> Self {
        Self::with("").await
    }

    /// With more settings at the top of the relay's configuration.
    pub async fn with(settings: &str) -> Self {
        let edge = std::env::var_os("T3_CONNECT_TEST_CLOUDFRONT").is_some();
        Self::build(DOMAIN, settings, "", edge).await
    }

    /// For a test that asks its relays itself, whatever is in front of others.
    pub async fn direct(settings: &str) -> Self {
        Self::shard(DOMAIN, settings).await
    }

    /// One of several that know nothing of each other, with a domain of its
    /// own.
    pub async fn shard(domain: &'static str, settings: &str) -> Self {
        Self::build(domain, settings, "", false).await
    }

    pub async fn behind_cloudfront() -> Self {
        Self::build(DOMAIN, "", "", true).await
    }

    /// With settings of `[public.http_forward]`, and no tenant yet.
    pub async fn forwarding(settings: &str) -> Self {
        let table = format!("[public.http_forward]\n{settings}");
        Self::build(DOMAIN, "", &table, false).await
    }

    /// Where people may connect through their devices, and no tenant yet.
    pub async fn connecting(table: &str) -> Self {
        let edge = std::env::var_os("T3_CONNECT_TEST_CLOUDFRONT").is_some();
        Self::build(DOMAIN, "", table, edge).await
    }

    /// The same, for a cluster.
    pub async fn connecting_directly(settings: &str) -> Self {
        Self::build(DOMAIN, settings, "[public.connect]\n", false).await
    }

    /// A second server for names of the first one's, with the same
    /// certificates.  Devices open their sessions at `relay_name`, and
    /// something in front decides whose the other names are.
    pub async fn beside(first: &Self, relay_name: &str, table: &str) -> Self {
        let table = format!("relay_name = \"{relay_name}\"\n{table}");
        let mut second = Self::build(first.domain, "", &table, false).await;
        second.stop_relay().await;
        for file in ["ca.pem", "server.pem", "server-key.pem"] {
            std::fs::copy(first.directory.join(file), second.directory.join(file)).expect("copy");
        }
        second.client_tls = first.client_tls.clone();
        // It is part of every address.
        let port = first.public_port();
        second.config.public.as_mut().expect("table").public_port = port;
        let (catalog, store) = open(&second.redis, &second.config.redis_namespace).await;
        let table = second.config.public.clone().expect("table");
        second.operator = Operator::new(table, store, catalog, public::adapters());
        second.start_relay().await;
        second
    }

    fn public_port(&self) -> u16 {
        self.config.public.as_ref().expect("table").public_port
    }

    /// With a machine manager, and no tenant.
    pub async fn with_machines(secret: &std::path::Path, manager: Option<SocketAddr>) -> Self {
        Self::with_machine_settings(secret, manager, "").await
    }

    pub async fn with_machine_settings(
        secret: &std::path::Path,
        manager: Option<SocketAddr>,
        extra: &str,
    ) -> Self {
        let mut table = format!("[public.machines]\nsecret_file = \"{}\"", secret.display());
        if let Some(manager) = manager {
            table += &format!("\nmanager = \"{manager}\"");
        }
        table += &format!("\n{extra}");
        Self::build(DOMAIN, "", &table, false).await
    }

    async fn build(domain: &'static str, settings: &str, tables: &str, edge: bool) -> Self {
        let _ = tunnel_identity::install_process_crypto_provider();
        let redis = std::env::var("TUNNEL_CATALOG_REDIS_URL")
            .expect("these tests require TUNNEL_CATALOG_REDIS_URL");
        let directory = std::env::temp_dir().join(format!("t3-connect-{}", Uuid::new_v4()));
        std::fs::create_dir_all(directory.join("state/secrets")).expect("directory");
        let ca_key = rcgen::KeyPair::generate().expect("CA key");
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test CA");
        let ca = ca.self_signed(&ca_key).expect("CA");
        let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).expect("issuer");
        let key = rcgen::KeyPair::generate().expect("server key");
        let certificate = rcgen::CertificateParams::new(vec![
            "localhost".to_owned(),
            format!("*.{domain}"),
            format!("*.home.{domain}"),
            "*.shards.test".to_owned(),
        ])
        .expect("names")
        .signed_by(&key, &issuer)
        .expect("server certificate");
        let write = |name: &str, content: &str| {
            std::fs::write(directory.join(name), content).expect("write");
        };
        write("ca.pem", &ca.pem());
        write("state/secrets/ca.pem", &ca.pem());
        write("state/secrets/client", "s3cret\n");
        write("server.pem", &certificate.pem());
        write("server-key.pem", &key.serialize_pem());

        let provider = Provider::start(&certificate.pem(), &key.serialize_pem()).await;
        // Clients and tokens know the port of whatever stands in front.
        let bind = free_port();
        let edge = edge.then(|| cloudfront::Origin::new(&directory, &ca.pem()));
        let port = if edge.is_some() { free_port() } else { bind };
        let namespace = format!("test-{}", Uuid::new_v4().simple());
        let config = ServeConfig::parse(&format!(
            r#"
{settings}
redis_url = "rediss://not-used.invalid/"
redis_namespace = "{namespace}"
deployment_incarnation = "{INCARNATION}"
[public]
domain = "{domain}"
bind = "127.0.0.1:{bind}"
public_port = {port}
tls_cert_chain = "{directory}/server.pem"
tls_private_key = "{directory}/server-key.pem"
state_dir = "{directory}/state"
{table}
{tables}
"#,
            table = edge.as_ref().map_or("", cloudfront::Origin::table),
            directory = directory.display(),
        ))
        .expect("configuration");
        let table = config.public.clone().expect("table");
        tunnel_public::State::create(&table.state_dir).expect("state");
        let mut first = RedisCatalog::connect(&redis, &namespace)
            .await
            .expect("catalog");
        first
            .configure_deployment_incarnation(INCARNATION)
            .expect("incarnation");
        first
            .activate_first_deployment_incarnation()
            .await
            .expect("activate");
        first
            .provision_initial_catalog(&CatalogFixture::default())
            .await
            .expect("provision");
        let (catalog, store) = open(&redis, &namespace).await;
        let client_tls = tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(
            ca.pem().as_bytes(),
            &[b"http/1.1"],
        )
        .expect("client TLS");
        let viewer = watch::Sender::new(None);
        if let Some(edge) = &edge {
            let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
            cloudfront::distribute(
                listener,
                (&certificate.pem(), &key.serialize_pem()),
                edge.cloudfront.clone(),
                table.bind,
                viewer.subscribe(),
            );
        }
        let mut deployment = Self {
            domain,
            edge,
            viewer,
            directory,
            provider,
            operator: Operator::new(table, store, catalog, public::adapters()),
            proxy: start_proxy(vec![port]).await,
            address: SocketAddr::from(([127, 0, 0, 1], port)),
            running: None,
            config,
            redis,
            client_tls,
        };
        deployment.start_relay().await;
        deployment
    }

    async fn start_relay(&mut self) {
        let (catalog, store) = open(&self.redis, &self.config.redis_namespace).await;
        let catalog = Arc::new(catalog);
        let relay = if self.config.has_own_listeners() {
            crate::beside::start_relay(&self.config, catalog.clone()).await
        } else {
            public::start_relay(&self.config, catalog.clone())
                .await
                .expect("relay")
        };
        let service = public::start_with_store(&self.config, &relay, catalog, store)
            .await
            .expect("T3 Connect");
        self.running = Some((service, relay));
    }

    /// Where the relay itself listens.
    pub fn origin(&self) -> SocketAddr {
        self.config.public.as_ref().expect("table").bind
    }

    /// Requests come from here now.
    pub fn viewer(&self, address: &str) {
        let address = address.parse().expect("address");
        self.viewer.send_replace(Some(address));
    }

    /// Connections of its own to what the relays share.
    pub async fn shared(&self) -> (Arc<RedisCatalog>, Store) {
        let (catalog, store) = open(&self.redis, &self.config.redis_namespace).await;
        (Arc::new(catalog), store)
    }

    /// Every command from now on that Redis gets with this in it, as it says
    /// them itself.
    pub async fn watch_redis(&self, wanted: &str) -> mpsc::UnboundedReceiver<String> {
        let mut redis = self.plain_redis().await;
        redis.write_all(b"MONITOR\r\n").await.expect("asked");
        let mut lines = tokio::io::BufReader::new(redis).lines();
        assert_eq!(
            lines.next_line().await.expect("read").as_deref(),
            Some("+OK")
        );
        let (sender, receiver) = mpsc::unbounded_channel();
        let wanted = wanted.to_owned();
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains(&wanted) && sender.send(line).is_err() {
                    break;
                }
            }
        });
        receiver
    }

    /// A connection to Redis with nothing of the relay's in between.
    pub async fn plain_redis(&self) -> TcpStream {
        let address = self.redis.trim_start_matches("redis://");
        TcpStream::connect(address.trim_end_matches('/'))
            .await
            .expect("Redis")
    }

    pub fn relay(&self) -> &RunningRelay {
        &self.running.as_ref().expect("it runs").1
    }

    pub async fn stop_relay(&mut self) {
        if let Some((service, relay)) = self.running.take() {
            service.shutdown().await;
            relay.shutdown().await.expect("relay stops");
        }
    }

    /// Settings as another version may have left them in Redis.
    pub async fn stored(&self, label: &str, change: impl Fn(&mut serde_json::Value)) {
        let (_, store) = open(&self.redis, &self.config.redis_namespace).await;
        let changed = store.change_directory(|directory| {
            change(&mut directory.tenants.get_mut(label).expect("a tenant").settings);
            Ok::<_, String>(())
        });
        changed.await.expect("Redis").expect("changed");
    }

    /// The tenants that the running relay could not open at its start.
    pub fn left_out(&self) -> &[String] {
        self.running.as_ref().expect("a relay").0.left_out()
    }

    pub async fn restart(&mut self) {
        self.stop_relay().await;
        self.start_relay().await;
    }

    pub async fn stop(mut self) {
        self.stop_relay().await;
        std::fs::remove_dir_all(&self.directory).expect("clean up");
    }

    /// The file of a tenant that lets Ann and Bob in from the usual
    /// provider.
    pub fn settings(&self, label: &str, extra: &str) -> String {
        format!(
            r#"
label = "{label}"
name = "The {label} server"
max_tunnels_per_user = 2
{extra}
[provider]
issuer = "{issuer}"
client_id = "agentuplink"
client_secret_file = "client"
ca_file = "ca.pem"
[access]
subjects = ["ann", "bob"]
{http_proxy}
[adapter]
kind = "t3-connect"
web_origins = ["https://app.example.test"]
"#,
            issuer = self.provider.issuer,
            http_proxy = if by_byte_streams() { BYTE_STREAMS } else { "" },
        )
    }

    pub async fn add(&self, label: &str, extra: &str) {
        self.add_file(label, &self.settings(label, extra)).await;
    }

    /// Add a tenant and wait until the relay serves it.
    pub async fn add_file(&self, label: &str, file: &str) {
        self.operator.add(file).await.expect("add");
        self.until_status(label, StatusCode::OK).await;
    }

    pub async fn update(&self, file: &str) {
        self.operator.update(file).await.expect("update");
        // The relay looks every two seconds.
        tokio::time::sleep(Duration::from_secs(3)).await;
    }

    /// Wait until a tenant's address answers like this.
    pub async fn until_status(&self, label: &str, status: StatusCode) {
        let tenant = self.tenant(label);
        let answers = async {
            // Every tenant has a front page, whatever else it serves.
            while tenant.get("/").await.status != status {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), answers)
            .await
            .unwrap_or_else(|_| panic!("{label} never answers {status}"));
    }

    /// What Redis holds of one tenant.
    pub async fn store_of(&self, label: &str) -> Store {
        let (_, store) = open(&self.redis, &self.config.redis_namespace).await;
        let directory = store.directory().await.expect("directory");
        store.of_tenant(directory.tenants[label].id)
    }

    pub fn tenant(&self, label: &str) -> Tenant<'_> {
        let host = format!("{label}.{}", self.domain);
        Tenant {
            relay_url: format!("https://{host}:{}", self.public_port()),
            host,
            deployment: self,
        }
    }

    /// A client that trusts the server and speaks these protocols.
    pub fn client_tls(&self, protocols: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        let ca = std::fs::read(self.directory.join("ca.pem")).expect("CA");
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(&ca, protocols)
            .expect("client TLS")
    }

    /// TLS to the server under any of its names.
    pub async fn dial(&self, name: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
        self.dial_at(self.address, name).await
    }

    pub async fn dial_at(
        &self,
        address: SocketAddr,
        name: &str,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        // Behind CloudFront the relay answers nobody else.
        let tls = match &self.edge {
            Some(edge) if address == self.origin() => &edge.cloudfront,
            _ => &self.client_tls,
        };
        let tcp = TcpStream::connect(address).await.expect("dial");
        tcp.set_nodelay(true).expect("nodelay");
        tokio_rustls::TlsConnector::from(tls.clone())
            .connect(name.to_owned().try_into().expect("name"), tcp)
            .await
            .expect("TLS")
    }

    pub async fn send(&self, host: &str, request: http::request::Builder, body: &str) -> Answer {
        let request = request.header(header::HOST, host);
        self.send_to(self.address, host, request, body).await
    }

    /// Upload `pieces`, one every `gap`, and give the answer if one comes.
    pub async fn upload_to(
        &self,
        address: SocketAddr,
        name: &str,
        path: &str,
        pieces: Vec<Bytes>,
        gap: Duration,
    ) -> Option<Answer> {
        let stream = TokioIo::new(self.dial_at(address, name).await);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(stream)
            .await
            .expect("HTTP");
        let driver = tokio::spawn(connection);
        let pieces = futures_util::stream::iter(pieces).then(move |piece| async move {
            tokio::time::sleep(gap).await;
            Ok::<_, std::convert::Infallible>(http_body::Frame::data(piece))
        });
        let request = Request::post(path)
            .header(header::HOST, name)
            .body(http_body_util::StreamBody::new(Box::pin(pieces)))
            .expect("request");
        let answer = async {
            let (parts, body) = sender.send_request(request).await.ok()?.into_parts();
            Some(Answer {
                status: parts.status,
                headers: parts.headers,
                body: body.collect().await.ok()?.to_bytes(),
            })
        }
        .await;
        driver.abort();
        answer
    }

    /// Send a request, with the `Host` it already has, to any listener.
    pub async fn send_to(
        &self,
        address: SocketAddr,
        name: &str,
        request: http::request::Builder,
        body: &str,
    ) -> Answer {
        let answer = self.try_send_to(address, name, request, body).await;
        answer.expect("a whole response")
    }

    /// The same, for a request whose connection may be cut: the relay does
    /// that when the service's answer ends too early.
    pub async fn try_send_to(
        &self,
        address: SocketAddr,
        name: &str,
        request: http::request::Builder,
        body: &str,
    ) -> Result<Answer, hyper::Error> {
        // As browsers do, and CloudFront insists.
        let reads = request.method_ref() == Some(&http::Method::GET);
        let body = if reads { "" } else { body };
        let stream = TokioIo::new(self.dial_at(address, name).await);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(stream)
            .await
            .expect("HTTP");
        let driver = tokio::spawn(connection);
        let request: Request<Full<Bytes>> = request
            .body(Full::new(Bytes::from(body.to_owned())))
            .expect("request");
        let answer = async {
            let (parts, body) = sender.send_request(request).await?.into_parts();
            Ok(Answer {
                status: parts.status,
                headers: parts.headers,
                body: body.collect().await?.to_bytes(),
            })
        }
        .await;
        driver.abort();
        answer
    }

    /// Start the connector with a token the server gave out, on a machine
    /// that keeps the keys of all its devices.
    pub fn connect_host(&self, token: &str) -> Connector {
        self.connect_machine(token, "machine")
    }

    /// Start it on the machine of that name.
    pub fn connect_machine(&self, token: &str, machine: &str) -> Connector {
        // Nothing else may change when a machine also takes connections that
        // the relay cannot read, so every test can run with that on.
        let sealing = std::env::var_os("T3_CONNECT_TEST_SEALED").map(|_| Sealing {
            origin: tunnel_connector::LoopbackOrigin::new("127.0.0.1", 9).expect("an origin"),
            only: false,
            direct: None,
        });
        self.connect_sealed(token, machine, sealing)
    }

    /// Start it with connections that the relay cannot read, or without.
    pub fn connect_sealed(
        &self,
        token: &str,
        machine: &str,
        sealing: Option<Sealing>,
    ) -> Connector {
        let stop = CancellationToken::new();
        let (sender, events) = mpsc::unbounded_channel();
        let connected = watch::Sender::new(false);
        let options = ConnectorOptions {
            token: token.to_owned(),
            state_dir: self.directory.join(machine),
            extra_ca_file: Some(self.directory.join("ca.pem")),
            proxy: Some(self.proxy.clone()),
            allow_file: Some(self.directory.join(format!("{machine}.toml"))),
            sealing,
        };
        let observer = Arc::new(Events {
            sender,
            connected: connected.clone(),
        });
        Connector {
            connected: connected.subscribe(),
            task: tokio::spawn(connector::run(options, observer, stop.clone())),
            stop,
            events,
        }
    }
}

struct Events {
    sender: mpsc::UnboundedSender<Event>,
    connected: watch::Sender<bool>,
}

impl Observer for Events {
    fn event(&self, event: &Event) {
        match event {
            Event::Connected { .. } => drop(self.connected.send_replace(true)),
            Event::Disconnected { .. } | Event::Rejected { .. } => {
                self.connected.send_replace(false);
            }
            _ => {}
        }
        let _ = self.sender.send(event.clone());
    }

    fn note(&self, text: &str) {
        eprintln!("connector: {text}");
    }
}

/// One tenant's address.
#[derive(Clone)]
pub struct Tenant<'a> {
    pub deployment: &'a Deployment,
    pub host: String,
    pub relay_url: String,
}

impl Tenant<'_> {
    pub async fn send(&self, request: http::request::Builder, body: &str) -> Answer {
        self.deployment.send(&self.host, request, body).await
    }

    pub async fn get(&self, path: &str) -> Answer {
        self.send(Request::get(path), "").await
    }

    /// A request to the relay API with a bearer token.
    pub async fn api(&self, method: &str, path: &str, token: &str, body: Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json");
        self.send(request, &body.to_string()).await
    }

    pub async fn form(&self, path: &str, fields: &[(&str, &str)]) -> Answer {
        let request =
            Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        let body = serde_urlencoded::to_string(fields).expect("form");
        self.send(request, &body).await
    }
}

#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Answer {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("not JSON: {} {:?}", self.status, self.body))
    }

    /// The body of a success.
    pub fn ok(&self) -> Value {
        assert_eq!(self.status, StatusCode::OK, "{:?}", self.body);
        self.json()
    }

    pub fn refused(&self, status: u16) -> Value {
        assert_eq!(self.status.as_u16(), status, "{:?}", self.body);
        self.json()
    }
}

pub struct Connector {
    connected: watch::Receiver<bool>,
    stop: CancellationToken,
    pub events: mpsc::UnboundedReceiver<Event>,
    task: tokio::task::JoinHandle<Result<(), String>>,
}

impl Connector {
    pub fn is_connected(&self) -> bool {
        *self.connected.borrow()
    }

    pub async fn ready(&self) {
        let mut connected = self.connected.clone();
        tokio::time::timeout(Duration::from_secs(20), connected.wait_for(|on| *on))
            .await
            .expect("the connector connects")
            .expect("the connector runs");
    }

    /// Wait until the relay refuses the token.
    pub async fn rejected(&mut self, expected: Rejection) {
        let found = async {
            while let Some(event) = self.events.recv().await {
                if let Event::Rejected { code } = event {
                    assert_eq!(code, expected);
                    return;
                }
            }
            panic!("the connector ended without being rejected");
        };
        tokio::time::timeout(Duration::from_secs(20), found)
            .await
            .expect("the relay rejects the token");
    }

    pub async fn stop(self) {
        self.stop.cancel();
        self.task.await.expect("join").expect("connector");
    }
}

/// T3 Code on a host, as far as the relay sees it.
pub struct Host {
    pub key: Arc<SigningKey>,
    pub port: u16,
    /// Hook ids in the order they arrived.
    pub hooks: watch::Sender<Vec<String>>,
    /// Health and mint requests that reached this host, independent of other tests.
    pub calls: watch::Receiver<(u32, u32)>,
    /// Hold a completed mint so the connector can be lost before its reply.
    pub hold_mint: watch::Sender<bool>,
    relay_url: String,
    task: tokio::task::JoinHandle<()>,
}

/// Per-host controls for a cloud machine's first Open. The other host tests
/// keep their original health, mint and WebSocket behavior.
#[derive(Clone)]
pub struct FirstOpen {
    pub account: String,
    pub hold: Option<ReplyGate>,
    pub lose_mint_reply: bool,
}

/// A response can stall before its headers, or after its first body byte.
/// A held mint has already been signed and counted at the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoldAt {
    HealthHeaders,
    HealthBody,
    MintBody,
}

#[derive(Clone)]
pub struct ReplyGate {
    at: HoldAt,
    pub blocked: CancellationToken,
    pub release: CancellationToken,
    pub finished: CancellationToken,
}

impl ReplyGate {
    pub fn new(at: HoldAt) -> Self {
        Self {
            at,
            blocked: CancellationToken::new(),
            release: CancellationToken::new(),
            finished: CancellationToken::new(),
        }
    }

    async fn wait(&self) {
        // The transport may discard a pending response when its caller leaves.
        // Let the test join that path as well as a normal late release.
        let _done = self.finished.clone().drop_guard();
        self.blocked.cancel();
        self.release.cancelled().await;
    }

    /// Return the same signed JSON as a normal response. Only the final
    /// bytes wait, so a deadline around just the headers cannot pass.
    fn hold_body(self, answer: Value) -> Response {
        let mut tail = Bytes::from(answer.to_string());
        let len = tail.len();
        let prefix = tail.split_to(1);
        let body = futures_util::stream::iter([Ok::<_, std::io::Error>(prefix)]).chain(
            futures_util::stream::once(async move {
                self.wait().await;
                Ok(tail)
            }),
        );
        http::Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, len)
            .body(axum::body::Body::from_stream(body))
            .expect("held response")
    }
}

#[derive(Clone)]
struct HostState {
    key: Arc<SigningKey>,
    relay_url: String,
    hooks: watch::Sender<Vec<String>>,
    calls: watch::Sender<(u32, u32)>,
    first: Option<FirstOpen>,
    hold_mint: watch::Receiver<bool>,
    minted_for: watch::Sender<Option<String>>,
}

impl Host {
    pub async fn start(relay_url: &str) -> Self {
        let key = SigningKey::from_pem(&SigningKey::generate_pem().expect("key")).expect("key");
        Self::with_key(relay_url, Arc::new(key)).await
    }

    pub async fn with_key(relay_url: &str, key: Arc<SigningKey>) -> Self {
        Self::serve(relay_url, key, None).await
    }

    pub async fn machine(relay_url: &str, first: FirstOpen) -> Self {
        let key = SigningKey::from_pem(&SigningKey::generate_pem().expect("key")).expect("key");
        Self::serve(relay_url, Arc::new(key), Some(first)).await
    }

    async fn serve(relay_url: &str, key: Arc<SigningKey>, first: Option<FirstOpen>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let hooks = watch::Sender::new(Vec::new());
        let (counts, calls) = watch::channel((0, 0));
        let (hold_mint, held) = watch::channel(false);
        let state = HostState {
            hooks: hooks.clone(),
            calls: counts,
            first,
            hold_mint: held,
            minted_for: watch::Sender::new(None),
            key: key.clone(),
            relay_url: relay_url.to_owned(),
        };
        let app = Router::new()
            .route("/api/t3-connect/health", post(health))
            .route("/api/t3-connect/mint-credential", post(mint))
            .route("/ws", any(socket))
            .route("/first-open", any(first_open))
            .route("/seen", any(seen))
            .route("/large", post(|body: Bytes| async move { body }))
            .route("/api/hooks/{hook}/{token}", any(hook))
            .route("/upload/{id}", post(upload))
            .route("/slow/{id}", any(slow))
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
            .with_state(state);
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("host");
        });
        Self {
            key,
            port,
            hooks,
            calls,
            hold_mint,
            relay_url: relay_url.to_owned(),
            task,
        }
    }

    pub fn stop(self) {
        self.task.abort();
    }

    pub fn origin(&self) -> Value {
        json!({"localHttpHost": "127.0.0.1", "localHttpPort": self.port})
    }

    pub fn descriptor() -> Value {
        json!({
            "environmentId": ENVIRONMENT_ID, "label": "Ann's laptop",
            "platform": {"os": "linux", "arch": "x64"}, "serverVersion": "0.0.1",
            "capabilities": {"repositoryIdentity": true},
        })
    }

    pub fn link_claims(&self, challenge: &str) -> Value {
        let now = Utc::now().timestamp();
        json!({
            "iss": format!("t3-env:{ENVIRONMENT_ID}"), "aud": self.relay_url,
            "sub": ENVIRONMENT_ID, "jti": Uuid::new_v4().to_string(),
            "iat": now, "exp": now + 300,
            "challenge": challenge, "descriptor": Self::descriptor(),
            "environmentId": ENVIRONMENT_ID,
            "environmentPublicKey": self.key.public().to_pem(),
            "endpoint": {"httpBaseUrl": "http://127.0.0.1/", "wsBaseUrl": "ws://127.0.0.1/ws",
                "providerKind": "of_another_server"},
            "origin": self.origin(),
            "scopes": ["agent_activity_notifications", "managed_tunnels"],
        })
    }

    pub fn link_proof(&self, challenge: &str) -> String {
        self.sign(LINK_PROOF_TYP, &self.link_claims(challenge))
    }

    pub fn sign(&self, typ: &str, claims: &Value) -> String {
        self.key.sign(typ, claims).expect("sign")
    }

    /// Registered claims for a proof of this environment.
    pub fn claims(&self, extra: Value) -> Value {
        let now = Utc::now().timestamp();
        let mut claims = json!({
            "iss": format!("t3-env:{ENVIRONMENT_ID}"), "aud": self.relay_url,
            "sub": ENVIRONMENT_ID, "jti": Uuid::new_v4().to_string(),
            "iat": now, "exp": now + 300, "environmentId": ENVIRONMENT_ID,
        });
        claims
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        claims
    }
}

/// The claims of a request the relay signed.  A real host verifies them
/// against the key it was given when it was linked.
fn relay_claims(state: &HostState, body: &Bytes, typ: &str) -> Value {
    let body: Value = serde_json::from_slice(body).expect("JSON");
    let proof = body["proof"].as_str().expect("proof");
    let header = proof.split('.').next().expect("header");
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("header")).expect("header");
    assert_eq!(header["typ"], typ);
    let claims: Value = decode_unverified(proof).expect("claims");
    assert_eq!(claims["iss"], state.relay_url);
    assert_eq!(claims["aud"], format!("t3-env:{ENVIRONMENT_ID}"));
    if let Some(first) = &state.first {
        assert_eq!(claims["sub"], first.account, "wrong linked account");
    }
    claims
}

fn answer(state: &HostState, typ: &str, mut claims: Value, exp: i64) -> String {
    let now = Utc::now().timestamp();
    for (name, value) in [
        ("iss", json!(format!("t3-env:{ENVIRONMENT_ID}"))),
        ("aud", json!(state.relay_url)),
        ("sub", json!(ENVIRONMENT_ID)),
        ("jti", json!(Uuid::new_v4().to_string())),
        ("iat", json!(now)),
        ("exp", json!(exp)),
        ("environmentId", json!(ENVIRONMENT_ID)),
    ] {
        claims[name] = value;
    }
    state.key.sign(typ, &claims).expect("sign")
}

async fn health(State(state): State<HostState>, body: Bytes) -> Response {
    let request = relay_claims(&state, &body, HEALTH_REQUEST_TYP);
    state.calls.send_modify(|(health, _)| *health += 1);
    let checked_at = iso(Utc::now());
    let proof = answer(
        &state,
        HEALTH_RESPONSE_TYP,
        json!({"requestNonce": request["nonce"], "status": "online",
            "descriptor": Host::descriptor(), "checkedAt": checked_at}),
        Utc::now().timestamp() + 120,
    );
    let answer = json!({"environmentId": ENVIRONMENT_ID, "status": "online",
        "descriptor": Host::descriptor(), "checkedAt": checked_at, "proof": proof});
    if let Some(gate) = state.first.and_then(|first| first.hold) {
        match gate.at {
            HoldAt::HealthHeaders => gate.wait().await,
            HoldAt::HealthBody => return gate.hold_body(answer),
            HoldAt::MintBody => {}
        }
    }
    Json(answer).into_response()
}

async fn mint(State(mut state): State<HostState>, body: Bytes) -> Response {
    let request = relay_claims(&state, &body, MINT_REQUEST_TYP);
    let expires_at = Utc::now() + chrono::Duration::minutes(5);
    let thumbprint = &request["clientProofKeyThumbprint"];
    let proof = answer(
        &state,
        MINT_RESPONSE_TYP,
        json!({"requestNonce": request["nonce"], "clientProofKeyThumbprint": thumbprint,
            "credential": "minted"}),
        expires_at.timestamp(),
    );
    state
        .minted_for
        .send_replace(Some(thumbprint.as_str().expect("client key").to_owned()));
    state.calls.send_modify(|(_, mint)| *mint += 1);
    drop(state.hold_mint.wait_for(|held| !*held).await);
    if state
        .first
        .as_ref()
        .is_some_and(|first| first.lose_mint_reply)
    {
        // The host already issued the credential. Interrupt the response
        // body before the relay can read it, on both forwarding paths.
        let interrupted = futures_util::stream::iter([
            Ok(Bytes::from_static(b"{")),
            Err(std::io::Error::other("synthetic lost mint reply")),
        ]);
        return Response::new(axum::body::Body::from_stream(interrupted));
    }
    let answer = json!({"credential": "minted", "expiresAt": iso(expires_at), "proof": proof});
    if let Some(gate) = state.first.and_then(|first| first.hold)
        && gate.at == HoldAt::MintBody
    {
        return gate.hold_body(answer);
    }
    Json(answer).into_response()
}

/// Only a client that received this host's fixture credential and holds its
/// bound key can use the second half of the sequential first-Open test.
async fn first_open(
    State(state): State<HostState>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    use t3_connect::contract::dpop::{ProofRequest, verify};
    let get = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let Some(thumbprint) = state.minted_for.borrow().clone() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let url = format!("https://{}/first-open", get("host").unwrap_or_default());
    let request = ProofRequest {
        proof: get("dpop"),
        method: "GET",
        url: &url,
        now_seconds: Utc::now().timestamp(),
        thumbprint: Some(&thumbprint),
        access_token: Some("minted"),
    };
    if get("authorization") != Some("DPoP minted") || verify(&request).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    socket(State(state), headers, upgrade).await
}

async fn socket(
    State(state): State<HostState>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if state.first.is_some()
        && (state.calls.borrow().1 != 1
            || headers
                .get(header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok())
                != Some("Bearer minted"))
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    upgrade.on_upgrade(|mut socket: WebSocket| async move {
        while let Some(Ok(message)) = socket.recv().await {
            if matches!(message, Message::Text(_) | Message::Binary(_))
                && socket.send(message).await.is_err()
            {
                return;
            }
        }
    })
}

/// A webhook.  The one called `busy` has no room.
async fn hook(
    State(state): State<HostState>,
    Path((id, _)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let busy = id == "busy";
    state.hooks.send_modify(|hooks| hooks.push(id));
    if busy {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    seen(request).await
}

/// Note when an upload arrives, and again when all of it has.
async fn upload(
    State(state): State<HostState>,
    Path(id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let note = |what: String| state.hooks.send_modify(|hooks| hooks.push(what));
    note(format!("{id} began"));
    match request.into_body().collect().await {
        Ok(body) => {
            let body = body.to_bytes();
            note(format!("{id} whole {}", body.len()));
            base64url(&sha256(&body)).into_response()
        }
        Err(_) => {
            note(format!("{id} broke off"));
            StatusCode::BAD_REQUEST.into_response()
        }
    }
}

/// Note a request at once, and answer it after a second.
async fn slow(State(state): State<HostState>, Path(id): Path<String>) -> &'static str {
    state.hooks.send_modify(|hooks| hooks.push(id));
    tokio::time::sleep(Duration::from_secs(1)).await;
    "done"
}

/// Repeat what arrived.
async fn seen(request: axum::extract::Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = body.collect().await.expect("body").to_bytes();
    let headers: serde_json::Map<String, Value> = parts
        .headers
        .iter()
        .map(|(name, value)| (name.to_string(), json!(value.to_str().unwrap_or(""))))
        .collect();
    Json(
        json!({"method": parts.method.as_str(), "uri": parts.uri.to_string(),
        "headers": headers, "body": String::from_utf8_lossy(&body)}),
    )
    .into_response()
}

/// A client's DPoP key.
pub struct Dpop(EcdsaKeyPair);

impl Dpop {
    pub fn new() -> Self {
        Self(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("key"))
    }

    pub fn proof(&self, method: &str, url: &str, access_token: Option<&str>) -> String {
        let point = self.0.public_key().as_ref();
        let jwk = json!({"kty": "EC", "crv": "P-256",
            "x": base64url(&point[1..33]), "y": base64url(&point[33..65])});
        let mut claims = json!({"htm": method, "htu": url, "jti": Uuid::new_v4().to_string(),
            "iat": Utc::now().timestamp()});
        if let Some(token) = access_token {
            claims["ath"] = base64url(&sha256(token.as_bytes())).into();
        }
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
        let signed = format!(
            "{}.{}",
            base64url(header.to_string().as_bytes()),
            base64url(claims.to_string().as_bytes())
        );
        let signature = self
            .0
            .sign(&SystemRandom::new(), signed.as_bytes())
            .expect("sign");
        format!("{signed}.{}", base64url(signature.as_ref()))
    }
}
