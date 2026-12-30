mod admission;

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    process,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use mesh_test_support::qualification::{
    Counts, FixtureState, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
    Verdict, run_scenario,
};
use mesh_transport::{
    http2::{self, PeerIdentity as AuthenticatedIdentity},
    http3,
    pins::{PinSet, PinUpdates},
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, SignatureAlgorithm, SignatureScheme,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
    sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, timeout},
};

const CASE_TIMEOUT: Duration = Duration::from_secs(8);
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(40);
const TARGET_NAME: &str = "target.peer.test";
const CONTROL_NAME: &str = "control.peer.test";

type FixtureResult<T> = Result<T, String>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Protocol {
    Http2,
    Http3,
}

impl Protocol {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http2 => "http2",
            Self::Http3 => "http3",
        }
    }

    fn fixture_name(self) -> &'static str {
        match self {
            Self::Http2 => "loopback_tcp",
            Self::Http3 => "loopback_udp",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Generation {
    Predecessor,
    Successor,
    Control,
    Client,
}

impl Generation {
    fn label(self) -> &'static str {
        match self {
            Self::Predecessor => "target-predecessor",
            Self::Successor => "target-successor",
            Self::Control => "control-stable",
            Self::Client => "caller-stable",
        }
    }
}

#[derive(Clone)]
struct Credential {
    generation: Generation,
    server_name: String,
    certificate: CertificateDer<'static>,
    private_key: Vec<u8>,
}

impl Credential {
    fn pin(&self) -> Vec<u8> {
        self.certificate.as_ref().to_vec()
    }
}

struct SyntheticPki {
    root: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl SyntheticPki {
    fn new() -> Self {
        let root_key = KeyPair::generate().expect("synthetic CA key");
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let root = root_params
            .self_signed(&root_key)
            .expect("synthetic CA certificate");
        let issuer = Issuer::new(root_params, root_key);
        Self {
            root: root.der().clone(),
            issuer,
        }
    }

    fn issue(
        &self,
        generation: Generation,
        server_name: &str,
        usage: ExtendedKeyUsagePurpose,
    ) -> Credential {
        let key = KeyPair::generate().expect("synthetic leaf key");
        let mut params = CertificateParams::new(vec![server_name.to_owned()])
            .expect("synthetic leaf parameters");
        params.distinguished_name.push(
            DnType::CommonName,
            format!("synthetic/{}", generation.label()),
        );
        params.extended_key_usages = vec![usage];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let certificate = params
            .signed_by(&key, &self.issuer)
            .expect("synthetic leaf certificate");
        Credential {
            generation,
            server_name: server_name.to_owned(),
            certificate: certificate.der().clone(),
            private_key: key.serialize_der(),
        }
    }

    fn client_config(&self, client: &Credential) -> FixtureResult<Arc<ClientConfig>> {
        let mut roots = RootCertStore::empty();
        roots
            .add(self.root.clone())
            .map_err(|error| error.to_string())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![client.certificate.clone(), self.root.clone()],
                key_der(client),
            )
            .map_err(|error| error.to_string())?;
        Ok(Arc::new(config))
    }

    fn server_config(
        &self,
        server: &Credential,
        full_handshakes: Option<&Arc<AtomicUsize>>,
    ) -> FixtureResult<Arc<ServerConfig>> {
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(self.root.clone())
            .map_err(|error| error.to_string())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
                .build()
                .map_err(|error| error.to_string())?;
        let mut key = CertifiedKey::from_der(
            vec![server.certificate.clone(), self.root.clone()],
            key_der(server),
            &provider,
        )
        .map_err(|error| error.to_string())?;
        if let Some(counter) = full_handshakes {
            key.key = Arc::new(CountingKey {
                inner: key.key,
                counter: Arc::clone(counter),
            });
        }
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| error.to_string())?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
        Ok(Arc::new(config))
    }
}

// In rustls TLS 1.3 the server selects a CertificateVerify signer on a full
// handshake. A completed resumed handshake authenticates without that step.
#[derive(Debug)]
struct CountingKey {
    inner: Arc<dyn SigningKey>,
    counter: Arc<AtomicUsize>,
}

impl SigningKey for CountingKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = self.inner.choose_scheme(offered)?;
        self.counter.fetch_add(1, Ordering::AcqRel);
        Some(signer)
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.inner.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }
}

fn key_der(credential: &Credential) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(credential.private_key.clone()))
}

fn server_name(name: &str) -> FixtureResult<ServerName<'static>> {
    ServerName::try_from(name.to_owned()).map_err(|error| error.to_string())
}

struct TrustScope {
    updates: PinUpdates<Vec<u8>>,
}

impl TrustScope {
    fn new(allowed: impl IntoIterator<Item = Vec<u8>>) -> FixtureResult<Self> {
        let pins = PinSet::nonempty(allowed);
        PinUpdates::new(pins)
            .map(|updates| Self { updates })
            .map_err(|error| format!("synthetic trust set exceeded its bound: {}", error.observed))
    }

    fn empty() -> FixtureResult<Self> {
        PinUpdates::new(None)
            .map(|updates| Self { updates })
            .map_err(|error| format!("empty synthetic trust set was rejected: {}", error.observed))
    }

    fn replace(&self, allowed: impl IntoIterator<Item = Vec<u8>>) -> FixtureResult<()> {
        self.updates.replace(allowed).map_err(|error| {
            format!(
                "synthetic trust update exceeded its bound: {}",
                error.observed
            )
        })
    }

    fn revision_if_allowed(&self, identity: &AuthenticatedIdentity) -> Option<u64> {
        let snapshot = self.updates.snapshot();
        snapshot
            .contains(identity.leaf().as_ref().to_vec())
            .then_some(snapshot.revision())
    }

    fn revision(&self) -> u64 {
        self.updates.snapshot().revision()
    }

    fn contains(&self, credential: &Credential) -> bool {
        self.updates.snapshot().contains(credential.pin())
    }
}

fn require_generation(
    scope: &TrustScope,
    identity: &AuthenticatedIdentity,
    credentials: &[&Credential],
    expected: Generation,
) -> FixtureResult<u64> {
    let revision = scope.revision_if_allowed(identity);
    let actual_generation = if revision.is_some() {
        credentials
            .iter()
            .find(|credential| credential.certificate.as_ref() == identity.leaf().as_ref())
            .map(|credential| credential.generation)
    } else {
        None
    };

    match admission::admission_decision(revision, actual_generation, expected) {
        admission::AdmissionDecision::Unapproved => {
            Err("authenticated peer is absent from the current trust scope".to_owned())
        }
        admission::AdmissionDecision::MissingCredentialGeneration => {
            Err("authenticated peer has no synthetic generation label".to_owned())
        }
        admission::AdmissionDecision::WrongGeneration(actual) => Err(format!(
            "expected authenticated generation {}, observed {}",
            expected.label(),
            actual.label()
        )),
        admission::AdmissionDecision::Admitted { revision } => Ok(revision),
    }
}

fn require_refused(scope: &TrustScope, identity: &AuthenticatedIdentity) -> FixtureResult<()> {
    if scope.revision_if_allowed(identity).is_some() {
        Err("retired or unrelated synthetic identity was admitted".to_owned())
    } else {
        Ok(())
    }
}

struct DialGate {
    accepted: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

fn dial_gate() -> (DialGate, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    (
        DialGate {
            accepted: accepted_tx,
            release: release_rx,
        },
        accepted_rx,
        release_tx,
    )
}

async fn stop_at_gate(gate: Option<DialGate>) -> FixtureResult<()> {
    if let Some(gate) = gate {
        let _ = gate.accepted.send(());
        gate.release
            .await
            .map_err(|_| "dial barrier was released by dropping its controller".to_owned())?;
    }
    Ok(())
}

struct HoldGate {
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

fn hold_gate() -> (HoldGate, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (started_tx, started_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    (
        HoldGate {
            started: started_tx,
            release: release_rx,
        },
        started_rx,
        release_tx,
    )
}

async fn hold_until_released(gate: Option<HoldGate>) -> FixtureResult<()> {
    if let Some(gate) = gate {
        let _ = gate.started.send(());
        gate.release
            .await
            .map_err(|_| "held stream was released by dropping its controller".to_owned())?;
    }
    Ok(())
}

struct Http2Peer {
    identity: AuthenticatedIdentity,
    client: http2::Client,
    driver: JoinHandle<()>,
}

impl Drop for Http2Peer {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct Http3Peer {
    identity: AuthenticatedIdentity,
    client: http3::Client,
    _endpoint: quinn::Endpoint,
}

struct Http2Server {
    address: SocketAddr,
    task: JoinHandle<FixtureResult<()>>,
    requests: Arc<AtomicUsize>,
}

struct Http3Server {
    endpoint: quinn::Endpoint,
    address: SocketAddr,
    task: JoinHandle<FixtureResult<()>>,
    requests: Arc<AtomicUsize>,
}

async fn finish_server(mut task: JoinHandle<FixtureResult<()>>) -> FixtureResult<()> {
    match timeout(CASE_TIMEOUT, &mut task).await {
        Ok(joined) => {
            joined.map_err(|error| format!("synthetic peer server task failed: {error}"))?
        }
        Err(_) => {
            task.abort();
            let _ = task.await;
            Err("synthetic peer server did not stop after client close".to_owned())
        }
    }
}

async fn start_http2_server(
    server_config: Arc<ServerConfig>,
    server: &Credential,
    client: &Credential,
    gate: Option<DialGate>,
    hold: Option<HoldGate>,
) -> FixtureResult<Http2Server> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let expected_client = client.pin();
    let generation = server.generation;
    let requests = Arc::new(AtomicUsize::new(0));
    let server_requests = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        serve_http2_once(
            listener,
            server_config,
            expected_client,
            generation,
            server_requests,
            gate,
            hold,
        )
        .await
    });
    Ok(Http2Server {
        address,
        task,
        requests,
    })
}

async fn serve_http2_once(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    expected_client: Vec<u8>,
    generation: Generation,
    requests: Arc<AtomicUsize>,
    gate: Option<DialGate>,
    mut hold: Option<HoldGate>,
) -> FixtureResult<()> {
    let (socket, _) = timeout(CASE_TIMEOUT, listener.accept())
        .await
        .map_err(|_| "HTTP/2 server did not accept the synthetic dial".to_owned())?
        .map_err(|error| error.to_string())?;
    stop_at_gate(gate).await?;
    let tls = http2::ServerTls::new(config);
    let (client_identity, tls_stream) = tls
        .accept(socket, Instant::now() + CASE_TIMEOUT)
        .await
        .map_err(|error| error.to_string())?;
    if client_identity.leaf().as_ref() != expected_client.as_slice() {
        return Err("HTTP/2 server observed an unexpected synthetic client identity".to_owned());
    }
    let mut server = match http2::server_handshake(
        tls_stream,
        client_identity,
        http2::Limits::default(),
        Instant::now() + CASE_TIMEOUT,
    )
    .await
    {
        Ok(server) => server,
        Err(_) => return Ok(()),
    };
    loop {
        let pending = match server.accept().await {
            Ok(Some(pending)) => pending,
            Ok(None) | Err(_) => break,
        };
        let path = pending.request().uri().path().to_owned();
        let (_, stream) = pending.admit();
        let (mut send, mut receive) = stream.split();
        while receive
            .recv_chunk()
            .await
            .map_err(|error| error.to_string())?
            .is_some()
        {}
        requests.fetch_add(1, Ordering::AcqRel);
        if path == "/hold" {
            hold_until_released(hold.take()).await?;
        }
        let body = format!("{}:{}", generation.label(), path);
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(())
            .map_err(|error| error.to_string())?;
        send.send_response(response)
            .await
            .map_err(|error| error.to_string())?;
        send.send_chunk(Bytes::from(body))
            .await
            .map_err(|error| error.to_string())?;
        send.finish().await.map_err(|error| error.to_string())?;
    }
    Ok(())
}

async fn start_http3_server(
    server_config: Arc<ServerConfig>,
    server: &Credential,
    client: &Credential,
    gate: Option<DialGate>,
    hold: Option<HoldGate>,
) -> FixtureResult<Http3Server> {
    let tls = http3::ServerTls::new(server_config);
    let config = tls
        .server_config(quinn::TransportConfig::default(), http3::Limits::default())
        .map_err(|error| error.to_string())?;
    let endpoint = quinn::Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|error| error.to_string())?;
    let address = endpoint.local_addr().map_err(|error| error.to_string())?;
    let accepting_endpoint = endpoint.clone();
    let expected_client = client.pin();
    let generation = server.generation;
    let requests = Arc::new(AtomicUsize::new(0));
    let server_requests = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        serve_http3_once(
            accepting_endpoint,
            expected_client,
            generation,
            server_requests,
            gate,
            hold,
        )
        .await
    });
    Ok(Http3Server {
        endpoint,
        address,
        task,
        requests,
    })
}

async fn serve_http3_once(
    endpoint: quinn::Endpoint,
    expected_client: Vec<u8>,
    generation: Generation,
    requests: Arc<AtomicUsize>,
    gate: Option<DialGate>,
    mut hold: Option<HoldGate>,
) -> FixtureResult<()> {
    let incoming = timeout(CASE_TIMEOUT, endpoint.accept())
        .await
        .map_err(|_| "HTTP/3 server did not accept the synthetic dial".to_owned())?
        .ok_or_else(|| "HTTP/3 endpoint closed before a synthetic dial".to_owned())?;
    stop_at_gate(gate).await?;
    let connection = incoming.await.map_err(|error| error.to_string())?;
    let mut server = match http3::ServerConnection::new(
        connection,
        http3::Limits::default(),
        Instant::now() + CASE_TIMEOUT,
    )
    .await
    {
        Ok(server) => server,
        Err(_) => return Ok(()),
    };
    if server.peer_identity().leaf().as_ref() != expected_client.as_slice() {
        return Err("HTTP/3 server observed an unexpected synthetic client identity".to_owned());
    }
    loop {
        let pending = match server.accept_until(Instant::now() + CASE_TIMEOUT).await {
            Ok(Some(pending)) => pending,
            Ok(None) | Err(_) => break,
        };
        let path = pending.request().uri().path().to_owned();
        let (_, stream) = pending.admit();
        let (mut send, mut receive) = stream.split();
        let deadline = Instant::now() + CASE_TIMEOUT;
        while receive
            .recv_chunk_until(deadline)
            .await
            .map_err(|error| error.to_string())?
            .is_some()
        {}
        requests.fetch_add(1, Ordering::AcqRel);
        if path == "/hold" {
            hold_until_released(hold.take()).await?;
        }
        let body = format!("{}:{}", generation.label(), path);
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(())
            .map_err(|error| error.to_string())?;
        send.send_response_until(response, deadline)
            .await
            .map_err(|error| error.to_string())?;
        send.send_chunk_until(Bytes::from(body), deadline)
            .await
            .map_err(|error| error.to_string())?;
        send.finish_until(deadline)
            .await
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

async fn connect_http2(address: SocketAddr, tls: http2::ClientTls) -> FixtureResult<Http2Peer> {
    let socket = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    let (identity, tls_stream) = tls
        .connect(socket, Instant::now() + CASE_TIMEOUT)
        .await
        .map_err(|error| error.to_string())?;
    let handshake = http2::client_handshake(
        tls_stream,
        identity.clone(),
        http2::Limits::default(),
        Instant::now() + CASE_TIMEOUT,
    )
    .await
    .map_err(|error| error.to_string())?;
    let http2::ClientHandshake { client, driver, .. } = handshake;
    let driver = tokio::spawn(async move {
        let _ = driver.await;
    });
    Ok(Http2Peer {
        identity,
        client,
        driver,
    })
}

async fn connect_http3(address: SocketAddr, tls: http3::ClientTls) -> FixtureResult<Http3Peer> {
    let endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|error| error.to_string())?;
    let client = http3::Client::connect(
        &endpoint,
        address,
        tls,
        quinn::TransportConfig::default(),
        http3::Limits::default(),
        Instant::now() + CASE_TIMEOUT,
    )
    .await
    .map_err(|error| error.to_string())?;
    let identity = client.peer_identity().clone();
    Ok(Http3Peer {
        identity,
        client,
        _endpoint: endpoint,
    })
}

fn client_http2_tls(
    pki: &SyntheticPki,
    client: &Credential,
    expected_server: &str,
) -> FixtureResult<http2::ClientTls> {
    Ok(http2::ClientTls::new(
        pki.client_config(client)?,
        server_name(expected_server)?,
    ))
}

fn client_http3_tls(
    pki: &SyntheticPki,
    client: &Credential,
    expected_server: &str,
) -> FixtureResult<http3::ClientTls> {
    Ok(http3::ClientTls::new(
        pki.client_config(client)?,
        server_name(expected_server)?,
    ))
}

fn request(server_name: &str, path: &str) -> FixtureResult<Request<()>> {
    Request::get(format!("https://{server_name}{path}"))
        .body(())
        .map_err(|error| error.to_string())
}

async fn http2_request(
    client: &http2::Client,
    server_name: &str,
    path: &str,
) -> FixtureResult<String> {
    let mut stream = client
        .open(request(server_name, path)?)
        .await
        .map_err(|error| error.to_string())?;
    stream.finish().await.map_err(|error| error.to_string())?;
    let response = stream
        .recv_response()
        .await
        .map_err(|error| error.to_string())?;
    if response.status() != StatusCode::OK {
        return Err(format!(
            "HTTP/2 synthetic response was {}",
            response.status()
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = stream
        .recv_chunk()
        .await
        .map_err(|error| error.to_string())?
    {
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|error| error.to_string())
}

async fn guarded_http2_request(
    scope: &TrustScope,
    peer: &Http2Peer,
    credentials: &[&Credential],
    expected: Generation,
    server_name: &str,
    path: &str,
) -> FixtureResult<String> {
    require_generation(scope, &peer.identity, credentials, expected)?;
    http2_request(&peer.client, server_name, path).await
}

async fn http3_request(
    client: &http3::Client,
    server_name: &str,
    path: &str,
) -> FixtureResult<String> {
    let deadline = Instant::now() + CASE_TIMEOUT;
    let stream = client
        .open(request(server_name, path)?, deadline)
        .await
        .map_err(|error| error.to_string())?;
    let (mut send, mut receive) = stream.split();
    send.finish_until(deadline)
        .await
        .map_err(|error| error.to_string())?;
    let response = receive
        .recv_response_until(deadline)
        .await
        .map_err(|error| error.to_string())?;
    if response.status() != StatusCode::OK {
        return Err(format!(
            "HTTP/3 synthetic response was {}",
            response.status()
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = receive
        .recv_chunk_until(deadline)
        .await
        .map_err(|error| error.to_string())?
    {
        body.extend_from_slice(chunk.as_ref());
    }
    String::from_utf8(body).map_err(|error| error.to_string())
}

async fn guarded_http3_request(
    scope: &TrustScope,
    peer: &Http3Peer,
    credentials: &[&Credential],
    expected: Generation,
    server_name: &str,
    path: &str,
) -> FixtureResult<String> {
    require_generation(scope, &peer.identity, credentials, expected)?;
    http3_request(&peer.client, server_name, path).await
}

async fn http2_start_held(
    client: &http2::Client,
    server_name: &str,
) -> FixtureResult<http2::ClientRecv> {
    let stream = client
        .open(request(server_name, "/hold")?)
        .await
        .map_err(|error| error.to_string())?;
    let (mut send, receive) = stream.split();
    send.finish().await.map_err(|error| error.to_string())?;
    Ok(receive)
}

async fn http3_start_held(
    client: &http3::Client,
    server_name: &str,
) -> FixtureResult<http3::ClientRecv> {
    let deadline = Instant::now() + CASE_TIMEOUT;
    let stream = client
        .open(request(server_name, "/hold")?, deadline)
        .await
        .map_err(|error| error.to_string())?;
    let (mut send, receive) = stream.split();
    send.finish_until(deadline)
        .await
        .map_err(|error| error.to_string())?;
    Ok(receive)
}

async fn http2_finish_held(mut receive: http2::ClientRecv) -> FixtureResult<String> {
    let response = receive
        .recv_response()
        .await
        .map_err(|error| error.to_string())?;
    if response.status() != StatusCode::OK {
        return Err(format!("held HTTP/2 response was {}", response.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = receive
        .recv_chunk()
        .await
        .map_err(|error| error.to_string())?
    {
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|error| error.to_string())
}

async fn http3_finish_held(mut receive: http3::ClientRecv) -> FixtureResult<String> {
    let deadline = Instant::now() + CASE_TIMEOUT;
    let response = receive
        .recv_response_until(deadline)
        .await
        .map_err(|error| error.to_string())?;
    if response.status() != StatusCode::OK {
        return Err(format!("held HTTP/3 response was {}", response.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = receive
        .recv_chunk_until(deadline)
        .await
        .map_err(|error| error.to_string())?
    {
        body.extend_from_slice(chunk.as_ref());
    }
    String::from_utf8(body).map_err(|error| error.to_string())
}

fn assert_body(observed: String, expected: &str) -> FixtureResult<()> {
    if observed == expected {
        Ok(())
    } else {
        Err(format!(
            "synthetic generation response mismatch: expected {expected}, observed {observed}"
        ))
    }
}

async fn qualify_http2() -> FixtureResult<BTreeMap<String, String>> {
    let pki = SyntheticPki::new();
    let predecessor = pki.issue(
        Generation::Predecessor,
        TARGET_NAME,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let successor = pki.issue(
        Generation::Successor,
        TARGET_NAME,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let control = pki.issue(
        Generation::Control,
        CONTROL_NAME,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let client = pki.issue(
        Generation::Client,
        "caller.peer.test",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let target_scope = TrustScope::new([predecessor.pin()])?;
    let control_scope = TrustScope::new([control.pin()])?;

    let (old_hold, old_started, release_old) = hold_gate();
    let full_handshakes = Arc::new(AtomicUsize::new(0));
    let old_config = pki.server_config(&predecessor, Some(&full_handshakes))?;
    let old_server = start_http2_server(
        Arc::clone(&old_config),
        &predecessor,
        &client,
        None,
        Some(old_hold),
    )
    .await?;
    let old_tls = client_http2_tls(&pki, &client, &predecessor.server_name)?;
    let old_peer = connect_http2(old_server.address, old_tls.clone()).await?;
    if full_handshakes.load(Ordering::Acquire) != 1 {
        return Err("predecessor did not complete a full initial TLS handshake".to_owned());
    }
    let old_revision = require_generation(
        &target_scope,
        &old_peer.identity,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
    )?;
    if old_revision != 0 {
        return Err("initial target trust revision was not zero".to_owned());
    }
    let old_response = http2_start_held(&old_peer.client, TARGET_NAME).await?;
    timeout(CASE_TIMEOUT, old_started)
        .await
        .map_err(|_| "predecessor request never reached the server hold barrier".to_owned())?
        .map_err(|_| "predecessor hold barrier closed unexpectedly".to_owned())?;

    let control_server = start_http2_server(
        pki.server_config(&control, None)?,
        &control,
        &client,
        None,
        None,
    )
    .await?;
    let control_tls = client_http2_tls(&pki, &client, &control.server_name)?;
    let control_peer = connect_http2(control_server.address, control_tls).await?;
    let control_revision = require_generation(
        &control_scope,
        &control_peer.identity,
        &[&predecessor, &successor, &control],
        Generation::Control,
    )?;

    let (successor_gate, successor_accepted, release_successor) = dial_gate();
    let successor_server = start_http2_server(
        pki.server_config(&successor, None)?,
        &successor,
        &client,
        Some(successor_gate),
        None,
    )
    .await?;
    let successor_tls = client_http2_tls(&pki, &client, &successor.server_name)?;
    let successor_address = successor_server.address;
    let successor_dial =
        tokio::spawn(async move { connect_http2(successor_address, successor_tls).await });
    timeout(CASE_TIMEOUT, successor_accepted)
        .await
        .map_err(|_| "successor dial did not reach the deterministic handshake barrier".to_owned())?
        .map_err(|_| "successor dial barrier closed unexpectedly".to_owned())?;
    target_scope.replace([predecessor.pin(), successor.pin()])?;
    if !target_scope.contains(&predecessor) || !target_scope.contains(&successor) {
        return Err("approved overlap did not retain both synthetic pins".to_owned());
    }
    let overlap_revision = target_scope.revision();
    let _ = release_successor.send(());
    let successor_peer = successor_dial.await.map_err(|error| error.to_string())??;
    let switched_revision = require_generation(
        &target_scope,
        &successor_peer.identity,
        &[&predecessor, &successor, &control],
        Generation::Successor,
    )?;
    if switched_revision != overlap_revision {
        return Err("successor request did not use the published overlap revision".to_owned());
    }
    assert_body(
        guarded_http2_request(
            &target_scope,
            &successor_peer,
            &[&predecessor, &successor, &control],
            Generation::Successor,
            TARGET_NAME,
            "/switch",
        )
        .await?,
        "target-successor:/switch",
    )?;
    let _ = release_old.send(());
    assert_body(
        http2_finish_held(old_response).await?,
        "target-predecessor:/hold",
    )?;

    let (retired_gate, retired_accepted, release_retired) = dial_gate();
    let retired_dial_server = start_http2_server(
        pki.server_config(&predecessor, None)?,
        &predecessor,
        &client,
        Some(retired_gate),
        None,
    )
    .await?;
    let retired_tls = client_http2_tls(&pki, &client, &predecessor.server_name)?;
    let retired_address = retired_dial_server.address;
    let retired_dial =
        tokio::spawn(async move { connect_http2(retired_address, retired_tls).await });
    timeout(CASE_TIMEOUT, retired_accepted)
        .await
        .map_err(|_| "retired predecessor dial did not reach its handshake barrier".to_owned())?
        .map_err(|_| "retired predecessor barrier closed unexpectedly".to_owned())?;
    target_scope.replace([successor.pin()])?;
    let withdrawal_revision = target_scope.revision();
    let _ = release_retired.send(());
    let stale_predecessor = retired_dial.await.map_err(|error| error.to_string())??;
    require_refused(&target_scope, &stale_predecessor.identity)?;
    if guarded_http2_request(
        &target_scope,
        &stale_predecessor,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
        TARGET_NAME,
        "/stale-dial",
    )
    .await
    .is_ok()
    {
        return Err(
            "predecessor dial completed after withdrawal and dispatched a request".to_owned(),
        );
    }
    if retired_dial_server.requests.load(Ordering::Acquire) != 0 {
        return Err("withdrawn in-flight predecessor dial dispatched a request".to_owned());
    }

    require_refused(&target_scope, &old_peer.identity)?;
    if guarded_http2_request(
        &target_scope,
        &old_peer,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
        TARGET_NAME,
        "/warm",
    )
    .await
    .is_ok()
    {
        return Err("warm predecessor connection dispatched after withdrawal".to_owned());
    }
    let empty_scope = TrustScope::empty()?;
    require_refused(&empty_scope, &successor_peer.identity)?;
    if guarded_http2_request(
        &empty_scope,
        &successor_peer,
        &[&predecessor, &successor, &control],
        Generation::Successor,
        TARGET_NAME,
        "/empty-scope",
    )
    .await
    .is_ok()
    {
        return Err("empty target trust scope admitted a warm successor".to_owned());
    }
    let unrelated_scope = TrustScope::new([b"unrelated-synthetic-pin".to_vec()])?;
    require_refused(&unrelated_scope, &successor_peer.identity)?;
    if guarded_http2_request(
        &unrelated_scope,
        &successor_peer,
        &[&predecessor, &successor, &control],
        Generation::Successor,
        TARGET_NAME,
        "/unrelated-scope",
    )
    .await
    .is_ok()
    {
        return Err("unrelated trust scope admitted the target successor".to_owned());
    }

    let resumed_server =
        start_http2_server(Arc::clone(&old_config), &predecessor, &client, None, None).await?;
    let resumed_peer = connect_http2(resumed_server.address, old_tls).await?;
    if full_handshakes.load(Ordering::Acquire) != 1 {
        return Err("withdrawal control fell back to a full TLS handshake".to_owned());
    }
    require_refused(&target_scope, &resumed_peer.identity)?;
    if guarded_http2_request(
        &target_scope,
        &resumed_peer,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
        TARGET_NAME,
        "/resumed",
    )
    .await
    .is_ok()
        || resumed_server.requests.load(Ordering::Acquire) != 0
    {
        return Err("resumed predecessor dispatched after withdrawal".to_owned());
    }

    let (fresh_server, fresh_peer) = {
        let server = start_http2_server(old_config, &predecessor, &client, None, None).await?;
        let tls = client_http2_tls(&pki, &client, &predecessor.server_name)?;
        let peer = connect_http2(server.address, tls).await?;
        (server, peer)
    };
    if full_handshakes.load(Ordering::Acquire) != 2 {
        return Err("fresh control did not complete a full TLS handshake".to_owned());
    }
    require_refused(&target_scope, &fresh_peer.identity)?;
    if guarded_http2_request(
        &target_scope,
        &fresh_peer,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
        TARGET_NAME,
        "/fresh",
    )
    .await
    .is_ok()
    {
        return Err(
            "fresh predecessor connection dispatched a request after withdrawal".to_owned(),
        );
    }
    if fresh_server.requests.load(Ordering::Acquire) != 0 {
        return Err("fresh predecessor handshake dispatched a request after withdrawal".to_owned());
    }
    assert_body(
        guarded_http2_request(
            &control_scope,
            &control_peer,
            &[&predecessor, &successor, &control],
            Generation::Control,
            CONTROL_NAME,
            "/unaffected",
        )
        .await?,
        "control-stable:/unaffected",
    )?;
    if control_scope.revision() != control_revision || control_revision != 0 {
        return Err("target rotation changed the unrelated control trust scope".to_owned());
    }
    if old_server.requests.load(Ordering::Acquire) != 1
        || successor_server.requests.load(Ordering::Acquire) != 1
        || control_server.requests.load(Ordering::Acquire) != 1
    {
        return Err("HTTP/2 request counts did not match admitted generations".to_owned());
    }

    drop(fresh_peer);
    drop(resumed_peer);
    drop(successor_peer);
    drop(stale_predecessor);
    drop(old_peer);
    drop(control_peer);
    for server in [
        old_server,
        successor_server,
        retired_dial_server,
        fresh_server,
        resumed_server,
        control_server,
    ] {
        finish_server(server.task).await?;
    }

    Ok(evidence(
        Protocol::Http2,
        old_revision,
        overlap_revision,
        switched_revision,
        withdrawal_revision,
    ))
}

async fn qualify_http3() -> FixtureResult<BTreeMap<String, String>> {
    let pki = SyntheticPki::new();
    let predecessor = pki.issue(
        Generation::Predecessor,
        TARGET_NAME,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let successor = pki.issue(
        Generation::Successor,
        TARGET_NAME,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let control = pki.issue(
        Generation::Control,
        CONTROL_NAME,
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let client = pki.issue(
        Generation::Client,
        "caller.peer.test",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let target_scope = TrustScope::new([predecessor.pin()])?;
    let control_scope = TrustScope::new([control.pin()])?;

    let (old_hold, old_started, release_old) = hold_gate();
    let full_handshakes = Arc::new(AtomicUsize::new(0));
    let old_config = pki.server_config(&predecessor, Some(&full_handshakes))?;
    let old_server = start_http3_server(
        Arc::clone(&old_config),
        &predecessor,
        &client,
        None,
        Some(old_hold),
    )
    .await?;
    let old_tls = client_http3_tls(&pki, &client, &predecessor.server_name)?;
    let old_peer = connect_http3(old_server.address, old_tls.clone()).await?;
    if full_handshakes.load(Ordering::Acquire) != 1 {
        return Err("predecessor did not complete a full initial TLS handshake".to_owned());
    }
    let old_revision = require_generation(
        &target_scope,
        &old_peer.identity,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
    )?;
    if old_revision != 0 {
        return Err("initial target trust revision was not zero".to_owned());
    }
    let old_response = http3_start_held(&old_peer.client, TARGET_NAME).await?;
    timeout(CASE_TIMEOUT, old_started)
        .await
        .map_err(|_| "predecessor request never reached the server hold barrier".to_owned())?
        .map_err(|_| "predecessor hold barrier closed unexpectedly".to_owned())?;

    let control_server = start_http3_server(
        pki.server_config(&control, None)?,
        &control,
        &client,
        None,
        None,
    )
    .await?;
    let control_tls = client_http3_tls(&pki, &client, &control.server_name)?;
    let control_peer = connect_http3(control_server.address, control_tls).await?;
    let control_revision = require_generation(
        &control_scope,
        &control_peer.identity,
        &[&predecessor, &successor, &control],
        Generation::Control,
    )?;

    let (successor_gate, successor_accepted, release_successor) = dial_gate();
    let successor_server = start_http3_server(
        pki.server_config(&successor, None)?,
        &successor,
        &client,
        Some(successor_gate),
        None,
    )
    .await?;
    let successor_tls = client_http3_tls(&pki, &client, &successor.server_name)?;
    let successor_address = successor_server.address;
    let successor_dial =
        tokio::spawn(async move { connect_http3(successor_address, successor_tls).await });
    timeout(CASE_TIMEOUT, successor_accepted)
        .await
        .map_err(|_| "successor dial did not reach the deterministic handshake barrier".to_owned())?
        .map_err(|_| "successor dial barrier closed unexpectedly".to_owned())?;
    target_scope.replace([predecessor.pin(), successor.pin()])?;
    if !target_scope.contains(&predecessor) || !target_scope.contains(&successor) {
        return Err("approved overlap did not retain both synthetic pins".to_owned());
    }
    let overlap_revision = target_scope.revision();
    let _ = release_successor.send(());
    let successor_peer = successor_dial.await.map_err(|error| error.to_string())??;
    let switched_revision = require_generation(
        &target_scope,
        &successor_peer.identity,
        &[&predecessor, &successor, &control],
        Generation::Successor,
    )?;
    if switched_revision != overlap_revision {
        return Err("successor request did not use the published overlap revision".to_owned());
    }
    assert_body(
        guarded_http3_request(
            &target_scope,
            &successor_peer,
            &[&predecessor, &successor, &control],
            Generation::Successor,
            TARGET_NAME,
            "/switch",
        )
        .await?,
        "target-successor:/switch",
    )?;
    let _ = release_old.send(());
    assert_body(
        http3_finish_held(old_response).await?,
        "target-predecessor:/hold",
    )?;

    let (retired_gate, retired_accepted, release_retired) = dial_gate();
    let retired_dial_server = start_http3_server(
        pki.server_config(&predecessor, None)?,
        &predecessor,
        &client,
        Some(retired_gate),
        None,
    )
    .await?;
    let retired_tls = client_http3_tls(&pki, &client, &predecessor.server_name)?;
    let retired_address = retired_dial_server.address;
    let retired_dial =
        tokio::spawn(async move { connect_http3(retired_address, retired_tls).await });
    timeout(CASE_TIMEOUT, retired_accepted)
        .await
        .map_err(|_| "retired predecessor dial did not reach its handshake barrier".to_owned())?
        .map_err(|_| "retired predecessor barrier closed unexpectedly".to_owned())?;
    target_scope.replace([successor.pin()])?;
    let withdrawal_revision = target_scope.revision();
    let _ = release_retired.send(());
    let stale_predecessor = retired_dial.await.map_err(|error| error.to_string())??;
    require_refused(&target_scope, &stale_predecessor.identity)?;
    if guarded_http3_request(
        &target_scope,
        &stale_predecessor,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
        TARGET_NAME,
        "/stale-dial",
    )
    .await
    .is_ok()
    {
        return Err(
            "predecessor dial completed after withdrawal and dispatched a request".to_owned(),
        );
    }
    if retired_dial_server.requests.load(Ordering::Acquire) != 0 {
        return Err("withdrawn in-flight predecessor dial dispatched a request".to_owned());
    }

    require_refused(&target_scope, &old_peer.identity)?;
    if guarded_http3_request(
        &target_scope,
        &old_peer,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
        TARGET_NAME,
        "/warm",
    )
    .await
    .is_ok()
    {
        return Err("warm predecessor connection dispatched after withdrawal".to_owned());
    }
    let empty_scope = TrustScope::empty()?;
    require_refused(&empty_scope, &successor_peer.identity)?;
    if guarded_http3_request(
        &empty_scope,
        &successor_peer,
        &[&predecessor, &successor, &control],
        Generation::Successor,
        TARGET_NAME,
        "/empty-scope",
    )
    .await
    .is_ok()
    {
        return Err("empty target trust scope admitted a warm successor".to_owned());
    }
    let unrelated_scope = TrustScope::new([b"unrelated-synthetic-pin".to_vec()])?;
    require_refused(&unrelated_scope, &successor_peer.identity)?;
    if guarded_http3_request(
        &unrelated_scope,
        &successor_peer,
        &[&predecessor, &successor, &control],
        Generation::Successor,
        TARGET_NAME,
        "/unrelated-scope",
    )
    .await
    .is_ok()
    {
        return Err("unrelated trust scope admitted the target successor".to_owned());
    }

    let resumed_server =
        start_http3_server(Arc::clone(&old_config), &predecessor, &client, None, None).await?;
    let resumed_peer = connect_http3(resumed_server.address, old_tls).await?;
    if full_handshakes.load(Ordering::Acquire) != 1 {
        return Err("withdrawal control fell back to a full TLS handshake".to_owned());
    }
    require_refused(&target_scope, &resumed_peer.identity)?;
    if guarded_http3_request(
        &target_scope,
        &resumed_peer,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
        TARGET_NAME,
        "/resumed",
    )
    .await
    .is_ok()
        || resumed_server.requests.load(Ordering::Acquire) != 0
    {
        return Err("resumed predecessor dispatched after withdrawal".to_owned());
    }

    let (fresh_server, fresh_peer) = {
        let server = start_http3_server(old_config, &predecessor, &client, None, None).await?;
        let tls = client_http3_tls(&pki, &client, &predecessor.server_name)?;
        let peer = connect_http3(server.address, tls).await?;
        (server, peer)
    };
    if full_handshakes.load(Ordering::Acquire) != 2 {
        return Err("fresh control did not complete a full TLS handshake".to_owned());
    }
    require_refused(&target_scope, &fresh_peer.identity)?;
    if guarded_http3_request(
        &target_scope,
        &fresh_peer,
        &[&predecessor, &successor, &control],
        Generation::Predecessor,
        TARGET_NAME,
        "/fresh",
    )
    .await
    .is_ok()
    {
        return Err(
            "fresh predecessor connection dispatched a request after withdrawal".to_owned(),
        );
    }
    if fresh_server.requests.load(Ordering::Acquire) != 0 {
        return Err("fresh predecessor handshake dispatched a request after withdrawal".to_owned());
    }
    assert_body(
        guarded_http3_request(
            &control_scope,
            &control_peer,
            &[&predecessor, &successor, &control],
            Generation::Control,
            CONTROL_NAME,
            "/unaffected",
        )
        .await?,
        "control-stable:/unaffected",
    )?;
    if control_scope.revision() != control_revision || control_revision != 0 {
        return Err("target rotation changed the unrelated control trust scope".to_owned());
    }
    if old_server.requests.load(Ordering::Acquire) != 1
        || successor_server.requests.load(Ordering::Acquire) != 1
        || control_server.requests.load(Ordering::Acquire) != 1
    {
        return Err("HTTP/3 request counts did not match admitted generations".to_owned());
    }

    drop(fresh_peer);
    drop(resumed_peer);
    drop(successor_peer);
    drop(stale_predecessor);
    drop(old_peer);
    drop(control_peer);
    for server in [
        old_server,
        successor_server,
        retired_dial_server,
        fresh_server,
        resumed_server,
        control_server,
    ] {
        server
            .endpoint
            .close(quinn::VarInt::from_u32(0), b"qualification complete");
        finish_server(server.task).await?;
    }

    Ok(evidence(
        Protocol::Http3,
        old_revision,
        overlap_revision,
        switched_revision,
        withdrawal_revision,
    ))
}

fn evidence(
    protocol: Protocol,
    old_revision: u64,
    overlap_revision: u64,
    switched_revision: u64,
    withdrawal_revision: u64,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("protocol".to_owned(), protocol.as_str().to_owned()),
        (
            "predecessor_stream".to_owned(),
            "completed_during_overlap".to_owned(),
        ),
        (
            "overlap_keys".to_owned(),
            "predecessor,successor".to_owned(),
        ),
        (
            "successor_request".to_owned(),
            "target-successor".to_owned(),
        ),
        (
            "inflight_successor_dial".to_owned(),
            "admitted_after_current_snapshot".to_owned(),
        ),
        (
            "stale_predecessor_dial".to_owned(),
            "refused_after_withdrawal".to_owned(),
        ),
        (
            "warm_predecessor".to_owned(),
            "refused_before_request".to_owned(),
        ),
        (
            "fresh_predecessor".to_owned(),
            "refused_before_request".to_owned(),
        ),
        ("empty_scope".to_owned(), "refused".to_owned()),
        ("unrelated_scope".to_owned(), "refused".to_owned()),
        ("unaffected_peer".to_owned(), "control-stable".to_owned()),
        (
            "request_counts".to_owned(),
            "predecessor:1,successor:1,control:1,refused:0".to_owned(),
        ),
        (
            "pin_revisions".to_owned(),
            format!("{old_revision}->{overlap_revision}->{withdrawal_revision}"),
        ),
        (
            "successor_revision".to_owned(),
            switched_revision.to_string(),
        ),
        (
            "tls_ticket_resumption".to_owned(),
            "resumed_predecessor_refused_before_request".to_owned(),
        ),
    ])
}

struct RotationScenario {
    protocol: Protocol,
    evidence: Option<BTreeMap<String, String>>,
}

impl RotationScenario {
    fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            evidence: None,
        }
    }
}

impl Scenario for RotationScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new(
            format!("peer_identity_rotation_{}", self.protocol.as_str()),
            SCENARIO_TIMEOUT,
            "rotation checks",
        )
        .requires(self.protocol.fixture_name())
    }

    fn setup(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        Ok(())
    }

    fn run(&mut self, _context: &ScenarioContext) -> Result<Load, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let started = Instant::now();
        let evidence = match self.protocol {
            Protocol::Http2 => runtime.block_on(qualify_http2())?,
            Protocol::Http3 => runtime.block_on(qualify_http3())?,
        };
        let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.evidence = Some(evidence);
        Ok(Load {
            offered: 10,
            completed: 10,
            concurrency: 2,
            duration_ms,
        })
    }

    fn check(&mut self, _context: &ScenarioContext, load: &Load) -> Result<Counts, String> {
        let valid = self.evidence.is_some() && load.offered == 10 && load.completed == 10;
        Ok(Counts {
            successes: u64::from(valid) * 10,
            failures: u64::from(!valid),
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        self.evidence
            .as_ref()
            .map(|_| ())
            .ok_or_else(|| "rotation scenario did not complete its evidence path".to_owned())
    }

    fn evidence(&self) -> BTreeMap<String, String> {
        self.evidence.clone().unwrap_or_default()
    }
}

struct Args {
    protocol: Vec<Protocol>,
    revision: String,
    toolchain: String,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut protocol = None;
        let mut revision = "unknown".to_owned();
        let mut toolchain = "1.95.0".to_owned();
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let value = |args: &mut std::iter::Skip<std::env::Args>, name: &str| {
                args.next()
                    .ok_or_else(|| format!("missing value for {name}"))
            };
            match arg.as_str() {
                "--protocol" => {
                    protocol = Some(match value(&mut args, "--protocol")?.as_str() {
                        "both" => vec![Protocol::Http2, Protocol::Http3],
                        "http2" => vec![Protocol::Http2],
                        "http3" => vec![Protocol::Http3],
                        _ => return Err("--protocol must be both, http2, or http3".to_owned()),
                    });
                }
                "--revision" => revision = value(&mut args, "--revision")?,
                "--toolchain" => toolchain = value(&mut args, "--toolchain")?,
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(Self {
            protocol: protocol.unwrap_or_else(|| vec![Protocol::Http2, Protocol::Http3]),
            revision,
            toolchain,
        })
    }
}

fn main() {
    let args = match Args::parse() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}");
            process::exit(2);
        }
    };
    let metadata = RunMetadata {
        seed: 1,
        revision: args.revision,
        toolchain: args.toolchain,
        features: vec!["http2".to_owned(), "http3".to_owned()],
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
        ]),
    };
    let mut failed = false;
    for protocol in args.protocol {
        let mut scenario = RotationScenario::new(protocol);
        let fixture_states = vec![FixtureState::available(protocol.fixture_name())];
        let scratch_dir = std::env::temp_dir().join(format!(
            "mesh-peer-identity-rotation-{}-{}",
            process::id(),
            protocol.as_str()
        ));
        let record = run_scenario(&mut scenario, &metadata, &fixture_states, &scratch_dir);
        failed |= record.verdict == Verdict::Failed;
        println!("{}", record.to_json_line());
    }
    if failed {
        process::exit(1);
    }
}
