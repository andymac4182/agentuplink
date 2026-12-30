//! Standalone shared HTTP/3 adapter endpoint for mesh compatibility checks.
//!
//! Build this executable independently at each pinned mesh-transport source
//! revision. The Python supervisor owns the matrix and process lifecycle.

use std::{
    collections::BTreeMap,
    env, fs,
    io::Write as _,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::Path,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response};
use mesh_transport::http3::{self, ClientTls, Limits, PeerClient, ServerConnection, ServerTls};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use serde_json::{Value, json};
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout_at},
};

const FIXTURE_PROTOCOL: u32 = 1;
const ADAPTER: &str = "mesh-transport-http3";
const SERVER_NAME: &str = "relay.test";
const BODY_LIMIT: usize = 96 * 1024;

struct Args {
    values: BTreeMap<String, String>,
}

impl Args {
    fn parse(values: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let values: Vec<_> = values.into_iter().collect();
        let (pairs, remainder) = values.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err("arguments must be --name value pairs".to_owned());
        }
        let mut parsed = BTreeMap::new();
        for [option, value] in pairs {
            let Some(name) = option.strip_prefix("--") else {
                return Err(format!("expected an option name, got {option}"));
            };
            if parsed.insert(name.to_owned(), value.clone()).is_some() {
                return Err(format!("duplicate option --{name}"));
            }
        }
        Ok(Self { values: parsed })
    }

    fn required(&self, name: &str) -> Result<&str, String> {
        self.values
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("missing --{name}"))
    }

    fn number<T>(&self, name: &str) -> Result<T, String>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        self.required(name)?
            .parse()
            .map_err(|error| format!("invalid --{name}: {error}"))
    }
}

fn emit(value: Value) {
    let mut output = std::io::stdout().lock();
    let _ = writeln!(output, "{value}");
    let _ = output.flush();
}

fn error_record(mode: &str, error: &str) {
    emit(json!({
        "fixture_protocol": FIXTURE_PROTOCOL,
        "event": "error",
        "mode": mode,
        "failure": error,
    }));
}

fn describe() {
    emit(json!({
        "fixture_protocol": FIXTURE_PROTOCOL,
        "version": env!("CARGO_PKG_VERSION"),
        "revision": option_env!("MESH_COMPAT_BUILD_REVISION"),
        "toolchain": option_env!("MESH_COMPAT_BUILD_TOOLCHAIN"),
        "features": ["http3", "peer-compat-fixture"],
        "adapter": ADAPTER,
        "carriers": ["http3"],
        "authenticated": true,
        "loopback_only": true,
    }));
}

struct Leaf {
    certificate_der: Vec<u8>,
    key_der: Vec<u8>,
}

fn leaf(ca: &CertifiedIssuer<'static, KeyPair>, node: &str) -> Result<Leaf, String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)
        .map_err(|error| format!("generate leaf key: {error}"))?;
    let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned()])
        .map_err(|error| format!("create leaf parameters: {error}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, format!("shared compatibility {node}"));
    params.subject_alt_names.push(SanType::URI(
        format!("urn:agent-tunnel:peer:compat-{node}")
            .try_into()
            .map_err(|error| format!("create peer role URI: {error}"))?,
    ));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let certificate = params
        .signed_by(&key, ca)
        .map_err(|error| format!("sign leaf certificate: {error}"))?;
    Ok(Leaf {
        certificate_der: certificate.der().as_ref().to_vec(),
        key_der: key.serialize_der(),
    })
}

fn make_pki(directory: &Path) -> Result<(), String> {
    fs::create_dir_all(directory).map_err(|error| format!("create PKI directory: {error}"))?;
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)
        .map_err(|error| format!("generate CA key: {error}"))?;
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "synthetic shared peer compatibility CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key)
        .map_err(|error| format!("create CA: {error}"))?;
    let peers = [("a", leaf(&ca, "a")?), ("b", leaf(&ca, "b")?)];
    fs::write(directory.join("root.der"), ca.der().as_ref()).map_err(|error| error.to_string())?;
    for (name, peer) in peers {
        fs::write(
            directory.join(format!("{name}-leaf.der")),
            peer.certificate_der,
        )
        .map_err(|error| error.to_string())?;
        fs::write(directory.join(format!("{name}-key.der")), peer.key_der)
            .map_err(|error| error.to_string())?;
    }
    emit(json!({"event":"pki_ready"}));
    Ok(())
}

fn read_bytes(path: &str, label: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("read {label}: {error}"))
}

fn certificate(path: &str, label: &str) -> Result<CertificateDer<'static>, String> {
    Ok(CertificateDer::from(read_bytes(path, label)?))
}

fn private_key(path: &str) -> Result<PrivateKeyDer<'static>, String> {
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(read_bytes(
        path,
        "private key",
    )?)))
}

fn client_tls(
    root: CertificateDer<'static>,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientTls, String> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).map_err(|error| error.to_string())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![certificate, root], key)
        .map_err(|error| error.to_string())?;
    let server_name =
        ServerName::try_from(SERVER_NAME.to_owned()).map_err(|error| error.to_string())?;
    Ok(ClientTls::new(Arc::new(config), server_name))
}

fn server_tls(
    root: CertificateDer<'static>,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerTls, String> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).map_err(|error| error.to_string())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|error| error.to_string())?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![certificate, root], key)
        .map_err(|error| error.to_string())?;
    Ok(ServerTls::new(Arc::new(config)))
}

fn limits(args: &Args) -> Result<Limits, String> {
    let limits = Limits {
        stream_body_bytes: 256 * 1024,
        connection_body_bytes: 8 * 1024 * 1024,
        streams: 128,
        chunk_bytes: args.number("max-chunk-bytes")?,
        header_bytes: 32 * 1024,
    };
    // The adapter performs the same checks when building its TLS config.
    if limits.chunk_bytes == 0 || limits.chunk_bytes > BODY_LIMIT {
        return Err("fixture chunk limit is outside its bounded range".to_owned());
    }
    Ok(limits)
}

fn timeout(args: &Args, name: &str) -> Result<Duration, String> {
    Ok(Duration::from_millis(args.number(name)?))
}

fn endpoint_at_one_loopback_port(
    config: quinn::ServerConfig,
    requested_port: Option<u16>,
) -> Result<(quinn::Endpoint, TcpListener), String> {
    let address = match requested_port {
        Some(port) => SocketAddr::from(([127, 0, 0, 1], port)),
        None => SocketAddr::from(([127, 0, 0, 1], 0)),
    };
    let tcp = TcpListener::bind(address).map_err(|error| format!("bind TCP loopback: {error}"))?;
    let address = tcp
        .local_addr()
        .map_err(|error| format!("read TCP loopback address: {error}"))?;
    let udp = UdpSocket::bind(address).map_err(|error| format!("bind UDP loopback: {error}"))?;
    udp.set_nonblocking(true)
        .map_err(|error| format!("set UDP loopback nonblocking: {error}"))?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| format!("create HTTP/3 loopback endpoint: {error}"))?;
    Ok((endpoint, tcp))
}

struct ServeContext {
    expected_peer: CertificateDer<'static>,
    limits: Limits,
    handshake_timeout: Duration,
    stream_timeout: Duration,
    drain_timeout: Duration,
    hold_ms: u64,
    accepted_mutations: Arc<AtomicUsize>,
    held: Arc<Notify>,
}

async fn serve_connection(
    incoming: quinn::Incoming,
    mut drain: watch::Receiver<bool>,
    context: ServeContext,
) -> Result<(), String> {
    let setup_deadline = Instant::now() + context.handshake_timeout;
    let connection = timeout_at(setup_deadline, incoming)
        .await
        .map_err(|_| "peer TLS handshake timed out".to_owned())?
        .map_err(|error| format!("peer TLS handshake failed: {error}"))?;
    let mut server = ServerConnection::new(
        connection.clone(),
        context.limits,
        Instant::now() + context.handshake_timeout,
    )
    .await
    .map_err(|error| format!("create shared HTTP/3 server connection: {error}"))?;
    if server.peer_identity().leaf().as_ref() != context.expected_peer.as_ref() {
        server.close();
        return Err("client certificate did not match the pinned fixture leaf".to_owned());
    }

    let mut requests = JoinSet::new();
    loop {
        let pending = tokio::select! {
            biased;
            _ = async { let _ = drain.wait_for(|closing| *closing).await; } => {
                server
                    .graceful_shutdown(0)
                    .await
                    .map_err(|error| format!("send shared HTTP/3 drain marker: {error}"))?;
                break;
            }
            pending = server.accept_until(Instant::now() + context.handshake_timeout) => {
                match pending {
                    // The one-shot client can close with code 0 after reading
                    // the reply while this loop is already awaiting another
                    // request. Check Quinn's typed close reason, never text.
                    Err(http3::Error::Transport(_))
                        if !requests.is_empty() && matches!(
                            connection.close_reason(),
                            Some(quinn::ConnectionError::ApplicationClosed(close))
                                if close.error_code == quinn::VarInt::from_u32(0)
                        ) => break,
                    result => result.map_err(|error| format!("accept shared HTTP/3 request: {error}"))?,
                }
            }
        };
        let Some(pending) = pending else {
            break;
        };
        if pending.peer_identity().leaf().as_ref() != context.expected_peer.as_ref() {
            pending.refuse();
            continue;
        }
        let (request, stream) = pending.admit();
        let path = request.uri().path().to_owned();
        let count = Arc::clone(&context.accepted_mutations);
        let held = Arc::clone(&context.held);
        let hold_ms = context.hold_ms;
        // This is a fixture contract. A stream's inbound frame limit is
        // independent from the limit selected by the opposite endpoint.
        let chunk_limit = response_chunk_limit(&request, context.limits.chunk_bytes)?;
        let stream_timeout = context.stream_timeout;
        requests.spawn(async move {
            serve_request(
                stream,
                path,
                count,
                held,
                hold_ms,
                chunk_limit,
                stream_timeout,
            )
            .await
        });
    }

    let drain_deadline = Instant::now() + context.drain_timeout;
    while !requests.is_empty() {
        let joined = timeout_at(drain_deadline, requests.join_next())
            .await
            .map_err(|_| "shared HTTP/3 drain deadline elapsed".to_owned())?;
        match joined {
            Some(Ok(result)) => result?,
            Some(Err(error)) => return Err(format!("request task failed: {error}")),
            None => break,
        }
    }
    if *drain.borrow() {
        // A local FIN alone does not imply the peer has read the reply.
        // Keep ServerConnection alive until this one-shot client closes.
        timeout_at(drain_deadline, connection.closed())
            .await
            .map_err(|_| "peer did not close before the drain deadline".to_owned())?;
    }
    Ok(())
}

const RESPONSE_LIMIT: &str = "x-fixture-response-chunk-bytes";

fn response_chunk_limit<T>(request: &Request<T>, local: usize) -> Result<usize, String> {
    let peer = request
        .headers()
        .get(RESPONSE_LIMIT)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|bytes| (1..=BODY_LIMIT).contains(bytes))
        .ok_or_else(|| "invalid fixture response chunk limit".to_owned())?;
    Ok(peer.min(local))
}

async fn serve_request(
    stream: http3::ServerStream,
    path: String,
    count: Arc<AtomicUsize>,
    held: Arc<Notify>,
    hold_ms: u64,
    chunk_limit: usize,
    stream_timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + stream_timeout;
    let (mut send, mut receive) = stream.split();
    let mut body = Vec::with_capacity(BODY_LIMIT);
    while let Some(chunk) = receive
        .recv_chunk_until(deadline)
        .await
        .map_err(|error| format!("read request body: {error}"))?
    {
        let chunk = chunk.into_bytes();
        if chunk.len() > BODY_LIMIT.saturating_sub(body.len()) {
            return Err("fixture request body exceeded its byte limit".to_owned());
        }
        body.extend_from_slice(&chunk);
    }

    let reply = match path.as_str() {
        "/status" => count.load(Ordering::SeqCst).to_string().into_bytes(),
        "/mutate" => {
            let value = count.fetch_add(1, Ordering::SeqCst) + 1;
            value.to_string().into_bytes()
        }
        "/hold" => {
            held.notify_one();
            sleep(Duration::from_millis(hold_ms)).await;
            body
        }
        "/hold-mutate" => {
            held.notify_one();
            sleep(Duration::from_millis(hold_ms)).await;
            let value = count.fetch_add(1, Ordering::SeqCst) + 1;
            value.to_string().into_bytes()
        }
        _ => body,
    };

    send.send_response_until(Response::new(()), deadline)
        .await
        .map_err(|error| format!("send response headers: {error}"))?;
    for chunk in reply.chunks(chunk_limit) {
        send.send_chunk_until(Bytes::copy_from_slice(chunk), deadline)
            .await
            .map_err(|error| format!("send response body: {error}"))?;
    }
    send.finish_until(deadline)
        .await
        .map_err(|error| format!("finish response body: {error}"))
}

async fn serve(args: Args) -> Result<(), String> {
    if !args.required("accept")?.is_empty() {
        return Err("mesh-transport HTTP/3 fixture accepts no TCP carriers".to_owned());
    }
    let root = certificate(args.required("root-der")?, "root certificate")?;
    let local_certificate = certificate(args.required("certificate-der")?, "local certificate")?;
    let local_key = private_key(args.required("key-der")?)?;
    let expected_peer = certificate(args.required("peer-certificate-der")?, "peer certificate")?;
    let limits = limits(&args)?;
    let handshake_timeout = timeout(&args, "handshake-timeout-ms")?;
    let stream_timeout = timeout(&args, "stream-timeout-ms")?;
    let drain_timeout = timeout(&args, "drain-timeout-ms")?;
    let hold_ms = args
        .values
        .get("hold-ms")
        .map(|value| value.parse::<u64>().map_err(|error| error.to_string()))
        .transpose()?
        .unwrap_or(0);
    let requested_port = args
        .values
        .get("port")
        .map(|value| {
            value
                .parse::<u16>()
                .map_err(|error| format!("invalid --port: {error}"))
        })
        .transpose()?;
    let server_config = server_tls(root, local_certificate, local_key)?
        .server_config(quinn::TransportConfig::default(), limits)
        .map_err(|error| format!("build shared HTTP/3 server config: {error}"))?;
    let (endpoint, tcp_listener) = endpoint_at_one_loopback_port(server_config, requested_port)?;
    let udp_address = endpoint
        .local_addr()
        .map_err(|error| format!("read UDP loopback address: {error}"))?;
    let tcp_address = tcp_listener
        .local_addr()
        .map_err(|error| format!("read TCP loopback address: {error}"))?;
    let accepted_mutations = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(Notify::new());
    let (drain_tx, mut drain_rx) = watch::channel(false);
    let stop_after = args
        .values
        .get("stop-after-first-ms")
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|error| format!("invalid --stop-after-first-ms: {error}"))
        })
        .transpose()?;
    if let Some(after_ms) = stop_after {
        let held = Arc::clone(&held);
        let drain = drain_tx.clone();
        tokio::spawn(async move {
            held.notified().await;
            sleep(Duration::from_millis(after_ms)).await;
            drain.send_replace(true);
        });
    }
    let context = ServeContext {
        expected_peer,
        limits,
        handshake_timeout,
        stream_timeout,
        drain_timeout,
        hold_ms,
        accepted_mutations: Arc::clone(&accepted_mutations),
        held,
    };
    let mut connections = JoinSet::new();
    emit(json!({
        "event": "ready",
        "fixture_protocol": FIXTURE_PROTOCOL,
        "tcp": tcp_address.to_string(),
        "udp": udp_address.to_string(),
        "accepted_tcp_carriers": [],
        "authenticated": true,
        "loopback_only": true,
    }));

    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let drain = drain_tx.subscribe();
                let context = ServeContext {
                    expected_peer: context.expected_peer.clone(),
                    limits: context.limits,
                    handshake_timeout: context.handshake_timeout,
                    stream_timeout: context.stream_timeout,
                    drain_timeout: context.drain_timeout,
                    hold_ms: context.hold_ms,
                    accepted_mutations: Arc::clone(&context.accepted_mutations),
                    held: Arc::clone(&context.held),
                };
                connections.spawn(serve_connection(incoming, drain, context));
            }
            changed = drain_rx.changed(), if stop_after.is_some() => {
                if changed.is_ok() && *drain_rx.borrow() {
                    break;
                }
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                result.map_err(|error| format!("peer connection task failed: {error}"))??;
            }
        }
    }
    drain_tx.send_replace(true);
    while let Some(result) = connections.join_next().await {
        result.map_err(|error| format!("peer connection task failed: {error}"))??;
    }
    emit(json!({
        "event": "stopped",
        "accepted_mutations": accepted_mutations.load(Ordering::SeqCst),
        "planned_shutdown": stop_after.is_some(),
        "result": "ok",
    }));
    Ok(())
}

async fn call(args: Args) -> Result<(), String> {
    let carrier = args.required("carrier")?;
    if carrier != "http3" {
        emit(json!({
            "event": "call",
            "fixture_protocol": FIXTURE_PROTOCOL,
            "ok": false,
            "carrier": carrier,
            "failure": "carrier is not exposed by the standalone shared HTTP/3 adapter",
            "wire_attempted": false,
            "elapsed_ms": 0,
        }));
        return Err("unsupported standalone HTTP/3 fixture carrier".to_owned());
    }
    let root = certificate(args.required("root-der")?, "root certificate")?;
    let local_certificate = certificate(args.required("certificate-der")?, "local certificate")?;
    let local_key = private_key(args.required("key-der")?)?;
    let expected_peer = certificate(args.required("peer-certificate-der")?, "peer certificate")?;
    let address: SocketAddr = args
        .required("address")?
        .parse()
        .map_err(|error| format!("invalid --address: {error}"))?;
    if !address.ip().is_loopback() {
        return Err("fixture client address is not loopback".to_owned());
    }
    let path = args.required("path")?.to_owned();
    let body = args
        .values
        .get("body-file")
        .map(|path| fs::read(path).map_err(|error| format!("read request body: {error}")))
        .transpose()?
        .unwrap_or_default();
    let expected = args
        .values
        .get("expect-file")
        .map(|path| fs::read(path).map_err(|error| format!("read expected body: {error}")))
        .transpose()?;
    let limits = limits(&args)?;
    let handshake_timeout = timeout(&args, "handshake-timeout-ms")?;
    let stream_timeout = timeout(&args, "stream-timeout-ms")?;
    let setup_deadline = Instant::now() + handshake_timeout;
    let started = Instant::now();
    let endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|error| format!("bind HTTP/3 client endpoint: {error}"))?;
    let client = PeerClient::connect(
        &endpoint,
        address,
        client_tls(root, local_certificate, local_key)?,
        quinn::TransportConfig::default(),
        limits,
        setup_deadline,
    )
    .await
    .map_err(|error| format!("connect shared HTTP/3 peer: {error}"))?;
    if client.peer_identity().leaf().as_ref() != expected_peer.as_ref() {
        return Err("server certificate did not match the pinned fixture leaf".to_owned());
    }
    let request = Request::post(format!("https://{SERVER_NAME}{path}"))
        .header(RESPONSE_LIMIT, limits.chunk_bytes)
        .body(())
        .map_err(|error| format!("build request: {error}"))?;
    let deadline = Instant::now() + handshake_timeout + stream_timeout;
    let (mut send, mut receive) = client
        .open_request(request, deadline)
        .await
        .map_err(|error| format!("open shared HTTP/3 request: {error}"))?;
    let response_limit = expected.as_ref().map_or(64, Vec::len);
    let sending = async {
        for chunk in body.chunks(limits.chunk_bytes) {
            send.send_chunk_until(Bytes::copy_from_slice(chunk), deadline)
                .await
                .map_err(|error| format!("send request body: {error}"))?;
        }
        send.finish_until(deadline)
            .await
            .map_err(|error| format!("finish request body: {error}"))
    };
    let receiving = async {
        let response = receive
            .recv_response_until(deadline)
            .await
            .map_err(|error| format!("receive response headers: {error}"))?;
        let status = response.status().as_u16();
        let mut reply = Vec::new();
        while let Some(chunk) = receive
            .recv_chunk_until(deadline)
            .await
            .map_err(|error| format!("receive response body: {error}"))?
        {
            let chunk = chunk.into_bytes();
            if chunk.len() > response_limit.saturating_sub(reply.len()) {
                return Err("fixture response exceeded its expected byte limit".to_owned());
            }
            reply.extend_from_slice(&chunk);
        }
        Ok::<_, String>((status, reply))
    };
    let outcome = tokio::try_join!(sending, receiving).map(|((), reply)| reply);
    client.close();
    // Flush the peer close before the short-lived process exits.
    timeout_at(deadline, endpoint.wait_idle())
        .await
        .map_err(|_| "client endpoint did not become idle after closing".to_owned())?;
    let elapsed_ms = started.elapsed().as_millis();
    match outcome {
        Ok((status, reply)) => {
            let exact = expected.as_ref().is_none_or(|expected| expected == &reply);
            let body_text = if matches!(path.as_str(), "/status" | "/mutate" | "/hold-mutate") {
                std::str::from_utf8(&reply)
                    .ok()
                    .and_then(|value| value.parse::<usize>().ok())
                    .map(|value| value.to_string())
            } else {
                None
            };
            let ok = status == 200 && exact;
            emit(json!({
                "event": "call",
                "fixture_protocol": FIXTURE_PROTOCOL,
                "ok": ok,
                "carrier": "http3",
                "status": status,
                "body_len": reply.len(),
                "body_text": body_text,
                "exact": exact,
                "wire_attempted": true,
                "elapsed_ms": elapsed_ms,
            }));
            if ok {
                Ok(())
            } else {
                Err("response status or exact body check failed".to_owned())
            }
        }
        Err(error) => {
            emit(json!({
                "event": "call",
                "fixture_protocol": FIXTURE_PROTOCOL,
                "ok": false,
                "carrier": "http3",
                "failure": error,
                "wire_attempted": true,
                "elapsed_ms": elapsed_ms,
            }));
            Err(error)
        }
    }
}

async fn run() -> Result<(), String> {
    let mut arguments = env::args().skip(1);
    let Some(mode) = arguments.next() else {
        return Err("expected --describe, pki, serve or call".to_owned());
    };
    match mode.as_str() {
        "--describe" => describe(),
        "pki" => {
            let args = Args::parse(arguments)?;
            make_pki(Path::new(args.required("directory")?))?;
        }
        "serve" => serve(Args::parse(arguments)?).await?,
        "call" => call(Args::parse(arguments)?).await?,
        _ => return Err("expected --describe, pki, serve or call".to_owned()),
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            error_record("peer_compat_fixture", &error);
            eprintln!("shared HTTP/3 compatibility fixture: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_arguments_require_unique_complete_option_pairs() {
        let parse = |args: &[&str]| Args::parse(args.iter().map(|arg| (*arg).to_owned()));
        let args = parse(&["--one", "a", "--two", "b"]).unwrap();
        assert_eq!(args.required("two").unwrap(), "b");
        assert!(parse(&["--one", "a", "--two"]).is_err());
        assert!(parse(&["--one", "a", "--one", "b"]).is_err());
        assert!(parse(&["one", "a"]).is_err());
    }

    #[test]
    fn replies_obey_the_lower_limit_in_either_direction() {
        for (advertised, local, expected) in [(1024, 4096, 1024), (4096, 1024, 1024)] {
            let request = Request::post("/echo")
                .header(RESPONSE_LIMIT, advertised)
                .body(())
                .unwrap();
            assert_eq!(response_chunk_limit(&request, local).unwrap(), expected);
        }
    }

    #[test]
    fn invalid_or_missing_fixture_bounds_are_refused() {
        assert!(response_chunk_limit(&Request::new(()), 4096).is_err());
        for value in ["0", "invalid", &(BODY_LIMIT + 1).to_string()] {
            let request = Request::post("/echo")
                .header(RESPONSE_LIMIT, value)
                .body(())
                .unwrap();
            assert!(response_chunk_limit(&request, 4096).is_err());
        }
    }
}
