//! Stable, test-only process interface for authenticated peer compatibility
//! qualification. Build this example independently at each pinned revision.
//! It binds only loopback sockets and emits payload-free JSON evidence.

use std::{
    env,
    fmt::Display,
    fs,
    io::Write as _,
    net::SocketAddr,
    path::Path,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use http::{Request, Response};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Notify,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerDestination, PeerServer, PeerServerStream,
    PeerTcpListener, PeerTransportLimits, RotatingPeerIdentity, SpkiSha256, TlsIdentity,
    spki_sha256_from_der,
};

const FIXTURE_PROTOCOL: u32 = 1;
const SERVER_NAME: &str = "relay.test";

struct Args {
    values: std::collections::BTreeMap<String, String>,
}

impl Args {
    fn parse(values: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let values: Vec<_> = values.into_iter().collect();
        if values.len() % 2 != 0 {
            return Err("arguments must be --name value pairs".to_owned());
        }
        let mut parsed = std::collections::BTreeMap::new();
        for pair in values.as_chunks::<2>().0 {
            let Some(name) = pair[0].strip_prefix("--") else {
                return Err(format!("expected an option name, got {}", pair[0]));
            };
            if parsed.insert(name.to_owned(), pair[1].clone()).is_some() {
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
        T::Err: Display,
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
    let mut features = vec!["peer-compat-fixture"];
    if cfg!(feature = "h2-release-router") {
        features.push("h2-release-router");
    }
    if cfg!(feature = "tls-refusal-diagnostics") {
        features.push("tls-refusal-diagnostics");
    }
    emit(json!({
        "fixture_protocol": FIXTURE_PROTOCOL,
        "version": env!("CARGO_PKG_VERSION"),
        "revision": option_env!("MESH_COMPAT_BUILD_REVISION"),
        "toolchain": option_env!("MESH_COMPAT_BUILD_TOOLCHAIN"),
        "features": features,
        "carriers": PeerCarrier::ALL.map(PeerCarrier::as_str),
        "authenticated": true,
        "loopback_only": true,
    }));
}

struct Leaf {
    chain: String,
    key: String,
    pin: String,
}

fn leaf(ca: &CertifiedIssuer<'static, KeyPair>, node: &str) -> Result<Leaf, String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)
        .map_err(|error| format!("generate leaf key: {error}"))?;
    let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned()])
        .map_err(|error| format!("create leaf parameters: {error}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, format!("compatibility {node}"));
    params.subject_alt_names.push(SanType::URI(
        format!("urn:agent-tunnel:peer:compat-{node}")
            .try_into()
            .map_err(|error| format!("create role URI: {error}"))?,
    ));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let certificate = params
        .signed_by(&key, ca)
        .map_err(|error| format!("sign leaf certificate: {error}"))?;
    let pin = spki_sha256_from_der(certificate.der())
        .map_err(|error| format!("derive SPKI pin: {error}"))?;
    Ok(Leaf {
        chain: format!("{}{}", certificate.pem(), ca.pem()),
        key: key.serialize_pem(),
        pin: pin.to_hex(),
    })
}

fn make_pki(directory: &Path) -> Result<(), String> {
    fs::create_dir_all(directory).map_err(|error| format!("create PKI directory: {error}"))?;
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)
        .map_err(|error| format!("generate CA key: {error}"))?;
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "synthetic peer compatibility CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key)
        .map_err(|error| format!("create CA: {error}"))?;
    let first = leaf(&ca, "a")?;
    let second = leaf(&ca, "b")?;
    fs::write(directory.join("root.pem"), ca.pem()).map_err(|error| error.to_string())?;
    for (name, identity) in [("a", first), ("b", second)] {
        fs::write(directory.join(format!("{name}.pem")), identity.chain)
            .map_err(|error| error.to_string())?;
        fs::write(directory.join(format!("{name}.key")), identity.key)
            .map_err(|error| error.to_string())?;
        fs::write(directory.join(format!("{name}.pin")), identity.pin)
            .map_err(|error| error.to_string())?;
    }
    emit(json!({"event":"pki_ready", "directory":directory.display().to_string()}));
    Ok(())
}

fn read(path: &str, label: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("read {label}: {error}"))
}

fn pin_from_hex(hex: &str) -> Result<SpkiSha256, String> {
    if hex.len() != 64 {
        return Err("peer pin must contain 64 lowercase or uppercase hex digits".to_owned());
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(pair).map_err(|error| error.to_string())?;
        bytes[index] = u8::from_str_radix(text, 16).map_err(|error| error.to_string())?;
    }
    Ok(SpkiSha256::from_bytes(bytes))
}

fn carriers(value: &str) -> Result<Vec<PeerCarrier>, String> {
    let carriers = value
        .split(',')
        .filter(|item| !item.is_empty())
        .map(|item| PeerCarrier::from_str(item).map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    if carriers.is_empty() {
        return Err("at least one carrier is required".to_owned());
    }
    Ok(carriers)
}

fn limits(args: &Args) -> Result<PeerTransportLimits, String> {
    let mut limits = PeerTransportLimits::default();
    limits.max_chunk_bytes = args.number("max-chunk-bytes")?;
    limits.handshake_timeout = Duration::from_millis(args.number("handshake-timeout-ms")?);
    limits.stream_timeout = Duration::from_millis(args.number("stream-timeout-ms")?);
    limits.idle_timeout = limits.stream_timeout.max(Duration::from_secs(1));
    limits.drain_timeout = Duration::from_millis(args.number("drain-timeout-ms")?);
    limits
        .validate()
        .map_err(|error| format!("invalid transport limits: {error}"))?;
    Ok(limits)
}

async fn at_one_port(port: Option<u16>) -> Result<(UdpSocket, TcpListener), String> {
    if let Some(port) = port {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let tcp = TcpListener::bind(address)
            .await
            .map_err(|error| format!("bind TCP loopback listener: {error}"))?;
        let udp = UdpSocket::bind(address)
            .await
            .map_err(|error| format!("bind UDP loopback listener: {error}"))?;
        return Ok((udp, tcp));
    }
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| format!("bind TCP loopback listener: {error}"))?;
        let address = tcp.local_addr().map_err(|error| error.to_string())?;
        match UdpSocket::bind(address).await {
            Ok(udp) => return Ok((udp, tcp)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(format!("bind UDP loopback listener: {error}")),
        }
    }
}

fn quic_server(config: quinn::ServerConfig, socket: UdpSocket) -> Result<quinn::Endpoint, String> {
    let socket = socket
        .into_std()
        .map_err(|error| format!("prepare QUIC loopback socket: {error}"))?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| format!("create QUIC endpoint: {error}"))
}

async fn echo(mut stream: PeerServerStream) -> Result<(), tunnel_transport::PeerTransportError> {
    stream.send_response(Response::new(())).await?;
    let (mut send, mut recv) = stream.split();
    while let Some(chunk) = recv.recv_chunk().await? {
        send.send_chunk(chunk.into_bytes()).await?;
    }
    send.finish().await
}

async fn reply(
    stream: PeerServerStream,
    bytes: Vec<u8>,
) -> Result<(), tunnel_transport::PeerTransportError> {
    let (mut send, _finished) = stream.split();
    send.send_response(Response::new(())).await?;
    send.send_chunked(&bytes).await?;
    send.finish().await
}

async fn serve(args: Args) -> Result<(), String> {
    let root = read(args.required("root")?, "root certificate")?;
    let certificate = read(args.required("certificate")?, "local certificate")?;
    let key = read(args.required("key")?, "local key")?;
    let peer_pin = pin_from_hex(args.required("peer-pin")?)?;
    let accepted = carriers(args.required("accept")?)?;
    let limits = limits(&args)?;
    let hold_ms = args
        .values
        .get("hold-ms")
        .map(|value| value.parse::<u64>().map_err(|error| error.to_string()))
        .transpose()?
        .unwrap_or(0);

    let identity =
        RotatingPeerIdentity::from_pem(certificate.as_bytes(), key.as_bytes(), root.as_bytes())
            .map_err(|error| format!("load local peer identity: {error}"))?;
    let mut quic = identity
        .quinn_server_config(root.as_bytes())
        .map_err(|error| format!("configure QUIC identity: {error}"))?;
    limits
        .apply_to_server_config(&mut quic)
        .map_err(|error| format!("apply QUIC limits: {error}"))?;
    let port = args
        .values
        .get("port")
        .map(|value| {
            value
                .parse::<u16>()
                .map_err(|error| format!("invalid --port: {error}"))
        })
        .transpose()?;
    let (udp, tcp) = at_one_port(port).await?;
    let endpoint = quic_server(quic, udp)?;
    let udp_address = endpoint.local_addr().map_err(|error| error.to_string())?;
    let listener = PeerTcpListener::new(
        tcp,
        identity
            .tcp_server_config(root.as_bytes())
            .map_err(|error| format!("configure TCP identity: {error}"))?,
        &accepted,
    );
    let tcp_address = listener
        .local_addr()
        .map_err(|error| format!("read TCP listener address: {error}"))?;
    let count = Arc::new(AtomicUsize::new(0));
    let handler_count = count.clone();
    let held = Arc::new(Notify::new());
    let handler_held = held.clone();
    let handler = move |_peer: TlsIdentity, request: Request<()>, stream: PeerServerStream| {
        let count = handler_count.clone();
        let held = handler_held.clone();
        async move {
            match request.uri().path() {
                "/status" | "/mutate" | "/hold-mutate" => {
                    // All three control calls are empty. Wait for request FIN
                    // before applying an effect or sending a reply. Cancelling
                    // this half can reset an HTTP/2 stream still finishing.
                    let mut stream = stream;
                    while let Some(chunk) = stream.recv_chunk().await? {
                        let observed = chunk.into_bytes().len();
                        if observed != 0 {
                            return Err(tunnel_transport::PeerTransportError::BodyTooLarge {
                                observed,
                                maximum: 0,
                            });
                        }
                    }
                    let value = if request.uri().path() == "/status" {
                        count.load(Ordering::SeqCst)
                    } else {
                        if request.uri().path() == "/hold-mutate" {
                            held.notify_one();
                            sleep(Duration::from_millis(hold_ms)).await;
                        }
                        count.fetch_add(1, Ordering::SeqCst) + 1
                    };
                    reply(stream, value.to_string().into_bytes()).await
                }
                "/hold" => {
                    held.notify_one();
                    sleep(Duration::from_millis(hold_ms)).await;
                    echo(stream).await
                }
                _ => echo(stream).await,
            }
        }
    };
    let server = PeerServer::new(
        endpoint,
        ApprovedPeerPins::new([peer_pin]).map_err(|error| error.to_string())?,
        limits,
        |_: &TlsIdentity, request: &Request<()>| request.uri().path() != "/forbidden",
        handler,
    )
    .map_err(|error| format!("create peer server: {error}"))?
    .with_tcp(listener);
    let emergency = CancellationToken::new();
    let planned = CancellationToken::new();
    let task = tokio::spawn(server.serve_with_planned_shutdown(emergency.clone(), planned.clone()));
    emit(json!({
        "event": "ready",
        "fixture_protocol": FIXTURE_PROTOCOL,
        "tcp": tcp_address.to_string(),
        "udp": udp_address.to_string(),
        "accepted_tcp_carriers": accepted.iter().map(|carrier| carrier.as_str()).collect::<Vec<_>>(),
        "authenticated": true,
        "loopback_only": true,
    }));

    // A non-zero value makes this a bounded replacement witness: the first
    // admitted /hold or /hold-mutate stream triggers the planned drain.
    if let Some(after) = args.values.get("stop-after-first-ms") {
        let after = after
            .parse::<u64>()
            .map_err(|error| format!("invalid --stop-after-first-ms: {error}"))?;
        let trigger = held.clone();
        let cancel = planned.clone();
        tokio::spawn(async move {
            trigger.notified().await;
            sleep(Duration::from_millis(after)).await;
            cancel.cancel();
        });
    }

    let result = task
        .await
        .map_err(|error| format!("peer server task failed: {error}"))?;
    emit(json!({
        "event": "stopped",
        "accepted_mutations": count.load(Ordering::SeqCst),
        "planned_shutdown": planned.is_cancelled(),
        "result": result.as_ref().map_or_else(|error| format!("error:{error}"), |_| "ok".to_owned()),
    }));
    result.map_err(|error| format!("peer server stopped with error: {error}"))
}

async fn client(args: Args) -> Result<(), String> {
    let root = read(args.required("root")?, "root certificate")?;
    let certificate = read(args.required("certificate")?, "local certificate")?;
    let key = read(args.required("key")?, "local key")?;
    let peer_pin = pin_from_hex(args.required("peer-pin")?)?;
    let carrier =
        PeerCarrier::from_str(args.required("carrier")?).map_err(|error| error.to_string())?;
    let address: SocketAddr = args
        .required("address")?
        .parse()
        .map_err(|error| format!("invalid --address: {error}"))?;
    let path = args.required("path")?;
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
    let identity =
        RotatingPeerIdentity::from_pem(certificate.as_bytes(), key.as_bytes(), root.as_bytes())
            .map_err(|error| format!("load local peer identity: {error}"))?;
    let mut quic = identity
        .quinn_client_config(root.as_bytes())
        .map_err(|error| format!("configure QUIC identity: {error}"))?;
    limits
        .apply_to_client_config(&mut quic)
        .map_err(|error| format!("apply QUIC limits: {error}"))?;
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|error| format!("bind QUIC client: {error}"))?;
    endpoint.set_default_client_config(quic);
    let approved = ApprovedPeerPins::new([peer_pin]).map_err(|error| error.to_string())?;
    let tcp_tls = identity
        .tcp_client_config(root.as_bytes())
        .map_err(|error| format!("configure TCP client identity: {error}"))?;
    let client = PeerClient::new(endpoint, approved, limits)
        .map_err(|error| format!("create peer client: {error}"))?
        .with_local_identity(identity)
        .with_carriers(&[carrier], tcp_tls)
        .map_err(|error| format!("enable requested carrier: {error}"))?;
    let started = Instant::now();
    let response_limit = expected.as_ref().map_or(64, Vec::len);
    let operation = async {
        let request = Request::post(format!("https://{SERVER_NAME}{path}"))
            .body(())
            .map_err(|error| error.to_string())?;
        let stream = client
            .open(PeerDestination::new(address, SERVER_NAME), request)
            .await
            .map_err(|error| format!("{error:?}: {error}"))?;
        let (mut send, mut recv) = stream.split();
        let sending = async {
            send.send_chunked(&body)
                .await
                .map_err(|error| error.to_string())?;
            send.finish().await.map_err(|error| error.to_string())
        };
        let receiving = async {
            let response = recv
                .recv_response()
                .await
                .map_err(|error| error.to_string())?;
            let status = response.status().as_u16();
            let mut reply = Vec::new();
            while let Some(chunk) = recv.recv_chunk().await.map_err(|error| error.to_string())? {
                if chunk.as_bytes().len() > response_limit.saturating_sub(reply.len()) {
                    return Err("fixture response exceeded its expected byte limit".to_owned());
                }
                reply.extend_from_slice(chunk.as_bytes());
            }
            Ok::<_, String>((status, reply))
        };
        let ((), (status, reply)) = tokio::try_join!(sending, receiving)?;
        Ok::<_, String>((status, reply))
    };
    let outcome = timeout(limits_timeout(&args)?, operation).await;
    let elapsed_ms = started.elapsed().as_millis();
    match outcome {
        Ok(Ok((status, reply))) => {
            let exact = expected.as_ref().is_none_or(|expected| expected == &reply);
            let digest = Sha256::digest(&reply)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let text = if matches!(path, "/status" | "/mutate" | "/hold-mutate") {
                std::str::from_utf8(&reply)
                    .ok()
                    .and_then(|value| value.parse::<usize>().ok())
                    .map(|count| count.to_string())
            } else {
                None
            };
            let _ = client.shutdown().await;
            let passed = status == 200 && exact;
            emit(json!({
                "event":"call",
                "fixture_protocol":FIXTURE_PROTOCOL,
                "ok":passed,
                "carrier":carrier.as_str(),
                "status":status,
                "body_len":reply.len(),
                "body_sha256":digest,
                "body_text":text,
                "exact":exact,
                "elapsed_ms":elapsed_ms,
            }));
            if passed {
                Ok(())
            } else {
                Err("response status or exact body check failed".to_owned())
            }
        }
        Ok(Err(error)) => {
            let _ = client.shutdown().await;
            emit(json!({
                "event":"call",
                "fixture_protocol":FIXTURE_PROTOCOL,
                "ok":false,
                "carrier":carrier.as_str(),
                "failure":error,
                "elapsed_ms":elapsed_ms,
            }));
            Err(error)
        }
        Err(_) => {
            let _ = client.shutdown().await;
            let error = format!(
                "client operation exceeded {} ms",
                limits_timeout(&args)?.as_millis()
            );
            emit(json!({
                "event":"call",
                "fixture_protocol":FIXTURE_PROTOCOL,
                "ok":false,
                "carrier":carrier.as_str(),
                "failure":error,
                "elapsed_ms":elapsed_ms,
            }));
            Err(error)
        }
    }
}

fn limits_timeout(args: &Args) -> Result<Duration, String> {
    let stream_ms: u64 = args.number("stream-timeout-ms")?;
    let handshake_ms: u64 = args.number("handshake-timeout-ms")?;
    Ok(Duration::from_millis(
        stream_ms.saturating_add(handshake_ms),
    ))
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
        "call" => client(Args::parse(arguments)?).await?,
        _ => return Err("expected --describe, pki, serve or call".to_owned()),
    }
    Ok(())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            error_record("peer_compat_fixture", &error);
            eprintln!("peer compatibility fixture: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
