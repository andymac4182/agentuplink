//! Tens of thousands of open calls between two relays, and what others notice.
//!
//! ```text
//! many_calls certs DIR
//! many_calls serve DIR ADDRESS
//! many_calls load DIR ADDRESS --transport http3 --open 10000 --stuck 100 \
//!     --server-pid PID
//! ```
//!
//! Every open call has gone both ways once and then waits, like an open
//! terminal. Nobody reads a stuck one, and the owner sends as much as it may.
//! Then small calls and pieces on open calls are timed, alone and beside a
//! large transfer.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{Request, Response};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet, time::sleep};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerClientStream, PeerDestination, PeerServer,
    PeerServerStream, PeerTcpListener, PeerTransportLimits, RotatingPeerIdentity, SharedPeerPins,
    TlsIdentity, spki_sha256_from_der,
};

type Error = Box<dyn std::error::Error + Send + Sync>;

const NAME: &str = "relay.test";
const PIECE: usize = 64 * 1024;

fn certs(directory: &Path) -> Result<(), Error> {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, SanType,
    };
    std::fs::create_dir_all(directory)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "many calls CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate_for(&PKCS_ML_DSA_65)?)?;
    std::fs::write(directory.join("ca.pem"), ca.pem())?;
    for node in ["a", "b"] {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::new(vec![NAME.to_owned()])?;
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:relay-{node}").try_into()?,
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params.signed_by(&key, &ca)?;
        let file = |kind: &str| directory.join(format!("{node}.{kind}"));
        std::fs::write(file("pem"), format!("{}{}", certificate.pem(), ca.pem()))?;
        std::fs::write(file("der"), certificate.der())?;
        std::fs::write(file("key"), key.serialize_pem())?;
    }
    Ok(())
}

struct Me {
    identity: Arc<RotatingPeerIdentity>,
    ca: Vec<u8>,
    pins: SharedPeerPins,
}

fn me(directory: &Path, node: &str, other: &str) -> Result<Me, Error> {
    let read = |name: String| std::fs::read(directory.join(name));
    let ca = read("ca.pem".to_owned())?;
    let identity = RotatingPeerIdentity::from_pem(
        &read(format!("{node}.pem"))?,
        &read(format!("{node}.key"))?,
        &ca,
    )?;
    let pin = spki_sha256_from_der(&read(format!("{other}.der"))?)?;
    let pins = SharedPeerPins::new(ApprovedPeerPins::new([pin])?)?;
    Ok(Me { identity, ca, pins })
}

fn limits(connections: usize) -> PeerTransportLimits {
    let mut limits = PeerTransportLimits::default();
    limits.max_connections *= connections;
    limits
}

async fn answer(
    request: Request<()>,
    stream: PeerServerStream,
) -> Result<(), tunnel_transport::PeerTransportError> {
    let (mut send, mut recv) = stream.split();
    send.send_response(Response::new(())).await?;
    if request.uri().path() == "/pour" {
        let piece = Bytes::from(vec![7; PIECE]);
        loop {
            send.send_chunk(piece.clone()).await?;
        }
    }
    while let Some(chunk) = recv.recv_chunk().await? {
        send.send_chunk(chunk.into_bytes()).await?;
    }
    send.finish().await
}

async fn serve(directory: &Path, address: SocketAddr) -> Result<(), Error> {
    let me = me(directory, "b", "a")?;
    let limits = limits(512);
    let mut quic = me.identity.quinn_server_config(&me.ca)?;
    limits.apply_to_server_config(&mut quic)?;
    let listener = PeerTcpListener::new(
        TcpListener::bind(address).await?,
        me.identity.tcp_server_config(&me.ca)?,
        &PeerCarrier::ALL,
    );
    PeerServer::new_with_pin_provider(
        quinn::Endpoint::server(quic, address)?,
        me.pins,
        limits,
        |_: &TlsIdentity, _: &Request<()>| true,
        |_: TlsIdentity, request: Request<()>, stream: PeerServerStream| answer(request, stream),
    )?
    .with_tcp(listener)
    .serve(CancellationToken::new())
    .await?;
    Ok(())
}

/// Resident memory in KiB and processor time in ticks (10 ms).
fn process(pid: &str) -> (u64, u64) {
    let read = |file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}"));
    let memory = read("status").ok().and_then(|status| {
        let line = status.lines().find(|line| line.starts_with("VmRSS"))?;
        line.split_whitespace().nth(1)?.parse().ok()
    });
    let time = read("stat").ok().and_then(|stat| {
        let fields: Vec<_> = stat.rsplit(')').next()?.split_whitespace().collect();
        Some(fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?)
    });
    (memory.unwrap_or(0), time.unwrap_or(0))
}

fn spread(mut times: Vec<Duration>) -> String {
    times.sort_unstable();
    let at = |part: f64| {
        let place = ((times.len() as f64 * part) as usize).min(times.len().saturating_sub(1));
        times
            .get(place)
            .map_or(0.0, |time| time.as_secs_f64() * 1e3)
    };
    format!(
        "middle {:.2} ms, slowest 1% {:.2} ms, worst {:.2} ms",
        at(0.5),
        at(0.99),
        at(1.0)
    )
}

struct Load {
    client: PeerClient,
    to: PeerDestination,
    server: String,
}

fn post(path: &str) -> Request<()> {
    Request::post(format!("https://{NAME}{path}"))
        .body(())
        .expect("request")
}

async fn once(stream: &mut PeerClientStream) -> Result<(), Error> {
    stream.send_chunk(Bytes::from_static(&[1; 100])).await?;
    let mut got = 0;
    while got < 100 {
        got += stream.recv_chunk().await?.ok_or("ended")?.as_bytes().len();
    }
    Ok(())
}

impl Load {
    async fn open(&self, path: &str) -> Result<PeerClientStream, Error> {
        let mut stream = self.client.open(self.to.clone(), post(path)).await?;
        stream.recv_response().await?;
        Ok(stream)
    }

    async fn connections(&self) -> usize {
        self.client.pool_stats().await.pooled_connections.len()
    }

    async fn small(&self) -> Result<Duration, Error> {
        let began = Instant::now();
        let mut stream = self.open("/echo").await?;
        once(&mut stream).await?;
        stream.finish().await?;
        while stream.recv_chunk().await?.is_some() {}
        Ok(began.elapsed())
    }

    /// Small calls, `at_once` at a time, and pieces on some of the open ones.
    async fn others(
        self: &Arc<Self>,
        label: &str,
        open: &mut [PeerClientStream],
        at_once: usize,
        time: Duration,
    ) {
        let until = Instant::now() + time;
        let mut calls = JoinSet::new();
        for _ in 0..at_once {
            let load = self.clone();
            calls.spawn(async move {
                let (mut times, mut failed) = (Vec::new(), 0);
                while Instant::now() < until {
                    match tokio::time::timeout(Duration::from_secs(5), load.small()).await {
                        Ok(Ok(took)) => times.push(took),
                        _ => failed += 1,
                    }
                }
                (times, failed)
            });
        }
        let (mut times, mut failed) = (Vec::new(), 0);
        let (before, us_before) = (process(&self.server).1, process("self").1);
        let mut pieces = Vec::new();
        let mut late = 0;
        let step = (open.len() / 997).max(1);
        let mut next = 0;
        while Instant::now() < until && !open.is_empty() {
            next = (next + step) % open.len();
            let began = Instant::now();
            match tokio::time::timeout(Duration::from_secs(5), once(&mut open[next])).await {
                Ok(Ok(())) => pieces.push(began.elapsed()),
                _ => late += 1,
            }
            sleep(Duration::from_millis(1)).await;
        }
        while let Some(Ok((more, bad))) = calls.join_next().await {
            times.extend(more);
            failed += bad;
        }
        let ticks = (process(&self.server).1 - before) + (process("self").1 - us_before);
        println!(
            "  {label}: {:.0} small calls a second, {}, {failed} failed",
            times.len() as f64 / time.as_secs_f64(),
            spread(times),
        );
        println!(
            "    on open calls: {}, {late} failed; {:.2} cores in all",
            spread(pieces),
            ticks as f64 / 100.0 / time.as_secs_f64(),
        );
    }

    /// Transfers that run until the flag falls. Counts their bytes.
    async fn pour(
        self: &Arc<Self>,
        count: usize,
    ) -> Result<(Arc<AtomicBool>, Arc<AtomicU64>), Error> {
        let (on, bytes) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicU64::new(0)));
        for _ in 0..count {
            let mut stream = self.open("/pour").await?;
            let (on, bytes) = (on.clone(), bytes.clone());
            tokio::spawn(async move {
                while on.load(Ordering::Acquire) {
                    match stream.recv_chunk().await {
                        Ok(Some(chunk)) => {
                            bytes.fetch_add(chunk.as_bytes().len() as u64, Ordering::AcqRel)
                        }
                        _ => break,
                    };
                }
                stream.cancel();
            });
        }
        Ok((on, bytes))
    }
}

async fn load(
    directory: &Path,
    address: SocketAddr,
    options: &HashMap<String, String>,
) -> Result<(), Error> {
    let number = |key: &str, default: usize| -> usize {
        options
            .get(key)
            .map_or(default, |value| value.parse().expect("a number"))
    };
    let transport = options.get("transport").map_or("http3", String::as_str);
    let carrier = PeerCarrier::ALL
        .into_iter()
        .find(|carrier| carrier.as_str() == transport)
        .ok_or("no such transport")?;
    let (calls, stuck) = (number("open", 1_000), number("stuck", 0));
    let time = Duration::from_millis(number("ms", 3_000) as u64);
    let me = me(directory, "a", "b")?;
    let connections = number("connections", 512);
    let limits = limits(connections);
    let mut quic = me.identity.quinn_client_config(&me.ca)?;
    limits.apply_to_client_config(&mut quic)?;
    let mut endpoint = quinn::Endpoint::client(SocketAddr::new(address.ip(), 0))?;
    endpoint.set_default_client_config(quic);
    let client = PeerClient::new_with_pin_provider(endpoint, me.pins, limits)?
        .with_local_identity(me.identity.clone())
        .with_carriers(&[carrier], me.identity.tcp_client_config(&me.ca)?)?
        .with_connections(connections);
    let load = Arc::new(Load {
        client,
        to: PeerDestination::new(address, NAME),
        server: options.get("server-pid").cloned().unwrap_or_default(),
    });
    load.small().await?;
    let empty = (process(&load.server).0, process("self").0);

    let gate = Arc::new(Semaphore::new(number("opening", 512)));
    let began = Instant::now();
    let mut opening = JoinSet::new();
    for _ in 0..calls {
        let (load, gate) = (load.clone(), gate.clone());
        opening.spawn(async move {
            let _turn = gate.acquire_owned().await?;
            let patience = Duration::from_secs(10);
            let opened = load.client.open(load.to.clone(), post("/echo"));
            let opened = tokio::time::timeout(patience, opened).await;
            let mut stream = opened.map_err(|_| "it was never sent")??;
            let answered = tokio::time::timeout(patience, stream.recv_response()).await;
            answered.map_err(|_| "it was never answered")??;
            let echoed = tokio::time::timeout(patience, once(&mut stream)).await;
            echoed.map_err(|_| "nothing came back")??;
            Ok::<_, Error>(stream)
        });
    }
    let (mut open, mut errors) = (Vec::with_capacity(calls), HashMap::new());
    while let Some(opened) = opening.join_next().await {
        match opened? {
            Ok(stream) => open.push(stream),
            Err(error) => *errors.entry(error.to_string()).or_insert(0) += 1,
        }
    }
    let took = began.elapsed().as_secs_f64();
    sleep(Duration::from_millis(500)).await;
    let now = (process(&load.server).0, process("self").0);
    let each = |now: u64, then: u64| (now.saturating_sub(then)) as f64 / open.len().max(1) as f64;
    println!(
        "{transport}: {} of {calls} open in {took:.2} s over {} connections; {:.1} KiB each here, {:.1} KiB there",
        open.len(),
        load.connections().await,
        each(now.1, empty.1),
        each(now.0, empty.0),
    );
    for (error, count) in errors {
        println!("  {count} x {error}");
    }
    let at_once = number("small", 64);
    load.others("alone", &mut open, at_once, time).await;

    let mut unread = Vec::new();
    for _ in 0..stuck {
        unread.push(load.open("/pour").await?);
    }
    if stuck > 0 {
        sleep(Duration::from_millis(500)).await;
        let with = (process(&load.server).0, process("self").0);
        println!(
            "  {stuck} stuck: {} MiB more here, {} MiB there",
            with.1.saturating_sub(now.1) / 1024,
            with.0.saturating_sub(now.0) / 1024
        );
        load.others("beside the stuck ones", &mut open, at_once, time)
            .await;
    }
    let pouring = number("pour", 1);
    let (on, bytes) = load.pour(pouring).await?;
    let before = bytes.load(Ordering::Acquire);
    let began = Instant::now();
    load.others("beside a transfer too", &mut open, at_once, time)
        .await;
    let moved = bytes.load(Ordering::Acquire) - before;
    println!(
        "    the transfer: {:.2} Gbit/s; {} connections",
        moved as f64 * 8.0 / 1e9 / began.elapsed().as_secs_f64(),
        load.connections().await
    );
    on.store(false, Ordering::Release);
    let began = Instant::now();
    drop((open, unread));
    while began.elapsed() < Duration::from_secs(5) {
        let stats = load.client.pool_stats().await;
        let used = stats
            .pooled_connections
            .iter()
            .any(|one| one.available_stream_permits < one.max_stream_permits);
        if !used {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    println!(
        "  all let go after {:.2} s; {} MiB here, {} MiB there",
        began.elapsed().as_secs_f64(),
        process("self").0 / 1024,
        process(&load.server).0 / 1024
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let text: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match text.as_slice() {
        ["certs", directory] => certs(Path::new(directory)),
        ["serve", directory, address] => serve(Path::new(directory), address.parse()?).await,
        ["load", directory, address, options @ ..] => {
            let options = options
                .chunks_exact(2)
                .map(|pair| {
                    (
                        pair[0].trim_start_matches('-').to_owned(),
                        pair[1].to_owned(),
                    )
                })
                .collect();
            load(Path::new(directory), address.parse()?, &options).await
        }
        _ => Err("certs DIR | serve DIR ADDRESS | load DIR ADDRESS [--key value]..".into()),
    }
}
