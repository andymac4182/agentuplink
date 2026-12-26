//! Requests at a fixed rate to many exits or a few, each checked whole.
//!
//! A request's time counts from when it was due, so a relay that falls
//! behind shows it.

use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use serde_json::json;
use tokio::{
    net::{TcpSocket, TcpStream},
    sync::mpsc,
    time::Instant,
};
use tunnel_http_forward::proxy::{EXIT_NODE_ID, SERVICE_ID};
use uuid::Uuid;

use crate::{Arguments, DOMAIN, Exit, Failure, Fleet, Kind, TENANT};

const TIMEOUT: Duration = Duration::from_secs(30);
/// Callers come from this many addresses, as people do, when the relay is on
/// this computer. Otherwise `--sources` names the addresses they have.
const NETWORKS: u8 = 32;
/// Callers in a process of exits, each with a connection of its own.
const ASKERS: usize = 48;
/// Requests that share one HTTP/2 connection.
const PER_CONNECTION: usize = 32;

enum Target {
    /// An exit and its service, through the relay's own listener.
    Own(Uuid, Uuid),
    /// A public name.
    Public(String),
}

struct Load {
    fleet: Fleet,
    sources: Vec<Ipv4Addr>,
    targets: Vec<Target>,
    up: Bytes,
    down: usize,
    rate: f64,
    total: u64,
    next: AtomicU64,
    started: Instant,
    http1: Arc<rustls::ClientConfig>,
    http2: Arc<rustls::ClientConfig>,
}

#[derive(Default)]
struct Results {
    /// The first call of this run to an exit, and those after it.
    micros: [Vec<u32>; 2],
    failures: BTreeMap<String, u64>,
    /// Answers in each second.
    seconds: BTreeMap<u64, u64>,
}

type Secured = TokioIo<tokio_rustls::client::TlsStream<TcpStream>>;

async fn dial(
    load: &Load,
    tls: &Arc<rustls::ClientConfig>,
    name: String,
    port: u16,
    from: usize,
) -> Result<Secured, Failure> {
    let socket = TcpSocket::new_v4()?;
    if !load.sources.is_empty() {
        let source = load.sources[from % load.sources.len()];
        socket.bind(SocketAddr::from((source, 0)))?;
    }
    let socket = socket
        .connect(SocketAddr::from((load.fleet.host, port)))
        .await?;
    socket.set_nodelay(true)?;
    let name = ServerName::try_from(name)?;
    let connector = tokio_rustls::TlsConnector::from(tls.clone());
    Ok(TokioIo::new(connector.connect(name, socket).await?))
}

/// One caller's kept connections.
struct Caller {
    index: usize,
    public: Option<http1::SendRequest<Full<Bytes>>>,
    own: Option<http2::SendRequest<Full<Bytes>>>,
}

impl Caller {
    async fn ask(&mut self, load: &Load, target: &Target) -> Result<(), Failure> {
        let request = Request::post(format!("/{}", load.down));
        let body = Full::new(load.up.clone());
        let response = match target {
            Target::Own(device, service) => {
                let port = load.fleet.consumer_port;
                let request = request
                    .uri(format!("https://localhost:{port}/{}", load.down))
                    .header(EXIT_NODE_ID, device.to_string())
                    .header(SERVICE_ID, service.to_string())
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", load.fleet.token),
                    )
                    .body(body)?;
                let sender = match &mut self.own {
                    Some(sender) if !sender.is_closed() => sender,
                    own => own.insert(connect_http2(load, self.index).await?),
                };
                sender.ready().await?;
                sender.send_request(request).await?
            }
            Target::Public(host) => {
                let port = load.fleet.public_port;
                let request = request
                    .header(header::HOST, format!("{host}:{port}"))
                    .body(body)?;
                let sender = match &mut self.public {
                    Some(sender) if !sender.is_closed() => sender,
                    public => {
                        let name = format!("relay.{DOMAIN}");
                        let socket = dial(load, &load.http1, name, port, self.index).await?;
                        let (sender, connection) = http1::handshake(socket).await?;
                        tokio::spawn(connection);
                        public.insert(sender)
                    }
                };
                sender.ready().await?;
                sender.send_request(request).await?
            }
        };
        let status = response.status();
        let body = response.into_body().collect().await?.to_bytes();
        if status != StatusCode::OK {
            let text: String = String::from_utf8_lossy(&body).chars().take(120).collect();
            return Err(format!("{} {text}", status.as_u16()).into());
        }
        let received = body.first_chunk().map(|it| u64::from_be_bytes(*it));
        if received != Some(load.up.len() as u64) || body.len() != load.down {
            return Err("not the whole request or answer".into());
        }
        Ok(())
    }
}

async fn connect_http2(
    load: &Load,
    index: usize,
) -> Result<http2::SendRequest<Full<Bytes>>, Failure> {
    let socket = dial(
        load,
        &load.http2,
        "localhost".into(),
        load.fleet.consumer_port,
        index,
    )
    .await?;
    let (sender, connection) = http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(64 * 1024 * 1024)
        .handshake(socket)
        .await?;
    tokio::spawn(connection);
    Ok(sender)
}

async fn caller(load: Arc<Load>, mut caller: Caller) -> Results {
    let mut results = Results::default();
    loop {
        let index = load.next.fetch_add(1, Ordering::Relaxed);
        if index >= load.total {
            return results;
        }
        #[expect(clippy::cast_precision_loss, reason = "far fewer than 2^52 requests")]
        let due = load.started + Duration::from_secs_f64(index as f64 / load.rate);
        tokio::time::sleep_until(due).await;
        let target = &load.targets[usize::try_from(index).unwrap_or(0) % load.targets.len()];
        let asked = tokio::time::timeout(TIMEOUT, caller.ask(&load, target)).await;
        let failure = match asked {
            Ok(Ok(())) => {
                let took = due.elapsed().as_micros();
                let again = usize::from(index >= load.targets.len() as u64);
                results.micros[again].push(u32::try_from(took).unwrap_or(u32::MAX));
                *results
                    .seconds
                    .entry(load.started.elapsed().as_secs())
                    .or_default() += 1;
                continue;
            }
            Ok(Err(error)) => error.to_string(),
            Err(_) => "timed out".to_owned(),
        };
        let kind = match target {
            Target::Own(..) => "own",
            Target::Public(_) => "public",
        };
        *results
            .failures
            .entry(format!("{kind}: {failure}"))
            .or_default() += 1;
        (caller.public, caller.own) = (None, None);
    }
}

fn target(exit: &Exit) -> Target {
    match exit {
        Exit::Own {
            device, service, ..
        } => Target::Own(*device, *service),
        Exit::T3 { name, .. } => Target::Public(format!("{name}--{TENANT}.{DOMAIN}")),
    }
}

/// So many exits of each kind, taken in turn.
fn targets(arguments: &Arguments) -> Result<Vec<Target>, Failure> {
    let mut kinds = Vec::new();
    for kind in Kind::ALL {
        let count: usize = arguments.get(kind.name(), 0)?;
        let exits = arguments.exits(kind, 0, count)?;
        kinds.push(exits.into_iter().map(|exit| target(&exit)));
    }
    let mut all = Vec::new();
    loop {
        let before = all.len();
        all.extend(kinds.iter_mut().filter_map(Iterator::next));
        if all.len() == before {
            break;
        }
    }
    // With kinds of different sizes each kind keeps its share of the calls.
    Ok(all)
}

fn times(mut micros: Vec<u32>) -> Option<serde_json::Value> {
    micros.sort_unstable();
    let last = micros.len().checked_sub(1)?;
    let at = |hundredths: usize| {
        let index = (micros.len() * hundredths / 10_000).min(last);
        f64::from(micros[index]) / 1_000.0
    };
    Some(json!({"p50": at(5_000), "p95": at(9_500), "p99": at(9_900), "max": at(10_000)}))
}

fn load(arguments: &Arguments, targets: Vec<Target>) -> Result<Load, Failure> {
    let ca = std::fs::read(arguments.directory.join("public-ca.pem"))?;
    let tls = |protocol: &[u8]| {
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(&ca, &[protocol])
            .map_err(|error| error.to_string())
    };
    let mut fleet = arguments.fleet()?;
    if arguments.get("other", false)? {
        fleet.token.clone_from(&fleet.other_token);
    }
    let sources = match arguments.get("sources", String::new())?.as_str() {
        "" if fleet.host.is_loopback() => (1..=NETWORKS)
            .map(|n| Ipv4Addr::new(127, 0, 9, n))
            .collect(),
        "" => Vec::new(),
        some => some.split(',').map(str::parse).collect::<Result<_, _>>()?,
    };
    Ok(Load {
        fleet,
        sources,
        targets,
        up: vec![0; 256].into(),
        down: 256,
        rate: 1.0,
        total: 0,
        next: AtomicU64::new(0),
        started: Instant::now(),
        http1: tls(b"http/1.1")?,
        http2: tls(b"h2")?,
    })
}

/// Callers of one process's own exits: each index sent to them is called until
/// it answers, and the answer counted.
pub fn askers(
    arguments: &Arguments,
    exits: &[Exit],
    answered: &Arc<AtomicU64>,
) -> Result<Vec<mpsc::UnboundedSender<usize>>, Failure> {
    let load = Arc::new(load(arguments, exits.iter().map(target).collect())?);
    let asker = |index| {
        let (ask, mut asked) = mpsc::unbounded_channel();
        let (load, answered, again) = (load.clone(), answered.clone(), ask.clone());
        tokio::spawn(async move {
            let mut caller = Caller {
                index,
                public: None,
                own: None,
            };
            while let Some(exit) = asked.recv().await {
                let call = caller.ask(&load, &load.targets[exit]);
                match tokio::time::timeout(Duration::from_secs(2), call).await {
                    Ok(Ok(())) => {
                        answered.fetch_add(1, Ordering::Relaxed);
                    }
                    failed => {
                        let why = match failed {
                            Ok(Err(error)) => error.to_string(),
                            _ => "no answer in time".to_owned(),
                        };
                        eprintln!("0 exit {exit}: CALL {why}");
                        (caller.public, caller.own) = (None, None);
                        let again = again.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            let _ = again.send(exit);
                        });
                    }
                }
            }
        });
        ask
    };
    Ok((0..ASKERS).map(asker).collect())
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let rate: u32 = arguments.get("rate", 1_000)?;
    let seconds: u32 = arguments.get("seconds", 20)?;
    let callers: usize = arguments.get("callers", 256)?;
    let up: usize = arguments.get("up", 256)?;
    let mut load = load(arguments, targets(arguments)?)?;
    load.up = vec![0; up].into();
    load.down = arguments.get("down", 256)?;
    load.rate = rate.into();
    load.total = u64::from(rate) * u64::from(seconds);
    load.started = Instant::now() + Duration::from_secs(1);
    let load = Arc::new(load);
    if load.targets.is_empty() {
        return Err("no exits to call".into());
    }
    let mut running = Vec::with_capacity(callers);
    let mut shared = None;
    let owns = load.targets.iter().any(|it| matches!(it, Target::Own(..)));
    for index in 0..callers {
        if owns && index % PER_CONNECTION == 0 {
            shared = Some(connect_http2(&load, index / PER_CONNECTION).await?);
        }
        let one = Caller {
            index,
            public: None,
            own: shared.clone(),
        };
        running.push(tokio::spawn(caller(load.clone(), one)));
    }
    let mut results = Results::default();
    for one in running {
        let one = one.await?;
        for (all, some) in results.micros.iter_mut().zip(one.micros) {
            all.extend(some);
        }
        for (failure, count) in one.failures {
            *results.failures.entry(failure).or_default() += count;
        }
        for (second, count) in one.seconds {
            *results.seconds.entry(second).or_default() += count;
        }
    }
    let took = load.started.elapsed().as_secs_f64();
    let [first, again] = results.micros;
    let all = [first.as_slice(), again.as_slice()].concat();
    println!(
        "{}",
        json!({
            "targets": load.targets.len(),
            "rate": rate,
            "up": up,
            "down": load.down,
            "asked": load.total,
            "answered": all.len(),
            "failures": results.failures,
            "seconds": took,
            "milliseconds": times(all),
            "first": {"answered": first.len(), "milliseconds": times(first)},
            "again": {"answered": again.len(), "milliseconds": times(again)},
            "slowest_second": results.seconds.iter()
                .filter(|(second, _)| **second > 0 && **second < u64::from(seconds) - 1)
                .map(|(_, count)| count)
                .min(),
        })
    );
    Ok(())
}
