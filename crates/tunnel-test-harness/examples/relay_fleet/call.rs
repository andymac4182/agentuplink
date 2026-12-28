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
    time::Instant,
};
use tunnel_http_forward::proxy::{EXIT_NODE_ID, SERVICE_ID};
use uuid::Uuid;

use crate::{Arguments, DOMAIN, Exit, Failure, Fleet, Kind, TENANT};

const TIMEOUT: Duration = Duration::from_secs(30);
/// Callers come from this many addresses, as people do.
const NETWORKS: usize = 32;
/// Requests that share one HTTP/2 connection.
const PER_CONNECTION: usize = 32;

enum Target {
    /// An exit and its service, through the relay's own listener.
    Own(Uuid, Uuid),
    /// A public name.
    Public(String),
}

struct Outgoing {
    request: Request<Full<Bytes>>,
    expected: Option<crate::post::Pattern>,
}

impl Target {
    fn origin_host(&self, public_port: u16) -> String {
        match self {
            Self::Own(device, service) => crate::post::private_host(*device, *service),
            // The public connector uses the routed name, omitting the default TLS port.
            Self::Public(host) if public_port == 443 => host.clone(),
            Self::Public(host) => format!("{host}:{public_port}"),
        }
    }

    fn prepare(
        &self,
        fleet: &Fleet,
        up: &Bytes,
        down: usize,
        post: Option<(crate::post::Run, u64)>,
    ) -> Result<Outgoing, Failure> {
        let (path, upload, expected) = if let Some((run, index)) = post {
            let host = self.origin_host(fleet.public_port);
            let (path, upload, expected) = run.request(index, &host);
            (path, upload, Some(expected))
        } else {
            (format!("/{down}"), up.clone(), None)
        };
        // A call with nothing to send is a read. Those alone can use an
        // exit's offers in the standard profile.
        let request = |uri: String| {
            if upload.is_empty() {
                Request::get(uri)
            } else {
                Request::post(uri)
            }
        };
        let builder = match self {
            Self::Own(device, service) => {
                request(format!("https://localhost:{}{path}", fleet.consumer_port))
                    .header(EXIT_NODE_ID, device.to_string())
                    .header(SERVICE_ID, service.to_string())
                    .header(header::AUTHORIZATION, format!("Bearer {}", fleet.token))
            }
            Self::Public(host) => {
                request(path).header(header::HOST, format!("{host}:{}", fleet.public_port))
            }
        };
        Ok(Outgoing {
            request: builder.body(Full::new(upload))?,
            expected,
        })
    }
}

#[cfg(test)]
mod post_tests;

struct Load {
    fleet: Fleet,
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
    micros: Vec<u32>,
    failures: BTreeMap<String, u64>,
    /// Answers in each second.
    seconds: BTreeMap<u64, u64>,
}

type Secured = TokioIo<tokio_rustls::client::TlsStream<TcpStream>>;

async fn dial(
    tls: &Arc<rustls::ClientConfig>,
    name: String,
    port: u16,
    from: usize,
) -> Result<Secured, Failure> {
    let socket = TcpSocket::new_v4()?;
    let from = u8::try_from(from % NETWORKS)? + 1;
    socket.bind(SocketAddr::from((Ipv4Addr::new(127, 0, 9, from), 0)))?;
    let socket = socket
        .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await?;
    socket.set_nodelay(true)?;
    let name = ServerName::try_from(name)?;
    let connector = tokio_rustls::TlsConnector::from(tls.clone());
    Ok(TokioIo::new(connector.connect(name, socket).await?))
}

/// An answer other than 200, with the start of its text.
#[derive(Debug)]
struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// One caller's kept connections.
struct Caller {
    index: usize,
    public: Option<http1::SendRequest<Full<Bytes>>>,
    own: Option<http2::SendRequest<Full<Bytes>>>,
}

impl Caller {
    async fn ask(&mut self, load: &Load, target: &Target) -> Result<(), Failure> {
        self.ask_with_dispatch(load, target, None, || {}).await
    }

    async fn ask_with_dispatch(
        &mut self,
        load: &Load,
        target: &Target,
        post: Option<(crate::post::Run, u64)>,
        dispatched: impl FnOnce(),
    ) -> Result<(), Failure> {
        // Dialling, handshakes and waiting for sender capacity can span a
        // whole switch. Mark dispatch beside send_request in each branch.
        let Outgoing { request, expected } =
            target.prepare(&load.fleet, &load.up, load.down, post)?;
        let response = match target {
            Target::Own(..) => {
                let sender = match &mut self.own {
                    Some(sender) if !sender.is_closed() => sender,
                    own => own.insert(connect_http2(load, self.index).await?),
                };
                sender.ready().await?;
                dispatched();
                sender.send_request(request).await?
            }
            Target::Public(_) => {
                let port = load.fleet.public_port;
                let sender = match &mut self.public {
                    Some(sender) if !sender.is_closed() => sender,
                    public => {
                        let name = format!("relay.{DOMAIN}");
                        let socket = dial(&load.http1, name, port, self.index).await?;
                        let (sender, connection) = http1::handshake(socket).await?;
                        tokio::spawn(connection);
                        public.insert(sender)
                    }
                };
                sender.ready().await?;
                dispatched();
                sender.send_request(request).await?
            }
        };
        if let Some(expected) = expected {
            return expected.check(response).await;
        }
        let status = response.status();
        let body = response.into_body().collect().await?.to_bytes();
        if status != StatusCode::OK {
            let text: String = String::from_utf8_lossy(&body).chars().take(120).collect();
            return Err(Refused(format!("{} {text}", status.as_u16())).into());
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

// The Linux fleet driver uses the same host clock to bracket each SIGHUP.
#[cfg(unix)]
fn switch_time_ns() -> u64 {
    use rustix::time::{ClockId, clock_gettime};
    let now = clock_gettime(ClockId::Monotonic);
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

#[cfg(not(unix))]
fn switch_time_ns() -> u64 {
    unreachable!("transport switching requires Unix signals")
}

type Answer = Result<Result<(), Failure>, tokio::time::error::Elapsed>;

/// The timeout covers setup and readiness. Only dispatch through validation
/// can witness overlap. Late answers still contribute to the ordinary totals.
async fn timed_call(
    request: impl AsyncFnOnce(&mut Option<u64>) -> Result<(), Failure>,
    progress_until: Option<Instant>,
) -> (Answer, Option<(u64, u64)>) {
    let mut sent = None;
    let answer = tokio::time::timeout(TIMEOUT, request(&mut sent)).await;
    let span = sent.zip(progress_until).and_then(|(start, until)| {
        let end = switch_time_ns();
        (matches!(answer, Ok(Ok(()))) && Instant::now() < until).then_some((start, end))
    });
    (answer, span)
}

#[cfg(all(test, unix))]
#[tokio::test(start_paused = true)]
async fn switch_progress_requires_an_on_time_success() {
    let deadline = Some(Instant::now() + Duration::from_millis(1));
    let good = async |sent: &mut Option<u64>| {
        *sent = Some(switch_time_ns());
        Ok(())
    };
    assert!(timed_call(good, None).await.1.is_none());
    assert!(timed_call(good, deadline).await.1.is_some());
    assert!(timed_call(async |_| Ok(()), deadline).await.1.is_none());
    let refused = async |sent: &mut Option<u64>| {
        *sent = Some(switch_time_ns());
        Err("incomplete answer".into())
    };
    assert!(timed_call(refused, deadline).await.1.is_none());
    tokio::time::advance(Duration::from_millis(1)).await;
    let (late, span) = timed_call(good, deadline).await;
    assert!(matches!(late, Ok(Ok(()))) && span.is_none());
    let later = Some(Instant::now() + TIMEOUT * 2);
    let (timeout, span) = timed_call(async |_| std::future::pending().await, later).await;
    assert!(timeout.is_err() && span.is_none());
}

#[cfg(all(test, unix))]
#[tokio::test(start_paused = true)]
async fn switch_progress_excludes_the_wait_for_sender_capacity() {
    let deadline = Some(Instant::now() + Duration::from_millis(10));
    let mut dispatch = None;
    let (answer, span) = timed_call(
        async |sent| {
            tokio::time::advance(Duration::from_millis(7)).await;
            dispatch = Some(switch_time_ns());
            *sent = dispatch;
            tokio::time::advance(Duration::from_millis(1)).await;
            Ok(())
        },
        deadline,
    )
    .await;
    assert!(matches!(answer, Ok(Ok(()))));
    assert_eq!(span.unwrap().0, dispatch.unwrap());
}

async fn caller(
    load: Arc<Load>,
    mut caller: Caller,
    progress_until: Option<Instant>,
    run: Option<crate::post::Run>,
) -> Results {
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
        let request = async |sent: &mut Option<u64>| {
            if progress_until.is_some() || run.is_some() {
                caller
                    .ask_with_dispatch(&load, target, run.map(|run| (run, index)), || {
                        if progress_until.is_some() {
                            *sent = Some(switch_time_ns());
                        }
                    })
                    .await
            } else {
                caller.ask(&load, target).await
            }
        };
        let (asked, span) = timed_call(request, progress_until).await;
        // An answer was read to its end, so its connection is good. Dialling
        // again after each refusal would load a full relay with handshakes.
        let refused = matches!(&asked, Ok(Err(error)) if error.is::<Refused>());
        let failure = match asked {
            Ok(Ok(())) => {
                let took = due.elapsed().as_micros();
                results.micros.push(u32::try_from(took).unwrap_or(u32::MAX));
                *results
                    .seconds
                    .entry(load.started.elapsed().as_secs())
                    .or_default() += 1;
                if let Some((start, end)) = span {
                    use std::io::Write;

                    println!("call {index} {start} {end}");
                    std::io::stdout()
                        .flush()
                        .expect("flush switch call progress");
                }
                continue;
            }
            Ok(Err(_)) if run.is_some() => "unverified POST".to_owned(),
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
        if !refused {
            (caller.public, caller.own) = (None, None);
        }
    }
}

/// So many exits of each kind, taken in turn.
fn targets(arguments: &Arguments) -> Result<Vec<Target>, Failure> {
    let mut kinds = Vec::new();
    for kind in Kind::ALL {
        let count: usize = arguments.get(kind.name(), 0)?;
        let exits = arguments.exits(kind, 0, count)?;
        kinds.push(exits.into_iter().map(|exit| match exit {
            Exit::Own {
                device, service, ..
            } => Target::Own(device, service),
            Exit::T3 { name, .. } => Target::Public(format!("{name}--{TENANT}.{DOMAIN}")),
        }));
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

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let rate: u32 = arguments.get("rate", 1_000)?;
    let seconds: u32 = arguments.get("seconds", 20)?;
    let callers: usize = arguments.get("callers", 256)?;
    let up: usize = arguments.get("up", 256)?;
    let ca = std::fs::read(arguments.directory.join("public-ca.pem"))?;
    let tls = |protocol: &[u8]| {
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(&ca, &[protocol])
            .map_err(|error| error.to_string())
    };
    let load = Arc::new(Load {
        fleet: arguments.fleet()?,
        targets: targets(arguments)?,
        up: vec![0; up].into(),
        down: arguments.get("down", 256)?,
        rate: rate.into(),
        total: u64::from(rate) * u64::from(seconds),
        next: AtomicU64::new(0),
        started: Instant::now() + Duration::from_secs(1),
        http1: tls(b"http/1.1")?,
        http2: tls(b"h2")?,
    });
    if load.targets.is_empty() {
        return Err("no exits to call".into());
    }
    use crate::post::FleetSummary as _;
    let run = arguments
        .verify_posts
        .then(|| crate::post::Run::start(up, load.down, load.total, callers))
        .transpose()?;
    let progress_until = arguments
        .get("switch-progress", false)?
        .then(|| load.started + Duration::from_secs(u64::from(seconds)));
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
        running.push(tokio::spawn(caller(load.clone(), one, progress_until, run)));
    }
    let mut results = Results::default();
    for one in running {
        let one = one.await?;
        results.micros.extend(one.micros);
        for (failure, count) in one.failures {
            *results.failures.entry(failure).or_default() += count;
        }
        for (second, count) in one.seconds {
            *results.seconds.entry(second).or_default() += count;
        }
    }
    results.micros.sort_unstable();
    let took = load.started.elapsed().as_secs_f64();
    let at = |hundredths: usize| {
        let index = (results.micros.len() * hundredths / 10_000).min(results.micros.len() - 1);
        f64::from(results.micros[index]) / 1_000.0
    };
    let times = (!results.micros.is_empty())
        .then(|| json!({"p50": at(5_000), "p95": at(9_500), "p99": at(9_900), "max": at(10_000)}));
    println!(
        "{}",
        json!({
            "targets": load.targets.len(),
            "rate": rate,
            "up": up,
            "down": load.down,
            "asked": load.total,
            "answered": results.micros.len(),
            "failures": results.failures,
            "seconds": took,
            "milliseconds": times,
            "slowest_second": results.seconds.iter()
                .filter(|(second, _)| **second > 0 && **second < u64::from(seconds) - 1)
                .map(|(_, count)| count)
                .min(),
        })
        .for_run(run.map(|_| load.total))?
    );
    Ok(())
}
