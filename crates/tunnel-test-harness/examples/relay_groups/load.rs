//! Callers: each keeps one connection to one relay and asks for exits at
//! random, so most requests arrive at a relay that does not own the exit.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::{JoinError, JoinHandle, JoinSet},
    time::{sleep, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;

use super::{
    exits::{Exit, Targets},
    run::{Outcome, shard::Trial},
    script::Witness,
};

/// One request: when it was due and when it ended, in ms since the start, how
/// long it took in microseconds, and the status, or 0 without an answer and 1
/// for a wrong one.
#[derive(Clone)]
pub struct Sample {
    pub group: usize,
    /// The relay that was asked, and the exit's place in the list.
    pub relay: usize,
    pub exit: usize,
    pub offered_at: u64,
    pub at: u64,
    pub micros: u64,
    pub status: u16,
    /// The relay's code and whether it dispatched, for a request that failed.
    pub refusal: String,
    pub path: String,
}

/// One listener owns all receipt producers. Stop accepting before the
/// witness is sealed and let already admitted requests reach the service.
pub struct Origin {
    pub port: u16,
    stop: CancellationToken,
    listener: JoinHandle<Outcome>,
}

impl Origin {
    pub async fn finish(mut self, deadline: tokio::time::Instant) -> Outcome {
        self.stop.cancel();
        match tokio::time::timeout_at(deadline, &mut self.listener).await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => Err(format!("origin listener failed: {error}")),
            Err(_) => {
                self.listener.abort();
                let _ = (&mut self.listener).await;
                Err("origin handlers timed out during drain".to_owned())
            }
        }
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.stop.cancel();
        self.listener.abort();
    }
}

pub async fn listen<F>(
    wait_for_eof: bool,
    mut serve: impl FnMut(TcpStream, CancellationToken) -> F + Send + 'static,
) -> Outcome<Origin>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let stop = CancellationToken::new();
    let closing = stop.clone();
    let listener = tokio::spawn(async move {
        let mut handlers = JoinSet::new();
        let mut failed = 0_usize;
        // Rolling senders are joined first. Read each accepted stream to EOF,
        // even if its first packet has not reached the reactor yet. Other
        // modes may leave idle connections open until the harness returns.
        let idle = if wait_for_eof {
            CancellationToken::new()
        } else {
            closing.clone()
        };
        loop {
            tokio::select! {
                biased;
                () = closing.cancelled() => break,
                Some(done) = handlers.join_next(), if !handlers.is_empty() => {
                    failed += usize::from(done.is_err());
                }
                next = listener.accept() => {
                    let Ok((stream, _)) = next else {
                        sleep(Duration::from_millis(20)).await;
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    handlers.spawn(serve(stream, idle.clone()));
                }
            }
        }
        if wait_for_eof {
            // A successful connect and write can precede Tokio observing
            // readiness. Check the kernel's nonblocking accept queue directly
            // after the last producer has stopped.
            let backlog = listener.into_std().map_err(|error| error.to_string())?;
            loop {
                let stream = match backlog.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(format!("origin backlog failed: {error}")),
                };
                stream
                    .set_nonblocking(true)
                    .map_err(|error| error.to_string())?;
                let stream = TcpStream::from_std(stream).map_err(|error| error.to_string())?;
                handlers.spawn(serve(stream, idle.clone()));
                tokio::task::yield_now().await;
            }
        } else {
            drop(listener);
        }
        while let Some(done) = handlers.join_next().await {
            failed += usize::from(done.is_err());
        }
        if failed > 0 {
            return Err(format!("{failed} origin handlers failed to join"));
        }
        Ok(())
    });
    Ok(Origin {
        port,
        stop,
        listener,
    })
}

/// Answers every request with its own path. The witness hears of each under
/// `name`.
pub async fn origin(
    served: Arc<AtomicU64>,
    witness: Witness,
    name: u64,
    rolling: bool,
) -> Outcome<Origin> {
    listen(rolling, move |stream, closing| {
        answer(stream, closing, served.clone(), witness.clone(), name)
    })
    .await
}

async fn answer(
    mut stream: TcpStream,
    closing: CancellationToken,
    served: Arc<AtomicU64>,
    witness: Witness,
    name: u64,
) {
    let mut head = Vec::new();
    let mut buffer = [0; 4_096];
    loop {
        let Some(end) = head.windows(4).position(|it| it == b"\r\n\r\n") else {
            // Let an idle keep-alive close, but do not discard a
            // buffered head or interrupt one that has already started.
            let read = tokio::select! {
                biased;
                next = stream.read(&mut buffer) => next,
                () = closing.cancelled(), if head.is_empty() => return,
            };
            match read {
                Ok(0) | Err(_) => return,
                Ok(length) => head.extend_from_slice(&buffer[..length]),
            }
            continue;
        };
        let line = String::from_utf8_lossy(&head[..end]).into_owned();
        let path = line.split(' ').nth(1).unwrap_or("/").to_owned();
        head.drain(..end + 4);
        served.fetch_add(1, Relaxed);
        witness.served(&path, name);
        let length = path.len();
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {length}\r\n\r\n{path}"
        );
        if stream.write_all(answer.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// The most requests that wait for an answer at once, of all callers.  More
/// are counted as failed without being sent, so a relay that answers nobody
/// does not fill this program's memory.
pub const MOST_WAITING: usize = 8_192;

/// How many requests of all callers wait now, and the most that did.
#[derive(Default)]
pub struct Waiting {
    now: AtomicUsize,
    pub most: AtomicUsize,
    failed_tasks: AtomicUsize,
    trial: Option<Arc<Trial>>,
}

impl Waiting {
    pub fn new(trial: Option<Arc<Trial>>) -> Self {
        Self {
            trial,
            ..Self::default()
        }
    }

    // A caller can join cleanly even if one of its requests never produced
    // a sample. Count those failures separately from HTTP responses.
    fn joined(&self, result: Result<(), JoinError>) {
        if result.is_err() {
            self.failed_tasks.fetch_add(1, Relaxed);
        }
    }

    fn collect_ready(&self, asked: &mut JoinSet<()>) {
        while let Some(result) = asked.try_join_next() {
            self.joined(result);
        }
    }

    async fn finish(&self, mut asked: JoinSet<()>) {
        while let Some(result) = asked.join_next().await {
            self.joined(result);
        }
    }

    pub fn task_failure(&self) -> Option<String> {
        let failed = self.failed_tasks.load(Relaxed);
        (failed > 0).then(|| format!("{failed} forward request tasks failed to join"))
    }

    fn begin(self: &Arc<Self>) -> Option<OneWaiting> {
        // The guard gives the place back, also when there was none.
        let place = OneWaiting(self.clone());
        let waiting = self.now.fetch_add(1, Relaxed) + 1;
        (waiting <= MOST_WAITING).then(|| {
            self.most.fetch_max(waiting, Relaxed);
            place
        })
    }
}

struct OneWaiting(Arc<Waiting>);

impl Drop for OneWaiting {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Relaxed);
    }
}

pub struct Caller {
    pub group: usize,
    pub relay: usize,
    pub consumers: Vec<std::net::SocketAddr>,
    pub targets: Arc<Targets>,
    pub exits: Arc<[Arc<Exit>]>,
    pub service: String,
    pub token: String,
    pub tls: Arc<rustls::ClientConfig>,
    pub interval: Duration,
    /// How long a request may take before its caller leaves.
    pub patience: Duration,
    /// Ask this relay whatever the load balancer knows of it.
    pub stays: bool,
    /// Emit verified completion times for a rolling witness only.
    pub record_answers: bool,
    pub start: Instant,
    pub samples: mpsc::UnboundedSender<Sample>,
    pub waiting: Arc<Waiting>,
}

type Sender = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;

impl Caller {
    fn record(&self, number: u64, sample: Sample) {
        if let Some(trial) = &self.waiting.trial {
            trial.finish(number, &sample);
        } else {
            let _ = self.samples.send(sample);
        }
    }

    async fn connect(&self, relay: usize) -> Option<Sender> {
        let open = async {
            let stream = TcpStream::connect(self.consumers[relay]).await.ok()?;
            stream.set_nodelay(true).ok()?;
            let name = "localhost".to_owned().try_into().ok()?;
            let stream = tokio_rustls::TlsConnector::from(self.tls.clone())
                .connect(name, stream)
                .await
                .ok()?;
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .ok()?;
            tokio::spawn(connection);
            Some(sender)
        };
        timeout(Duration::from_secs(5), open).await.ok().flatten()
    }

    /// The caller's own relay while it runs, and the next one otherwise.
    fn relay_now(&self) -> usize {
        let count = self.consumers.len();
        if self.stays {
            return self.relay;
        }
        (0..count)
            .map(|n| (self.relay + n) % count)
            .find(|relay| self.targets.is_up(*relay))
            .unwrap_or(self.relay)
    }

    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(0)
    }

    /// Asks at its own pace, however long the answers take: a request that
    /// waits holds a connection, and the next one uses another.
    pub async fn run(self, stop: CancellationToken) {
        let mut number = 0_u64;
        let seed = uuid::Uuid::new_v4().as_u64_pair().0;
        let mut ticks = tokio::time::interval(self.interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        sleep(self.interval.mul_f64((seed % 1_000) as f64 / 1_000.0)).await;
        let caller = Arc::new(self);
        let (idle, mut returned) = mpsc::unbounded_channel::<(usize, Sender)>();
        let mut asked = JoinSet::new();
        while !stop.is_cancelled() {
            ticks.tick().await;
            caller.waiting.collect_ready(&mut asked);
            let relay = caller.relay_now();
            let connection = std::iter::from_fn(|| returned.try_recv().ok())
                .find(|(at, sender)| *at == relay && !sender.is_closed());
            number += 1;
            let offered_at = caller.now();
            // The queue decision and offer share a timestamp, even if full.
            let place = caller.waiting.begin();
            let number = match &caller.waiting.trial {
                None => number,
                Some(trial) => {
                    let Some(id) = trial.offer(relay, seed, place.is_some()) else {
                        break;
                    };
                    if place.is_none() {
                        continue; // The ledger already recorded the rejection.
                    }
                    id
                }
            };
            let Some(place) = place else {
                caller.record(
                    number,
                    Sample {
                        group: caller.group,
                        relay,
                        exit: usize::MAX,
                        offered_at,
                        at: offered_at,
                        micros: 0,
                        status: 0,
                        refusal: "not sent, too many wait".to_owned(),
                        path: String::new(),
                    },
                );
                continue;
            };
            let (caller, idle) = (caller.clone(), idle.clone());
            asked.spawn(async move {
                let _place = place;
                let done = caller.once(relay, connection, seed, number, offered_at);
                if let Some(sender) = done.await {
                    let _ = idle.send((relay, sender));
                }
            });
        }
        // What still waits is counted as it ends, up to the caller's limit.
        caller.waiting.finish(asked).await;
    }

    async fn once(
        &self,
        relay: usize,
        connection: Option<(usize, Sender)>,
        seed: u64,
        number: u64,
        offered_at: u64,
    ) -> Option<Sender> {
        let began = Instant::now();
        // Only the measured workload uses a single offer-to-completion
        // deadline. Legacy trials still allow the separate five-second dial.
        let deadline = self
            .waiting
            .trial
            .as_ref()
            .map(|trial| trial.expires(number));
        let mut connection = match connection {
            Some((_, sender)) => Some(sender),
            None => match deadline {
                Some(until) => timeout_at(until, self.connect(relay)).await.ok().flatten(),
                None => self.connect(relay).await,
            },
        };
        let chosen = (seed ^ number.wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 20;
        let place = usize::try_from(chosen).unwrap_or(0) % self.exits.len();
        let path = format!("/{seed:x}/{number}/{relay}/{place}");
        let (status, refusal) = match &mut connection {
            None => (0, "not connected".to_owned()),
            Some(sender) => {
                let asked = self.ask(sender, place, number, &path);
                let answer = match deadline {
                    Some(until) => timeout_at(until, asked).await,
                    None => timeout(self.patience, asked).await,
                };
                match answer {
                    Ok(Some(answer)) => answer,
                    Err(_) if deadline.is_some() => (0, "expired".to_owned()),
                    _ => (0, "no answer".to_owned()),
                }
            }
        };
        let at = self.now();
        let micros = u64::try_from(began.elapsed().as_micros()).unwrap_or(0);
        if self.record_answers && status == 200 {
            self.targets.witness.answered(&path, at);
        }
        self.record(
            number,
            Sample {
                group: self.group,
                relay,
                exit: place,
                offered_at,
                at,
                micros,
                status,
                refusal,
                path,
            },
        );
        connection.filter(|_| status != 0)
    }

    async fn ask(
        &self,
        sender: &mut Sender,
        place: usize,
        number: u64,
        path: &str,
    ) -> Option<(u16, String)> {
        sender.ready().await.ok()?;
        let request = Request::get(path)
            .header("host", "localhost")
            .header("authorization", format!("Bearer {}", self.token))
            .header("x-service-id", &self.service)
            .header("x-exit-node-id", self.exits[place].device.to_string())
            .body(Empty::new())
            .ok()?;
        if let Some(trial) = &self.waiting.trial
            && !trial.submit(number, place)
        {
            return None;
        }
        let answer = sender.send_request(request).await.ok()?;
        let status = answer.status().as_u16();
        let body = answer.into_body().collect().await.ok()?.to_bytes();
        if status == 200 {
            let status = if body == path { 200 } else { 1 };
            return Some((status, String::new()));
        }
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        Some((status, reasons(&body).join(" ")))
    }
}

/// The `code` and `execution` of an error envelope, wherever it holds them.
pub fn reasons(body: &serde_json::Value) -> Vec<String> {
    let serde_json::Value::Object(fields) = body else {
        return Vec::new();
    };
    let own = fields.iter().filter_map(|(name, value)| {
        let wanted = ["code", "execution", "outcome", "execution_state"].contains(&name.as_str());
        value
            .as_str()
            .filter(|_| wanted)
            .map(|value| value.chars().take(64).collect())
    });
    own.chain(fields.values().flat_map(reasons)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rolling_reports_lost_requests_during_load_and_final_drain() {
        let waiting = Waiting::default();
        let mut asked = JoinSet::new();
        asked.spawn(async {});
        let interrupted = asked.spawn(std::future::pending::<()>());
        interrupted.abort();
        timeout(Duration::from_secs(2), async {
            while !asked.is_empty() {
                tokio::task::yield_now().await;
                waiting.collect_ready(&mut asked);
            }
        })
        .await
        .expect("collect completed requests during load");
        assert_eq!(waiting.failed_tasks.load(Relaxed), 1);
        assert!(waiting.task_failure().is_some());

        let late = asked.spawn(std::future::pending::<()>());
        late.abort();
        asked.spawn(async {});
        timeout(Duration::from_secs(2), waiting.finish(asked))
            .await
            .expect("final request drain");
        assert_eq!(waiting.failed_tasks.load(Relaxed), 2);
        assert!(waiting.task_failure().is_some());

        let clean = Waiting::default();
        let mut asked = JoinSet::new();
        asked.spawn(async {});
        timeout(Duration::from_secs(2), clean.finish(asked))
            .await
            .expect("completed request drain");
        assert_eq!(clean.task_failure(), None);
    }
}
