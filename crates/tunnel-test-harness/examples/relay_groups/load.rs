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
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{
    exits::{Exit, Targets},
    run::Outcome,
    script::Witness,
};

/// One request: when it was due and when it ended, in ms since the start, how
/// long it took in microseconds, and the status, or 0 without an answer and 1
/// for a wrong one.
#[derive(Clone)]
pub struct Sample {
    /// Assigned before admission, independently of how a request ends.
    pub offer: usize,
    pub group: usize,
    /// The relay that was asked, and the exit's place in the list.
    pub relay: usize,
    pub exit: usize,
    pub offered_at: u64,
    pub at: u64,
    pub micros: u64,
    /// Time from the scheduled tick to the spawned task starting.
    pub scheduling_micros: u64,
    pub status: u16,
    /// The relay's code and whether it dispatched, for a request that failed.
    pub refusal: String,
    pub path: String,
}

/// Reusable, deterministic binary data. Validate every byte at the caller.
pub fn padding(bytes: usize) -> Bytes {
    let mut state = 1_u64;
    (0..bytes)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 56) as u8
        })
        .collect()
}

fn correct(body: &[u8], path: &str, padding: &[u8]) -> bool {
    let expected = padding.len().saturating_sub(path.len());
    body.strip_prefix(path.as_bytes()) == Some(&padding[..expected])
}

/// Answers every request with its own path.  The witness hears of each under
/// `name`.
pub async fn origin(
    served: Arc<AtomicU64>,
    witness: Witness,
    name: u64,
    padding: Bytes,
) -> Outcome<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                sleep(Duration::from_millis(20)).await;
                continue;
            };
            let _ = stream.set_nodelay(true);
            let padding = padding.clone();
            let (served, witness) = (served.clone(), witness.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buffer = [0; 4_096];
                loop {
                    let Some(end) = head.windows(4).position(|it| it == b"\r\n\r\n") else {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(length) => head.extend_from_slice(&buffer[..length]),
                        }
                        continue;
                    };
                    let line = String::from_utf8_lossy(&head[..end]).into_owned();
                    let path = line.split(' ').nth(1).unwrap_or("/").to_owned();
                    head.drain(..end + 4);
                    served.fetch_add(1, Relaxed);
                    witness.say(|| json!(["served", path, name]));
                    let length = path.len().max(padding.len());
                    let kind = if padding.is_empty() {
                        "text/plain"
                    } else {
                        "application/octet-stream"
                    };
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: {kind}\r\ncontent-length: {length}\r\n\r\n{path}"
                    );
                    if stream.write_all(answer.as_bytes()).await.is_err()
                        || stream
                            .write_all(&padding[..length - path.len()])
                            .await
                            .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    Ok(port)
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
}

impl Waiting {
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

/// Only the opt-in measurement uses a common clock and independent offer IDs.
pub struct Measurement {
    pub first: Instant,
    pub offers: Arc<AtomicUsize>,
}

struct Offer {
    id: usize,
    at: u64,
    scheduled: Option<Instant>,
}

pub struct Caller {
    pub measurement: Option<Measurement>,
    pub group: usize,
    pub relay: usize,
    pub consumers: Vec<std::net::SocketAddr>,
    pub targets: Arc<Targets>,
    pub exits: Vec<Arc<Exit>>,
    pub service: String,
    pub token: String,
    pub padding: Bytes,
    pub seed: Option<u64>,
    pub tls: Arc<rustls::ClientConfig>,
    pub interval: Duration,
    /// How long a request may take before its caller leaves.
    pub patience: Duration,
    /// Ask this relay whatever the load balancer knows of it.
    pub stays: bool,
    pub start: Instant,
    pub samples: mpsc::UnboundedSender<Sample>,
    pub waiting: Arc<Waiting>,
}

type Sender = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;

impl Caller {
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
        let seed = self
            .seed
            .unwrap_or_else(|| uuid::Uuid::new_v4().as_u64_pair().0);
        let mut ticks = if let Some(measurement) = &self.measurement {
            tokio::time::interval_at(measurement.first.into(), self.interval)
        } else {
            let ticks = tokio::time::interval(self.interval);
            sleep(self.interval.mul_f64((seed % 1_000) as f64 / 1_000.0)).await;
            ticks
        };
        if self.measurement.is_none() {
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        }
        // Measured callers retain the original schedule on a missed tick.
        // The normal admission limit still applies to every late offer.
        let caller = Arc::new(self);
        let (idle, mut returned) = mpsc::unbounded_channel::<(usize, Sender)>();
        let mut asked = tokio::task::JoinSet::new();
        while !stop.is_cancelled() {
            let scheduled = ticks.tick().await.into_std();
            while asked.try_join_next().is_some() {}
            let relay = caller.relay_now();
            let connection = std::iter::from_fn(|| returned.try_recv().ok())
                .find(|(at, sender)| *at == relay && !sender.is_closed());
            number += 1;
            let id = if let Some(measurement) = &caller.measurement {
                if stop.is_cancelled() {
                    break;
                }
                measurement.offers.fetch_add(1, Relaxed)
            } else {
                0
            };
            let offer = Offer {
                id,
                at: caller.now(),
                scheduled: caller.measurement.as_ref().map(|_| scheduled),
            };
            let Some(place) = caller.waiting.begin() else {
                let _ = caller.samples.send(Sample {
                    offer: offer.id,
                    group: caller.group,
                    relay,
                    exit: usize::MAX,
                    offered_at: offer.at,
                    at: offer.at,
                    micros: 0,
                    scheduling_micros: 0,
                    status: 0,
                    refusal: "not sent, too many wait".to_owned(),
                    path: String::new(),
                });
                continue;
            };
            let (caller, idle) = (caller.clone(), idle.clone());
            asked.spawn(async move {
                let _place = place;
                let done = caller.once(relay, connection, seed, number, offer);
                if let Some(sender) = done.await {
                    let _ = idle.send((relay, sender));
                }
            });
        }
        // What still waits is counted as it ends, up to the caller's limit.
        while asked.join_next().await.is_some() {}
    }

    async fn once(
        &self,
        relay: usize,
        connection: Option<(usize, Sender)>,
        seed: u64,
        number: u64,
        offer: Offer,
    ) -> Option<Sender> {
        let started = Instant::now();
        let began = offer.scheduled.unwrap_or(started);
        let scheduling_micros =
            u64::try_from(started.saturating_duration_since(began).as_micros()).unwrap_or(u64::MAX);
        let mut connection = match connection {
            Some((_, sender)) => Some(sender),
            None => self.connect(relay).await,
        };
        let chosen = (seed ^ number.wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 20;
        let place = usize::try_from(chosen).unwrap_or(0) % self.exits.len();
        let exit = &self.exits[place];
        let path = format!("/{seed:x}/{number}/{relay}/{place}");
        let (status, refusal) = match &mut connection {
            None => (0, "not connected".to_owned()),
            Some(sender) => {
                let asked = timeout(self.patience, self.ask(sender, exit, &path));
                let answer = asked.await.ok().flatten();
                answer.unwrap_or((0, "no answer".to_owned()))
            }
        };
        let _ = self.samples.send(Sample {
            offer: offer.id,
            group: self.group,
            relay,
            exit: place,
            offered_at: offer.at,
            at: self.now(),
            scheduling_micros,
            micros: u64::try_from(began.elapsed().as_micros()).unwrap_or(0),
            status,
            refusal,
            path,
        });
        connection.filter(|_| status != 0)
    }

    async fn ask(&self, sender: &mut Sender, exit: &Exit, path: &str) -> Option<(u16, String)> {
        sender.ready().await.ok()?;
        let request = Request::get(path)
            .header("host", "localhost")
            .header("authorization", format!("Bearer {}", self.token))
            .header("x-service-id", &self.service)
            .header("x-exit-node-id", exit.device.to_string())
            .body(Empty::new())
            .ok()?;
        let answer = sender.send_request(request).await.ok()?;
        let status = answer.status().as_u16();
        let body = answer.into_body().collect().await.ok()?.to_bytes();
        if status == 200 {
            let whole = correct(&body, path, &self.padding);
            let status = if whole { 200 } else { 1 };
            return Some((status, String::new()));
        }
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        Some((status, reasons(&body).join(" ")))
    }
}

/// The `code` and `execution` of an error envelope, wherever it holds them.
fn reasons(body: &serde_json::Value) -> Vec<String> {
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

    #[test]
    fn every_answer_byte_matters_including_padding() {
        let path = "/a";
        let data = padding(1 << 20);
        let mut body = path.as_bytes().to_vec();
        assert!(correct(&body, path, &[]));
        assert!(correct(&body, path, &[0]));
        body.extend_from_slice(&data[..data.len() - path.len()]);
        assert!(correct(&body, path, &data));
        assert!(!correct(&body, "/b", &data));
        assert!(!correct(&body[1..], path, &data));
        body[12345] ^= 1;
        assert!(!correct(&body, path, &data));
    }
}
