//! Callers: each entry relay gets requests at a steady rate, however long the
//! answers take, over as many HTTP/1.1 connections as that needs.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::{Request, client::conn::http1::SendRequest};
use hyper_util::rt::TokioIo;
use tokio::{
    net::TcpStream,
    sync::mpsc,
    time::{sleep, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{exits::Exit, run::Outcome};

/// The number of the next call, over all cases.
static CALLS: AtomicUsize = AtomicUsize::new(0);

/// What a call names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum To {
    /// The group: the relay picks.
    Group,
    /// One exit of the relay that gets the call, in turn.
    Local,
    /// One exit of another relay, in turn.
    Remote,
    /// Any exit, in turn: what a group does without its reads.
    Any,
}

#[derive(Clone)]
pub struct Sample {
    /// Its own number, which the service is told.
    pub call: usize,
    pub entry: usize,
    pub offered: Instant,
    pub micros: u64,
    /// 0 without an answer.
    pub status: u16,
    /// The exit it came through.
    pub exit: Option<usize>,
    pub refusal: String,
    /// To the exits' other service.
    pub other: bool,
}

/// Everything a caller needs.
pub struct Callers {
    pub consumers: Vec<SocketAddr>,
    pub exits: Vec<Arc<Exit>>,
    pub relays: usize,
    pub group: Uuid,
    pub service: Uuid,
    /// The exits' other service, for every second call.
    pub other: Option<Uuid>,
    pub token: String,
    pub tls: Arc<rustls::ClientConfig>,
    pub samples: mpsc::UnboundedSender<Sample>,
}

#[derive(Clone, Copy, Debug)]
pub struct Ask {
    pub to: To,
    pub up: usize,
    pub down: usize,
    pub patience: Duration,
}

type Sender = SendRequest<Full<Bytes>>;

/// A small generator, so that a run needs no more packages.
pub struct Dice(u64);

impl Dice {
    pub fn new() -> Self {
        Self(Uuid::new_v4().as_u64_pair().0 | 1)
    }

    /// From 0 to 1.
    pub fn throw(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1_u64 << 53) as f64
    }
}

impl Callers {
    async fn connect(&self, entry: usize) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
        let open = async {
            let stream = TcpStream::connect(self.consumers[entry]).await.ok()?;
            stream.set_nodelay(true).ok()?;
            let name = "localhost".to_owned().try_into().ok()?;
            tokio_rustls::TlsConnector::from(self.tls.clone())
                .connect(name, stream)
                .await
                .ok()
        };
        timeout(Duration::from_secs(5), open).await.ok().flatten()
    }

    async fn sender(&self, entry: usize) -> Option<Sender> {
        let stream = self.connect(entry).await?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .ok()?;
        tokio::spawn(connection);
        Some(sender)
    }

    fn other(&self, number: usize) -> Option<Uuid> {
        self.other.filter(|_| number % 2 == 1)
    }

    /// The header that names the exit or the group.
    fn target(&self, to: To, entry: usize, number: usize) -> (&'static str, String) {
        let owned = |relay: usize, n: usize| {
            let own = self.exits.iter().skip(relay).step_by(self.relays);
            let own: Vec<_> = own.collect();
            own[n % own.len()].device.to_string()
        };
        match to {
            To::Group => ("x-exit-node-group-id", self.group.to_string()),
            To::Local => ("x-exit-node-id", owned(entry, number)),
            To::Remote => {
                let others = self.relays - 1;
                let relay = (entry + 1 + number % others) % self.relays;
                ("x-exit-node-id", owned(relay, number / others))
            }
            To::Any => {
                let exit = &self.exits[number % self.exits.len()];
                ("x-exit-node-id", exit.device.to_string())
            }
        }
    }

    /// Requests at one relay, `rate` a second at random moments, until `until`.
    pub async fn offer(self: Arc<Self>, entry: usize, ask: Ask, rate: f64, until: Instant) {
        let mut dice = Dice::new();
        let (idle, mut returned) = mpsc::unbounded_channel::<Sender>();
        let mut asked = tokio::task::JoinSet::new();
        let mut due = Instant::now();
        let mut number = 0;
        loop {
            due += Duration::from_secs_f64(-(1.0 - dice.throw()).ln() / rate);
            if due >= until {
                break;
            }
            sleep_until(due.into()).await;
            while asked.try_join_next().is_some() {}
            // The one that came back last, so that few stay in use.
            let mut free: Vec<_> = std::iter::from_fn(|| returned.try_recv().ok()).collect();
            free.retain(|it: &Sender| !it.is_closed());
            let connection = free.pop();
            for other in free {
                let _ = idle.send(other);
            }
            let (callers, idle) = (Arc::clone(&self), idle.clone());
            asked.spawn(async move {
                if let Some(sender) = callers.once(entry, connection, ask, number, due).await {
                    let _ = idle.send(sender);
                }
            });
            number += 1;
        }
        while asked.join_next().await.is_some() {}
    }

    /// `width` callers, each with the next request as soon as the last ended.
    pub async fn refill(self: Arc<Self>, entry: usize, ask: Ask, width: usize, until: Instant) {
        let mut asked = tokio::task::JoinSet::new();
        for caller in 0..width {
            let callers = Arc::clone(&self);
            asked.spawn(async move {
                let mut connection = None;
                let mut number = caller;
                while Instant::now() < until {
                    let now = Instant::now();
                    connection = callers.once(entry, connection, ask, number, now).await;
                    if connection.is_none() {
                        sleep(Duration::from_millis(20)).await;
                    }
                    number += 1;
                }
            });
        }
        while asked.join_next().await.is_some() {}
    }

    async fn once(
        &self,
        entry: usize,
        connection: Option<Sender>,
        ask: Ask,
        number: usize,
        offered: Instant,
    ) -> Option<Sender> {
        let call = CALLS.fetch_add(1, Relaxed);
        let mut connection = match connection {
            Some(sender) => Some(sender),
            None => self.sender(entry).await,
        };
        let (status, exit, refusal) = match &mut connection {
            None => (0, None, "not connected".to_owned()),
            Some(sender) => {
                let answer = self.ask(sender, entry, ask, (number, call));
                let answer = timeout(ask.patience, answer).await;
                answer
                    .ok()
                    .flatten()
                    .unwrap_or((0, None, "no answer".to_owned()))
            }
        };
        let _ = self.samples.send(Sample {
            call,
            entry,
            offered,
            micros: u64::try_from(offered.elapsed().as_micros()).unwrap_or(0),
            status,
            exit,
            refusal,
            other: self.other(number).is_some(),
        });
        connection.filter(|_| status != 0)
    }

    async fn ask(
        &self,
        sender: &mut Sender,
        entry: usize,
        ask: Ask,
        (number, call): (usize, usize),
    ) -> Option<(u16, Option<usize>, String)> {
        sender.ready().await.ok()?;
        let (name, target) = self.target(ask.to, entry, number);
        let method = if ask.up == 0 { "GET" } else { "POST" };
        let request = Request::builder()
            .method(method)
            .uri(format!("/down/{}/{call}/{}", ask.down, ask.up))
            .header("host", "localhost")
            .header("authorization", format!("Bearer {}", self.token))
            .header(
                "x-service-id",
                self.other(number).unwrap_or(self.service).to_string(),
            )
            .header(name, target)
            .body(Full::new(Bytes::from(vec![b'x'; ask.up])))
            .ok()?;
        let answer = sender.send_request(request).await.ok()?;
        let status = answer.status().as_u16();
        let exit = answer
            .headers()
            .get("etag")
            .and_then(|it| it.to_str().ok()?.trim_matches('"').parse().ok());
        let mut names = answer.headers().keys();
        if names.any(|name| name.as_str().starts_with("x-agent-tunnel-")) {
            return Some((1, exit, "a private header".to_owned()));
        }
        let body = answer.into_body().collect().await.ok()?.to_bytes();
        let refusal = if status == 200 {
            if body.len() != ask.down {
                return Some((1, exit, "a wrong body".to_owned()));
            }
            String::new()
        } else {
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            reasons(&body).join(" ")
        };
        Some((status, exit, refusal))
    }

    /// One WebSocket to the group, a message each `every`, until `stop`.
    /// Returns the exit it is at once it is open.
    pub async fn socket(
        self: Arc<Self>,
        entry: usize,
        every: Duration,
        stop: CancellationToken,
        delays: mpsc::UnboundedSender<u64>,
    ) -> Outcome<(Option<usize>, tokio::task::JoinHandle<bool>)> {
        let stream = self.connect(entry).await.ok_or("not connected")?;
        let mut request = "wss://localhost/socket"
            .into_client_request()
            .map_err(|error| error.to_string())?;
        let (name, target) = self.target(To::Group, entry, 0);
        for (name, value) in [
            ("authorization", format!("Bearer {}", self.token)),
            ("x-service-id", self.service.to_string()),
            (name, target),
        ] {
            let value = value.parse().map_err(|_| "a header")?;
            request.headers_mut().insert(name, value);
        }
        let (mut socket, answer) = tokio_tungstenite::client_async(request, stream)
            .await
            .map_err(|error| format!("a WebSocket: {error}"))?;
        let exit = answer
            .headers()
            .get("etag")
            .and_then(|it| it.to_str().ok()?.trim_matches('"').parse().ok());
        let running = tokio::spawn(async move {
            while !stop.is_cancelled() {
                let sent = Instant::now();
                let message = Message::binary(vec![b'x'; 64]);
                if socket.send(message).await.is_err() {
                    return false;
                }
                let Ok(Some(Ok(_))) = timeout(Duration::from_secs(10), socket.next()).await else {
                    return false;
                };
                let _ = delays.send(u64::try_from(sent.elapsed().as_micros()).unwrap_or(0));
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = sleep(every) => {}
                }
            }
            let _ = socket.close(None).await;
            true
        });
        Ok((exit, running))
    }
}

/// The `code` and `execution` of an error envelope, wherever it holds them.
fn reasons(body: &serde_json::Value) -> Vec<String> {
    let serde_json::Value::Object(fields) = body else {
        return Vec::new();
    };
    let own = fields.iter().filter_map(|(name, value)| {
        let wanted = ["code", "execution"].contains(&name.as_str());
        value
            .as_str()
            .filter(|_| wanted)
            .map(|value| value.chars().take(64).collect())
    });
    own.chain(fields.values().flat_map(reasons)).collect()
}

pub fn exits_up(exits: &[Arc<Exit>]) -> usize {
    exits.iter().filter(|it| it.ready.load(Relaxed)).count()
}
