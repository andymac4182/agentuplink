//! The service behind each exit, one for each so that they can differ: it
//! works on `width` requests at once, `micros` on each, and lets the others
//! wait.  An answer names the exit it came through.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::sleep,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{handshake::derive_accept_key, protocol::Role},
};

use super::run::Outcome;

/// How often each call has reached a service, at whichever exit, by the number
/// that its caller gave it. No run has as many calls as this.
static ARRIVED: [AtomicU8; 1 << 20] = [const { AtomicU8::new(0) }; 1 << 20];

/// How often this call has reached a service.
pub fn arrived(call: usize) -> u8 {
    ARRIVED[call % ARRIVED.len()].load(Relaxed)
}

/// How a service behaves now.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Manner {
    pub micros: u64,
    /// Requests at once; 0 for any number.
    pub width: usize,
    pub fault: Fault,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Fault {
    #[default]
    None,
    /// Answers 500 at once.
    Error,
    /// Closes the connection at once.
    Closes,
    /// Takes the request and never answers.
    Silent,
}

pub struct Origin {
    number: usize,
    pub port: u16,
    manner: tokio::sync::watch::Sender<(Manner, Arc<Semaphore>)>,
    pub served: AtomicU64,
    now: AtomicUsize,
    pub most: AtomicUsize,
}

impl Origin {
    pub async fn start(number: usize) -> Outcome<Arc<Self>> {
        let failed = |error: std::io::Error| error.to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(failed)?;
        let origin = Arc::new(Self {
            number,
            port: listener.local_addr().map_err(failed)?.port(),
            manner: tokio::sync::watch::channel((Manner::default(), many())).0,
            served: AtomicU64::new(0),
            now: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        });
        let accepting = Arc::clone(&origin);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    sleep(Duration::from_millis(20)).await;
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let origin = Arc::clone(&accepting);
                tokio::spawn(async move { origin.serve(stream).await });
            }
        });
        Ok(origin)
    }

    pub fn behave(&self, manner: Manner) {
        let places = match manner.width {
            0 => many(),
            width => Arc::new(Semaphore::new(width)),
        };
        self.manner.send_replace((manner, places));
    }

    /// Fail in this way from now on, and be as before otherwise.
    pub fn now_fails(&self, fault: Fault) {
        self.manner.send_modify(|(manner, _)| manner.fault = fault);
    }

    async fn serve(&self, mut stream: TcpStream) -> Option<()> {
        let mut head = Vec::new();
        let mut buffer = vec![0; 65_536];
        let block = vec![b'x'; 65_536];
        loop {
            let Some(end) = head.windows(4).position(|it| it == b"\r\n\r\n") else {
                let length = stream.read(&mut buffer).await.ok().filter(|it| *it > 0)?;
                head.extend_from_slice(&buffer[..length]);
                continue;
            };
            let whole = String::from_utf8_lossy(&head[..end]).into_owned();
            let text = whole.to_ascii_lowercase();
            let field = |name: &str| {
                let line = text.lines().find_map(|line| line.strip_prefix(name))?;
                Some(line.trim().to_owned())
            };
            let length = field("content-length:").and_then(|it| it.parse::<usize>().ok());
            let chunked = field("transfer-encoding:").is_some();
            head.drain(..end + 4);
            // As soon as it is there: a service may act on it before the body.
            // The path is `/down/size/call/length`.
            let mut path = text
                .split(' ')
                .nth(1)
                .and_then(|it| it.strip_prefix("/down/"))
                .unwrap_or_default()
                .split('/')
                .map(|it| it.parse::<usize>().ok());
            let size = path.next().flatten().unwrap_or(0);
            if let Some(call) = path.next().flatten() {
                ARRIVED[call % ARRIVED.len()].fetch_add(1, Relaxed);
            }
            let sent = path.next().flatten();
            let cut = !chunked && sent.is_some() && sent != length.or(Some(0));
            let (manner, places) = self.manner.borrow().clone();
            if field("upgrade:").is_some() {
                let key = whole.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    (name.eq_ignore_ascii_case("sec-websocket-key"))
                        .then(|| value.trim().to_owned())
                })?;
                return self.echo(stream, &key).await;
            }
            if manner.fault == Fault::Closes {
                return None;
            }
            if chunked {
                // The callers send no trailers and no such bytes in a body.
                while !head.ends_with(b"0\r\n\r\n") {
                    let length = stream.read(&mut buffer).await.ok().filter(|it| *it > 0)?;
                    let keep = head.len().min(5);
                    head.drain(..head.len() - keep);
                    head.extend_from_slice(&buffer[..length]);
                }
                head.clear();
            }
            let mut left = length.unwrap_or(0);
            let had = head.len().min(left);
            head.drain(..had);
            left -= had;
            while left > 0 {
                let most = buffer.len().min(left);
                let read = stream.read(&mut buffer[..most]).await.ok();
                left -= read.filter(|it| *it > 0)?;
            }
            let waiting = self.now.fetch_add(1, Relaxed) + 1;
            self.most.fetch_max(waiting, Relaxed);
            self.served.fetch_add(1, Relaxed);
            // Meant for the relays alone.
            let leaked = text.contains("\r\nx-agent-tunnel-");
            let status = if manner.fault == Fault::Error {
                "500 Internal Server Error"
            } else if leaked {
                "599 A Private Header"
            } else if cut {
                "598 A Body Cut Short"
            } else if manner.fault == Fault::Silent {
                self.now.fetch_sub(1, Relaxed);
                // The caller gives up, and the relays then close this.
                let _ = stream.read(&mut buffer).await;
                return None;
            } else {
                let _place = places.acquire().await;
                if manner.micros > 0 {
                    sleep(Duration::from_micros(manner.micros)).await;
                }
                "200 OK"
            };
            self.now.fetch_sub(1, Relaxed);
            let answer = format!(
                "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\netag: \"{}\"\r\ncontent-length: {size}\r\n\r\n",
                self.number
            );
            stream.write_all(answer.as_bytes()).await.ok()?;
            let mut left = size;
            while left > 0 {
                let part = left.min(block.len());
                stream.write_all(&block[..part]).await.ok()?;
                left -= part;
            }
        }
    }

    /// A WebSocket that sends every message back.
    async fn echo(&self, mut stream: TcpStream, key: &str) -> Option<()> {
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: {}\r\netag: \"{}\"\r\n\r\n",
            derive_accept_key(key.as_bytes()),
            self.number
        );
        stream.write_all(answer.as_bytes()).await.ok()?;
        let mut socket = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
        while let Some(Ok(message)) = socket.next().await {
            if message.is_close() {
                break;
            }
            if message.is_text() || message.is_binary() {
                socket.send(message).await.ok()?;
            }
        }
        None
    }
}

fn many() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(Semaphore::MAX_PERMITS))
}
