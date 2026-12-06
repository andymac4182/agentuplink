//! Node addon that embeds the relay in a host web server (task row E1-08).
//!
//! The host owns the public listener.  It hands the relay two kinds of
//! traffic and this crate does nothing but carry them:
//!
//! * a **plain request**, as its method, target, headers and a body the host
//!   writes in chunks.  The relay's router is called as a `tower` service and
//!   the response comes back as a head and body chunks the host pulls;
//! * an **upgrade**, as a byte stream.  The host writes the request head it
//!   received and then pipes the raw socket; the relay serves the stream with
//!   its own HTTP stack, upgrades included.
//!
//! There is no protocol logic here.  Authentication, authorization, limits
//! and routing are the relay's; configuration and startup are
//! `tunnel_relay::startup::start_embedded`, the same code the `tunnel-relay`
//! executable runs for a cluster member.
//!
//! Each JavaScript object is a handle to one task that owns its Rust state;
//! methods send that task a command and await the reply.  Dropping the handle
//! closes the command channel, which ends the task and releases what it held.

#[cfg(feature = "bench")]
mod bench;

use std::{io, path::PathBuf};

use axum::body::Body;
use bytes::Bytes;
use futures_util::stream;
use http_body_util::BodyExt;
use napi::bindgen_prelude::{Buffer, Error, Result, Status};
use napi_derive::napi;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{mpsc, oneshot, watch},
};
use tower::ServiceExt;
use tunnel_relay::{EmbeddedIngress, ServeConfig, startup};

/// Bytes buffered in each direction of an upgrade stream before the writer
/// waits.
const STREAM_BUFFER_BYTES: usize = 64 * 1024;
/// Largest chunk one `read` returns.
const READ_CHUNK_BYTES: usize = 64 * 1024;
/// Request body chunks queued before `writeBody` waits.
const BODY_QUEUE_CHUNKS: usize = 8;

fn failed(message: impl std::fmt::Display) -> Error {
    Error::new(Status::GenericFailure, message.to_string())
}

fn closed() -> Error {
    failed("the relay handle is closed")
}

/// Send relay logs to stderr as JSON lines, filtered by `RUST_LOG` (default
/// `info`), exactly as the `tunnel-relay` executable does.  Optional; calling
/// it twice is harmless.
#[napi]
pub fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

/// A running embedded relay.
#[napi]
pub struct Relay {
    ingress: EmbeddedIngress,
    shutdown: mpsc::Sender<oneshot::Sender<std::result::Result<(), String>>>,
}

/// Start a cluster relay with no public listener from a `ServeConfig` file
/// that has an `[embedded]` table.  Paths in the file are resolved from the
/// process's working directory, as for the executable.
#[napi]
pub async fn start_relay(config_path: String) -> Result<Relay> {
    let path = PathBuf::from(config_path);
    let text = std::fs::read_to_string(&path)
        .map_err(|error| failed(format!("relay configuration {}: {error}", path.display())))?;
    let config = ServeConfig::parse(&text).map_err(failed)?;
    let relay = startup::start_embedded(&config).await.map_err(failed)?;
    let ingress = relay
        .running
        .embedded()
        .cloned()
        .ok_or_else(|| failed("the relay started without an embedded ingress"))?;
    let stopped = relay.shutdown_token();
    let (shutdown, mut requests) = mpsc::channel::<oneshot::Sender<_>>(1);
    // The task that owns the relay: it shuts it down in order when asked, or
    // when the handle is dropped, or when a relay task failed.
    tokio::spawn(async move {
        let reply = tokio::select! {
            request = requests.recv() => request,
            () = stopped.cancelled() => None,
        };
        let result = relay.shutdown().await.map_err(|error| error.to_string());
        if let Some(reply) = reply {
            let _ = reply.send(result);
        }
        // A caller that asked after the relay had already stopped itself.
        while let Some(reply) = requests.recv().await {
            let _ = reply.send(Ok(()));
        }
    });
    Ok(Relay { ingress, shutdown })
}

/// The head of a plain request the host received.
#[napi(object)]
pub struct RequestHead {
    pub method: String,
    /// The request target as received: path and query, including the path
    /// prefix the relay is configured under.
    pub target: String,
    /// `[name, value]` pairs in the order received.
    pub headers: Vec<Vec<String>>,
}

/// The head of the relay's response.
#[napi(object)]
#[derive(Clone)]
pub struct ResponseHead {
    pub status: u16,
    /// `[name, value]` pairs.
    pub headers: Vec<Vec<String>>,
}

#[napi]
impl Relay {
    /// Hand the relay one plain request.  Write the body, then end it; the
    /// response head and body are pulled from the returned handle.
    #[napi]
    pub async fn request(&self, head: RequestHead) -> Result<RelayRequest> {
        open_request(self.ingress.router(), head)
    }

    /// Open a byte stream the relay serves as one HTTP connection, for an
    /// upgrade.  Write the request head the host received, then pipe the
    /// socket both ways.
    #[napi]
    pub async fn connect(&self) -> Result<RelayStream> {
        let ingress = self.ingress.clone();
        Ok(open_stream(move |relay| async move {
            let _ = ingress.serve_io(relay).await;
        }))
    }

    /// Shut the relay down in order: stop admitting, close sessions, release
    /// ownership leases.  Resolves when everything is joined.
    #[napi]
    pub async fn shutdown(&self) -> Result<()> {
        let (reply, result) = oneshot::channel();
        // A closed channel means the owning task already finished.
        if self.shutdown.send(reply).await.is_err() {
            return Ok(());
        }
        match result.await {
            Ok(Ok(())) | Err(_) => Ok(()),
            Ok(Err(error)) => Err(failed(error)),
        }
    }
}

/// Call `router` as a service with one request whose body the host writes.
fn open_request(router: axum::Router, head: RequestHead) -> Result<RelayRequest> {
    let mut builder = http::Request::builder()
        .method(head.method.as_str())
        .uri(head.target.as_str());
    for pair in &head.headers {
        let [name, value] = pair.as_slice() else {
            return Err(failed("each header is a [name, value] pair"));
        };
        builder = builder.header(name.as_str(), value.as_str());
    }
    let (body, chunks) = mpsc::channel::<BodyItem>(BODY_QUEUE_CHUNKS);
    let request = builder
        .body(Body::from_stream(stream::unfold(
            Some(chunks),
            |chunks| async move {
                let mut chunks = chunks?;
                match chunks.recv().await {
                    Some(BodyItem::Chunk(chunk)) => Some((Ok(chunk), Some(chunks))),
                    Some(BodyItem::End) => None,
                    // Aborted, or the host dropped the handle before
                    // ending the body: the relay must not read a
                    // truncated body as a complete one.
                    Some(BodyItem::Abort) | None => Some((
                        Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "the host aborted the request body",
                        )),
                        None,
                    )),
                }
            },
        )))
        .map_err(failed)?;
    let (head, response_head) = watch::channel(None);
    let (commands, mut reads) = mpsc::channel::<ReadBody>(1);
    let (abort, mut aborted) = watch::channel(false);
    tokio::spawn(async move {
        // Resolves when the host aborted, or dropped every handle.
        let abandoned = async move {
            let _ = aborted.wait_for(|aborted| *aborted).await;
        };
        tokio::pin!(abandoned);
        let response = tokio::select! {
            response = router.oneshot(request) => match response {
                Ok(response) => response,
                Err(never) => match never {},
            },
            () = &mut abandoned => return,
        };
        let (parts, mut body) = response.into_parts();
        let _ = head.send(Some(ResponseHead {
            status: parts.status.as_u16(),
            headers: parts
                .headers
                .iter()
                .map(|(name, value)| {
                    vec![
                        name.as_str().to_owned(),
                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                    ]
                })
                .collect(),
        }));
        // One frame per pull: the host's pace is the relay's.
        loop {
            let reply = tokio::select! {
                reply = reads.recv() => match reply {
                    Some(reply) => reply,
                    None => return,
                },
                () = &mut abandoned => return,
            };
            let next = loop {
                let frame = tokio::select! {
                    frame = body.frame() => frame,
                    // Dropping the body cancels the relay's side.
                    () = &mut abandoned => return,
                };
                match frame {
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => break Ok(Some(data)),
                        // Trailers are not forwarded.
                        Err(_) => continue,
                    },
                    Some(Err(error)) => break Err(error.to_string()),
                    None => break Ok(None),
                }
            };
            let done = !matches!(next, Ok(Some(_)));
            let _ = reply.send(next);
            if done {
                break;
            }
        }
    });
    Ok(RelayRequest {
        body,
        response_head,
        commands,
        abort,
    })
}

/// Open a byte stream and hand the relay's end to `serve`.
fn open_stream<F, S>(serve: F) -> RelayStream
where
    F: FnOnce(tokio::io::DuplexStream) -> S,
    S: Future<Output = ()> + Send + 'static,
{
    let (host, relay) = tokio::io::duplex(STREAM_BUFFER_BYTES);
    // The future ends at the upgrade hand-off, not when the stream does:
    // the upgraded socket lives on with its handler, so nothing here may
    // close the host's half when it completes.
    tokio::spawn(serve(relay));
    let (read_half, write_half) = tokio::io::split(host);
    let (reads, read_commands) = mpsc::channel(1);
    let (writes, write_commands) = mpsc::channel(1);
    tokio::spawn(read_stream(read_half, read_commands));
    tokio::spawn(write_stream(write_half, write_commands));
    RelayStream { reads, writes }
}

enum BodyItem {
    Chunk(Bytes),
    End,
    Abort,
}

type ReadBody = oneshot::Sender<std::result::Result<Option<Bytes>, String>>;

/// One plain request in flight.
#[napi]
pub struct RelayRequest {
    body: mpsc::Sender<BodyItem>,
    response_head: watch::Receiver<Option<ResponseHead>>,
    commands: mpsc::Sender<ReadBody>,
    abort: watch::Sender<bool>,
}

#[napi]
impl RelayRequest {
    /// Queue one chunk of the request body.  Resolves when the relay has room
    /// for more.
    #[napi]
    pub async fn write_body(&self, chunk: Buffer) -> Result<()> {
        self.body
            .send(BodyItem::Chunk(Bytes::copy_from_slice(&chunk)))
            .await
            .map_err(|_| failed("the relay stopped reading the request body"))
    }

    /// The request body is complete.
    #[napi]
    pub async fn end_body(&self) -> Result<()> {
        // The relay may have answered without reading the body.
        let _ = self.body.send(BodyItem::End).await;
        Ok(())
    }

    /// The host's request failed: the body is not complete and the response
    /// is not wanted.
    #[napi]
    pub async fn abort(&self) -> Result<()> {
        self.abort.send_replace(true);
        let _ = self.body.send(BodyItem::Abort).await;
        Ok(())
    }

    /// The response head, once the relay has answered.
    #[napi]
    pub async fn response(&self) -> Result<ResponseHead> {
        let mut head = self.response_head.clone();
        let head = head
            .wait_for(Option::is_some)
            .await
            .map_err(|_| failed("the relay dropped the request"))?;
        head.clone().ok_or_else(closed)
    }

    /// The next chunk of the response body, or `null` at its end.
    #[napi]
    pub async fn read_body(&self) -> Result<Option<Buffer>> {
        let (reply, chunk) = oneshot::channel();
        if self.commands.send(reply).await.is_err() {
            return Ok(None);
        }
        match chunk.await {
            Ok(Ok(chunk)) => Ok(chunk.map(|chunk| Buffer::from(chunk.to_vec()))),
            Ok(Err(error)) => Err(failed(error)),
            Err(_) => Ok(None),
        }
    }
}

type ReadStream = oneshot::Sender<io::Result<Option<Bytes>>>;

enum WriteStream {
    Chunk(Bytes, oneshot::Sender<io::Result<()>>),
    /// No more bytes from the host; the relay still may send.
    End(oneshot::Sender<io::Result<()>>),
}

async fn read_stream(
    mut stream: ReadHalf<tokio::io::DuplexStream>,
    mut commands: mpsc::Receiver<ReadStream>,
) {
    let mut buffer = vec![0_u8; READ_CHUNK_BYTES];
    while let Some(reply) = commands.recv().await {
        let read = stream.read(&mut buffer).await.map(|count| {
            (count != 0).then(|| Bytes::copy_from_slice(buffer.get(..count).unwrap_or_default()))
        });
        let done = !matches!(read, Ok(Some(_)));
        let _ = reply.send(read);
        if done {
            break;
        }
    }
}

async fn write_stream(
    mut stream: WriteHalf<tokio::io::DuplexStream>,
    mut commands: mpsc::Receiver<WriteStream>,
) {
    while let Some(command) = commands.recv().await {
        match command {
            WriteStream::Chunk(chunk, reply) => {
                let written = stream.write_all(&chunk).await;
                let failed = written.is_err();
                let _ = reply.send(written);
                if failed {
                    break;
                }
            }
            WriteStream::End(reply) => {
                let _ = reply.send(stream.shutdown().await);
                break;
            }
        }
    }
    // Dropping the half here closes the relay's read side.
}

/// One byte stream between the host and the relay.
#[napi]
pub struct RelayStream {
    reads: mpsc::Sender<ReadStream>,
    writes: mpsc::Sender<WriteStream>,
}

#[napi]
impl RelayStream {
    /// Write bytes the host received.  Resolves when the relay has taken
    /// them, which is the backpressure signal.
    #[napi]
    pub async fn write(&self, chunk: Buffer) -> Result<()> {
        let (reply, written) = oneshot::channel();
        self.writes
            .send(WriteStream::Chunk(Bytes::copy_from_slice(&chunk), reply))
            .await
            .map_err(|_| failed("the relay closed the stream"))?;
        written
            .await
            .map_err(|_| failed("the relay closed the stream"))?
            .map_err(failed)
    }

    /// The host's side is finished sending.
    #[napi]
    pub async fn end(&self) -> Result<()> {
        let (reply, ended) = oneshot::channel();
        if self.writes.send(WriteStream::End(reply)).await.is_err() {
            return Ok(());
        }
        let _ = ended.await;
        Ok(())
    }

    /// The next bytes from the relay, or `null` when it closed the stream.
    #[napi]
    pub async fn read(&self) -> Result<Option<Buffer>> {
        let (reply, read) = oneshot::channel();
        if self.reads.send(reply).await.is_err() {
            return Ok(None);
        }
        match read.await {
            Ok(Ok(chunk)) => Ok(chunk.map(|chunk| Buffer::from(chunk.to_vec()))),
            Ok(Err(error)) => Err(failed(error)),
            Err(_) => Ok(None),
        }
    }
}
