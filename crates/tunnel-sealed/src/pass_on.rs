//! A request from an app on to the one service on this machine.

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{
    body::{Body as _, Incoming},
    ext::Protocol,
};
use hyper_util::{
    client::legacy::{
        Client, ResponseFuture,
        connect::{CaptureConnection, HttpConnector, capture_connection},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use tokio::{io::AsyncWriteExt, time::timeout};
use tokio_util::{
    sync::{CancellationToken, DropGuard},
    task::TaskTracker,
};
use tunnel_connector::LoopbackOrigin;

use crate::{
    link::Io,
    packed::{self, Pack, Unpack},
    share::{Connector, Share, cancel_upload, is_full},
};

pub(crate) type Body = BoxBody<Bytes, Failure>;
type Failure = Box<dyn std::error::Error + Send + Sync>;

/// Less than services commonly keep one, and beside the service a close is
/// seen at once.
const KEEP_IDLE: std::time::Duration = std::time::Duration::from_secs(4);

/// More than a window asks for at once.  Those above it are closed after their
/// answer, so that they keep no place from the app's other connections.
const MOST_IDLE: usize = 16;

/// For a service to begin its answer to a WebSocket, once it took the
/// connection.  A plain request has no such limit, here as at the relay: only
/// its app knows how long an answer may take, and ends it when it leaves.
const OPEN_WEBSOCKET: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(test) { 1 } else { 30 });
/// For the rest of a WebSocket after one side ended it.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(if cfg!(test) { 1 } else { 5 });

/// On every request that did not start on this machine, so that a service
/// never takes one for a local request.  The relay sets the same two on what
/// it can read (`tunnel-public`, `edge.rs`).
const REQUEST_ID: [&str; 2] = ["x-agent-uplink-request", "x-t3-relay-request"];

/// What only a proxy may say, here as at the relay.
const CLIENT_ADDRESS: [&str; 7] = [
    "forwarded",
    "x-real-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "x-t3-relay-request",
    "x-t3-relay-error",
];

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Clone)]
pub(crate) struct Service {
    client: Client<Connector, Body>,
    origin: LoopbackOrigin,
    /// The machine's public name.
    host: HeaderValue,
    /// The app can unpack bodies.
    packs: bool,
    /// The WebSockets of this connection, which end with it.
    bridges: TaskTracker,
    ended: CancellationToken,
}

/// Keep the HTTP/1 checkout alive until cancellation has marked that
/// connection unusable. Once headers arrive, normal response handling owns it.
struct PendingRequest {
    response: ResponseFuture,
    upload: Option<CaptureConnection>,
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        if let Some(upload) = &self.upload {
            cancel_upload(upload);
        }
    }
}

pub(crate) fn nothing() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn boxed(body: Incoming) -> Body {
    body.map_err(Into::into).boxed()
}

fn plain(status: StatusCode) -> Response<Body> {
    let mut answer = Response::new(nothing());
    *answer.status_mut() = status;
    answer
}

/// What an app hears when the service gave no answer.
fn failed(error: &(dyn std::error::Error + 'static)) -> Response<Body> {
    plain(if is_full(error) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_GATEWAY
    })
}

/// Without what may stand before an `@`.
fn address(name: &http::uri::Authority) -> &str {
    let name = name.as_str();
    name.rsplit_once('@').map_or(name, |(_, address)| address)
}

fn clean(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::try_from(name.trim()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// The bytes of both, until one side ends and the other had its time.
async fn carry(here: impl Io, there: impl Io) {
    let (mut from_app, mut to_app) = tokio::io::split(here);
    let (mut from_service, mut to_service) = tokio::io::split(there);
    let up = async {
        let _ = tokio::io::copy(&mut from_app, &mut to_service).await;
        let _ = to_service.shutdown().await;
    };
    let down = async {
        let _ = tokio::io::copy(&mut from_service, &mut to_app).await;
        let _ = to_app.shutdown().await;
    };
    let (mut up, mut down) = (std::pin::pin!(up), std::pin::pin!(down));
    let _ = tokio::select! {
        () = &mut up => timeout(DRAIN, down).await,
        () = &mut down => timeout(DRAIN, up).await,
    };
}

impl Service {
    pub(crate) fn new(
        origin: LoopbackOrigin,
        host: HeaderValue,
        packs: bool,
        share: Share,
    ) -> Self {
        let mut http = HttpConnector::new();
        http.set_nodelay(true);
        http.set_connect_timeout(Some(std::time::Duration::from_secs(5)));
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(KEEP_IDLE)
            .pool_max_idle_per_host(MOST_IDLE)
            .pool_timer(TokioTimer::new())
            .build(Connector { http, share });
        Self {
            client,
            origin,
            host,
            packs,
            bridges: TaskTracker::new(),
            ended: CancellationToken::new(),
        }
    }

    /// Ends what is still open once dropped, however serving ended.
    pub(crate) fn guard(&self) -> DropGuard {
        self.ended.clone().drop_guard()
    }

    /// End what is still open, and wait until it has.
    pub(crate) async fn end(&self) {
        self.ended.cancel();
        self.bridges.close();
        self.bridges.wait().await;
    }

    /// The headers a service may believe.  The address is the one the app
    /// asked for, as on any TLS connection of its own: what it signed for one
    /// address, such as a `DPoP` proof, has to fit there.
    fn mark(&self, asked: &Uri, headers: &mut HeaderMap) {
        clean(headers);
        let claimed: Vec<HeaderName> = headers
            .keys()
            .filter(|name| {
                let name = name.as_str();
                name.starts_with("x-agent-uplink-")
                    || name.starts_with("x-forwarded-")
                    || CLIENT_ADDRESS.contains(&name)
            })
            .cloned()
            .collect();
        for name in claimed {
            headers.remove(name);
        }
        let host = asked
            .authority()
            .and_then(|name| HeaderValue::try_from(address(name)).ok())
            .unwrap_or_else(|| self.host.clone());
        let scheme = if asked.scheme() == Some(&http::uri::Scheme::HTTP) {
            "http"
        } else {
            "https"
        };
        headers.insert("x-forwarded-proto", HeaderValue::from_static(scheme));
        headers.insert("x-forwarded-host", host.clone());
        headers.insert(header::HOST, host);
        let id = HeaderValue::try_from(uuid::Uuid::new_v4().simple().to_string())
            .unwrap_or(HeaderValue::from_static("unknown"));
        for name in REQUEST_ID {
            headers.insert(HeaderName::from_static(name), id.clone());
        }
    }

    pub(crate) async fn pass_on(&self, mut request: Request<Incoming>) -> Response<Body> {
        let websocket = request
            .extensions()
            .get::<Protocol>()
            .is_some_and(|name| name.as_str() == "websocket");
        if request.method() == Method::CONNECT && !websocket {
            return plain(StatusCode::METHOD_NOT_ALLOWED);
        }
        let path = request.uri().path_and_query().cloned();
        let uri = Uri::builder()
            .scheme("http")
            .authority(self.origin.socket_addr().to_string())
            .path_and_query(path.unwrap_or_else(|| http::uri::PathAndQuery::from_static("/")))
            .build();
        let Ok(uri) = uri else {
            return plain(StatusCode::BAD_REQUEST);
        };
        let asked = request.uri().clone();
        let packed = match packed::unmark(request.headers_mut()) {
            Ok(packed) => packed,
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
                return plain(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            Err(_) => return plain(StatusCode::BAD_REQUEST),
        };
        self.mark(&asked, request.headers_mut());
        if websocket {
            return self.websocket(uri, request).await;
        }
        *request.uri_mut() = uri;
        *request.version_mut() = http::Version::HTTP_11;
        let method = request.method().clone();
        let (head, body) = request.into_parts();
        let body = if packed {
            let Ok(body) = Unpack::new(body) else {
                return plain(StatusCode::SERVICE_UNAVAILABLE);
            };
            body.boxed()
        } else {
            boxed(body)
        };
        let mut request = Request::from_parts(head, body);
        let upload = (!request.body().is_end_stream()).then(|| capture_connection(&mut request));
        let mut pending = PendingRequest {
            response: self.client.request(request),
            upload,
        };
        let response = (&mut pending.response).await;
        pending.upload = None;
        let mut answer = match response {
            Ok(answer) => answer,
            Err(error) => return failed(&error),
        };
        clean(answer.headers_mut());
        // Only this end says that.
        if packed::unmark(answer.headers_mut()).unwrap_or(true) {
            return plain(StatusCode::BAD_GATEWAY);
        }
        let (mut head, body) = answer.into_parts();
        let packs = self.packs
            && !body.is_end_stream()
            && packed::packs_answer(&method, asked.path(), head.status, &head.headers);
        if !packs {
            return Response::from_parts(head, boxed(body));
        }
        let Ok(body) = Pack::new(body) else {
            return plain(StatusCode::SERVICE_UNAVAILABLE);
        };
        packed::mark(&mut head.headers);
        Response::from_parts(head, body.boxed())
    }

    /// RFC 8441 from the app, RFC 6455 to the service, and the same frames
    /// between them.
    async fn websocket(&self, uri: Uri, mut request: Request<Incoming>) -> Response<Body> {
        let mut ask = Request::new(nothing());
        *ask.uri_mut() = uri;
        *ask.headers_mut() = request.headers().clone();
        let headers = ask.headers_mut();
        headers.remove(header::CONTENT_LENGTH);
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static("13"),
        );
        let key = tokio_tungstenite::tungstenite::handshake::client::generate_key();
        let Ok(key) = HeaderValue::try_from(key) else {
            return plain(StatusCode::BAD_GATEWAY);
        };
        headers.insert(header::SEC_WEBSOCKET_KEY, key);
        let mut answer = match timeout(OPEN_WEBSOCKET, self.client.request(ask)).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(error)) => return failed(&error),
            Err(_) => return plain(StatusCode::GATEWAY_TIMEOUT),
        };
        if answer.status() != StatusCode::SWITCHING_PROTOCOLS {
            clean(answer.headers_mut());
            return answer.map(boxed);
        }
        let there = hyper::upgrade::on(&mut answer);
        let here = hyper::upgrade::on(&mut request);
        let ended = self.ended.clone();
        self.bridges
            .spawn(ended.run_until_cancelled_owned(async move {
                if let Ok((here, there)) = tokio::try_join!(here, there) {
                    carry(TokioIo::new(here), TokioIo::new(there)).await;
                }
            }));
        let mut opened = Response::new(nothing());
        clean(answer.headers_mut());
        answer.headers_mut().remove(header::SEC_WEBSOCKET_ACCEPT);
        *opened.headers_mut() = std::mem::take(answer.headers_mut());
        opened
    }
}
