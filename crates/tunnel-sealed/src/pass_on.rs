//! A request from an app on to the one service on this machine.

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{body::Incoming, ext::Protocol};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use tunnel_connector::LoopbackOrigin;

pub(crate) type Body = BoxBody<Bytes, hyper::Error>;

/// Less than services commonly keep one, and beside the service a close is
/// seen at once.
const KEEP_IDLE: std::time::Duration = std::time::Duration::from_secs(4);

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
    client: Client<HttpConnector, Body>,
    origin: LoopbackOrigin,
    /// The machine's public name.
    host: HeaderValue,
}

pub(crate) fn nothing() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn plain(status: StatusCode) -> Response<Body> {
    let mut answer = Response::new(nothing());
    *answer.status_mut() = status;
    answer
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

impl Service {
    pub(crate) fn new(origin: LoopbackOrigin, host: HeaderValue) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(std::time::Duration::from_secs(5)));
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(KEEP_IDLE)
            .pool_timer(TokioTimer::new())
            .build(connector);
        Self {
            client,
            origin,
            host,
        }
    }

    /// The headers a service may believe.
    fn mark(&self, headers: &mut HeaderMap) {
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
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.insert("x-forwarded-host", self.host.clone());
        headers.insert(header::HOST, self.host.clone());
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
        self.mark(request.headers_mut());
        if websocket {
            return self.websocket(uri, request).await;
        }
        *request.uri_mut() = uri;
        *request.version_mut() = http::Version::HTTP_11;
        match self.client.request(request.map(BodyExt::boxed)).await {
            Ok(mut answer) => {
                clean(answer.headers_mut());
                answer.map(BodyExt::boxed)
            }
            Err(_) => plain(StatusCode::BAD_GATEWAY),
        }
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
        let Ok(mut answer) = self.client.request(ask).await else {
            return plain(StatusCode::BAD_GATEWAY);
        };
        if answer.status() != StatusCode::SWITCHING_PROTOCOLS {
            clean(answer.headers_mut());
            return answer.map(BodyExt::boxed);
        }
        let there = hyper::upgrade::on(&mut answer);
        let here = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            if let Ok((here, there)) = tokio::try_join!(here, there) {
                let (mut here, mut there) = (TokioIo::new(here), TokioIo::new(there));
                let _ = tokio::io::copy_bidirectional(&mut here, &mut there).await;
            }
        });
        let mut opened = Response::new(nothing());
        clean(answer.headers_mut());
        answer.headers_mut().remove(header::SEC_WEBSOCKET_ACCEPT);
        *opened.headers_mut() = std::mem::take(answer.headers_mut());
        opened
    }
}
