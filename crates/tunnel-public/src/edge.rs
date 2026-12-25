//! The public side of a tunnel: HTTP in, HTTP over a tunnel stream out.
//!
//! A service sees ordinary requests for its public host name.  What the edge
//! adds is what a service reads from any proxy: who the client is and that it
//! came by https.  What a client claims about that itself is removed.

use std::{
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::Body,
    response::{IntoResponse, Response},
};
use http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Uri, header, uri::Authority};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo},
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tunnel_connector::TunnelIo;
use uuid::Uuid;

use crate::{
    share::Held,
    tunnels::{TunnelError, Tunnels},
};

/// Below the five seconds after which Node closes an idle connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_IDLE_PER_HOST: usize = 8;
/// On every request that came through a public address, so that a service
/// never takes one for a local request.
pub const REQUEST_ID: HeaderName = HeaderName::from_static("x-agent-uplink-request");

/// On an answer the relay gives in a service's place, and only there.
pub const ERROR: HeaderName = HeaderName::from_static("agent-uplink-error");

#[derive(Clone)]
pub struct Edge {
    client: Client<TunnelConnector, Body>,
}

impl Edge {
    /// Every connection ends when `streams` is cancelled.
    pub fn new(tunnels: Arc<Tunnels>, streams: CancellationToken) -> Self {
        Self {
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(IDLE_TIMEOUT)
                .pool_timer(hyper_util::rt::TokioTimer::new())
                .pool_max_idle_per_host(MAX_IDLE_PER_HOST)
                .build(TunnelConnector { tunnels, streams }),
        }
    }

    /// Send a request to the service behind a tunnel as it stands.
    pub async fn send(
        &self,
        tunnel_id: Uuid,
        mut request: Request<Body>,
    ) -> Result<Response, TunnelError> {
        let path = request
            .uri()
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"));
        // The authority names the connection pool; `Host` stays as it is.
        *request.uri_mut() = Uri::builder()
            .scheme("http")
            .authority(tunnel_id.simple().to_string())
            .path_and_query(path)
            .build()
            .map_err(|_| TunnelError::Down)?;
        *request.version_mut() = http::Version::HTTP_11;
        match self.client.request(request).await {
            Ok(response) => Ok(response.map(Body::new)),
            Err(error) => Err(tunnel_error(&error)),
        }
    }

    /// Forward a client's request, upgrades included.  `held` is given back
    /// when the exchange is over.
    pub async fn forward(
        &self,
        tunnel_id: Uuid,
        public_host: &str,
        mut request: Request<Body>,
        client: IpAddr,
        trace_id: &str,
        held: Held,
    ) -> Response {
        let upgrade = upgrade_protocol(request.headers());
        sanitize(request.headers_mut());
        let headers = request.headers_mut();
        if let Ok(address) = HeaderValue::try_from(client.to_canonical().to_string()) {
            headers.insert("x-forwarded-for", address);
        }
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        // The name that was routed, not what the client wrote beside it: a
        // service may check what a client signed against this.
        if let Ok(host) = HeaderValue::try_from(public_host) {
            headers.insert("x-forwarded-host", host.clone());
            headers.insert(header::HOST, host);
        }
        if let Ok(id) = HeaderValue::try_from(trace_id) {
            headers.insert(REQUEST_ID, id);
        }
        let downstream = match upgrade {
            Some(protocol) => {
                headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                headers.insert(header::UPGRADE, protocol);
                Some(hyper::upgrade::on(&mut request))
            }
            None => None,
        };
        let mut response = match self.send(tunnel_id, request).await {
            Ok(response) => response,
            Err(error) => return unavailable(error),
        };
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(downstream) = downstream else {
                return StatusCode::BAD_GATEWAY.into_response();
            };
            let upstream = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                let _held = held;
                if let Ok((downstream, upstream)) = tokio::try_join!(downstream, upstream) {
                    let _ = tokio::io::copy_bidirectional(
                        &mut TokioIo::new(downstream),
                        &mut TokioIo::new(upstream),
                    )
                    .await;
                }
            });
            return response;
        }
        strip_hop_by_hop(response.headers_mut());
        response.headers_mut().remove(ERROR);
        held.until_sent(response)
    }
}

/// The answer in place of a service that cannot be reached.
pub fn unavailable(error: TunnelError) -> Response {
    let (status, code) = match error {
        TunnelError::Down => (StatusCode::SERVICE_UNAVAILABLE, "device_offline"),
        TunnelError::OriginUnreachable => (StatusCode::BAD_GATEWAY, "service_unreachable"),
        TunnelError::Timeout => (StatusCode::GATEWAY_TIMEOUT, "device_timeout"),
        TunnelError::Busy => (StatusCode::SERVICE_UNAVAILABLE, "busy"),
    };
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=UTF-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        format!("{error}\n"),
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(ERROR, HeaderValue::from_static(code));
    if error == TunnelError::Busy {
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

fn tunnel_error(error: &(dyn std::error::Error + 'static)) -> TunnelError {
    let mut source = Some(error);
    while let Some(error) = source {
        if let Some(tunnel) = error.downcast_ref::<TunnelError>() {
            return *tunnel;
        }
        source = error.source();
    }
    // The stream opened and the service closed it without an HTTP answer.
    TunnelError::OriginUnreachable
}

fn upgrade_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
    let asked = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    asked.then(|| headers.get(header::UPGRADE).cloned())?
}

/// Headers in which some server in front of a service says who connects.
/// Only this one says it here, so nobody else's claim may arrive.
const CLIENT_ADDRESS_HEADERS: [&str; 5] = [
    "forwarded",
    "x-real-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
];

/// Whether a header claims what only this relay may say.
#[must_use]
pub fn is_relays_own(name: &str) -> bool {
    name.starts_with("x-agent-uplink-")
        || name.starts_with("x-forwarded-")
        || CLIENT_ADDRESS_HEADERS.contains(&name)
}

/// Remove what only a proxy may say.
fn sanitize(headers: &mut HeaderMap) {
    strip_hop_by_hop(headers);
    let claimed: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_relays_own(name.as_str()))
        .cloned()
        .collect();
    for name in claimed {
        headers.remove(name);
    }
}

pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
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
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

#[derive(Clone)]
struct TunnelConnector {
    tunnels: Arc<Tunnels>,
    streams: CancellationToken,
}

impl tower::Service<Uri> for TunnelConnector {
    type Response = TokioIo<TunnelConnection>;
    type Error = TunnelError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, TunnelError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), TunnelError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let Self { tunnels, streams } = self.clone();
        Box::pin(async move {
            let id = uri
                .authority()
                .map(Authority::host)
                .and_then(|host| host.parse().ok())
                .ok_or(TunnelError::Down)?;
            tunnels.open(id).await.map(|io| {
                TokioIo::new(TunnelConnection {
                    io,
                    ended: Box::pin(streams.cancelled_owned()),
                })
            })
        })
    }
}

struct TunnelConnection {
    io: TunnelIo,
    ended: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl Connection for TunnelConnection {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl tokio::io::AsyncRead for TunnelConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Both ways of an HTTP exchange or a WebSocket hang on this one.
        if self.ended.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TunnelConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_cannot_speak_for_the_proxy() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-forwarded-for", "100.64.0.1"),
            ("x-agent-uplink-request", "x"),
            ("forwarded", "for=127.0.0.1"),
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "1"),
            ("authorization", "DPoP t"),
        ] {
            headers.append(name, HeaderValue::from_static(value));
        }
        sanitize(&mut headers);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("authorization"));
    }

    #[test]
    fn an_upgrade_needs_both_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        assert!(upgrade_protocol(&headers).is_none());
        headers.insert(
            "connection",
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert_eq!(upgrade_protocol(&headers).unwrap(), "websocket");
    }
}
