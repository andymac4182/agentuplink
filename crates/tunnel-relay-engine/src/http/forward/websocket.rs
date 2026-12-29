//! WebSockets through the HTTP proxy, for services that allow them
//! (docs/http-proxy.md, "Settings of a service").
//!
//! The relay takes the connection over from its HTTP server and carries the
//! bytes in the two bodies of one ordinary exchange; see
//! [`tunnel_http_bridge::websocket`].  Everything a request goes through
//! before it is dispatched applies to the opening as well.

use axum::body::Body;
use http::{HeaderMap, Method, StatusCode, Version, header};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio_util::sync::CancellationToken;
use tunnel_http_bridge::{Addressed, ChannelBody, DEFAULT_BODY_QUEUE, websocket};

use super::{HttpState, PublicForwardTarget, Request, Response, http_forward_route_inner};

/// Marks a request whose connection the relay has taken over.  A consumer
/// cannot set it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Opening;

/// Whether a request asks this HTTP/1.1 connection to become a WebSocket.
/// Any other `upgrade` is refused where the target is read.
pub(super) fn is_opening(request: &Request) -> bool {
    request.method() == Method::GET
        && request.version() == Version::HTTP_11
        && websocket::switches(request.headers())
        && !has_body(request.headers())
        && request.extensions().get::<OnUpgrade>().is_some()
}

fn has_body(headers: &HeaderMap) -> bool {
    headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .any(|length| length != "0")
}

pub(super) async fn open(state: HttpState, mut request: Request) -> Response {
    let connection = hyper::upgrade::on(&mut request);
    let (mut parts, _) = request.into_parts();
    for field in [header::UPGRADE, header::CONNECTION, header::CONTENT_LENGTH] {
        parts.headers.remove(field);
    }
    parts.extensions.insert(Opening);
    let mut addressed = parts.extensions.get::<Addressed>().cloned();
    let held = addressed.as_mut().and_then(|it| it.held.take());
    let (to_device, body) = ChannelBody::channel(DEFAULT_BODY_QUEUE, None, None);
    let request = Request::from_parts(parts, Body::new(body));
    let target = PublicForwardTarget::HttpProxy;
    let mut response = http_forward_route_inner(state, request, target).await;
    if !websocket::is_open(&response) {
        // The origin answered with something else, or nobody asked it.
        to_device.finish();
        return response;
    }
    let from_device = std::mem::replace(response.body_mut(), Body::empty());
    tokio::spawn(async move {
        let ended = addressed.map_or_else(CancellationToken::new, |it| it.ended);
        // Without the connection both bodies are dropped, which ends the
        // exchange and with it the origin's connection.
        if let Some(Ok(connection)) = ended.run_until_cancelled(connection).await {
            let connection = TokioIo::new(connection);
            if crate::relay_beacon::ROLLING_UPDATE {
                let _ = websocket::splice_consumer_with_restart(
                    connection,
                    to_device,
                    from_device,
                    held,
                    ended,
                )
                .await;
            } else {
                let splice = websocket::splice_consumer(connection, to_device, from_device, held);
                let _ = ended.run_until_cancelled(splice).await;
            }
        }
    });
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(
        header::CONNECTION,
        http::HeaderValue::from_static("upgrade"),
    );
    headers.insert(header::UPGRADE, http::HeaderValue::from_static("websocket"));
    response
}
