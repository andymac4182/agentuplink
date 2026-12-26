//! The in-process handler of the one exported service.

use std::{sync::Arc, time::Duration};

use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tunnel_connector::{
    CONNECT_PATH, LoopbackOrigin, MAX_ORIGIN_BYTES, ORIGIN_PATH, STREAM_PATH, TARGET_HEADER,
    TunnelIo, reader_body,
};
use tunnel_http_bridge::ChannelBody;

use super::{Event, Shared};
use crate::{
    connect,
    http_forward::{HttpBody, HttpHandlerError, HttpHandlerFuture},
    stream_body::{SyncBody, empty},
};

/// How long the connector waits for the service to accept.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn handle(shared: Arc<Shared>, request: Request<ChannelBody>) -> HttpHandlerFuture {
    Box::pin(async move {
        match request.uri().path() {
            STREAM_PATH if shared.sealed.is_some() => {
                Ok(super::sealed::open_stream(shared, request))
            }
            STREAM_PATH => open_stream(&shared, request).await,
            CONNECT_PATH => connect_as_before(&shared, request).await,
            ORIGIN_PATH => replace_origin(&shared, request).await,
            _ => empty(StatusCode::NOT_FOUND),
        }
    })
}

/// A CONNECT as `074b6aa7` had it, for a relay that knows no other way.
async fn connect_as_before(
    shared: &Shared,
    request: Request<ChannelBody>,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let target = request.headers().get(TARGET_HEADER);
    let target = target.and_then(|target| target.to_str().ok()?.parse().ok());
    connect::open_to(&shared.opener, target, request.into_body()).await
}

async fn open_stream(
    shared: &Shared,
    request: Request<ChannelBody>,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let Some(origin) = *shared.origin.borrow() else {
        return empty(StatusCode::BAD_GATEWAY);
    };
    let socket = match dial(shared, origin).await {
        Some(socket) => socket,
        None => return empty(StatusCode::BAD_GATEWAY),
    };
    let (from_origin, mut to_origin) = socket.into_split();
    let (unused, _) = tokio::sync::mpsc::channel(1);
    let mut from_client = TunnelIo::new(request.into_body(), unused);
    tokio::spawn(async move {
        // Ends when the client half closes, when the exchange is reset (the
        // body then errors), or when the origin stops reading.
        if tokio::io::copy(&mut from_client, &mut to_origin)
            .await
            .is_ok()
        {
            let _ = to_origin.shutdown().await;
        }
    });
    Ok(Response::new(SyncBody::boxed(reader_body(from_origin))))
}

/// A connection to the service, or a note that there is none.
pub(super) async fn dial(shared: &Shared, origin: LoopbackOrigin) -> Option<TcpStream> {
    let dialed = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(origin.socket_addr())).await;
    let dialed = match dialed {
        Ok(Ok(socket)) => Ok(socket),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("timed out".to_owned()),
    };
    match dialed {
        Ok(socket) => {
            let _ = socket.set_nodelay(true);
            Some(socket)
        }
        Err(error) => {
            shared
                .observer
                .note(&format!("cannot reach {}: {error}", origin.url()));
            None
        }
    }
}

async fn replace_origin(
    shared: &Shared,
    request: Request<ChannelBody>,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let body = Limited::new(request.into_body(), MAX_ORIGIN_BYTES)
        .collect()
        .await
        .map_err(|_| HttpHandlerError)?
        .to_bytes();
    let Ok(origin) = serde_json::from_slice::<LoopbackOrigin>(&body) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    if shared.origin.send_replace(Some(origin)) != Some(origin) {
        shared.observer.event(&Event::Origin {
            origin: origin.url(),
        });
    }
    empty(StatusCode::NO_CONTENT)
}
