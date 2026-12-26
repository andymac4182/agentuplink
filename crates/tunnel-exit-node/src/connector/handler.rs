//! The in-process handler of the one exported service.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Limited};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tunnel_connector::{
    BoxError, CONNECT_PATH, LoopbackOrigin, MAX_ORIGIN_BYTES, ORIGIN_PATH, STREAM_PATH, TunnelIo,
    reader_body,
};
use tunnel_http_bridge::ChannelBody;

use super::{Event, Shared, connect};
use crate::http_forward::{HttpBody, HttpHandlerError, HttpHandlerFuture};

/// How long the connector waits for the service to accept.
pub(super) const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn handle(shared: Arc<Shared>, request: Request<ChannelBody>) -> HttpHandlerFuture {
    Box::pin(async move {
        match request.uri().path() {
            STREAM_PATH if shared.sealed.is_some() => {
                Ok(super::sealed::open_stream(shared, request))
            }
            STREAM_PATH => open_stream(&shared, request).await,
            // The relay says who asks, and can read what they send.
            CONNECT_PATH if shared.sealed.as_ref().is_some_and(|sealed| sealed.only()) => {
                empty(StatusCode::FORBIDDEN)
            }
            CONNECT_PATH => connect::open(&shared, request).await,
            ORIGIN_PATH => replace_origin(&shared, request).await,
            _ => empty(StatusCode::NOT_FOUND),
        }
    })
}

pub(super) fn empty(status: StatusCode) -> Result<Response<HttpBody>, HttpHandlerError> {
    let body: HttpBody = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    Ok(response)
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

/// The connector's body type must be `Sync`; a stream read by one task is not.
/// A queue of one chunk between the two gives it a body that is.
pub(super) struct SyncBody;

impl SyncBody {
    pub(super) fn boxed(mut body: tunnel_connector::ReadBody) -> HttpBody {
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, BoxError>>(1);
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    // The exchange ended while the origin was quiet.
                    () = sender.closed() => return,
                    frame = body.frame() => frame,
                };
                let item = match frame {
                    None => return,
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => Ok(data),
                        Err(_) => continue,
                    },
                    Some(Err(error)) => Err(error),
                };
                if sender.send(item).await.is_err() {
                    return;
                }
            }
        });
        QueueBody(receiver).boxed()
    }
}

pub(super) struct QueueBody(pub(super) tokio::sync::mpsc::Receiver<Result<Bytes, BoxError>>);

impl hyper::body::Body for QueueBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        self.0
            .poll_recv(cx)
            .map(|item| item.map(|chunk| chunk.map(hyper::body::Frame::data)))
    }
}
