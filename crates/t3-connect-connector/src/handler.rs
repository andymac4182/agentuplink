//! The in-process handler of the one exported service.

use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Limited};
use t3_connect_tunnel::{
    BoxError, LoopbackOrigin, MAX_ORIGIN_BYTES, ORIGIN_PATH, STREAM_PATH, TunnelIo, reader_body,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tunnel_exit_node::http_forward::{HttpBody, HttpHandlerError, HttpHandlerFuture};
use tunnel_http_bridge::ChannelBody;

use crate::log::Log;
use crate::state::ConnectorState;

/// How long the connector waits for T3 Code's own listener to accept.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn handle(
    state: ConnectorState,
    log: Log,
    request: Request<ChannelBody>,
) -> HttpHandlerFuture {
    Box::pin(async move {
        match request.uri().path() {
            STREAM_PATH => open_stream(&state, &log, request).await,
            ORIGIN_PATH => replace_origin(&state, &log, request).await,
            _ => empty(StatusCode::NOT_FOUND),
        }
    })
}

fn empty(status: StatusCode) -> Result<Response<HttpBody>, HttpHandlerError> {
    let body: HttpBody = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    Ok(response)
}

async fn open_stream(
    state: &ConnectorState,
    log: &Log,
    request: Request<ChannelBody>,
) -> Result<Response<HttpBody>, HttpHandlerError> {
    let Some(origin) = state.origin() else {
        return empty(StatusCode::BAD_GATEWAY);
    };
    let dialed = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(origin.socket_addr())).await;
    let socket = match dialed {
        Ok(Ok(socket)) => socket,
        Ok(Err(error)) => {
            log.error(&format!(
                "Unable to reach the origin service error=\"{error}\" originService={}",
                origin.url()
            ));
            return empty(StatusCode::BAD_GATEWAY);
        }
        Err(_) => {
            log.error(&format!(
                "Unable to reach the origin service error=\"timeout\" originService={}",
                origin.url()
            ));
            return empty(StatusCode::BAD_GATEWAY);
        }
    };
    let _ = socket.set_nodelay(true);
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

async fn replace_origin(
    state: &ConnectorState,
    log: &Log,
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
    state.set_origin(origin);
    log.info(&format!(
        "Updated to new configuration originService={}",
        origin.url()
    ));
    empty(StatusCode::NO_CONTENT)
}

/// The connector's body type must be `Sync`; a stream read by one task is not.
/// A queue of one chunk between the two gives it a body that is.
struct SyncBody;

impl SyncBody {
    fn boxed(mut body: t3_connect_tunnel::ReadBody) -> HttpBody {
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

struct QueueBody(tokio::sync::mpsc::Receiver<Result<Bytes, BoxError>>);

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
