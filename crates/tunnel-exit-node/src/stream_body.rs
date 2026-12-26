//! Answers of handlers that carry a connection.

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use tunnel_connector::BoxError;

use crate::http_forward::{HttpBody, HttpHandlerError};

pub(crate) fn empty(status: StatusCode) -> Result<Response<HttpBody>, HttpHandlerError> {
    let body: HttpBody = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    Ok(response)
}

/// The connector's body type must be `Sync`; a stream read by one task is not.
/// A queue of one chunk between the two gives it a body that is.
pub(crate) struct SyncBody;

impl SyncBody {
    pub(crate) fn boxed(mut body: tunnel_connector::ReadBody) -> HttpBody {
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

pub(crate) struct QueueBody(pub(crate) tokio::sync::mpsc::Receiver<Result<Bytes, BoxError>>);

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
