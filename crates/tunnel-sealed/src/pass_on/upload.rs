//! The service can send its final response before the upload has drained.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper_util::client::legacy::{
    Client, Error, ResponseFuture,
    connect::{CaptureConnection, capture_connection},
};
use tokio::sync::oneshot;

use super::{Body, Failure};
use crate::share::{Connector, after_flush, cancel_upload};

/// Drop the guard before returning a pending checkout to the pool. On
/// success it moves to the reply, which may still be streaming.
struct PendingRequest {
    upload: Option<Upload>,
    response: ResponseFuture,
}

struct Upload {
    connection: CaptureConnection,
    flushed: oneshot::Receiver<()>,
}

impl Drop for Upload {
    fn drop(&mut self) {
        // Closing before checking makes the race with the last flush
        // one-sided. A completed upload can already have a new pool user.
        self.flushed.close();
        if self.flushed.try_recv().is_err() {
            cancel_upload(&self.connection);
        }
    }
}

struct Sending {
    body: Body,
    connection: CaptureConnection,
    flushed: Option<oneshot::Sender<()>>,
}

impl Drop for Sending {
    fn drop(&mut self) {
        // Hyper may have buffered the last frame. Only the HTTP/1 writer
        // can confirm that the frame has left its buffer.
        if let Some(flushed) = self.flushed.take() {
            after_flush(&self.connection, flushed);
        }
    }
}

impl HttpBody for Sending {
    type Data = Bytes;
    type Error = Failure;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Failure>>> {
        // There need not be a blocked socket write. The app may be
        // waiting for the response before supplying another frame.
        if let Some(flushed) = &mut self.flushed
            && flushed.poll_closed(cx).is_ready()
        {
            return Poll::Ready(Some(Err(
                io::Error::from(io::ErrorKind::ConnectionAborted).into()
            )));
        }
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(super) struct Reply {
    body: Incoming,
    _upload: Option<Upload>,
}

impl HttpBody for Reply {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(super) async fn send(
    client: &Client<Connector, Body>,
    mut request: Request<Body>,
) -> Result<Response<Reply>, Error> {
    let upload = if request.body().is_end_stream() {
        None
    } else {
        let connection = capture_connection(&mut request);
        let (sent, flushed) = oneshot::channel();
        request = request.map(|body| {
            Sending {
                body,
                connection: connection.clone(),
                flushed: Some(sent),
            }
            .boxed()
        });
        Some(Upload {
            connection,
            flushed,
        })
    };
    let mut pending = PendingRequest {
        upload,
        response: client.request(request),
    };
    let answer = (&mut pending.response).await?;
    Ok(answer.map(|body| Reply {
        body,
        _upload: pending.upload,
    }))
}
