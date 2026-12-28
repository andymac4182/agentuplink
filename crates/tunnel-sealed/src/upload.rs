//! A service may answer before the request has finished. Both ends keep
//! cancellation attached to the reply, including while it is streaming.

use std::{
    cell::Cell,
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper_util::client::legacy::{
    Client, Error, ResponseFuture,
    connect::{CaptureConnection, capture_connection},
};
use tokio::sync::oneshot;

use crate::{
    app, packed, pass_on,
    share::{Connector, after_flush, cancel_upload},
};

/// Keep the guard until the reply body has been consumed or abandoned.
/// In particular, do not cut a nonempty response short at its headers.
pub(crate) struct Reply<T> {
    body: Incoming,
    _upload: Option<T>,
}

impl<T> Reply<T> {
    pub(crate) fn new(body: Incoming, upload: Option<T>) -> Self {
        Self {
            body,
            _upload: upload,
        }
    }
}

impl<T: Unpin> HttpBody for Reply<T> {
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

tokio::task_local! {
    static UPLOAD: Cell<Option<oneshot::Sender<()>>>;
}

/// The app can be waiting for HTTP/2 send credit without polling the
/// body at all. Bind the cancellation notice to the task driving this
/// upload. The shared connection and other senders keep running.
#[derive(Clone, Copy)]
pub(crate) struct AppExecutor;

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for AppExecutor {
    fn execute(&self, task: F) {
        tokio::spawn(UPLOAD.scope(Cell::new(None), async move {
            let mut task = std::pin::pin!(task);
            let sending = poll_fn(|cx| {
                if task.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                match UPLOAD.with(Cell::take) {
                    Some(end) => Poll::Ready(Some(end)),
                    None => Poll::Pending,
                }
            })
            .await;
            if let Some(mut end) = sending {
                tokio::select! {
                    biased;
                    () = end.closed() => {}
                    () = &mut task => {}
                }
            }
        }));
    }
}

enum Writer {
    App {
        deferred: bool,
    },
    Service {
        connection: CaptureConnection,
        remaining: Option<u64>,
    },
}

struct Sending<E> {
    body: BoxBody<Bytes, E>,
    writer: Writer,
    end: Option<oneshot::Sender<()>>,
}

impl<E> Sending<E> {
    fn notify_after_flush(&mut self) {
        if let Writer::Service { connection, .. } = &self.writer
            && let Some(end) = self.end.take()
        {
            after_flush(connection, end);
        }
    }
}

impl<E> Drop for Sending<E> {
    fn drop(&mut self) {
        // For a streaming body without a known length the driver drops
        // the body when it queues the end of the message.
        self.notify_after_flush();
    }
}

impl<E: From<io::Error>> HttpBody for Sending<E> {
    type Data = Bytes;
    type Error = E;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, E>>> {
        let this = self.get_mut();
        match &mut this.writer {
            Writer::App { deferred } if this.end.is_some() => {
                // Hyper tries the body once on the shared connection before
                // giving a pending body its own task. Defer that first poll.
                if UPLOAD.try_with(|slot| slot.set(this.end.take())).is_ok() {
                    // Hand control back to AppExecutor. Its cancellation
                    // check must run before even a ready source is polled.
                    return Poll::Pending;
                }
                if !*deferred {
                    *deferred = true;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            }
            Writer::Service { .. } => {
                // The socket may be writable while the app is waiting for
                // the reply before it produces the next request frame.
                if let Some(end) = &mut this.end
                    && end.poll_closed(cx).is_ready()
                {
                    let error = io::Error::from(io::ErrorKind::ConnectionAborted);
                    return Poll::Ready(Some(Err(error.into())));
                }
            }
            Writer::App { .. } => {}
        }
        let item = ready!(Pin::new(&mut this.body).poll_frame(cx));
        if let Writer::Service {
            remaining: Some(left),
            ..
        } = &mut this.writer
            && let Some(Ok(frame)) = &item
            && let Some(data) = frame.data_ref()
        {
            *left = left.saturating_sub(data.len() as u64);
            if *left == 0 {
                // A full HTTP/1 queue can flush the final data before
                // dropping this body. Register for that flush now.
                this.notify_after_flush();
            }
        }
        Poll::Ready(item)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(crate) fn from_app(body: app::Body) -> (app::Body, Option<oneshot::Receiver<()>>) {
    if body.is_end_stream() {
        return (body, None);
    }
    let (end, guard) = oneshot::channel();
    let body = Sending {
        body,
        end: Some(end),
        writer: Writer::App { deferred: false },
    }
    .boxed();
    (body, Some(guard))
}

/// Drop the guard before returning a pending checkout to the pool. On
/// success it moves to the reply, which may still be streaming.
struct PendingRequest {
    upload: Option<Upload>,
    response: ResponseFuture,
}

pub(crate) struct Upload {
    connection: CaptureConnection,
    flushed: oneshot::Receiver<()>,
}

impl Drop for Upload {
    fn drop(&mut self) {
        // A successful send by poll_flush means the socket may already
        // have a new user. Close first, so a later send fails and the
        // writer retires that socket instead of returning it to the pool.
        self.flushed.close();
        if self.flushed.try_recv().is_err() {
            cancel_upload(&self.connection);
        }
    }
}

pub(crate) async fn to_service(
    client: &Client<Connector, pass_on::Body>,
    mut request: Request<pass_on::Body>,
) -> Result<Response<Reply<Upload>>, Error> {
    let upload = if request.body().is_end_stream() {
        None
    } else {
        // Hyper can infer Content-Length from an exact body size.
        let remaining =
            packed::length(request.headers()).or_else(|| request.body().size_hint().exact());
        let connection = capture_connection(&mut request);
        let (end, flushed) = oneshot::channel();
        request = request.map(|body| {
            Sending {
                body,
                writer: Writer::Service {
                    connection: connection.clone(),
                    remaining,
                },
                end: Some(end),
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
    Ok(answer.map(|body| Reply::new(body, pending.upload)))
}
