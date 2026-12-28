//! A dropped response must also retire its request sender. A sender waiting
//! for HTTP/2 credit will not poll the request body to learn of cancellation.

use std::{
    cell::Cell,
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use tokio::sync::oneshot;

use super::Body;

tokio::task_local! {
    static UPLOAD: Cell<Option<oneshot::Sender<()>>>;
}

#[derive(Clone, Copy)]
pub(super) struct Executor;

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for Executor {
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

struct Sending {
    body: Body,
    end: Option<oneshot::Sender<()>>,
    deferred: bool,
}

impl HttpBody for Sending {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.end.is_some()
            && UPLOAD.try_with(|slot| slot.set(self.end.take())).is_err()
            && !self.deferred
        {
            // Hyper polls once on the shared connection before assigning a
            // pending body its own task. Only that task may be cancelled.
            self.deferred = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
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

pub(super) fn watch(body: Body) -> (Body, Option<oneshot::Receiver<()>>) {
    if body.is_end_stream() {
        return (body, None);
    }
    let (end, guard) = oneshot::channel();
    let body = Sending {
        body,
        end: Some(end),
        deferred: false,
    }
    .boxed();
    (body, Some(guard))
}

pub(super) struct Reply {
    body: Incoming,
    _keep: Option<oneshot::Receiver<()>>,
}

impl Reply {
    pub(super) fn new(body: Incoming, guard: Option<oneshot::Receiver<()>>) -> Self {
        Self { body, _keep: guard }
    }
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
