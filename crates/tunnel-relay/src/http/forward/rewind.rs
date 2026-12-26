//! A request body that can be taken back.
//!
//! The first part of a body goes to a remote owner before that owner has
//! admitted the call (task row MPATH-02). An owner whose exit has just gone
//! to another relay refuses such a call unread, and the call then follows the
//! exit (task row M7-C238). So this keeps what was taken from the body until
//! the owner has answered.

use std::{
    collections::VecDeque,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Waker, ready},
};

use axum::body::Body;
use bytes::Bytes;
use http_body::{Body as _, Frame, SizeHint};

/// How much is kept. Once this much has been taken, the rest waits for the
/// owner's answer. Only 16 KiB may go to the owner before it.
const KEEP_BYTES: usize = 64 * 1024;

/// Frames taken before, then the rest.
struct Rewound {
    first: VecDeque<Kept>,
    rest: Body,
}

#[derive(Clone)]
enum Kept {
    Data(Bytes),
    Trailers(http::HeaderMap),
}

impl Kept {
    fn len(&self) -> usize {
        match self {
            Self::Data(data) => data.len(),
            Self::Trailers(_) => 0,
        }
    }

    fn into_frame(self) -> Frame<Bytes> {
        match self {
            Self::Data(data) => Frame::data(data),
            Self::Trailers(trailers) => Frame::trailers(trailers),
        }
    }
}

struct Shared {
    /// `None` once the body was taken back, or left to its reader for good.
    body: Option<Rewound>,
    kept: VecDeque<Kept>,
    kept_bytes: usize,
    /// The caller broke the body off, or it held something that is not kept.
    broken: bool,
    released: bool,
    reader: Option<Waker>,
}

/// The reader's side.
struct Lent {
    shared: Arc<Mutex<Shared>>,
    /// The body itself, from when nothing more has to be kept.
    own: Option<Rewound>,
}

/// The side that may take the body back. Dropping it lets the reader go on
/// without a copy.
pub(super) struct Rewind(Arc<Mutex<Shared>>);

/// Lend `body` out, to be taken back or released.
pub(super) fn lend(body: Body) -> (Body, Rewind) {
    let shared = Arc::new(Mutex::new(Shared {
        body: Some(Rewound {
            first: VecDeque::new(),
            rest: body,
        }),
        kept: VecDeque::new(),
        kept_bytes: 0,
        broken: false,
        released: false,
        reader: None,
    }));
    let lent = Lent {
        shared: Arc::clone(&shared),
        own: None,
    };
    (Body::new(lent), Rewind(shared))
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Rewind {
    /// The whole body again, as it was lent. Its reader gets an error. `None`
    /// if the caller broke it off.
    pub(super) fn take_back(self) -> Option<Body> {
        let mut shared = lock(&self.0);
        if shared.broken {
            return None;
        }
        let mut body = shared.body.take()?;
        let mut first = std::mem::take(&mut shared.kept);
        first.append(&mut body.first);
        body.first = first;
        Some(Body::new(body))
    }
}

impl Drop for Rewind {
    fn drop(&mut self) {
        let reader = {
            let mut shared = lock(&self.0);
            shared.released = true;
            shared.kept = VecDeque::new();
            shared.reader.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

impl http_body::Body for Rewound {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        match self.first.pop_front() {
            Some(kept) => Poll::Ready(Some(Ok(kept.into_frame()))),
            None => Pin::new(&mut self.rest).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_empty() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let first = self.first.iter().map(Kept::len).sum::<usize>() as u64;
        let rest = self.rest.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(rest.lower().saturating_add(first));
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper.saturating_add(first));
        }
        hint
    }
}

impl http_body::Body for Lent {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        if self.own.is_none() {
            let shared = Arc::clone(&self.shared);
            let mut shared = lock(&shared);
            if !shared.released {
                return shared.poll_kept(cx);
            }
            self.own = shared.body.take();
        }
        match &mut self.own {
            Some(own) => Pin::new(own).poll_frame(cx),
            None => Poll::Ready(Some(Err(taken_back()))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.own {
            Some(own) => own.is_end_stream(),
            None => lock(&self.shared)
                .body
                .as_ref()
                .is_some_and(Rewound::is_end_stream),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.own {
            Some(own) => own.size_hint(),
            None => lock(&self.shared)
                .body
                .as_ref()
                .map(Rewound::size_hint)
                .unwrap_or_default(),
        }
    }
}

impl Shared {
    /// The next frame, of which a copy stays here.
    fn poll_kept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let Some(body) = &mut self.body else {
            return Poll::Ready(Some(Err(taken_back())));
        };
        if self.kept_bytes >= KEEP_BYTES && !body.is_end_stream() {
            self.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let frame = match ready!(Pin::new(body).poll_frame(cx)) {
            Some(Ok(frame)) => frame,
            Some(Err(error)) => {
                self.broken = true;
                return Poll::Ready(Some(Err(error)));
            }
            None => return Poll::Ready(None),
        };
        let kept = match (frame.data_ref(), frame.trailers_ref()) {
            (Some(data), _) => Kept::Data(data.clone()),
            (None, Some(trailers)) => Kept::Trailers(trailers.clone()),
            (None, None) => {
                self.broken = true;
                return Poll::Ready(Some(Ok(frame)));
            }
        };
        self.kept_bytes += kept.len();
        self.kept.push_back(kept);
        Poll::Ready(Some(Ok(frame)))
    }
}

fn taken_back() -> axum::Error {
    axum::Error::new(std::io::Error::other("the request body was taken back"))
}

#[cfg(test)]
mod tests {
    use futures_util::{FutureExt as _, stream};
    use http_body_util::BodyExt as _;

    use super::*;

    fn chunks(count: usize) -> Body {
        let chunks = (0..count).map(|at| Ok::<_, std::io::Error>(vec![at as u8; 1024]));
        Body::from_stream(stream::iter(chunks))
    }

    async fn bytes(body: Body) -> Bytes {
        body.collect().await.expect("a whole body").to_bytes()
    }

    #[tokio::test]
    async fn a_body_taken_back_is_whole_again_however_much_was_read() {
        let whole = bytes(chunks(100)).await;
        for read in [0, 1, 7, 64] {
            let (mut lent, rewind) = lend(chunks(100));
            for _ in 0..read {
                lent.frame().await.expect("a frame").expect("no error");
            }
            // And once more, because an exit can move twice.
            let (mut again, second) = lend(rewind.take_back().expect("whole"));
            assert!(lent.frame().await.expect("an end").is_err());
            for _ in 0..read / 2 {
                again.frame().await.expect("a frame").expect("no error");
            }
            assert_eq!(bytes(second.take_back().expect("whole")).await, whole);
        }
    }

    #[tokio::test]
    async fn the_reader_waits_at_the_limit_until_the_owner_has_answered() {
        let whole = bytes(chunks(100)).await;
        let (mut lent, rewind) = lend(chunks(100));
        let mut read = Vec::new();
        while let Some(frame) = lent.frame().now_or_never() {
            let frame = frame.expect("a frame").expect("no error");
            read.extend_from_slice(&frame.into_data().expect("data"));
        }
        assert_eq!(read.len(), KEEP_BYTES);
        let rest = tokio::spawn(bytes(lent));
        tokio::task::yield_now().await;
        drop(rewind);
        read.extend_from_slice(&rest.await.expect("the reader is woken"));
        assert_eq!(read, whole);
    }

    #[tokio::test]
    async fn a_body_that_the_caller_broke_off_cannot_be_taken_back() {
        let parts = [Ok(vec![1; 10]), Err(std::io::Error::other("gone"))];
        let (mut lent, rewind) = lend(Body::from_stream(stream::iter(parts)));
        assert!(lent.frame().await.expect("a frame").is_ok());
        assert!(lent.frame().await.expect("an error").is_err());
        assert!(rewind.take_back().is_none());
    }

    #[tokio::test]
    async fn a_lent_body_says_the_same_of_its_length() {
        let (lent, rewind) = lend(Body::from("hello"));
        assert_eq!(lent.size_hint().exact(), Some(5));
        let mut lent = lent;
        lent.frame().await.expect("a frame").expect("no error");
        assert!(lent.is_end_stream());
        let back = rewind.take_back().expect("whole");
        assert!(!back.is_end_stream());
        assert_eq!(back.size_hint().exact(), Some(5));
        let (empty, _rewind) = lend(Body::empty());
        assert!(empty.is_end_stream());
    }
}
