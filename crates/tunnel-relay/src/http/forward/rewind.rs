//! A request body that can be taken back.
//!
//! The first part of a body goes to a remote owner before that owner has
//! admitted the call (task row MPATH-02). An owner whose exit has just gone
//! to another relay refuses such a call unread, and the call then follows the
//! exit (task row M7-C238). So this keeps what was taken from the body until
//! the owner has answered.

use std::{
    collections::VecDeque,
    future::Future as _,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::body::Body;
use bytes::Bytes;
use http_body::{Body as _, Frame, SizeHint};
use tokio::sync::oneshot;

/// How much is kept. Once this much has been taken, the rest waits for the
/// owner's answer. No more than a hop's window can go to the owner before it.
const KEEP_BYTES: usize = super::PEER_HOP_WINDOW_BYTES;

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

/// The reader's side. It owns the body, and gives it back when it is told to,
/// or when it is dropped before the owner has answered.
struct Lent {
    /// `None` once it was given back.
    body: Option<Rewound>,
    kept: VecDeque<Kept>,
    kept_bytes: usize,
    /// The caller broke the body off, or it held something that is not kept.
    broken: bool,
    /// `None` once nothing more has to be kept.
    loan: Option<Loan>,
}

struct Loan {
    /// A message asks for the body. An end without one releases it.
    asked: oneshot::Receiver<()>,
    back: oneshot::Sender<Rewound>,
}

/// The side that may take the body back. Dropping it lets the reader go on
/// without a copy.
pub(super) struct Rewind {
    ask: oneshot::Sender<()>,
    back: oneshot::Receiver<Rewound>,
}

/// Lend `body` out, to be taken back or released.
pub(super) fn lend(body: Body) -> (Body, Rewind) {
    let (ask, asked) = oneshot::channel();
    let (give, back) = oneshot::channel();
    let lent = Lent {
        body: Some(Rewound {
            first: VecDeque::new(),
            rest: body,
        }),
        kept: VecDeque::new(),
        kept_bytes: 0,
        broken: false,
        loan: Some(Loan { asked, back: give }),
    };
    (Body::new(lent), Rewind { ask, back })
}

impl Rewind {
    /// The whole body again, as it was lent. A reader that is still there
    /// gets an error. `None` if the caller broke the body off, or if the
    /// reader neither reads nor ends.
    pub(super) async fn take_back(self) -> Option<Body> {
        let _ = self.ask.send(());
        let back = tokio::time::timeout(super::RELAY_TERMINAL_GRACE, self.back);
        Some(Body::new(back.await.ok()?.ok()?))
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
        let this = &mut *self;
        if let Some(loan) = &mut this.loan {
            match Pin::new(&mut loan.asked).poll(cx) {
                Poll::Pending => return this.poll_kept(cx),
                Poll::Ready(Ok(())) => this.give_back(),
                Poll::Ready(Err(_)) => {
                    this.loan = None;
                    this.kept = VecDeque::new();
                }
            }
        }
        match &mut this.body {
            Some(body) => Pin::new(body).poll_frame(cx),
            None => Poll::Ready(Some(Err(taken_back()))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_some_and(Rewound::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map(Rewound::size_hint)
            .unwrap_or_default()
    }
}

impl Lent {
    fn give_back(&mut self) {
        let (Some(loan), Some(mut body)) = (self.loan.take(), self.body.take()) else {
            return;
        };
        if !self.broken {
            self.kept.append(&mut body.first);
            body.first = std::mem::take(&mut self.kept);
            let _ = loan.back.send(body);
        }
    }

    /// The next frame, of which a copy stays here.
    fn poll_kept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let Some(body) = &mut self.body else {
            return Poll::Ready(Some(Err(taken_back())));
        };
        if self.kept_bytes >= KEEP_BYTES && !body.is_end_stream() {
            // The owner's answer wakes the reader.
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

impl Drop for Lent {
    fn drop(&mut self) {
        self.give_back();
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

    /// Whether the reader still reads, or has ended already.
    #[tokio::test]
    async fn a_body_taken_back_is_whole_again_however_much_was_read() {
        let whole = bytes(chunks(100)).await;
        for (read, reads_on) in [(0, false), (1, true), (7, false), (64, true)] {
            let (mut lent, rewind) = lend(chunks(100));
            for _ in 0..read {
                lent.frame().await.expect("a frame").expect("no error");
            }
            let reader = async {
                if reads_on {
                    assert!(lent.frame().await.expect("an end").is_err());
                } else {
                    drop(lent);
                }
            };
            let (back, ()) = tokio::join!(rewind.take_back(), reader);
            // And once more, because an exit can move twice.
            let (mut again, second) = lend(back.expect("whole"));
            for _ in 0..read / 2 {
                again.frame().await.expect("a frame").expect("no error");
            }
            drop(again);
            let back = second.take_back().await.expect("whole");
            assert_eq!(bytes(back).await, whole);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_reader_that_neither_reads_nor_ends_is_not_waited_for_long() {
        let (_lent, rewind) = lend(chunks(3));
        assert!(rewind.take_back().await.is_none());
    }

    #[tokio::test]
    async fn the_reader_waits_at_the_limit_until_the_owner_has_answered() {
        let whole = bytes(chunks(300)).await;
        let (mut lent, rewind) = lend(chunks(300));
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
        drop(lent);
        assert!(rewind.take_back().await.is_none());
    }

    #[tokio::test]
    async fn a_lent_body_says_the_same_of_its_length() {
        let (lent, rewind) = lend(Body::from("hello"));
        assert_eq!(lent.size_hint().exact(), Some(5));
        let mut lent = lent;
        lent.frame().await.expect("a frame").expect("no error");
        assert!(lent.is_end_stream());
        drop(lent);
        let back = rewind.take_back().await.expect("whole");
        assert!(!back.is_end_stream());
        assert_eq!(back.size_hint().exact(), Some(5));
        let (empty, _rewind) = lend(Body::empty());
        assert!(empty.is_end_stream());
    }
}
