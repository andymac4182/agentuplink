//! A server without a server: the same answer to each command, at once.
//!
//! It knows how long the command is and only counts bytes, so nearly all that
//! is measured with it is the client.

use std::{
    io::Result,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct Canned {
    command: usize,
    answer: Arc<[u8]>,
    taken: usize,
    /// Bytes of answers that can be read, and how far the current one is.
    ready: usize,
    at: usize,
    reader: Option<Waker>,
}

impl Canned {
    pub fn new(command: usize, answer: impl Into<Arc<[u8]>>) -> Self {
        Self {
            command,
            answer: answer.into(),
            taken: 0,
            ready: 0,
            at: 0,
            reader: None,
        }
    }
}

impl AsyncRead for Canned {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let this = &mut *self;
        if this.ready == 0 {
            match &mut this.reader {
                Some(waker) => waker.clone_from(context.waker()),
                none => *none = Some(context.waker().clone()),
            }
            return Poll::Pending;
        }
        while this.ready > 0 && buffer.remaining() > 0 {
            let part = (this.answer.len() - this.at)
                .min(buffer.remaining())
                .min(this.ready);
            buffer.put_slice(&this.answer[this.at..this.at + part]);
            this.at = (this.at + part) % this.answer.len();
            this.ready -= part;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Canned {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<Result<usize>> {
        let taken = self.taken + bytes.len();
        self.ready += taken / self.command * self.answer.len();
        self.taken = taken % self.command;
        if self.ready > 0
            && let Some(reader) = self.reader.take()
        {
            reader.wake();
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
}
