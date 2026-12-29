//! Make progress in both directions on one owner-local CONNECT stream.
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    task::Poll,
};

use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream};
use tunnel_masque::Message;

use super::super::TaskClosureCause;

enum Progress {
    Flushed,
    Inbound(Message),
}

/// The caller retains its queue charge and cannot dequeue another message or
/// a writer barrier until this returns. Dropping this future ends the pump.
/// Never restart a partially written message on this or another connection.
pub(super) async fn send_with_reads<S, F>(
    socket: &mut S,
    message: Message,
    mut receive: impl FnMut(Bytes) -> F,
) -> Result<(), TaskClosureCause>
where
    S: Sink<Message> + Stream<Item = Result<Message, S::Error>> + Unpin,
    F: Future<Output = ()>,
{
    let mut next = Some(message);
    while let Some(message) = next.take() {
        // The MASQUE sink starts empty. Each feed is followed by a full
        // flush before the next feed, so only the flush needs wire credit.
        socket
            .feed(message)
            .await
            .map_err(|_| TaskClosureCause::WriteFailed)?;
        while let Progress::Inbound(message) = progress(socket).await? {
            match message {
                Message::Binary(bytes) if bytes.len() <= tunnel_protocol::MAX_FRAME_LEN => {
                    // A full actor queue bounds the read side at one record.
                    // Keep flushing in the meantime, and retain that record
                    // until its handoff completes even if the write fails.
                    let handoff = receive(bytes);
                    tokio::pin!(handoff);
                    tokio::select! {
                        biased;
                        () = &mut handoff => {}
                        result = socket.flush() => {
                            handoff.await;
                            result.map_err(|_| TaskClosureCause::WriteFailed)?;
                            break;
                        }
                    }
                }
                Message::Binary(_) => return Err(TaskClosureCause::RecordTooLarge),
                // Reply to the latest unanswered Ping. Keep reading even
                // when this slot is occupied so credit can still advance.
                Message::Ping(payload) => next = Some(Message::Pong(payload)),
                Message::Pong(_) => {}
                Message::Close(_) => return Err(TaskClosureCause::PeerClosed),
                Message::Text(_) => return Err(TaskClosureCause::UnexpectedMessage),
            }
        }
    }
    Ok(())
}

async fn progress<S>(socket: &mut S) -> Result<Progress, TaskClosureCause>
where
    S: Sink<Message> + Stream<Item = Result<Message, S::Error>> + Unpin,
{
    poll_fn(|cx| {
        let mut socket = Pin::new(&mut *socket);
        // Prefer a completed write even under continuous inbound traffic.
        // While blocked, register the same task for either direction.
        if let Poll::Ready(result) = socket.as_mut().poll_flush(cx) {
            return Poll::Ready(
                result
                    .map(|()| Progress::Flushed)
                    .map_err(|_| TaskClosureCause::WriteFailed),
            );
        }
        socket.poll_next(cx).map(|item| match item {
            Some(Ok(message)) => Ok(Progress::Inbound(message)),
            Some(Err(_)) | None => Err(TaskClosureCause::PeerClosed),
        })
    })
    .await
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod wire;
