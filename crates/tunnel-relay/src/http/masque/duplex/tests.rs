use std::{
    collections::VecDeque,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::{FutureExt, Sink, Stream};
use tunnel_masque::Message;

use super::{TaskClosureCause, send_with_reads};

#[derive(Default)]
struct FlowControlledSocket {
    inbound: VecDeque<Result<Message, ()>>,
    sent: Vec<Message>,
    allow_flush: bool,
    block_read: bool,
    fail_flush: bool,
    fail_feed: bool,
    flushed: usize,
}

impl Stream for FlowControlledSocket {
    type Item = Result<Message, ()>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.inbound.is_empty() && self.block_read {
            return Poll::Pending;
        }
        let item = self.inbound.pop_front();
        if matches!(item, Some(Ok(Message::Binary(_)))) {
            self.allow_flush = true;
        }
        Poll::Ready(item)
    }
}

impl Sink<Message> for FlowControlledSocket {
    type Error = ();

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        if self.fail_feed {
            return Err(());
        }
        self.sent.push(item);
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.fail_flush {
            Poll::Ready(Err(()))
        } else if self.allow_flush {
            self.flushed += 1;
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }
}

fn binary() -> Message {
    Message::Binary(Bytes::from_static(b"outbound"))
}

#[test]
fn inbound_progress_resumes_the_same_send_and_only_the_latest_unsent_pong() {
    let mut socket = FlowControlledSocket {
        inbound: VecDeque::from([
            Ok(Message::Ping(Bytes::from_static(b"first"))),
            Ok(Message::Pong(Bytes::new())),
            Ok(Message::Ping(Bytes::from_static(b"second"))),
            Ok(Message::Binary(Bytes::from_static(b"inbound"))),
            Ok(Message::Close(None)),
        ]),
        ..Default::default()
    };
    let mut received = Vec::new();
    let result = send_with_reads(&mut socket, binary(), |bytes| {
        received.push(bytes);
        std::future::ready(())
    })
    .now_or_never();
    assert_eq!(result, Some(Ok(())));
    assert_eq!(received, [Bytes::from_static(b"inbound")]);
    assert_eq!(
        socket.sent,
        [binary(), Message::Pong(Bytes::from_static(b"second"))]
    );
    assert_eq!(socket.inbound.len(), 1, "a ready writer wins the next poll");
}

#[test]
fn failures_retain_their_exact_terminal_cause_without_resending() {
    use TaskClosureCause::{PeerClosed, RecordTooLarge, UnexpectedMessage, WriteFailed};
    let oversized = Bytes::from(vec![0; tunnel_protocol::MAX_FRAME_LEN + 1]);
    for (inbound, expected) in [
        (None, PeerClosed),
        (Some(Err(())), PeerClosed),
        (Some(Ok(Message::Close(None))), PeerClosed),
        (Some(Ok(Message::Text(String::new()))), UnexpectedMessage),
        (Some(Ok(Message::Binary(oversized))), RecordTooLarge),
        (Some(Ok(binary())), WriteFailed),
    ] {
        let mut socket = FlowControlledSocket {
            inbound: inbound.into_iter().collect(),
            fail_flush: expected == WriteFailed,
            ..Default::default()
        };
        let result =
            send_with_reads(&mut socket, binary(), |_| std::future::ready(())).now_or_never();
        assert_eq!(result, Some(Err(expected)));
        assert_eq!(socket.sent, [binary()]);
    }
}

#[test]
fn cancelling_while_both_directions_are_blocked_never_completes_or_duplicates_a_write() {
    let mut socket = FlowControlledSocket {
        block_read: true,
        ..Default::default()
    };
    let result = send_with_reads(&mut socket, binary(), |_| std::future::ready(())).now_or_never();
    assert!(result.is_none());
    assert_eq!(socket.sent, [binary()]);
}

#[test]
fn a_blocked_handoff_keeps_flushing_without_reading_or_completing_another_record() {
    let mut socket = FlowControlledSocket {
        inbound: VecDeque::from([Ok(binary()), Ok(binary())]),
        ..Default::default()
    };
    let result = send_with_reads(&mut socket, binary(), |_| std::future::pending()).now_or_never();
    assert!(
        result.is_none(),
        "one inbound record is still owned by the pump"
    );
    assert_eq!(
        socket.flushed, 1,
        "the sink could complete during backpressure"
    );
    assert_eq!(socket.inbound.len(), 1);
    assert_eq!(socket.sent, [binary()]);
}

#[test]
fn a_refused_feed_leaves_the_inbound_queue_untouched() {
    let mut socket = FlowControlledSocket {
        inbound: VecDeque::from([Ok(binary())]),
        fail_feed: true,
        ..Default::default()
    };
    let result = send_with_reads(&mut socket, binary(), |_| std::future::ready(())).now_or_never();
    assert_eq!(result, Some(Err(TaskClosureCause::WriteFailed)));
    assert!(socket.sent.is_empty());
    assert_eq!(socket.inbound.len(), 1);
}
