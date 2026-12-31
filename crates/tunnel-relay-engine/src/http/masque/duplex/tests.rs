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

// The scripted actor consumes commands only when the single-threaded runtime
// yields. Inspect the real relay queue before that happens.
mod carrier_handoff {
    use super::super::super::handoff_local_data;
    use super::{FlowControlledSocket, TaskClosureCause, binary, send_with_reads};
    use crate::{
        actor::{CarrierKey, RelayHandle, SessionKey},
        http::unless_ended,
    };
    use futures_util::FutureExt;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    fn carrier() -> Arc<CarrierKey> {
        Arc::new(CarrierKey {
            session: SessionKey::new(crate::actor::SessionIdentity {
                tenant_id: Uuid::nil(),
                device_id: Uuid::nil(),
                session_id: "session".to_owned(),
                epoch: 1,
            }),
            generation: 1,
            connection_id: "connection".to_owned(),
        })
    }

    fn socket() -> FlowControlledSocket {
        FlowControlledSocket {
            inbound: [Ok(binary()), Ok(binary())].into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn the_queued_frame_owns_the_socket_key_until_consumed() {
        let (handle, _ops) = RelayHandle::refusing_http_writes_for_test("full");
        let key = carrier();
        let mut socket = socket();
        let result = send_with_reads(&mut socket, binary(), |bytes| {
            handoff_local_data(&handle, &key, bytes)
        })
        .now_or_never();
        assert_eq!(result, Some(Ok(())));
        assert_eq!(Arc::strong_count(&key), 2);
        assert_eq!(socket.sent, [binary()]);
        assert_eq!(socket.inbound.len(), 1);
        let held = Arc::downgrade(&key);
        drop(key);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while held.strong_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the actor did not release the carrier");
    }

    #[tokio::test]
    async fn cancellation_releases_one_blocked_frame_without_reading_the_next() {
        let (handle, _ops) = RelayHandle::refusing_http_writes_for_test("full");
        // Fill the mailbox without yielding to the actor or retaining the
        // socket key. Stop at the first request that has to wait.
        let prior = carrier();
        assert!(
            (0..32).any(|_| {
                match handle
                    .inbound_data(Arc::clone(&prior), b"prior")
                    .now_or_never()
                {
                    Some(result) => {
                        result.unwrap();
                        false
                    }
                    None => true,
                }
            }),
            "expected a bounded test mailbox"
        );
        let key = carrier();
        let mut socket = socket();
        let ended = CancellationToken::new();
        let mut abandoned = false;
        {
            let send = send_with_reads(&mut socket, binary(), |bytes| {
                handoff_local_data(&handle, &key, bytes)
            });
            let write = unless_ended(&ended, &mut abandoned, send);
            tokio::pin!(write);
            assert!(futures_util::poll!(&mut write).is_pending());
            assert_eq!(Arc::strong_count(&key), 2);
            ended.cancel();
            assert_eq!(
                write.now_or_never(),
                Some(Err(TaskClosureCause::ServerClose))
            );
        }
        assert!(abandoned);
        assert_eq!(Arc::strong_count(&key), 1);
        assert_eq!(socket.flushed, 1);
        assert_eq!(socket.sent, [binary()]);
        assert_eq!(socket.inbound, [Ok(binary())]);
    }

    #[tokio::test]
    async fn a_completed_write_takes_no_reference_or_inbound_frame() {
        let (handle, _ops) = RelayHandle::refusing_http_writes_for_test("full");
        let key = carrier();
        let mut socket = socket();
        socket.allow_flush = true;
        send_with_reads(&mut socket, binary(), |bytes| {
            handoff_local_data(&handle, &key, bytes)
        })
        .await
        .unwrap();
        assert_eq!(Arc::strong_count(&key), 1);
        assert_eq!(socket.inbound.len(), 2);
        assert_eq!(socket.sent, [binary()]);
    }
}
