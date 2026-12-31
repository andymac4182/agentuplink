use super::{Heartbeat, Socket};
use crate::{Error, Message, WindowProfile};
use bytes::Bytes;
use futures_util::{Sink, Stream, sink, stream};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};
use tokio::sync::{mpsc, oneshot};

const PING: &[u8] = b"ping";
const PRIOR_BINARY: &[u8] = b"prior-binary";

#[test]
#[cfg(feature = "http3")]
#[ignore = "manual QUIC layout report"]
fn idle_quic_layout() {
    use crate::tests::{layout, output_layout};

    layout::<quinn::SendStream>();
    layout::<quinn::RecvStream>();
    layout::<h3::quic::WriteBuf<Bytes>>();
    layout::<Option<h3::quic::WriteBuf<Bytes>>>();
    layout::<h3_quinn::SendStream<Bytes>>();
    layout::<h3_quinn::RecvStream>();
    layout::<super::ServerStream>();
    layout::<h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>>();
    layout::<h3::server::RequestStream<h3_quinn::RecvStream, Bytes>>();
    layout::<super::Writer>();
    layout::<super::Reader>();
    layout::<crate::codec::Decoder>();
    layout::<super::Input>();
    layout::<Socket>();
    output_layout(super::Input::read);
    output_layout(|input| stream::try_unfold(input, super::Input::read));
    output_layout(|writer: &'static mut super::Writer| writer.write(Bytes::new(), false));
}

fn socket(credit: oneshot::Receiver<()>, output: mpsc::Sender<Message>) -> Pin<Box<Socket>> {
    let writer = sink::unfold(Some(credit), move |credit, message| {
        let output = output.clone();
        async move {
            output.try_send(message).map_err(|_| Error::Closed)?;
            if let Some(credit) = credit {
                credit.await.map_err(|_| Error::Closed)?;
            }
            Ok::<_, Error>(None)
        }
    });
    let reader = stream::iter([Ok::<_, Error>(Message::Ping(Bytes::from_static(PING)))]);
    Box::pin(Socket {
        tcp_peer: None,
        local_addr: "127.0.0.1:0".parse().expect("test address"),
        window_profile: WindowProfile::Standard,
        writer: Box::pin(writer),
        reader: Box::pin(reader),
        _client: None,
        close_sent: false,
        heartbeat: Heartbeat::Listening,
        progress: Default::default(),
    })
}

#[derive(Default)]
struct WakeCounter {
    wakes: AtomicUsize,
}

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

struct TestContext {
    counter: Arc<WakeCounter>,
    waker: Waker,
}

impl TestContext {
    fn new() -> Self {
        let counter = Arc::new(WakeCounter::default());
        Self {
            waker: Waker::from(counter.clone()),
            counter,
        }
    }

    fn context(&self) -> Context<'_> {
        Context::from_waker(&self.waker)
    }

    fn wakes(&self) -> usize {
        self.counter.wakes.load(Ordering::SeqCst)
    }
}

#[test]
fn reader_auto_pong_wakes_writer_after_flush_waker_is_replaced() {
    let (credit_tx, credit_rx) = oneshot::channel();
    let (output_tx, mut output_rx) = mpsc::channel(4);
    let mut socket = socket(credit_rx, output_tx);
    let writer = TestContext::new();
    let reader = TestContext::new();

    let mut writer_cx = writer.context();
    assert!(matches!(
        Sink::poll_ready(socket.as_mut(), &mut writer_cx),
        Poll::Ready(Ok(()))
    ));
    Sink::start_send(
        socket.as_mut(),
        Message::Binary(Bytes::from_static(PRIOR_BINARY)),
    )
    .expect("prior binary accepted");
    assert!(matches!(
        Sink::poll_flush(socket.as_mut(), &mut writer_cx),
        Poll::Pending
    ));

    let mut reader_cx = reader.context();
    assert!(matches!(
        Stream::poll_next(socket.as_mut(), &mut reader_cx),
        Poll::Pending
    ));
    assert_eq!(writer.wakes(), 0, "no busy wake before carrier credit");
    assert_eq!(reader.wakes(), 0, "no busy wake before carrier credit");

    credit_tx.send(()).expect("release carrier credit");
    assert_eq!(
        writer.wakes(),
        1,
        "reader progress wakes the stalled writer"
    );
    assert_eq!(reader.wakes(), 1, "pending Pong reader is also woken");

    let mut reader_cx = reader.context();
    assert!(
        matches!(Stream::poll_next(socket.as_mut(), &mut reader_cx), Poll::Ready(Some(Ok(Message::Ping(bytes)))) if bytes.as_ref() == PING)
    );
    let mut writer_cx = writer.context();
    assert!(matches!(
        Sink::poll_flush(socket.as_mut(), &mut writer_cx),
        Poll::Ready(Ok(()))
    ));
    assert!(
        matches!(output_rx.try_recv().expect("binary output"), Message::Binary(bytes) if bytes.as_ref() == PRIOR_BINARY)
    );
    assert!(
        matches!(output_rx.try_recv().expect("pong output"), Message::Pong(bytes) if bytes.as_ref() == PING)
    );
    assert!(output_rx.try_recv().is_err(), "only one Pong is emitted");
}

#[test]
fn writer_progress_wakes_reader_after_pending_auto_pong() {
    let (credit_tx, credit_rx) = oneshot::channel();
    let (output_tx, mut output_rx) = mpsc::channel(4);
    let mut socket = socket(credit_rx, output_tx);
    let writer = TestContext::new();
    let reader = TestContext::new();

    let mut reader_cx = reader.context();
    assert!(matches!(
        Stream::poll_next(socket.as_mut(), &mut reader_cx),
        Poll::Pending
    ));
    let mut writer_cx = writer.context();
    assert!(matches!(
        Sink::poll_flush(socket.as_mut(), &mut writer_cx),
        Poll::Pending
    ));
    assert_eq!(writer.wakes(), 0, "no busy wake before carrier credit");
    assert_eq!(reader.wakes(), 0, "no busy wake before carrier credit");

    credit_tx.send(()).expect("release carrier credit");
    assert_eq!(writer.wakes(), 1, "carrier wakes its current writer waiter");
    assert_eq!(
        reader.wakes(),
        1,
        "writer progress wakes the pending reader"
    );

    let mut writer_cx = writer.context();
    assert!(matches!(
        Sink::poll_flush(socket.as_mut(), &mut writer_cx),
        Poll::Ready(Ok(()))
    ));
    let mut reader_cx = reader.context();
    assert!(
        matches!(Stream::poll_next(socket.as_mut(), &mut reader_cx), Poll::Ready(Some(Ok(Message::Ping(bytes)))) if bytes.as_ref() == PING)
    );
    assert!(
        matches!(output_rx.try_recv().expect("pong output"), Message::Pong(bytes) if bytes.as_ref() == PING)
    );
    assert!(output_rx.try_recv().is_err(), "only one Pong is emitted");
}

#[test]
fn closing_after_a_cancelled_read_flushes_one_pong_and_keeps_the_ping() {
    let (credit_tx, credit_rx) = oneshot::channel();
    let (output_tx, mut output_rx) = mpsc::channel(4);
    let mut socket = socket(credit_rx, output_tx);
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(socket.as_mut().poll_next(cx).is_pending());
    // Drop the read attempt. The sink must finish its Pong before Close.
    assert!(socket.as_mut().poll_close(cx).is_pending());
    credit_tx.send(()).unwrap();
    assert!(matches!(
        socket.as_mut().poll_close(cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        output_rx.try_recv().unwrap(),
        Message::Pong(Bytes::from_static(PING))
    );
    assert_eq!(output_rx.try_recv().unwrap(), Message::Close(None));
    assert!(output_rx.try_recv().is_err());
    let Poll::Ready(Some(Ok(ping))) = socket.as_mut().poll_next(cx) else {
        panic!("lost Ping after a cancelled read");
    };
    assert_eq!(ping, Message::Ping(Bytes::from_static(PING)));
    assert!(matches!(socket.as_mut().poll_next(cx), Poll::Ready(None)));
}

#[test]
fn a_failed_pong_cannot_be_reported_as_a_successful_flush() {
    let (credit_tx, credit_rx) = oneshot::channel();
    let (output_tx, mut output_rx) = mpsc::channel(4);
    let mut socket = socket(credit_rx, output_tx);
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(socket.as_mut().poll_next(cx).is_pending());
    assert!(socket.as_mut().poll_flush(cx).is_pending());
    drop(credit_tx);
    assert!(matches!(
        socket.as_mut().poll_next(cx),
        Poll::Ready(Some(Err(Error::Closed)))
    ));
    assert!(matches!(
        socket.as_mut().poll_flush(cx),
        Poll::Ready(Err(Error::Closed))
    ));
    assert!(matches!(
        socket.as_mut().poll_ready(cx),
        Poll::Ready(Err(Error::Closed))
    ));
    assert_eq!(
        output_rx.try_recv().unwrap(),
        Message::Pong(Bytes::from_static(PING))
    );
    assert!(output_rx.try_recv().is_err());
}
