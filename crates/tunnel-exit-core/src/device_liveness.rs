//! The receive deadline of a device socket (second E1 review, item 7).
//!
//! The relay sends a WebSocket Ping on every device socket -- control and
//! each data socket, a rotation's candidate included -- every
//! [`DEVICE_CONTROL_PING_INTERVAL`].  A socket that was receiving those and
//! then receives nothing at all for [`DEVICE_SOCKET_RECEIVE_TIMEOUT`] is
//! dead in a way TCP will not report to a reader: the machine slept, a NAT
//! forgot the flow, the network changed.  A device that only reads would
//! otherwise stay "ready" on it for as long as it has nothing to write.
//!
//! The deadline of the control socket runs from the start, because the client
//! asks for a Pong there as soon as the session is ready.  That of a data
//! socket is **armed by the socket's first Ping**.  A relay from before the
//! data-socket keepalive sends none there, and an idle data socket on it is
//! silent by design; it is never timed out, which is what this client did on
//! every socket before.

use std::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::Stream;
use tokio::time::{Instant, Sleep};
use tokio_tungstenite::tungstenite::Message;
use tunnel_protocol::DEVICE_CONTROL_PING_INTERVAL;

/// How long an armed device socket may deliver no frame of any kind before
/// the client treats it as dead: two and a half keepalive intervals, so two
/// consecutive Pings were lost and the third is half an interval late.
pub const DEVICE_SOCKET_RECEIVE_TIMEOUT: Duration =
    Duration::from_millis(DEVICE_CONTROL_PING_INTERVAL.as_secs() * 2500);

/// What a watched socket yields next.
#[derive(Debug)]
pub(crate) enum Received<T> {
    /// The stream's own next item, `None` at its end.
    Item(Option<T>),
    /// Armed, and nothing arrived for [`DEVICE_SOCKET_RECEIVE_TIMEOUT`].
    Silent,
}

/// A device socket's read half with the receive deadline applied.
pub(crate) struct Watched<S> {
    stream: S,
    /// `Some` once a Ping has been seen or sent: the deadline of the silence
    /// that began at the last frame.
    deadline: Option<Pin<Box<Sleep>>>,
}

impl<S, E> Watched<S>
where
    S: Stream<Item = Result<Message, E>> + Unpin,
{
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream,
            deadline: None,
        }
    }

    /// The same for a socket on which this client has just sent a Ping.
    pub(crate) fn asked(stream: S) -> Self {
        Self {
            stream,
            deadline: Some(Box::pin(tokio::time::sleep(DEVICE_SOCKET_RECEIVE_TIMEOUT))),
        }
    }

    /// The next frame, or [`Received::Silent`].
    ///
    /// Cancel-safe: dropping the future loses nothing.  The stream is polled
    /// before the deadline, so a frame that is already buffered -- because
    /// the caller was not reading for a while -- always wins over a deadline
    /// that passed in the meantime.
    pub(crate) async fn next(&mut self) -> Received<S::Item> {
        poll_fn(|context| self.poll_next(context)).await
    }

    fn poll_next(&mut self, context: &mut Context<'_>) -> Poll<Received<S::Item>> {
        if let Poll::Ready(item) = Pin::new(&mut self.stream).poll_next(context) {
            if let Some(Ok(message)) = &item {
                let until = Instant::now() + DEVICE_SOCKET_RECEIVE_TIMEOUT;
                match &mut self.deadline {
                    Some(deadline) => deadline.as_mut().reset(until),
                    None if matches!(message, Message::Ping(_)) => {
                        self.deadline = Some(Box::pin(tokio::time::sleep_until(until)));
                    }
                    None => {}
                }
            }
            return Poll::Ready(Received::Item(item));
        }
        match &mut self.deadline {
            Some(deadline) => deadline.as_mut().poll(context).map(|()| Received::Silent),
            None => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    type Frames = Pin<Box<dyn Stream<Item = Result<Message, ()>> + Send>>;
    type Socket = Watched<Frames>;

    /// A test stand-in for a socket's read half; unbounded only here.
    struct Sender(mpsc::UnboundedSender<Result<Message, ()>>);

    impl Sender {
        fn unbounded_send(&self, item: Result<Message, ()>) -> Result<(), ()> {
            self.0.send(item).map_err(|_| ())
        }
    }

    fn socket() -> (Sender, Socket) {
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let frames: Frames = Box::pin(futures_util::stream::poll_fn(move |context| {
            receiver.poll_recv(context)
        }));
        (Sender(sender), Watched::new(frames))
    }

    fn ping() -> Result<Message, ()> {
        Ok(Message::Ping(Vec::new().into()))
    }

    fn binary() -> Result<Message, ()> {
        Ok(Message::Binary(vec![1].into()))
    }

    async fn within(socket: &mut Socket, wait: Duration) -> Option<Received<Result<Message, ()>>> {
        tokio::time::timeout(wait, socket.next()).await.ok()
    }

    #[test]
    fn the_bound_is_two_and_a_half_keepalive_intervals() {
        assert_eq!(
            DEVICE_SOCKET_RECEIVE_TIMEOUT.as_millis() * 2,
            DEVICE_CONTROL_PING_INTERVAL.as_millis() * 5
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_socket_that_was_never_pinged_is_never_timed_out() {
        let (sender, mut socket) = socket();
        sender.unbounded_send(binary()).expect("send");
        assert!(matches!(
            within(&mut socket, Duration::from_secs(1)).await,
            Some(Received::Item(Some(Ok(Message::Binary(_)))))
        ));
        assert!(
            within(&mut socket, DEVICE_SOCKET_RECEIVE_TIMEOUT * 100)
                .await
                .is_none(),
            "a relay that sends no keepalive is not held to one"
        );
    }

    /// The path may go before the relay's first Ping.
    #[tokio::test(start_paused = true)]
    async fn silence_after_a_question_trips_without_any_ping() {
        let frames = futures_util::stream::pending::<Result<Message, ()>>();
        let mut socket = Watched::asked(frames);
        let asked = Instant::now();
        assert!(matches!(socket.next().await, Received::Silent));
        assert_eq!(asked.elapsed(), DEVICE_SOCKET_RECEIVE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn silence_after_a_ping_trips_at_the_bound_and_not_before() {
        let (sender, mut socket) = socket();
        sender.unbounded_send(ping()).expect("send");
        assert!(matches!(
            socket.next().await,
            Received::Item(Some(Ok(Message::Ping(_))))
        ));
        let armed = Instant::now();
        assert!(
            within(
                &mut socket,
                DEVICE_SOCKET_RECEIVE_TIMEOUT - Duration::from_millis(1)
            )
            .await
            .is_none()
        );
        assert!(matches!(socket.next().await, Received::Silent));
        assert_eq!(armed.elapsed(), DEVICE_SOCKET_RECEIVE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn any_frame_restarts_the_silence() {
        let (sender, mut socket) = socket();
        sender.unbounded_send(ping()).expect("send");
        let _ = socket.next().await;
        for _ in 0..10 {
            tokio::time::sleep(DEVICE_SOCKET_RECEIVE_TIMEOUT - Duration::from_secs(1)).await;
            // Not a Ping: a data frame is as good a sign of life.
            sender.unbounded_send(binary()).expect("send");
            assert!(matches!(socket.next().await, Received::Item(Some(Ok(_)))));
        }
        let last = Instant::now();
        assert!(matches!(socket.next().await, Received::Silent));
        assert_eq!(last.elapsed(), DEVICE_SOCKET_RECEIVE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_buffered_frame_wins_over_a_deadline_that_passed_unread() {
        let (sender, mut socket) = socket();
        sender.unbounded_send(ping()).expect("send");
        let _ = socket.next().await;
        // The caller does not read for longer than the bound (the actor
        // back-pressures the owner), and the relay's Pings queue up.
        tokio::time::sleep(DEVICE_SOCKET_RECEIVE_TIMEOUT * 2).await;
        sender.unbounded_send(ping()).expect("send");
        assert!(matches!(
            socket.next().await,
            Received::Item(Some(Ok(Message::Ping(_))))
        ));
        // And the silence is measured from that read.
        assert!(
            within(
                &mut socket,
                DEVICE_SOCKET_RECEIVE_TIMEOUT - Duration::from_millis(1)
            )
            .await
            .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_stream_is_passed_through() {
        let (sender, mut socket) = socket();
        sender.unbounded_send(ping()).expect("send");
        let _ = socket.next().await;
        drop(sender);
        assert!(matches!(socket.next().await, Received::Item(None)));
    }
}
