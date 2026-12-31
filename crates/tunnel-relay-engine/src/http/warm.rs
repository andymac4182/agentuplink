//! Filler on one rotation candidate's WebSocket, on the task that owns it.
//!
//! [`handle_data`](super::handle_data) reads and writes that socket in one
//! loop. This holds the reader's and the writer's half of
//! [`tunnel_protocol::warm`] and says what the loop should do next.

use axum::extract::ws::Message;
use bytes::Bytes;
use tunnel_protocol::warm::{WARM_WRITE_LIMIT, WarmFinish, WarmRead, WarmReceiver, WarmSender};

use super::{TaskClosureCause, masque::DeviceSocket};
use crate::actor::{CarrierKey, WarmCandidate, WarmLink};

pub(super) struct WarmSocket {
    carrier: CarrierKey,
    reads: WarmReceiver,
    writes: WarmSender,
    link: WarmLink,
    clock: tokio::time::Instant,
    counted_received: u64,
}

/// What became of one inbound binary message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Inbound {
    /// Not valid filler. Pass the same bytes to the actor, which decodes a
    /// frame or refuses it as malformed.
    Frame,
    /// Filler. Drop it.
    Filler,
    /// Filler, and with it both ramps have finished. Reported once.
    BothDone,
}

impl WarmSocket {
    pub(super) fn new(carrier: &CarrierKey, candidate: WarmCandidate) -> Self {
        let (epoch, generation) = (carrier.session.epoch, carrier.generation);
        Self {
            carrier: carrier.clone(),
            reads: WarmReceiver::new(epoch, generation),
            writes: WarmSender::starting_on_peer_fill(
                epoch,
                generation,
                candidate.bytes_per_second,
            ),
            link: candidate.link,
            clock: tokio::time::Instant::now(),
            counted_received: 0,
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(super) fn inbound(&mut self, bytes: &[u8]) -> Inbound {
        let progress = match self.reads.receive(bytes) {
            Ok(WarmRead::NotWarm) | Err(_) => return Inbound::Frame,
            Ok(WarmRead::Dropped) => None,
            Ok(WarmRead::Progress(progress)) => Some(progress),
        };
        let received = self.reads.received_bytes();
        self.link
            .add_received(received.saturating_sub(self.counted_received));
        self.counted_received = received;
        let now_ms = self.now_ms();
        let Some(progress) = progress else {
            return Inbound::Filler;
        };
        if self.link.stopped() {
            self.writes.stop();
        }
        let running = self.writes.stats().finish.is_none();
        if self.writes.observe(progress, now_ms).is_err() {
            return Inbound::Frame;
        }
        if running {
            self.report_finish();
        }
        if self.writes.take_both_done() {
            self.link.set_ready();
            return Inbound::BothDone;
        }
        Inbound::Filler
    }

    /// Say how this side's ramp ended, if it just did.
    fn report_finish(&self) {
        let stats = self.writes.stats();
        let Some(finish) = stats.finish else {
            return;
        };
        if finish == WarmFinish::SlowRound {
            self.link.count_slow_ramp();
        }
        tracing::debug!(
            device_id = %self.carrier.session.device_id,
            session_id = %self.carrier.session.session_id,
            epoch = self.carrier.session.epoch,
            generation = self.carrier.generation,
            finish = ?finish,
            rounds = stats.rounds,
            largest_round = stats.largest_round,
            sent_bytes = stats.sent_bytes,
            rtt_ms = stats.rtt_ms,
            phase = "rotation_warm_ramp_finished",
        );
    }

    pub(super) fn wants_write(&self) -> bool {
        !self.link.stopped() && self.writes.wants_write()
    }

    /// The next filler message. It counts as sent from here on.
    pub(super) fn next_message(&mut self) -> Option<Message> {
        let now_ms = self.now_ms();
        if self.link.stopped() {
            return None;
        }
        let before = self.writes.stats().sent_bytes;
        let message = self.writes.next_message(now_ms)?;
        self.link
            .add_sent(self.writes.stats().sent_bytes.saturating_sub(before));
        Some(Message::Binary(message.into()))
    }

    /// Until it is promoted, a warmed candidate's buffers may be full of
    /// filler that nobody reads. No write may then wait without a limit.
    pub(super) fn limits_writes(&self) -> bool {
        !self.link.promoted()
    }

    /// Write one message under the limit, and give up at once when the
    /// candidate is cancelled. After an error the message may be half
    /// written: drop the socket, and send nothing more on it.
    ///
    /// The socket is read while the write waits, and `deliver` gets what
    /// arrives. Our full send buffer must not hold up the peer's ramp.
    pub(super) async fn send<F: Future<Output = ()>>(
        &mut self,
        socket: &mut DeviceSocket,
        message: Message,
        mut deliver: impl FnMut(Inbound, Bytes) -> F,
    ) -> Result<(), TaskClosureCause> {
        let link = self.link.clone();
        let sent = tokio::time::timeout(
            WARM_WRITE_LIMIT,
            socket.send_with_reads(message, |bytes| deliver(self.inbound(&bytes), bytes)),
        );
        tokio::select! {
            biased;
            () = link.cancelled() => return Err(TaskClosureCause::ServerClose),
            sent = sent => sent.unwrap_or(Err(TaskClosureCause::WriteFailed))?,
        }
        self.writes.written(self.now_ms());
        Ok(())
    }
}

/// `false` if the write failed or took longer than [`WARM_WRITE_LIMIT`].
pub(super) async fn within_limit(write: impl Future<Output = bool>) -> bool {
    tokio::time::timeout(WARM_WRITE_LIMIT, write)
        .await
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use axum::{Router, extract::ws::WebSocketUpgrade, routing::any};
    use futures_util::SinkExt;
    use tokio::{net::TcpListener, sync::mpsc};
    use uuid::Uuid;

    use super::*;
    use crate::actor::SessionKey;

    /// Fill a real socket whose peer never reads until one write gives up.
    /// The peer does send one filler message. Returns why, how long that write
    /// had waited, and what was read in the meantime.
    async fn blocked_write(
        cancel_after: Option<Duration>,
    ) -> (TaskClosureCause, Duration, Vec<Inbound>) {
        let (done_tx, mut done_rx) = mpsc::channel(1);
        let app = Router::new().route(
            "/",
            any(move |upgrade: WebSocketUpgrade| async move {
                upgrade.on_upgrade(move |socket| async move {
                    let mut socket = DeviceSocket::WebSocket(Box::new(socket));
                    let (link, cancel) = WarmLink::for_test();
                    let carrier = CarrierKey {
                        session: SessionKey::new(crate::actor::SessionIdentity {
                            tenant_id: Uuid::nil(),
                            device_id: Uuid::nil(),
                            session_id: "warm".to_owned(),
                            epoch: 1,
                        }),
                        generation: 2,
                        connection_id: "candidate".to_owned(),
                    };
                    let mut warm = WarmSocket::new(
                        &carrier,
                        WarmCandidate {
                            bytes_per_second: 1,
                            link,
                        },
                    );
                    assert!(warm.limits_writes());
                    let _cancel = match cancel_after {
                        Some(delay) => {
                            tokio::spawn(async move {
                                tokio::time::sleep(delay).await;
                                cancel();
                            });
                            None
                        }
                        None => Some(cancel),
                    };
                    let mut read = Vec::new();
                    let (cause, waited) = loop {
                        let started = Instant::now();
                        let message = Message::Binary(vec![0; 60 * 1024].into());
                        let sent = warm.send(&mut socket, message, |inbound, _| {
                            read.push(inbound);
                            std::future::ready(())
                        });
                        if let Err(cause) = sent.await {
                            break (cause, started.elapsed());
                        }
                    };
                    let _ = done_tx.send((cause, waited, read)).await;
                })
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let (mut client, _) = tokio_tungstenite::connect_async(format!("ws://{address}/"))
            .await
            .expect("connect");
        let mut peer = WarmSender::new(1, 2);
        peer.start(1);
        let fill = peer.next_message(0).expect("a first message");
        client
            .send(tokio_tungstenite::tungstenite::Message::Binary(fill.into()))
            .await
            .expect("send");
        let result = tokio::time::timeout(Duration::from_secs(20), done_rx.recv())
            .await
            .expect("the write gives up")
            .expect("a result");
        server.abort();
        result
    }

    #[tokio::test]
    async fn a_peer_that_does_not_read_cannot_hold_a_write_past_its_limit() {
        let (cause, waited, read) = blocked_write(None).await;
        assert!(matches!(cause, TaskClosureCause::WriteFailed));
        assert!(waited >= WARM_WRITE_LIMIT, "{waited:?}");
        // The loop above never reads, so only the waiting write can have.
        assert_eq!(read, [Inbound::Filler]);
    }

    #[tokio::test]
    async fn a_cancel_ends_a_write_in_progress() {
        let (cause, waited, _) = blocked_write(Some(Duration::from_millis(500))).await;
        assert!(matches!(cause, TaskClosureCause::ServerClose));
        assert!(waited < WARM_WRITE_LIMIT, "{waited:?}");
    }
}
