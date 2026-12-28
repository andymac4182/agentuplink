//! The exit's side of warming a rotation candidate (docs/protocol.md,
//! `rotate-warm-candidate-v1`).
//!
//! The rules of the filler itself are in [`tunnel_protocol::warm`]. This file
//! connects them to the actor and to the candidate's two socket tasks:
//!
//! * the actor owns one [`CandidateWarm`] per attempt and tells the writer
//!   what to do through a `watch`, which can neither fill up nor block;
//! * the reader takes filler off the socket and passes on running totals, so
//!   filler never enters the actor's queue;
//! * the writer sends one filler message at a time, after everything else.
use super::{ClientSink, Message, RotationAttemptIdentity};
use futures_util::SinkExt;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tunnel_protocol::warm::{
    WARM_WRITE_LIMIT, WarmError, WarmFinish, WarmProgress, WarmRead, WarmReceiver, WarmSender,
};

/// How long a graceful close may take while filler is unacknowledged. The
/// peer may have stopped reading, and the actor waits for this close.
pub(super) const WARM_CLOSE_LIMIT: Duration = Duration::from_millis(250);

/// What the candidate's writer may do with filler. It exists before the
/// candidate's socket does, so an early `ROTATE_WARM` is simply kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WarmOrder {
    /// The owner has not asked for filler.
    Wait,
    /// The owner asked, for traffic of this rate.
    Fill { bytes_per_second: u64 },
    /// The handover began or the attempt failed. Final.
    Stop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WarmEvent {
    /// `ROTATE_WARM` for this attempt.
    Allowed { bytes_per_second: u64 },
    /// QUIESCE, abort, a lost socket, recovery or a deadline.
    Ended,
}

impl WarmOrder {
    /// The only place the order changes. Every event is legal in every
    /// state: a repeated or late `ROTATE_WARM` changes nothing.
    pub(super) fn transition(self, event: WarmEvent) -> Self {
        match (self, event) {
            (Self::Wait, WarmEvent::Allowed { bytes_per_second }) => {
                Self::Fill { bytes_per_second }
            }
            (Self::Fill { .. } | Self::Stop, WarmEvent::Allowed { .. }) => self,
            (Self::Wait | Self::Fill { .. } | Self::Stop, WarmEvent::Ended) => Self::Stop,
        }
    }
}

/// Session totals for the status. The socket tasks add, the actor reads.
#[derive(Debug, Default)]
pub(super) struct WarmTotals {
    ramps_started: AtomicU64,
    ramps_finished: AtomicU64,
    ramps_slow: AtomicU64,
    largest_round: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    #[cfg(test)]
    pub(super) hold: WriteHold,
}

/// Lets a test start a filler write that does not end until it says so,
/// whatever the socket would still take.
#[cfg(test)]
#[derive(Debug, Default)]
pub(super) struct WriteHold {
    pub(super) wanted: std::sync::atomic::AtomicBool,
    pub(super) started: tokio::sync::Notify,
    pub(super) release: tokio::sync::Notify,
}

#[cfg(test)]
impl WriteHold {
    async fn pass(&self) {
        if self.wanted.load(Ordering::Relaxed) {
            self.started.notify_one();
            self.release.notified().await;
        }
    }
}

impl WarmTotals {
    pub(super) fn snapshot(&self) -> crate::CandidateWarmCounts {
        crate::CandidateWarmCounts {
            ramps_started: self.ramps_started.load(Ordering::Relaxed),
            ramps_finished: self.ramps_finished.load(Ordering::Relaxed),
            ramps_slow: self.ramps_slow.load(Ordering::Relaxed),
            largest_round: self.largest_round.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
        }
    }
}

/// The actor's handle on one attempt. It is replaced by the next PREPARE.
pub(super) struct CandidateWarm {
    attempt: RotationAttemptIdentity,
    orders: watch::Sender<WarmOrder>,
}

impl CandidateWarm {
    pub(super) fn new(attempt: RotationAttemptIdentity) -> Self {
        Self {
            attempt,
            orders: watch::Sender::new(WarmOrder::Wait),
        }
    }

    pub(super) fn attempt(&self) -> &RotationAttemptIdentity {
        &self.attempt
    }

    pub(super) fn apply(&self, event: WarmEvent) {
        self.orders.send_if_modified(|order| {
            let next = order.transition(event);
            std::mem::replace(order, next) != next
        });
    }

    #[cfg(test)]
    pub(super) fn order(&self) -> WarmOrder {
        *self.orders.borrow()
    }

    /// The two halves for the candidate's socket tasks.
    pub(super) fn halves(&self, totals: &Arc<WarmTotals>) -> (WarmReading, WarmWriting) {
        let (epoch, generation) = (self.attempt.epoch, self.attempt.new_generation);
        let (progress, seen) = watch::channel(WarmProgress::default());
        let mut orders = self.orders.subscribe();
        // An order given before the socket opened must be seen too.
        orders.mark_changed();
        (
            WarmReading {
                receiver: WarmReceiver::new(epoch, generation),
                progress,
                totals: Arc::clone(totals),
            },
            WarmWriting {
                sender: WarmSender::new(epoch, generation),
                orders: Some(orders),
                progress: Some(seen),
                peer_acked: 0,
                clock: Instant::now(),
                totals: Arc::clone(totals),
            },
        )
    }
}

/// The reader's half. It lives as long as the socket: late filler may still
/// arrive after the commit, and is dropped.
pub(super) struct WarmReading {
    receiver: WarmReceiver,
    progress: watch::Sender<WarmProgress>,
    totals: Arc<WarmTotals>,
}

impl WarmReading {
    /// Whether this binary message was filler and has been dealt with.
    /// Invalid filler was not: the normal frame decode refuses it.
    pub(super) fn take(&mut self, message: &[u8]) -> bool {
        let before = self.receiver.received_bytes();
        let taken = match self.receiver.receive(message) {
            Ok(WarmRead::NotWarm) | Err(_) => false,
            Ok(WarmRead::Dropped) => true,
            Ok(WarmRead::Progress(progress)) => {
                self.progress.send_replace(progress);
                true
            }
        };
        let received = self.receiver.received_bytes() - before;
        if received > 0 {
            self.totals
                .bytes_received
                .fetch_add(received, Ordering::Relaxed);
        }
        taken
    }
}

/// How one filler write ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FillerWrite {
    Written,
    /// The carrier is closing. The message may be half written, so the
    /// socket must be dropped without a flush or a Close.
    Cancelled,
    /// The write failed or took too long. Drop the socket as well.
    Failed,
}

/// The writer's half. The writer drops it when it writes the first real
/// frame: the socket is an ordinary one from then on.
pub(super) struct WarmWriting {
    sender: WarmSender,
    /// `None` once the other side is gone.
    orders: Option<watch::Receiver<WarmOrder>>,
    progress: Option<watch::Receiver<WarmProgress>>,
    peer_acked: u64,
    clock: Instant,
    totals: Arc<WarmTotals>,
}

impl WarmWriting {
    /// Wait for a new order or new totals, and apply it. Dropping this future
    /// loses nothing. An error means the peer broke the filler rules.
    pub(super) async fn changed(&mut self) -> Result<(), WarmError> {
        tokio::select! {
            biased;
            order = next_value(&mut self.orders) => {
                match order {
                    Some(WarmOrder::Wait) => {}
                    Some(WarmOrder::Fill { bytes_per_second }) => {
                        self.sender.start(bytes_per_second);
                        self.totals.ramps_started.fetch_add(1, Ordering::Relaxed);
                    }
                    // Without an actor there is nobody to stop it later.
                    Some(WarmOrder::Stop) | None => self.sender.stop(),
                }
                Ok(())
            }
            progress = next_value(&mut self.progress) => {
                let Some(progress) = progress else {
                    // Without a reader no ACK can arrive.
                    self.sender.stop();
                    return Ok(());
                };
                self.peer_acked = progress.peer_acked;
                let running = self.sender.stats().finish.is_none();
                let observed = self.sender.observe(progress, self.now_ms());
                let stats = self.sender.stats();
                self.totals
                    .largest_round
                    .fetch_max(stats.largest_round, Ordering::Relaxed);
                if observed.is_err() {
                    self.sender.stop();
                } else if running && let Some(finish) = stats.finish {
                    self.totals.ramps_finished.fetch_add(1, Ordering::Relaxed);
                    if finish == WarmFinish::SlowRound {
                        self.totals.ramps_slow.fetch_add(1, Ordering::Relaxed);
                    }
                }
                observed
            }
        }
    }

    pub(super) fn wants_write(&self) -> bool {
        self.sender.wants_write()
    }

    /// Write one message. `closing` is cancelled when the carrier closes.
    pub(super) async fn write_one(
        &mut self,
        sink: &mut ClientSink,
        closing: &CancellationToken,
    ) -> FillerWrite {
        let before = self.sender.stats().sent_bytes;
        let Some(message) = self.sender.next_message(self.now_ms()) else {
            return FillerWrite::Written;
        };
        let write = async {
            #[cfg(test)]
            self.totals.hold.pass().await;
            sink.send(Message::Binary(message.into())).await
        };
        let written = tokio::select! {
            biased;
            () = closing.cancelled() => return FillerWrite::Cancelled,
            written = tokio::time::timeout(WARM_WRITE_LIMIT, write) => written,
        };
        if !matches!(written, Ok(Ok(()))) {
            return FillerWrite::Failed;
        }
        self.sender.written(self.now_ms());
        let sent = self.sender.stats().sent_bytes - before;
        self.totals.bytes_sent.fetch_add(sent, Ordering::Relaxed);
        FillerWrite::Written
    }

    /// Whether filler may still fill the socket's buffers, so that a graceful
    /// close could wait for a peer that has stopped reading.
    pub(super) fn may_block_close(&self) -> bool {
        self.sender.stats().sent_bytes > self.peer_acked
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// The next new value, or `None` once when the sender is gone. After that it
/// waits for ever.
async fn next_value<T: Copy>(source: &mut Option<watch::Receiver<T>>) -> Option<T> {
    let Some(receiver) = source.as_mut() else {
        return std::future::pending().await;
    };
    if receiver.changed().await.is_ok() {
        return Some(*receiver.borrow_and_update());
    }
    *source = None;
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_order_transition_table_is_exact() {
        const FILL: WarmOrder = WarmOrder::Fill {
            bytes_per_second: 7,
        };
        let allowed = |bytes_per_second| WarmEvent::Allowed { bytes_per_second };
        for (from, event, to) in [
            (WarmOrder::Wait, allowed(7), FILL),
            (
                WarmOrder::Wait,
                allowed(0),
                WarmOrder::Fill {
                    bytes_per_second: 0,
                },
            ),
            (WarmOrder::Wait, WarmEvent::Ended, WarmOrder::Stop),
            (FILL, allowed(9), FILL),
            (FILL, WarmEvent::Ended, WarmOrder::Stop),
            (WarmOrder::Stop, allowed(9), WarmOrder::Stop),
            (WarmOrder::Stop, WarmEvent::Ended, WarmOrder::Stop),
        ] {
            assert_eq!(from.transition(event), to, "{from:?} on {event:?}");
        }
    }
}
