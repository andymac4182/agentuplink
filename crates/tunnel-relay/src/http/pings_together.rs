//! Nearby heartbeats share a wake-up time, never a queue or a writer.
//! Each admitted socket still owns one timer. A cancelled wait leaves the
//! deadline in the socket, and disconnect drops it with no unregister race.

use std::{
    future::poll_fn,
    pin::Pin,
    sync::OnceLock,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::time::{Instant, Sleep, sleep_until};

pub(super) const ROUND: Duration = Duration::from_millis(50);

pub(super) struct PingTicker {
    timer: Pin<Box<Sleep>>,
    period: Duration,
    // The first control deadline itself is exact, even though its repeating
    // phase is rounded. After that these two deadlines agree.
    phase: Instant,
}

impl PingTicker {
    pub(super) fn new(first: Duration, period: Duration) -> Self {
        let now = Instant::now();
        let due = now + first;
        let round = in_round(due, period);
        // LOSS-05 arms the control socket at exactly one second. Start
        // grouping that socket on its second Ping. Data and peer timers
        // already start one full period out and can share their first turn.
        let start = if first == period { round } else { due };
        Self {
            timer: Box::pin(sleep_until(start)),
            period,
            phase: round,
        }
    }

    pub(super) async fn tick(&mut self) -> Instant {
        poll_fn(|cx| self.poll_tick(cx)).await
    }

    pub(super) fn poll_tick(&mut self, cx: &mut Context<'_>) -> Poll<Instant> {
        ready!(self.timer.as_mut().poll(cx));
        let due = self.timer.deadline();
        self.reschedule(Instant::now());
        Poll::Ready(due)
    }

    /// A write can finish much later than its tick. An urgent reconnect
    /// probe can also finish without ever polling the periodic timer.
    pub(super) fn sent(&mut self) {
        let now = Instant::now();
        if self.timer.deadline() < now + (self.period - self.period / 2) {
            self.reschedule(now);
        }
    }

    fn reschedule(&mut self, now: Instant) {
        self.phase = next_round(self.phase, self.period, now);
        self.timer.as_mut().reset(self.phase);
    }
}

/// Skip missed periods in constant time. If the next turn is too close,
/// move it by half a period, keeping the offset within that half. Rounding
/// every late socket from `now` instead would collapse half a fleet onto
/// one deadline after a node-wide stall. Keep the exact fractional peer
/// period even when it isn't a whole number of rounds.
fn next_round(phase: Instant, period: Duration, now: Instant) -> Instant {
    let mut next = phase;
    if next <= now {
        next += period;
        if next <= now {
            let late = (now - next).as_nanos() % period.as_nanos();
            let late = Duration::from_nanos(u64::try_from(late).expect("period at most 10s"));
            next = now + (period - late);
        }
    }
    let half = period / 2;
    if next - now < period - half {
        next += half;
    }
    next
}

/// Round down by less than 50 ms. Don't squeeze short test timers into an
/// immediate tick. The only shared state is an immutable origin. A separate
/// runtime with a paused clock can be on either side of it.
fn in_round(due: Instant, period: Duration) -> Instant {
    if period < ROUND * 2 {
        return due;
    }
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    let origin = *ORIGIN.get_or_init(Instant::now);
    let width = ROUND.as_nanos();
    let early = if due >= origin {
        (due - origin).as_nanos() % width
    } else {
        (width - (origin - due).as_nanos() % width) % width
    };
    due - Duration::from_nanos(u64::try_from(early).expect("less than 50ms"))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        future::{pending, ready},
    };

    use futures_util::{FutureExt, stream};
    use tokio::{sync::mpsc, time::advance};
    use tokio_util::sync::CancellationToken;

    use super::super::{
        ControlLiveness, DEVICE_CONTROL_PING_INTERVAL as PERIOD, DeviceControlEvent, FIRST_PING,
        Message, PeerControlEvent, TaskClosureCause, control_ping_ticker, data_keepalive_ticker,
        next_device_control_event, next_peer_control_event, peer_control_ping_ticker,
        peer_keepalive_ticker, ping_sent, unless_ended, write_while_alive,
    };
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn scattered_admissions_share_rounds_after_the_arming_ping() {
        let mut sockets = Vec::new();
        for _ in 0..200 {
            advance(Duration::from_micros(700)).await;
            sockets.push((
                Instant::now(),
                control_ping_ticker(),
                data_keepalive_ticker(),
            ));
        }
        for (admitted, control, _) in &mut sockets {
            assert_eq!(control.tick().await, *admitted + FIRST_PING);
        }
        let mut rounds = BTreeSet::new();
        for (admitted, _, data) in &mut sockets {
            let due = *admitted + PERIOD;
            let first = data.tick().await;
            assert!(due - ROUND < first && first <= due);
            rounds.insert(first);
        }
        // 140 ms of admissions, across either three or four 50 ms rounds.
        assert!((3..=4).contains(&rounds.len()));
        for (_, control, data) in &mut sockets {
            let second = control.tick().await;
            assert!(rounds.contains(&(second - FIRST_PING)));
            assert_eq!(data.timer.deadline(), second - FIRST_PING + PERIOD);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_waits_and_disconnects_cannot_take_a_siblings_turn() {
        let mut sockets: Vec<_> = (0..512).map(|_| data_keepalive_ticker()).collect();
        let round = sockets[0].timer.deadline();
        for ticker in &mut sockets {
            // The other branch of a socket's select wins before the round.
            assert!(ticker.tick().now_or_never().is_none());
        }
        sockets.truncate(256);
        // One socket never polls again. Poll the others in reverse order.
        advance(PERIOD).await;
        let mut replacement = data_keepalive_ticker();
        assert!(replacement.tick().now_or_never().is_none());
        for ticker in sockets.iter_mut().skip(1).rev() {
            assert_eq!(ticker.tick().await, round);
            assert!(ticker.tick().now_or_never().is_none());
        }
        assert_eq!(replacement.tick().await, round + PERIOD);
        for ticker in sockets.iter_mut().skip(1) {
            assert_eq!(ticker.tick().await, round + PERIOD);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_repolled_wait_wakes_the_new_task_even_if_the_first_wait_was_cancelled() {
        let mut ticker = data_keepalive_ticker();
        let due = ticker.timer.deadline();
        // Register a different waker, cancel that wait, then hand the same
        // timer to a task which has no other reason to be polled.
        assert!(ticker.tick().now_or_never().is_none());
        let task = tokio::spawn(async move { ticker.tick().await });
        let woke = tokio::time::timeout_at(due + ROUND, task).await;
        assert_eq!(woke.expect("missed wake").expect("timer task"), due);
    }

    #[tokio::test(start_paused = true)]
    async fn missed_turns_keep_phase_without_a_burst_at_the_next_boundary() {
        let mut ticker = data_keepalive_ticker();
        let first = ticker.tick().await;
        let late = first + PERIOD * 5 + PERIOD / 4;
        advance(late - Instant::now()).await;
        assert_eq!(ticker.tick().await, first + PERIOD);
        assert_eq!(ticker.tick().await, first + PERIOD * 6);

        // A plain Skip interval could fire again one millisecond later.
        let boundary = first + PERIOD * 10;
        advance(boundary - Instant::now() - Duration::from_millis(1)).await;
        assert_eq!(ticker.tick().await, first + PERIOD * 7);
        advance(Duration::from_millis(2)).await;
        assert!(ticker.tick().now_or_never().is_none());
        assert_eq!(ticker.tick().await, boundary + PERIOD / 2);
    }

    #[test]
    fn a_common_stall_preserves_offsets_within_each_half_period() {
        let start = Instant::now();
        let resumed = start + PERIOD * 2;
        let mut rounds = BTreeMap::new();
        for slot in 0..200 {
            let phase = start + PERIOD + ROUND * slot;
            let next = next_round(phase, PERIOD, resumed);
            assert!((PERIOD / 2..=PERIOD).contains(&(next - resumed)));
            assert_eq!(next_round(next, PERIOD, next), next + PERIOD);
            // One hundred sockets shared each original round.
            *rounds.entry(next).or_insert(0_usize) += 100;
        }
        assert!(rounds.len() >= 100);
        assert_eq!(rounds.values().copied().sum::<usize>(), 20_000);
        assert_eq!(rounds.values().max(), Some(&200));
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_control_write_reconciles_the_timer_after_delivery() {
        let admitted = Instant::now();
        let mut liveness = ControlLiveness::new(admitted);
        let mut pings = control_ping_ticker();
        let mut quiet = stream::pending::<Result<Message, ()>>();
        let check = crate::silence::SilenceCheck::default();
        advance(Duration::from_millis(5_900)).await;
        let event = next_device_control_event(
            &mut quiet,
            &mut liveness,
            &mut pings,
            check.asked(),
            pending::<()>(),
        )
        .await;
        assert!(matches!(event, DeviceControlEvent::Ping));
        let write = sleep_until(admitted + Duration::from_secs(11));
        assert_eq!(
            write_while_alive(write, &mut liveness, &check).await,
            Some(())
        );
        ping_sent(&mut pings);
        let sent = Instant::now();
        assert_eq!(sent, admitted + Duration::from_secs(11));
        assert!(pings.tick().now_or_never().is_none());
        assert!((PERIOD / 2..=PERIOD).contains(&(pings.tick().await - sent)));
        assert_eq!(
            liveness.deadline(),
            admitted + super::super::DEVICE_CONTROL_IDLE_TIMEOUT
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_probe_covers_a_simultaneous_tick_without_delaying_the_answer() {
        let check = crate::silence::SilenceCheck::default();
        let mut quiet = stream::pending::<Result<Message, ()>>();
        let mut liveness = ControlLiveness::new(Instant::now());
        let mut pings = control_ping_ticker();
        advance(FIRST_PING).await;
        check.ask();
        let asked = Instant::now();
        let event = next_device_control_event(
            &mut quiet,
            &mut liveness,
            &mut pings,
            check.asked(),
            ready(7),
        )
        .await;
        assert!(matches!(event, DeviceControlEvent::Ping));
        assert_eq!(liveness.deadline(), asked + crate::silence::ANSWER_WITHIN);
        ping_sent(&mut pings);
        let event = next_device_control_event(
            &mut quiet,
            &mut liveness,
            &mut pings,
            check.asked(),
            ready(7),
        )
        .await;
        assert!(matches!(event, DeviceControlEvent::Outbound(7)));
        let event = next_device_control_event(
            &mut quiet,
            &mut liveness,
            &mut pings,
            check.asked(),
            pending::<()>(),
        )
        .await;
        assert!(matches!(event, DeviceControlEvent::IdleTimeout));
        assert_eq!(Instant::now(), asked + crate::silence::ANSWER_WITHIN);
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_probe_or_owed_ping_consumes_the_coincident_periodic_turn() {
        for owed in [false, true] {
            let idle = Duration::from_secs(1);
            let period = idle / 3;
            let deadline = Instant::now() + idle;
            let mut pings = peer_control_ping_ticker(idle);
            advance(Duration::from_millis(334)).await;
            let event = next_peer_control_event(
                pending::<()>(),
                ready(()),
                ready(7),
                &mut pings,
                (deadline, owed),
            )
            .await;
            assert!(matches!(
                (owed, event),
                (false, PeerControlEvent::Asked) | (true, PeerControlEvent::Ping)
            ));
            ping_sent(&mut pings);
            let sent = Instant::now();
            let event = next_peer_control_event(
                pending::<()>(),
                pending(),
                ready(7),
                &mut pings,
                (deadline, false),
            )
            .await;
            assert!(matches!(event, PeerControlEvent::Outbound(7)));
            assert!((period / 2..=period).contains(&(pings.tick().await - sent)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn local_data_waits_after_a_stalled_ping_and_abandons_a_cancelled_write() {
        let mut pings = data_keepalive_ticker();
        let ended = CancellationToken::new();
        let mut abandoned = false;
        let first = pings.tick().await;
        let write = async {
            sleep_until(first + PERIOD - Duration::from_millis(1)).await;
            Ok(())
        };
        unless_ended(&ended, &mut abandoned, write).await.unwrap();
        assert!(!abandoned);
        ping_sent(&mut pings);
        let sent = Instant::now();
        assert!((PERIOD / 2..=PERIOD).contains(&(pings.tick().await - sent)));
        ended.cancel();
        assert!(matches!(
            unless_ended::<()>(&ended, &mut abandoned, pending()).await,
            Err(TaskClosureCause::ServerClose)
        ));
        assert!(abandoned);
    }

    #[tokio::test(start_paused = true)]
    async fn peer_timers_keep_the_fractional_period_and_never_start_immediately() {
        for idle in [Duration::from_secs(1), Duration::from_secs(60)] {
            let period = PERIOD.min(idle / 3);
            let due = Instant::now() + period;
            let mut control = peer_control_ping_ticker(idle);
            let mut data = peer_keepalive_ticker(idle);
            let first = control.tick().await;
            assert!(due - ROUND < first && first <= due);
            assert_eq!(data.tick().await, first);
            assert_eq!(control.tick().await, first + period);
            assert_eq!(data.tick().await, first + period);
        }
        for nanos in [1, 2, 3, 15_000_000] {
            let idle = Duration::from_nanos(nanos);
            let due = Instant::now() + (idle / 3).max(Duration::from_nanos(1));
            assert_eq!(peer_control_ping_ticker(idle).timer.deadline(), due);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_keeps_its_item_and_a_disconnect_beats_a_due_ping() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(7).unwrap();
        let mut liveness = ControlLiveness::new(Instant::now());
        let mut pings = control_ping_ticker();
        advance(FIRST_PING).await;
        let mut quiet = stream::pending::<Result<Message, ()>>();
        let event =
            next_device_control_event(&mut quiet, &mut liveness, &mut pings, pending(), rx.recv())
                .await;
        assert!(matches!(event, DeviceControlEvent::Ping));
        assert_eq!(tx.capacity(), 0);
        let event =
            next_device_control_event(&mut quiet, &mut liveness, &mut pings, pending(), rx.recv())
                .await;
        assert!(matches!(event, DeviceControlEvent::Outbound(Some(7))));
        assert_eq!(tx.capacity(), 1);

        advance(PERIOD).await;
        let mut closed = stream::empty::<Result<Message, ()>>();
        let event =
            next_device_control_event(&mut closed, &mut liveness, &mut pings, pending(), rx.recv())
                .await;
        assert!(matches!(event, DeviceControlEvent::Device(None)));
        drop(pings);
        let mut replacement = control_ping_ticker();
        let fresh = Instant::now() + FIRST_PING;
        assert_eq!(replacement.tick().await, fresh);
    }
}
