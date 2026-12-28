use super::{Command, queue_maintenance_tick};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{mpsc, oneshot};

#[tokio::test]
async fn maintenance_ticks_coalesce_until_the_actor_finishes_one() {
    let (tx, mut rx) = mpsc::channel(2);
    let pending = AtomicBool::new(false);

    assert!(queue_maintenance_tick(&tx, &pending).await);
    assert!(pending.load(Ordering::Acquire));
    assert!(matches!(rx.try_recv(), Ok(Command::Tick)));

    // The actor has dequeued the tick but has not finished it yet.  A
    // timer wake must not queue a second tick beside the first one.
    assert!(queue_maintenance_tick(&tx, &pending).await);
    assert!(rx.try_recv().is_err());

    // This is the actor's completion edge.  The next interval wake may
    // now enqueue exactly one replacement tick.
    pending.store(false, Ordering::Release);
    assert!(queue_maintenance_tick(&tx, &pending).await);
    assert!(matches!(rx.try_recv(), Ok(Command::Tick)));
}

#[tokio::test]
async fn a_full_command_queue_does_not_stick_the_tick_pending_bit() {
    let (tx, mut rx) = mpsc::channel(1);
    let (shutdown, _done) = oneshot::channel();
    assert!(tx.try_send(Command::Shutdown(shutdown)).is_ok());
    let pending = AtomicBool::new(false);

    // Waiting for one bounded permit preserves FIFO progress when
    // ordinary commands keep the queue full across timer intervals.
    let wait = queue_maintenance_tick(&tx, &pending);
    tokio::pin!(wait);
    assert!(futures_util::poll!(&mut wait).is_pending());
    assert!(!pending.load(Ordering::Acquire));
    assert!(matches!(rx.try_recv(), Ok(Command::Shutdown(_))));
    assert!(wait.await);
    assert!(pending.load(Ordering::Acquire));
    assert!(matches!(rx.try_recv(), Ok(Command::Tick)));
}

#[tokio::test]
async fn cancelling_a_woken_tick_returns_the_permit_and_leaves_the_next_tick_armed() {
    let (tx, mut rx) = mpsc::channel(1);
    let (shutdown, _done) = oneshot::channel();
    assert!(tx.try_send(Command::Shutdown(shutdown)).is_ok());
    let pending = AtomicBool::new(false);

    // Free the slot, then cancel the reservation before the ticker
    // polls again. No tick has been committed to the actor yet.
    {
        let wait = queue_maintenance_tick(&tx, &pending);
        tokio::pin!(wait);
        assert!(futures_util::poll!(&mut wait).is_pending());
        assert!(matches!(rx.try_recv(), Ok(Command::Shutdown(_))));
    }
    assert!(!pending.load(Ordering::Acquire));
    assert_eq!(tx.capacity(), 1);
    assert!(queue_maintenance_tick(&tx, &pending).await);
    assert!(pending.load(Ordering::Acquire));
    assert!(matches!(rx.try_recv(), Ok(Command::Tick)));
}

#[tokio::test]
async fn a_closed_actor_channel_stops_the_ticker_without_leaving_state() {
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    let pending = AtomicBool::new(false);

    assert!(!queue_maintenance_tick(&tx, &pending).await);
    assert!(!pending.load(Ordering::Acquire));
}
