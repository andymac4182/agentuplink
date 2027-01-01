//! Hold the caller and the owner at different points on a paused clock.

use super::*;
use tokio::time::advance;

const DELAY: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_nanos(1);

#[track_caller]
fn timed_out(answer: Poll<Answer<DuplexStream, ()>>) {
    let Poll::Ready(Err(error)) = answer else {
        panic!("expected lease timeout, got {answer:?}");
    };
    assert_eq!(error, Error::unsent(Kind::TimedOut, Stage::Lease));
}

#[track_caller]
fn original(answer: Poll<Answer<DuplexStream, ()>>) {
    let Poll::Ready(Ok(lease)) = answer else {
        panic!("expected the returned connection, got {answer:?}");
    };
    assert_eq!(lease.connection.as_ref().unwrap().generation(), 1);
}

async fn unpolled_head(elapsed: Duration) {
    let (leases, mut owner, _peers) = pool(2, 1);
    let held = checkout(&leases, &mut owner).await;
    let deadline = Instant::now() + DELAY;
    let mut first = pin!(leases.lease(deadline));
    let mut second = pin!(leases.lease(deadline + DELAY));
    assert!(poll_once(&mut first).is_pending());
    assert!(poll_once(&mut second).is_pending());
    let mut owner = pin!(owner.run());
    assert!(poll_once(&mut owner).is_pending());
    advance(elapsed).await;
    drop(held);
    assert!(poll_once(&mut owner).is_pending());
    // Neither caller has polled since admission. Take both observations
    // before dropping any answer and without another owner poll.
    let later = poll_once(second);
    let earlier = poll_once(first);
    timed_out(earlier);
    original(later);
}

#[tokio::test(start_paused = true)]
async fn the_unpolled_head_expires_at_equality() {
    unpolled_head(DELAY).await;
}

#[tokio::test(start_paused = true)]
async fn the_unpolled_head_expires_past_the_deadline() {
    unpolled_head(DELAY + TICK).await;
}

#[tokio::test(start_paused = true)]
async fn a_ready_connection_cannot_win_at_the_callers_deadline() {
    let (leases, mut owner, _peers) = pool(2, 1);
    let held = checkout(&leases, &mut owner).await;
    let deadline = Instant::now() + DELAY;
    let mut first = pin!(leases.lease(deadline));
    let mut second = pin!(leases.lease(deadline + DELAY));
    let wake = pending(&mut first);
    assert!(poll_once(&mut second).is_pending());
    let mut owner = pin!(owner.run());
    assert!(poll_once(&mut owner).is_pending());
    drop(held);
    assert!(poll_once(&mut owner).is_pending());
    assert!(wake.0.load(Ordering::Acquire));
    assert!(poll_once(&mut second).is_pending());
    advance(DELAY).await;
    timed_out(poll_once(first));
    assert!(poll_once(&mut owner).is_pending());
    original(poll_once(second));
}

#[tokio::test(start_paused = true)]
async fn the_head_still_wins_one_tick_before_expiry() {
    let (leases, mut owner, _peers) = pool(2, 1);
    let held = checkout(&leases, &mut owner).await;
    let deadline = Instant::now() + DELAY;
    let mut first = pin!(leases.lease(deadline));
    let mut second = pin!(leases.lease(deadline + DELAY));
    assert!(poll_once(&mut first).is_pending());
    assert!(poll_once(&mut second).is_pending());
    let mut owner = pin!(owner.run());
    assert!(poll_once(&mut owner).is_pending());
    advance(DELAY - TICK).await;
    drop(held);
    assert!(poll_once(&mut owner).is_pending());
    assert!(poll_once(&mut second).is_pending());
    original(poll_once(first));
    assert!(poll_once(&mut owner).is_pending());
    original(poll_once(second));
}

#[tokio::test(start_paused = true)]
async fn a_blocked_owner_wakes_for_expiry_behind_the_head_and_for_cancellation() {
    let (leases, mut owner, _peers) = pool(2, 1);
    let _held = checkout(&leases, &mut owner).await;
    let deadline = Instant::now() + DELAY;
    let mut first = Box::pin(leases.lease(deadline + DELAY));
    let mut second = pin!(leases.lease(deadline));
    assert!(poll_once(&mut first).is_pending());
    assert!(poll_once(&mut second).is_pending());
    let mut owner = pin!(owner.run());
    let wake = pending(&mut owner);
    assert!(!wake.0.load(Ordering::Acquire));
    // No caller poll, connection return, new request or factory activity.
    // Tokio's timer wheel can round the wake to the next millisecond.
    advance(DELAY + Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert!(wake.0.load(Ordering::Acquire));
    let wake = pending(&mut owner);
    assert!(!wake.0.load(Ordering::Acquire));
    drop(first);
    assert!(wake.0.load(Ordering::Acquire));
    assert!(poll_once(&mut owner).is_pending());
    timed_out(poll_once(second));
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn a_blocked_owner_removes_dead_and_expired_waiters_without_a_return() {
    let (leases, mut owner, _peers) = pool(3, 1);
    let _held = checkout(&leases, &mut owner).await;
    let deadline = Instant::now() + DELAY;
    let mut first = pin!(leases.lease(deadline + DELAY));
    let mut second = pin!(leases.lease(deadline));
    let mut third = Box::pin(leases.lease(deadline + DELAY));
    assert!(poll_once(&mut first).is_pending());
    assert!(poll_once(&mut second).is_pending());
    assert!(poll_once(&mut third).is_pending());
    for _ in 0..3 {
        owner.line.push_back(owner.incoming.recv().await.unwrap());
    }
    drop(third);
    advance(DELAY).await;
    assert_eq!(owner.serve(), Some(deadline + DELAY));
    assert_eq!(owner.line.len(), 1);
    assert!(owner.making.is_empty());
    timed_out(poll_once(second));
    assert!(poll_once(&mut first).is_pending());
    drop(owner);
    assert!(
        matches!(poll_once(first), Poll::Ready(Err(e)) if e == Error::unsent(Kind::Closed, Stage::Lease))
    );
}

#[tokio::test(start_paused = true)]
async fn an_expired_waiter_cannot_consume_the_next_connection_error() {
    let (leases, mut owner, _peers) = pool(2, 2);
    let _held = checkout(&leases, &mut owner).await;
    let deadline = Instant::now() + DELAY;
    let mut first = pin!(leases.lease(deadline));
    let mut second = pin!(leases.lease(deadline + DELAY));
    assert!(poll_once(&mut first).is_pending());
    assert!(poll_once(&mut second).is_pending());
    for _ in 0..2 {
        owner.line.push_back(owner.incoming.recv().await.unwrap());
    }
    advance(DELAY).await;
    let error = Error::unsent(Kind::Closed, Stage::Connect);
    owner.fail(&error);
    timed_out(poll_once(first));
    advance(DELAY).await;
    assert!(matches!(poll_once(second), Poll::Ready(Err(e)) if e == error));
    assert!(owner.line.is_empty());
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_ready_acquisition_returns_exactly_one_connection() {
    let (leases, mut owner, mut peers) = pool(2, 1);
    let held = checkout(&leases, &mut owner).await;
    let _peer = peers.try_recv().unwrap();
    let deadline = Instant::now() + DELAY;
    let mut first = Box::pin(leases.lease(deadline));
    let mut second = pin!(leases.lease(deadline));
    let ready = pending(&mut first);
    assert!(poll_once(&mut second).is_pending());
    let mut owner = pin!(owner.run());
    assert!(poll_once(&mut owner).is_pending());
    drop(held);
    assert!(poll_once(&mut owner).is_pending());
    assert!(ready.0.load(Ordering::Acquire));
    assert!(poll_once(&mut second).is_pending());
    drop(first);
    assert!(poll_once(&mut owner).is_pending());
    original(poll_once(second));
    assert!(poll_once(&mut owner).is_pending());
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
    assert!(peers.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn skipping_an_expired_waiter_does_not_restart_an_idle_connection() {
    let (leases, mut owner, _peers) = pool(1, 1);
    let deadline = Instant::now() + DELAY;
    let connection = owner.factory.connect(deadline).await.unwrap();
    let since = Instant::now();
    owner.rest(Some(Box::new(connection)));
    let mut first = pin!(leases.lease(deadline));
    assert!(poll_once(&mut first).is_pending());
    owner.line.push_back(owner.incoming.recv().await.unwrap());
    advance(DELAY).await;
    assert!(owner.serve().is_none());
    assert_eq!(owner.idle.front().unwrap().0, since);
    assert_eq!(owner.in_use, 0);
    assert!(owner.making.is_empty());
    timed_out(poll_once(first));
}
