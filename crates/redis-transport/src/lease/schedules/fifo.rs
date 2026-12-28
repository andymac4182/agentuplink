//! The first poll of an acquisition can be the last poll of a Tokio turn.

use super::*;
use tokio::task::coop;

async fn exhaust_budget() {
    for _ in 0..1024 {
        if !coop::has_budget_remaining() {
            return;
        }
        coop::consume_budget().await;
    }
    panic!("expected a budgeted Tokio task")
}

fn fill(leases: &Pool, deadline: Instant) {
    for _ in 0..2 {
        assert!(poll_once(leases.lease(deadline)).is_pending());
    }
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
    assert!(leases.wants.try_reserve().is_none());
}

fn free_slot(owner: &mut Owner<Check, Local>) {
    assert!(matches!(
        poll_once(owner.incoming.recv()),
        Poll::Ready(Some(stale)) if stale.is_closed()
    ));
}

enum Schedule {
    Head,
    BehindCancelledHead,
    OverlappingPolls,
}

async fn check_order(schedule: Schedule) {
    let (mut leases, mut owner, _peer) = fixture(2);
    let deadline = Instant::now() + Duration::from_secs(60);
    fill(&leases, deadline);
    let overlap = matches!(schedule, Schedule::OverlappingPolls);
    leases.pause_before_slot = overlap;
    let earlier = matches!(schedule, Schedule::BehindCancelledHead).then(|| {
        let mut earlier = Box::pin(leases.lease(deadline));
        assert!(poll_once(&mut earlier).is_pending());
        earlier
    });
    let mut a = pin!(leases.lease(deadline));
    let mut b = pin!(leases.lease(deadline));
    if overlap {
        // Pause at the boundary between the turn and the mailbox. The
        // old fast path let both callers see a free turn. A goes first
        // both here and on resuming.
        assert!(poll_once(&mut a).is_pending());
        assert!(poll_once(&mut b).is_pending());
    }
    exhaust_budget().await;
    // Use the real task budget here. poll_once deliberately bypasses it.
    let _wake = pending(&mut a);
    assert!(!coop::has_budget_remaining());
    drop(earlier);
    assert_eq!(
        leases.waiters.count.load(Ordering::Relaxed),
        1 + usize::from(overlap)
    );
    assert_eq!(leases.waiters.turn.available_permits(), 0);
    free_slot(&mut owner);
    // B has budget and can see an empty slot before A gets another poll.
    assert!(poll_once(&mut b).is_pending());
    free_slot(&mut owner);
    assert!(poll_once(&mut a).is_pending());
    assert!(poll_once(&mut b).is_pending());

    if overlap {
        // B reaches the test pause only after A publishes.
        assert!(poll_once(&mut b).is_pending());
    }
    let Poll::Ready(Some(mut head)) = poll_once(owner.incoming.recv()) else {
        panic!("missing first acquisition")
    };
    let first = Error::refused("first");
    head.send(Err(first.clone()));
    let later = poll_once(&mut b);
    let earlier = poll_once(a);
    assert!(
        matches!(&earlier, Poll::Ready(Err(error)) if *error == first),
        "first reply went out of order, A {earlier:?}, B {later:?}"
    );
    assert!(later.is_pending());
    let Poll::Ready(Some(mut next)) = poll_once(owner.incoming.recv()) else {
        panic!("missing second acquisition")
    };
    next.send(Err(Error::refused("second")));
    assert!(matches!(poll_once(b), Poll::Ready(Err(error)) if error == Error::refused("second")));
    assert!(poll_once(owner.incoming.recv()).is_pending());
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn the_first_publisher_keeps_its_turn_when_out_of_budget() {
    check_order(Schedule::Head).await;
}

#[tokio::test(start_paused = true)]
async fn an_exhausted_waiter_registers_before_the_previous_head_cancels() {
    check_order(Schedule::BehindCancelledHead).await;
}

#[tokio::test(start_paused = true)]
async fn an_overlapping_publisher_cannot_act_on_a_stale_free_turn() {
    check_order(Schedule::OverlappingPolls).await;
}

#[tokio::test(start_paused = true)]
async fn owner_loss_wakes_the_next_turn_even_while_the_first_publisher_is_paused() {
    let (leases, owner, _peer) = fixture(2);
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut paused = leases.clone();
    paused.pause_before_slot = true;
    let mut head = pin!(paused.lease(deadline));
    let mut next = pin!(leases.lease(deadline));
    assert!(poll_once(&mut head).is_pending());
    let wake = pending(&mut next);
    assert!(!wake.0.load(Ordering::Acquire));
    drop(owner);
    assert!(wake.0.load(Ordering::Acquire));
    for result in [poll_once(next), poll_once(head)] {
        assert!(
            matches!(result, Poll::Ready(Err(e)) if e == Error::unsent(Kind::Closed, Stage::Lease))
        );
    }
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
    assert!(Instant::now() < deadline);
}

#[tokio::test(start_paused = true)]
async fn losing_a_turn_before_reservation_advances_only_the_next_live_publisher() {
    for expire in [false, true] {
        let (leases, mut owner, _peer) = fixture(2);
        let delay = Duration::from_secs(1);
        let deadline = Instant::now() + delay;
        let mut paused = leases.clone();
        paused.pause_before_slot = true;
        let mut head = Box::pin(paused.lease(deadline));
        let mut next = pin!(leases.lease(deadline + delay));
        assert!(poll_once(&mut head).is_pending());
        let wake = pending(&mut next);
        assert!(poll_once(owner.incoming.recv()).is_pending());
        if expire {
            tokio::time::advance(delay).await;
            assert!(
                matches!(poll_once(head), Poll::Ready(Err(e)) if e == Error::unsent(Kind::TimedOut, Stage::Lease))
            );
        } else {
            drop(head);
        }
        assert!(wake.0.load(Ordering::Acquire));
        let mut last = pin!(leases.lease(deadline + delay));
        assert!(poll_once(&mut last).is_pending());
        assert!(poll_once(owner.incoming.recv()).is_pending());
        assert!(poll_once(&mut next).is_pending());
        assert!(poll_once(&mut last).is_pending());
        let Poll::Ready(Some(mut first)) = poll_once(owner.incoming.recv()) else {
            panic!("missing next acquisition")
        };
        first.send(Err(Error::refused("next")));
        assert!(matches!(poll_once(next), Poll::Ready(Err(e)) if e == Error::refused("next")));
        assert!(poll_once(&mut last).is_pending());
        drop(owner);
        assert!(
            matches!(poll_once(last), Poll::Ready(Err(e)) if e == Error::unsent(Kind::Closed, Stage::Lease))
        );
        assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
    }
}
