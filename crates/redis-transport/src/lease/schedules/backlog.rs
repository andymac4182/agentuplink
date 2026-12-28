//! Count the owner's line and the mailbox on either side of a service pass.

use super::*;
use crate::Sent;

type LocalOwner = Owner<Check, Local>;

fn counts(owner: &LocalOwner) -> (usize, usize, usize) {
    (
        owner.waiters.count.load(Ordering::Relaxed),
        owner.line.len(),
        owner.incoming.queued(),
    )
}

// Step the incoming arm of Owner::run. Choose it deterministically when
// cancellation is ready too, and stop immediately before Owner::serve.
fn receive_first(owner: &mut LocalOwner) {
    let received = poll_once(async {
        tokio::select! {
            biased;
            want = owner.incoming.recv() => want,
            () = owner.waiters.cancelled.notified(), if !owner.line.is_empty() => {
                panic!("missing ready acquisition")
            }
        }
    });
    let Poll::Ready(Some(want)) = received else {
        panic!("expected a published acquisition")
    };
    owner.line.push_back(want);
}

#[tokio::test(start_paused = true)]
async fn one_waiting_place_can_hold_three_physical_entries_before_service() {
    let (leases, mut owner, mut peers) = pool(1, 1);
    let held = checkout(&leases, &mut owner).await;
    let mut peer = peers.try_recv().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);

    let mut a = Box::pin(leases.lease(deadline));
    assert!(poll_once(&mut a).is_pending());
    receive_first(&mut owner);
    assert_eq!(owner.serve(), Some(deadline));
    assert_eq!(counts(&owner), (1, 1, 0));
    drop(a);
    assert_eq!(counts(&owner), (0, 1, 0));

    let mut b = Box::pin(leases.lease(deadline));
    assert!(poll_once(&mut b).is_pending());
    assert_eq!(counts(&owner), (1, 1, 1));
    drop(b);
    receive_first(&mut owner);
    assert_eq!(counts(&owner), (0, 2, 0));
    assert!(owner.line.iter().all(Want::is_closed));

    // The owner is preempted after appending B. C can use the freed
    // mailbox slot while both cancelled entries are still on the line.
    let mut c = Box::pin(leases.lease(deadline));
    assert!(poll_once(&mut c).is_pending());
    assert_eq!(counts(&owner), (1, 2, 1));
    assert!(leases.wants.try_reserve().is_none());
    let Poll::Ready(Err(error)) = poll_once(leases.lease(deadline)) else {
        panic!("C holds the only admission")
    };
    assert!(matches!(error.kind(), Kind::Refused(_)));
    assert_eq!((error.stage(), error.sent()), (Stage::Lease, Sent::No));
    assert_eq!(counts(&owner), (1, 2, 1));

    // Finish B's turn before receiving C. A and B left one coalesced
    // wake. Consuming it after C is collected still keeps C in line.
    assert_eq!(owner.serve(), None);
    assert_eq!(counts(&owner), (1, 0, 1));
    receive_first(&mut owner);
    assert_eq!(owner.serve(), Some(deadline));
    assert!(poll_once(owner.waiters.cancelled.notified()).is_ready());
    assert_eq!(owner.serve(), Some(deadline));
    assert!(poll_once(owner.waiters.cancelled.notified()).is_pending());
    assert_eq!(counts(&owner), (1, 1, 0));
    assert_eq!(owner.in_use, 1);
    assert!(owner.making.is_empty());

    // Resume the real loop. Assignment leaves C charged until receipt.
    let mut owner = Box::pin(owner.run());
    drop(held);
    assert!(poll_once(&mut owner).is_pending());
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 1);
    let Poll::Ready(Ok(lease)) = poll_once(c) else {
        panic!("the surviving caller did not receive the return")
    };
    assert_eq!(lease.connection.as_ref().unwrap().generation(), 1);
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
    assert!(peers.try_recv().is_err());
    drop((lease, leases));
    assert!(poll_once(owner).is_ready());
    expect_eof(&mut peer);
}

#[tokio::test(start_paused = true)]
async fn repeated_cancellation_cannot_grow_a_full_line_and_mailbox_between_sweeps() {
    for waiting in [1, 3] {
        let (leases, mut owner, mut peers) = pool(waiting, 1);
        let held = checkout(&leases, &mut owner).await;
        let mut peer = peers.try_recv().unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut callers = Vec::new();
        for n in 1..=waiting {
            let mut caller = Box::pin(leases.lease(deadline));
            assert!(poll_once(&mut caller).is_pending());
            callers.push(caller);
            receive_first(&mut owner);
            assert_eq!(owner.serve(), Some(deadline));
            assert_eq!(counts(&owner), (n, n, 0));
        }
        drop(callers);
        for _ in 0..waiting {
            assert!(poll_once(leases.lease(deadline)).is_pending());
        }
        assert_eq!(counts(&owner), (0, waiting, waiting));
        receive_first(&mut owner);
        assert!(owner.line.iter().all(Want::is_closed));
        // Only the first cancellation can leave another posted message.
        // Later callers can leave the turn but cannot grow either queue.
        for _ in 0..32 {
            assert!(poll_once(leases.lease(deadline)).is_pending());
            assert_eq!(counts(&owner), (0, waiting + 1, waiting));
        }
        let mut replacement = Box::pin(leases.lease(deadline));
        let wake = pending(&mut replacement);
        assert_eq!(counts(&owner), (1, waiting + 1, waiting));
        assert_eq!(owner.serve(), None);
        assert_eq!(counts(&owner), (1, 0, waiting));
        assert!(!wake.0.load(Ordering::Acquire));

        // Only a receive opens space. Sweep each abandoned message
        // before collecting the next, just as the owner loop does.
        receive_first(&mut owner);
        assert!(wake.0.load(Ordering::Acquire));
        assert!(poll_once(&mut replacement).is_pending());
        assert_eq!(counts(&owner), (1, 1, waiting));
        assert_eq!(owner.serve(), None);
        for _ in 1..waiting {
            receive_first(&mut owner);
            assert_eq!(owner.serve(), None);
        }
        receive_first(&mut owner);
        assert_eq!(owner.serve(), Some(deadline));
        assert_eq!(counts(&owner), (1, 1, 0));
        drop(replacement);
        assert!(poll_once(owner.waiters.cancelled.notified()).is_ready());
        assert_eq!(owner.serve(), None);
        assert_eq!(counts(&owner), (0, 0, 0));
        assert!(leases.wants.try_reserve().is_some());
        assert_eq!(owner.in_use, 1);
        assert!(owner.making.is_empty());
        drop(held);
        assert_eq!(owner.returned.queued(), 1);
        drop(owner);
        expect_eof(&mut peer);
    }
}
