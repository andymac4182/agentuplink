//! Poll acquisitions with the pool owner parked, without a network or sleeps.

use std::{
    pin::pin,
    sync::atomic::AtomicBool,
    task::{Context, Poll, Wake, Waker},
};

use tokio::{
    io::{DuplexStream, duplex},
    task::unconstrained,
};

use super::*;
use crate::{ConnectConfig, Fresh, Login};

struct Local(UnboundedSender<DuplexStream>);

impl Dial for Local {
    type Stream = DuplexStream;

    async fn dial(&self, _: Instant) -> Result<Self::Stream, Error> {
        let (stream, peer) = duplex(64);
        self.0.send(peer).unwrap();
        Ok(stream)
    }
}

struct Check;

impl Verify for Check {
    type Identity = ();

    async fn verify(&self, _: &mut Fresh<'_>) -> Result<(), Error> {
        Ok(())
    }
}

fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(unconstrained(future)).poll(&mut Context::from_waker(Waker::noop()))
}

struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

fn pending(future: impl Future) -> Arc<Woken> {
    let wake = Arc::new(Woken(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&wake));
    assert!(
        pin!(future)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    wake
}

type Pool = Leases<DuplexStream, ()>;

fn fixture(waiting: usize) -> (Pool, Owner<Check, Local>, UnboundedReceiver<DuplexStream>) {
    let (peers, peer) = unbounded_channel();
    let factory = Factory::new(
        Local(peers),
        Login::default(),
        Check,
        ConnectConfig::default(),
    );
    let config = LeaseConfig {
        waiting,
        ..LeaseConfig::default()
    };
    let (leases, owner) = Leases::pair(Arc::new(factory), config);
    (leases, owner, peer)
}

#[tokio::test(start_paused = true)]
async fn parked_owner_bounds_cancelled_acquisitions() {
    let (leases, mut owner, _peer) = fixture(1);
    let deadline = Instant::now() + Duration::from_secs(60);
    for _ in 0..1024 {
        // Poll once and cancel. The owner never gets to remove stale entries.
        assert!(poll_once(leases.lease(deadline)).is_pending());
    }
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
    let mut queued = 0;
    while let Poll::Ready(Some(want)) = poll_once(owner.incoming.recv()) {
        assert!(want.is_closed());
        queued += 1;
    }
    assert_eq!(queued, 1);
}

#[tokio::test(start_paused = true)]
async fn replacement_waiters_keep_their_order_when_two_slots_reopen() {
    let (leases, mut owner, _peer) = fixture(2);
    let deadline = Instant::now() + Duration::from_secs(60);
    for _ in 0..2 {
        assert!(poll_once(leases.lease(deadline)).is_pending());
    }
    let mut first = pin!(leases.lease(deadline));
    let mut second = pin!(leases.lease(deadline));
    assert!(poll_once(&mut first).is_pending());
    assert!(poll_once(&mut second).is_pending());
    for _ in 0..2 {
        let Poll::Ready(Some(stale)) = poll_once(owner.incoming.recv()) else {
            panic!("missing stale entry")
        };
        assert!(stale.is_closed());
    }
    // A later waiter can be polled first after the owner frees both slots.
    assert!(poll_once(&mut second).is_pending());
    assert!(poll_once(&mut first).is_pending());
    let Poll::Ready(Some(head)) = poll_once(owner.incoming.recv()) else {
        panic!("missing replacement")
    };
    head.send(Err(Error::refused("first"))).unwrap();
    assert!(
        matches!(poll_once(&mut first), Poll::Ready(Err(error)) if error == Error::refused("first"))
    );
    assert!(poll_once(&mut second).is_pending());
    drop(owner);
    assert!(
        matches!(poll_once(second), Poll::Ready(Err(error)) if error == Error::unsent(Kind::Closed, Stage::Lease))
    );
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_head_releases_its_turn_and_any_reserved_space() {
    for assigned in [false, true] {
        let (leases, mut owner, _peer) = fixture(2);
        let deadline = Instant::now() + Duration::from_secs(60);
        for _ in 0..2 {
            assert!(poll_once(leases.lease(deadline)).is_pending());
        }
        let mut head = Box::pin(leases.lease(deadline));
        let mut next = Box::pin(leases.lease(deadline));
        let head_wake = pending(&mut head);
        let next_wake = pending(&mut next);
        if assigned {
            assert!(
                matches!(poll_once(owner.incoming.recv()), Poll::Ready(Some(stale)) if stale.is_closed())
            );
        }
        assert_eq!(head_wake.0.load(Ordering::Acquire), assigned);
        assert!(!next_wake.0.load(Ordering::Acquire));
        drop(head);
        assert!(next_wake.0.load(Ordering::Acquire));
        // The real owner discards the rest and serves the new head.
        let worker = tokio::spawn(owner.run());
        drop(next.await.unwrap());
        assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
        drop(leases);
        worker.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn owner_loss_wakes_the_full_mailbox_and_the_line_behind_it() {
    let (leases, owner, _peer) = fixture(2);
    let deadline = Instant::now() + Duration::from_secs(60);
    for _ in 0..2 {
        assert!(poll_once(leases.lease(deadline)).is_pending());
    }
    let mut head = pin!(leases.lease(deadline));
    let mut next = pin!(leases.lease(deadline));
    let wakes = [pending(&mut head), pending(&mut next)];
    assert!(
        matches!(poll_once(leases.lease(deadline)), Poll::Ready(Err(error)) if matches!(error.kind(), Kind::Refused(_)))
    );
    assert!(wakes.iter().all(|wake| !wake.0.load(Ordering::Acquire)));
    drop(owner);
    assert!(wakes.iter().all(|wake| wake.0.load(Ordering::Acquire)));
    // The second caller must not depend on the first getting polled.
    for result in [
        poll_once(next),
        poll_once(head),
        poll_once(leases.lease(deadline)),
    ] {
        assert!(
            matches!(result, Poll::Ready(Err(error)) if error == Error::unsent(Kind::Closed, Stage::Lease))
        );
    }
    assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
    assert!(Instant::now() < deadline);
}

#[tokio::test(start_paused = true)]
async fn a_slot_reopening_at_the_deadline_cannot_publish_an_expired_request() {
    for reopen in [false, true] {
        let (leases, mut owner, _peer) = fixture(1);
        let delay = Duration::from_secs(1);
        let deadline = Instant::now() + delay;
        assert!(poll_once(leases.lease(deadline)).is_pending());
        let mut waits = pin!(leases.lease(deadline));
        assert!(poll_once(&mut waits).is_pending());
        tokio::time::advance(delay).await;
        if reopen {
            assert!(
                matches!(poll_once(owner.incoming.recv()), Poll::Ready(Some(stale)) if stale.is_closed())
            );
        }
        assert!(
            matches!(poll_once(waits), Poll::Ready(Err(error)) if error == Error::unsent(Kind::TimedOut, Stage::Lease))
        );
        if !reopen {
            assert!(
                matches!(poll_once(owner.incoming.recv()), Poll::Ready(Some(stale)) if stale.is_closed())
            );
        }
        assert!(poll_once(owner.incoming.recv()).is_pending());
        assert_eq!(leases.waiters.count.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn extreme_waiting_limits_keep_their_admission_rules() {
    let deadline = Instant::now() + Duration::from_secs(60);
    let (none, mut owner, _peer) = fixture(0);
    assert!(
        matches!(poll_once(none.lease(deadline)), Poll::Ready(Err(error)) if matches!(error.kind(), Kind::Refused(_)))
    );
    assert!(poll_once(owner.incoming.recv()).is_pending());
    let (many, mut owner, _peer) = fixture(usize::MAX);
    assert!(poll_once(many.lease(deadline)).is_pending());
    assert!(
        matches!(poll_once(owner.incoming.recv()), Poll::Ready(Some(stale)) if stale.is_closed())
    );
}
