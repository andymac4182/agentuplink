//! Poll acquisitions and returns with the owner parked, without network I/O.

use std::{
    pin::pin,
    sync::atomic::AtomicBool,
    task::{Context, Poll, Wake, Waker},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    task::unconstrained,
};

use super::*;
use crate::{ConnectConfig, Fresh, Login};

mod backlog;
mod deadlines;
mod fifo;
mod transactions;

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
    pool(waiting, 2)
}

fn pool(
    waiting: usize,
    connections: usize,
) -> (Pool, Owner<Check, Local>, UnboundedReceiver<DuplexStream>) {
    let (peers, peer) = unbounded_channel();
    let factory = Factory::new(
        Local(peers),
        Login::default(),
        Check,
        ConnectConfig::default(),
    );
    let config = LeaseConfig {
        waiting,
        connections,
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
    let Poll::Ready(Some(mut head)) = poll_once(owner.incoming.recv()) else {
        panic!("missing replacement")
    };
    head.send(Err(Error::refused("first")));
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

#[track_caller]
fn expect_eof(peer: &mut DuplexStream) {
    assert!(matches!(poll_once(peer.read(&mut [0])), Poll::Ready(Ok(0))));
}

#[track_caller]
fn expect_ping(peer: &mut DuplexStream) {
    let mut frame = [0; 14];
    assert!(matches!(
        poll_once(peer.read_exact(&mut frame)),
        Poll::Ready(Ok(14))
    ));
    assert_eq!(&frame, b"*1\r\n$4\r\nPING\r\n");
}

async fn checkout(leases: &Pool, owner: &mut Owner<Check, Local>) -> Leased<DuplexStream, ()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut request = pin!(leases.lease(deadline));
    assert!(poll_once(&mut request).is_pending());
    let Poll::Ready(Some(want)) = poll_once(owner.incoming.recv()) else {
        panic!("no acquisition")
    };
    owner.line.push_back(want);
    let connection = owner.factory.connect(deadline).await.unwrap();
    owner.rest(Some(Box::new(connection)));
    assert!(owner.serve().is_none());
    request.await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_late_clean_return_closes_while_another_lease_is_still_live() {
    let (leases, mut owner, mut peers) = fixture(2);
    let mut a = checkout(&leases, &mut owner).await;
    let mut b = checkout(&leases, &mut owner).await;
    let mut first = peers.try_recv().unwrap();
    let mut second = peers.try_recv().unwrap();
    assert!(poll_once(first.read(&mut [0])).is_pending());
    assert!(poll_once(second.read(&mut [0])).is_pending());
    assert_eq!(owner.in_use, 2);

    // Drop the owner after A obtained permission, before it publishes.
    // B still holds its own return sender.
    a.before_return = Some(Box::new(move || drop(owner)));
    drop(a);
    let after_a = poll_once(first.read(&mut [0]));
    assert!(poll_once(second.read(&mut [0])).is_pending());
    // Losing the owner leaves B usable until its own return.
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut ping = Box::pin(b.run(Request::new("PING"), deadline));
    assert!(poll_once(&mut ping).is_pending());
    expect_ping(&mut second);
    assert!(matches!(
        poll_once(second.write_all(b"+PONG\r\n")),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(poll_once(ping), Poll::Ready(Ok(_))));
    drop(b);
    expect_eof(&mut second);
    expect_eof(&mut first);
    assert!(
        matches!(after_a, Poll::Ready(Ok(0))),
        "A stayed open until B dropped"
    );
}

#[tokio::test(start_paused = true)]
async fn an_already_queued_return_closes_before_a_late_publication() {
    let (leases, mut owner, mut peers) = fixture(2);
    let ready = checkout(&leases, &mut owner).await;
    let mut late = checkout(&leases, &mut owner).await;
    let mut first = peers.try_recv().unwrap();
    let mut second = peers.try_recv().unwrap();
    drop(ready);
    assert!(poll_once(first.read(&mut [0])).is_pending());
    late.before_return = Some(Box::new(move || {
        drop(owner);
        expect_eof(&mut first);
    }));
    drop(late);
    expect_eof(&mut second);
}

#[tokio::test(start_paused = true)]
async fn the_last_active_return_releases_both_late_connections() {
    let (leases, mut owner, mut peers) = pool(3, 3);
    let mut outer = checkout(&leases, &mut owner).await;
    let mut inner = checkout(&leases, &mut owner).await;
    let idle = checkout(&leases, &mut owner).await;
    let mut first = peers.try_recv().unwrap();
    let mut second = peers.try_recv().unwrap();
    let mut third = peers.try_recv().unwrap();
    // Both publishers have a slot when the owner goes away.
    inner.before_return = Some(Box::new(move || drop(owner)));
    outer.before_return = Some(Box::new(move || drop(inner)));
    drop(outer);
    expect_eof(&mut first);
    expect_eof(&mut second);
    assert!(poll_once(third.read(&mut [0])).is_pending());
    drop(idle);
    expect_eof(&mut third);
}

#[tokio::test(start_paused = true)]
async fn a_full_pool_has_room_for_every_clean_and_discarded_return() {
    for dirty_first in [false, true] {
        let (leases, mut owner, mut peers) = fixture(2);
        let clean = checkout(&leases, &mut owner).await;
        let mut dirty = checkout(&leases, &mut owner).await;
        let mut first = peers.try_recv().unwrap();
        let mut second = peers.try_recv().unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        // Cancel after the write. This lease must send a vacancy, never
        // a connection that still owes a reply.
        assert!(poll_once(dirty.run(Request::new("PING"), deadline)).is_pending());
        expect_ping(&mut second);
        if dirty_first {
            drop(dirty);
            drop(clean);
        } else {
            drop(clean);
            drop(dirty);
        }
        assert_eq!(owner.in_use, 2);
        assert!(owner.back.try_reserve().is_none());
        assert!(poll_once(first.read(&mut [0])).is_pending());
        expect_eof(&mut second);

        let worker = tokio::spawn(owner.run());
        let one = leases.lease(deadline).await.unwrap();
        let two = leases.lease(deadline).await.unwrap();
        let mut generations =
            [&one, &two].map(|lease| lease.connection.as_ref().unwrap().generation());
        generations.sort_unstable();
        assert_eq!(generations, [1, 3]);
        drop((one, two, leases));
        worker.await.unwrap();
        expect_eof(&mut first);
    }
}

#[tokio::test(start_paused = true)]
async fn return_slots_cover_the_effective_connection_limit() {
    for (configured, limit) in [(0, 1), (usize::MAX, Semaphore::MAX_PERMITS)] {
        let (leases, mut owner, mut peers) = pool(1, configured);
        assert_eq!(owner.config.connections, limit);
        drop(checkout(&leases, &mut owner).await);
        assert!(matches!(
            poll_once(owner.returned.recv()),
            Poll::Ready(Some(Some(_)))
        ));
        let mut peer = peers.try_recv().unwrap();
        expect_eof(&mut peer);
    }
}
