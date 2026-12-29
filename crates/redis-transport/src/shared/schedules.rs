//! Drive the real mailbox and socket one poll at a time. No scheduler or
//! timer can rescue a missed wake.

mod outcomes;

use std::{
    sync::atomic::AtomicBool,
    task::{Wake, Waker},
};

use tokio::io::{AsyncWriteExt, DuplexStream, duplex};

use super::*;

fn fixture(config: SharedConfig) -> (Shared, Driver<DuplexStream>, DuplexStream) {
    let (stream, peer) = duplex(256);
    let (shared, driver) = Driver::pair(stream, config);
    (shared, driver, peer)
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[track_caller]
fn ready_now<F: Future>(future: F) -> F::Output {
    let Poll::Ready(result) = poll_once(pin!(future)) else {
        panic!("still pending");
    };
    result
}

struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

const PING: &[u8; 14] = b"*1\r\n$4\r\nPING\r\n";

#[tokio::test(start_paused = true)]
async fn cancellation_after_mailbox_pending_shares_the_previous_sweep() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig {
        batches: 1,
        far_batches: 1,
        queue_commands: 2,
        queue_bytes: 2 * PING.len(),
        ..SharedConfig::default()
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut head = pin!(shared.run(Request::new("PING"), deadline));
    assert!(poll_once(head.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    let mut bytes = [0; PING.len()];
    ready_now(peer.read_exact(&mut bytes)).unwrap();
    assert_eq!(&bytes, PING);

    // B is already in waiting. Its cancellation sends a sweep notification.
    let mut b = Box::pin(shared.run(Request::new("PING"), deadline));
    assert!(poll_once(b.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert_eq!(driver.waiting.len(), 1);
    drop(b);

    // Submit and drop C on another runtime after Pending but before hear().
    // Only the parcel (no second notification) will reach the next poll.
    let other = shared.clone();
    driver.before_sweep = Some(Box::new(move || {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            let _entered = runtime.enter();
            let mut c = pin!(other.run(Request::new("TIME"), deadline));
            assert!(poll_once(c.as_mut()).is_pending());
        })
        .join()
        .unwrap();
    }));
    let notified = Arc::new(Woken(AtomicBool::new(false)));
    let driver_waker = Waker::from(Arc::clone(&notified));
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(&driver_waker))
            .is_pending()
    );
    assert!(
        notified.0.load(Ordering::Acquire),
        "publishing C must wake the driver"
    );
    assert!(driver.waiting.is_empty());
    assert_eq!(driver.mailbox.len(), 1);

    // D needs all the credit. It cannot enter until C has been collected.
    let mut d = pin!(shared.run(Request::new("PING").and("PING"), deadline));
    let woken = Arc::new(Woken(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&woken));
    assert!(
        d.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(driver.mailbox.len(), 1);
    assert!(!woken.0.load(Ordering::Acquire));
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert!(
        woken.0.load(Ordering::Acquire),
        "C still holds queue credit"
    );
    assert!(poll_once(d.as_mut()).is_pending());
    assert_eq!(driver.mailbox.len(), 1);
    assert!(driver.waiting.is_empty());
    assert_eq!(driver.owed.len(), 1);

    // One more request would exceed the bound even after both refunds.
    {
        let mut extra = pin!(shared.run(Request::new("PING"), deadline));
        assert!(poll_once(extra.as_mut()).is_pending());
        assert_eq!(driver.mailbox.len(), 1);
    }
    ready_now(peer.write_all(b":1\r\n")).unwrap();
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert!(matches!(
        ready_now(head).unwrap().value(),
        Value::Integer(1)
    ));
    for _ in 0..2 {
        ready_now(peer.read_exact(&mut bytes)).unwrap();
        assert_eq!(&bytes, PING);
    }
    ready_now(peer.write_all(b":2\r\n:3\r\n")).unwrap();
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    let reply = ready_now(d).unwrap();
    assert!(matches!(reply.values().last(), Some(Value::Integer(3))));
}

#[tokio::test(start_paused = true)]
async fn dropping_a_drain_does_not_withdraw_its_marker() {
    let (shared, mut driver, _peer) = fixture(SharedConfig::default());
    {
        let mut drain = pin!(shared.drain(Instant::now() + Duration::from_secs(1)));
        assert!(poll_once(drain.as_mut()).is_pending());
    }
    ready_now(&mut driver);
    assert!(shared.is_lost());
}

#[tokio::test(start_paused = true)]
async fn failed_publication_refunds_the_entire_reservation() {
    let (shared, mut driver, _peer) = fixture(SharedConfig {
        queue_commands: 2,
        queue_bytes: 2 * PING.len(),
        ..SharedConfig::default()
    });
    // Keep admission open but close the receiver, as seen by a caller that
    // already passed the admission check when the mailbox closed.
    driver.mailbox.close();
    for _ in 0..2 {
        let request = Request::new("PING").and("PING");
        let deadline = Instant::now() + Duration::from_secs(60);
        let error = ready_now(shared.run(request, deadline)).unwrap_err();
        assert_eq!(error, Error::unsent(Kind::Closed, Stage::Queue));
    }
}

const INCR: &[u8] = b"*2\r\n$4\r\nINCR\r\n$1\r\nk\r\n";

fn expect_wire(peer: &mut DuplexStream, frames: &[&[u8]]) {
    let mut bytes = [0; 256];
    let count = ready_now(peer.read(&mut bytes)).unwrap();
    let expected = frames.concat();
    assert_eq!(count, expected.len(), "unexpected number of command bytes");
    assert_eq!(&bytes[..count], expected);
    assert!(poll_once(pin!(peer.read_u8())).is_pending());
}

#[test]
fn dispatch_rechecks_deadlines_within_a_batch() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let step = Duration::from_millis(10);
    let tick = Duration::from_nanos(1);
    for elapsed in [step - tick, step, step + tick] {
        // In the last case the expired group would also exceed the batch
        // limit. It must not keep the live tail out of this batch.
        let (shared, mut driver, mut peer) = fixture(SharedConfig {
            batch_commands: if elapsed > step { 2 } else { 4 },
            ..SharedConfig::default()
        });
        let start = Instant::now();
        let far = start + Duration::from_secs(60);
        let mut head = pin!(shared.run(Request::new("PING"), far));
        let group = Request::new("INCR").arg("k").and("INCR").arg("k");
        let mut middle = pin!(shared.run(group, start + step));
        let mut tail = pin!(shared.run(Request::new("PING"), far));
        assert!(poll_once(head.as_mut()).is_pending());
        assert!(poll_once(middle.as_mut()).is_pending());
        assert!(poll_once(tail.as_mut()).is_pending());

        // Advance the paused clock synchronously while gathering the head.
        driver.before_dispatch = Some(Box::new(move || {
            tokio::runtime::Handle::current().block_on(tokio::time::advance(elapsed));
        }));
        assert!(poll_once(Pin::new(&mut driver)).is_pending());
        assert_eq!(start.elapsed(), elapsed);
        if elapsed < step {
            expect_wire(&mut peer, &[PING, INCR, INCR, PING]);
            // Once committed the entire group still consumes its replies.
            runtime.block_on(tokio::time::advance(tick));
            ready_now(peer.write_all(b":1\r\n:2\r\n:3\r\n:4\r\n")).unwrap();
            assert!(poll_once(Pin::new(&mut driver)).is_pending());
            assert_eq!(
                ready_now(middle).unwrap_err(),
                Error::unanswered(Kind::TimedOut)
            );
        } else {
            expect_wire(&mut peer, &[PING, PING]);
            assert_eq!(
                ready_now(middle).unwrap_err(),
                Error::unsent(Kind::TimedOut, Stage::Queue)
            );
            ready_now(peer.write_all(b":1\r\n:4\r\n")).unwrap();
            assert!(poll_once(Pin::new(&mut driver)).is_pending());
        }
        assert!(matches!(
            ready_now(head).unwrap().value(),
            Value::Integer(1)
        ));
        assert!(matches!(
            ready_now(tail).unwrap().value(),
            Value::Integer(4)
        ));
        assert!(driver.owed.is_empty());
        assert!(poll_once(pin!(peer.read_u8())).is_pending());
    }
}

#[tokio::test(start_paused = true)]
async fn dispatch_and_withdrawal_have_one_winner_before_the_first_write() {
    for withdraw_first in [false, true] {
        let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
        let deadline = Instant::now() + Duration::from_secs(60);
        let other = shared.clone();
        let mut write =
            Box::pin(async move { other.run(Request::new("INCR").arg("k"), deadline).await });
        let mut read = pin!(shared.run(Request::new("PING"), deadline));
        assert!(poll_once(write.as_mut()).is_pending());
        assert!(poll_once(read.as_mut()).is_pending());
        driver.collect(&mut Context::from_waker(Waker::noop()));
        let sent = Arc::clone(&driver.waiting.front().unwrap().sent);
        if withdraw_first {
            // Drop after the old abandonment check, just before sent.set().
            driver.before_dispatch = Some(Box::new(move || drop(write)));
            driver.gather();
        } else {
            driver.gather();
            drop(write);
        }
        assert!(poll_once(pin!(peer.read_u8())).is_pending());
        assert!(poll_once(Pin::new(&mut driver)).is_pending());
        if withdraw_first {
            expect_wire(&mut peer, &[PING]);
            ready_now(peer.write_all(b":2\r\n")).unwrap();
        } else {
            expect_wire(&mut peer, &[INCR, PING]);
            ready_now(peer.write_all(b":1\r\n:2\r\n")).unwrap();
        }
        assert_eq!(sent.get(), !withdraw_first);
        assert!(poll_once(Pin::new(&mut driver)).is_pending());
        assert!(matches!(
            ready_now(read).unwrap().value(),
            Value::Integer(2)
        ));
        assert!(driver.owed.is_empty());
        assert!(poll_once(pin!(peer.read_u8())).is_pending());
    }
}

#[test]
fn dispatch_decisions_are_final_until_reuse() {
    let sent = crate::words::Gone::new();
    for dispatch in [true, false, true] {
        assert!(!sent.get());
        assert!(if dispatch {
            sent.set()
        } else {
            sent.withdraw()
        });
        assert!(!sent.withdraw());
        assert!(!sent.set());
        assert_eq!(sent.get(), dispatch);
        sent.reset();
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_parcel_wakes_the_caller_on_either_side_of_dispatch() {
    for claimed in [false, true] {
        let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut write = pin!(shared.run(Request::new("INCR").arg("k"), deadline));
        let wake = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&wake));
        assert!(
            write
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        driver.collect(&mut Context::from_waker(Waker::noop()));
        // Lose the parcel without calling go_back or closing the driver.
        // The receiver still owns a reusable sender.
        if claimed {
            driver.gather();
            drop(driver.owed.front_mut().unwrap().parcel.take().unwrap());
        } else {
            let parcel = driver.waiting.pop_front().unwrap();
            driver
                .room
                .leave(Taken::share(parcel.commands, parcel.bytes.len()));
            drop(parcel);
        }
        assert!(wake.0.load(Ordering::Acquire));
        let expected = if claimed {
            Error::unanswered(Kind::Closed)
        } else {
            Error::unsent(Kind::Closed, Stage::Queue)
        };
        assert_eq!(ready_now(write).unwrap_err(), expected);
        assert_credit(&shared, 0, 0);
        drop(driver);
        assert_eq!(ready_now(peer.read(&mut [0])).unwrap(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn driver_loss_after_dispatch_before_write_is_ambiguous_only_for_the_claimed_request() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig {
        batch_commands: 1,
        ..SharedConfig::default()
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut claimed = pin!(shared.run(Request::new("INCR").arg("k"), deadline));
    let mut queued = pin!(shared.run(Request::new("PING"), deadline));
    assert!(poll_once(claimed.as_mut()).is_pending());
    assert!(poll_once(queued.as_mut()).is_pending());
    driver.collect(&mut Context::from_waker(Waker::noop()));
    driver.gather();
    assert_eq!(driver.out, INCR);
    assert_eq!(driver.waiting.len(), 1);
    drop(driver);
    assert_eq!(
        ready_now(claimed).unwrap_err(),
        Error::unanswered(Kind::Closed)
    );
    assert_eq!(
        ready_now(queued).unwrap_err(),
        Error::unsent(Kind::Closed, Stage::Queue)
    );
    assert_eq!(ready_now(peer.read(&mut [0])).unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn drain_cancelled_wave_is_bounded_and_keeps_the_earliest_cutoff() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig {
        queue_commands: 1,
        ..SharedConfig::default()
    });
    let now = Instant::now();
    let far = now + Duration::from_secs(60);
    let mut write = pin!(shared.run(Request::new("INCR").arg("k"), far));
    assert!(poll_once(write.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    expect_wire(&mut peer, &[INCR]);

    // Each suspended caller goes away before the next one arrives. Only
    // the driver can finish the drain, and it hasn't run since the write.
    let mut survivor = pin!(shared.drain(far));
    assert!(poll_once(survivor.as_mut()).is_pending());
    for ms in (50..562).rev().chain(51..563) {
        let mut drain = pin!(shared.drain(now + Duration::from_millis(ms)));
        assert!(poll_once(drain.as_mut()).is_pending());
    }
    let retained = driver.mailbox.len();
    assert_eq!(retained, 1, "only the cutoff belongs in the mailbox");
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert!(driver.mailbox.is_empty());
    tokio::time::advance(Duration::from_millis(49)).await;
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert!(poll_once(survivor.as_mut()).is_pending());
    tokio::time::advance(Duration::from_millis(1)).await;
    ready_now(&mut driver);
    assert_eq!(
        ready_now(survivor),
        Err(Error::unsent(Kind::TimedOut, Stage::Reply))
    );
    assert_eq!(
        ready_now(write).unwrap_err(),
        Error::unanswered(Kind::TimedOut)
    );
}

#[tokio::test(start_paused = true)]
async fn drain_joiner_can_shorten_an_active_drain_even_if_it_leaves() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
    let now = Instant::now();
    let far = now + Duration::from_secs(60);
    let mut write = pin!(shared.run(Request::new("INCR").arg("k"), far));
    assert!(poll_once(write.as_mut()).is_pending());
    let mut first = pin!(shared.drain(far));
    assert!(poll_once(first.as_mut()).is_pending());
    let wake = Arc::new(Woken(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&wake));
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    expect_wire(&mut peer, &[INCR]);
    {
        let mut early = pin!(shared.drain(now + Duration::from_millis(20)));
        assert!(
            poll_once(early.as_mut()).is_pending(),
            "unanswered write reported drained"
        );
    }
    assert!(
        wake.0.load(Ordering::Acquire),
        "the driver must rearm its timer"
    );
    let mut last = pin!(shared.drain(far));
    assert!(poll_once(last.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    tokio::time::advance(Duration::from_millis(20)).await;
    ready_now(&mut driver);
    let timeout = Err(Error::unsent(Kind::TimedOut, Stage::Reply));
    assert_eq!(ready_now(first), timeout);
    assert_eq!(ready_now(last), timeout);
    assert_eq!(ready_now(shared.drain(far)), timeout);
    assert_eq!(
        ready_now(write).unwrap_err(),
        Error::unanswered(Kind::TimedOut)
    );
}

#[tokio::test(start_paused = true)]
async fn drain_driver_drop_cannot_confirm_a_pending_write() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
    let far = Instant::now() + Duration::from_secs(60);
    let mut write = pin!(shared.run(Request::new("INCR").arg("k"), far));
    assert!(poll_once(write.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    expect_wire(&mut peer, &[INCR]);
    let mut drain = pin!(shared.drain(far));
    assert!(poll_once(drain.as_mut()).is_pending());
    drop(driver);
    assert_eq!(
        ready_now(write).unwrap_err(),
        Error::unanswered(Kind::Closed)
    );
    let closed = Err(Error::unsent(Kind::Closed, Stage::Reply));
    assert_eq!(ready_now(drain), closed);
    assert_eq!(ready_now(shared.drain(far)), closed);
}

#[tokio::test(start_paused = true)]
async fn drain_drop_during_cleanup_preserves_timeout() {
    drop_during_cleanup(None, Err(Kind::TimedOut)).await;
}

#[tokio::test(start_paused = true)]
async fn drain_drop_during_cleanup_preserves_protocol_failure() {
    drop_during_cleanup(Some(b"!\r\n"), Err(Kind::Protocol(Violation::Syntax))).await;
}

#[tokio::test(start_paused = true)]
async fn drain_drop_during_cleanup_cannot_publish_unfinished_success() {
    drop_during_cleanup(Some(b":1\r\n"), Ok(())).await;
}

// Returning the command wakes its caller just before the driver's
// last mailbox receive. Spend this turn's budget so poll_last yields.
struct SpendBudget;
impl Wake for SpendBudget {
    fn wake(self: Arc<Self>) {
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..1024 {
            let Poll::Ready(step) = tokio::task::coop::poll_proceed(&mut context) else {
                return;
            };
            step.made_progress();
        }
        panic!("expected a budgeted Tokio task");
    }
}

async fn drop_during_cleanup(reply: Option<&[u8]>, decision: Result<(), Kind>) {
    let (shared, mut driver, mut peer) = fixture(SharedConfig {
        batches: 1,
        far_batches: 1,
        ..SharedConfig::default()
    });
    let now = Instant::now();
    let far = now + Duration::from_secs(60);
    let mut write = pin!(shared.run(Request::new("INCR").arg("k"), far));
    let waker = Waker::from(Arc::new(SpendBudget));
    assert!(
        write
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    expect_wire(&mut peer, &[INCR]);
    let mut queued = pin!(shared.run(Request::new("PING"), far));
    if decision.is_err() {
        assert!(poll_once(queued.as_mut()).is_pending());
    }
    let mut first = pin!(shared.drain(now + Duration::from_millis(10)));
    assert!(poll_once(first.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert_eq!(driver.waiting.len(), usize::from(decision.is_err()));
    if let Some(reply) = reply {
        ready_now(peer.write_all(reply)).unwrap();
    } else {
        tokio::time::advance(Duration::from_millis(10)).await;
    }

    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert_eq!(driver.ended.as_ref(), Some(&decision));
    assert!(shared.mailbox.is_closed());
    tokio::task::yield_now().await; // Restore the budget without polling the driver.
    let protocol = matches!(decision, Err(Kind::Protocol(_)));
    assert_eq!(shared.protocol_failed(), protocol);
    let mut second = pin!(shared.drain(far));
    let mut ended = pin!(shared.ended());
    fn waiting<F: Future>(future: Pin<&mut F>) -> Arc<Woken> {
        let wake = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&wake));
        assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
        wake
    }
    let observers = [
        waiting(first.as_mut()),
        waiting(second.as_mut()),
        waiting(ended.as_mut()),
    ];

    drop(driver);
    assert!(observers.iter().all(|wake| wake.0.load(Ordering::Acquire)));
    let cause = match decision {
        Err(kind) => {
            let error = ready_now(write).unwrap_err();
            assert_eq!(
                (error.kind(), error.stage(), error.sent()),
                (&kind, Stage::Reply, Sent::Unknown)
            );
            let queue_kind = if protocol {
                Kind::Closed
            } else {
                Kind::TimedOut
            };
            assert_eq!(
                ready_now(queued).unwrap_err(),
                Error::unsent(queue_kind, Stage::Queue)
            );
            kind
        }
        Ok(()) => {
            assert!(matches!(
                ready_now(write).unwrap().value(),
                Value::Integer(1)
            ));
            Kind::Closed
        }
    };
    ready_now(ended);
    assert_eq!(shared.protocol_failed(), protocol);
    let failure = Err(Error::unsent(cause, Stage::Reply));
    assert_eq!(ready_now(first), failure);
    assert_eq!(ready_now(second), failure);
    assert_eq!(ready_now(shared.drain(far)), failure);
    assert_eq!(ready_now(peer.read(&mut [0])).unwrap(), 0);
    assert_credit(&shared, 0, 0);
}

#[tokio::test(start_paused = true)]
async fn drain_orders_commands_by_publication_not_reservation() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
    let far = Instant::now() + Duration::from_secs(60);
    let mut accepted = pin!(shared.run(Request::new("PING"), far));
    assert!(poll_once(accepted.as_mut()).is_pending());
    // Stop a second run between Room::enter and mailbox.send.
    let mut caller = Request::new("INCR").arg("k").close().unwrap();
    let parcel = caller.hand_over(far).unwrap();
    ready_now(shared.room.enter(parcel.commands, parcel.bytes.len(), far)).unwrap();
    let mut drain = pin!(shared.drain(far));
    assert!(poll_once(drain.as_mut()).is_pending());
    assert!(shared.publish(Mail::Command(parcel)).is_ok());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    expect_wire(&mut peer, &[PING]);
    assert_eq!(
        ready_now(caller.come_back()).unwrap().outcome,
        Err(Error::unsent(Kind::Closed, Stage::Queue))
    );
    assert!(!caller.had_left());
    ready_now(peer.write_all(b"+PONG\r\n")).unwrap();
    ready_now(&mut driver);
    assert!(ready_now(accepted).is_ok());
    assert_eq!(ready_now(drain), Ok(()));
}

#[tokio::test(start_paused = true)]
async fn drain_expired_before_first_poll_never_writes_a_queued_command() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
    let now = Instant::now();
    let mut write = pin!(shared.run(Request::new("INCR").arg("k"), now + Duration::from_secs(60)));
    assert!(poll_once(write.as_mut()).is_pending());
    let mut drain = pin!(shared.drain(now + Duration::from_millis(10)));
    assert!(poll_once(drain.as_mut()).is_pending());
    tokio::time::advance(Duration::from_millis(11)).await;
    let result = poll_once(Pin::new(&mut driver));
    assert!(
        poll_once(pin!(peer.read_u8())).is_pending(),
        "expired drain wrote to the socket"
    );
    assert!(result.is_ready());
    assert_eq!(
        ready_now(write).unwrap_err(),
        Error::unsent(Kind::TimedOut, Stage::Queue)
    );
    assert_eq!(
        ready_now(drain),
        Err(Error::unsent(Kind::TimedOut, Stage::Reply))
    );
}

#[tokio::test(start_paused = true)]
async fn drain_checks_the_exact_cutoff_with_a_ready_reply() {
    let tick = Duration::from_nanos(1);
    let step = Duration::from_millis(10);
    for cutoff in [step + tick, step, step - tick] {
        let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
        let now = Instant::now();
        let mut write =
            pin!(shared.run(Request::new("INCR").arg("k"), now + Duration::from_secs(60)));
        assert!(poll_once(write.as_mut()).is_pending());
        let mut drain = pin!(shared.drain(now + cutoff));
        assert!(poll_once(drain.as_mut()).is_pending());
        assert!(poll_once(Pin::new(&mut driver)).is_pending());
        expect_wire(&mut peer, &[INCR]);
        ready_now(peer.write_all(b":1\r\n")).unwrap();
        tokio::time::advance(step).await;
        ready_now(&mut driver);
        if step < cutoff {
            assert_eq!(ready_now(drain), Ok(()));
            assert!(matches!(
                ready_now(write).unwrap().value(),
                Value::Integer(1)
            ));
        } else {
            assert_eq!(
                ready_now(drain),
                Err(Error::unsent(Kind::TimedOut, Stage::Reply))
            );
            assert_eq!(
                ready_now(write).unwrap_err(),
                Error::unanswered(Kind::TimedOut)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn drain_expiry_stops_a_partial_write_and_the_next_batch() {
    let (shared, mut driver, _) = fixture(SharedConfig {
        batches: 1,
        far_batches: 1,
        batch_commands: 1,
        ..SharedConfig::default()
    });
    let (stream, mut peer) = duplex(1);
    driver.stream = stream;
    let now = Instant::now();
    let far = now + Duration::from_secs(60);
    let mut write = pin!(shared.run(Request::new("INCR").arg("k"), far));
    let mut queued = pin!(shared.run(Request::new("PING"), far));
    assert!(poll_once(write.as_mut()).is_pending());
    assert!(poll_once(queued.as_mut()).is_pending());
    let mut drain = pin!(shared.drain(now + Duration::from_millis(10)));
    assert!(poll_once(drain.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert_eq!(driver.written, 1);
    tokio::time::advance(Duration::from_millis(10)).await;
    // The next write is ready on the same poll as expiry.
    assert_eq!(ready_now(peer.read_u8()).unwrap(), INCR[0]);
    ready_now(&mut driver);
    assert!(poll_once(pin!(peer.read_u8())).is_pending());
    assert_eq!(
        ready_now(write).unwrap_err(),
        Error::unanswered(Kind::TimedOut)
    );
    assert_eq!(
        ready_now(queued).unwrap_err(),
        Error::unsent(Kind::TimedOut, Stage::Queue)
    );
    assert_eq!(
        ready_now(drain),
        Err(Error::unsent(Kind::TimedOut, Stage::Reply))
    );
}

#[tokio::test(start_paused = true)]
async fn drain_shortened_during_gather_stops_dispatch_without_another_poll() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
    let far = Instant::now() + Duration::from_secs(60);
    let mut write = pin!(shared.run(Request::new("INCR").arg("k"), far));
    assert!(poll_once(write.as_mut()).is_pending());
    let mut drain = pin!(shared.drain(far));
    assert!(poll_once(drain.as_mut()).is_pending());
    // Even before the driver can collect the notice, the new cutoff applies.
    let other = shared.clone();
    driver.before_dispatch = Some(Box::new(move || {
        let mut earlier = pin!(other.drain(Instant::now()));
        assert!(poll_once(earlier.as_mut()).is_pending());
    }));
    ready_now(&mut driver);
    assert!(poll_once(pin!(peer.read_u8())).is_pending());
    assert_eq!(
        ready_now(write).unwrap_err(),
        Error::unsent(Kind::TimedOut, Stage::Queue)
    );
    assert_eq!(
        ready_now(drain),
        Err(Error::unsent(Kind::TimedOut, Stage::Reply))
    );
}

#[tokio::test(start_paused = true)]
async fn drain_cannot_succeed_on_an_overdue_reply_after_the_caller_left() {
    for cancel in [true, false] {
        let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
        let now = Instant::now();
        let mut write = Box::pin(shared.run(
            Request::new("INCR").arg("k"),
            now + Duration::from_millis(5),
        ));
        assert!(poll_once(write.as_mut()).is_pending());
        let mut drain = pin!(shared.drain(now + Duration::from_millis(10)));
        assert!(poll_once(drain.as_mut()).is_pending());
        assert!(poll_once(Pin::new(&mut driver)).is_pending());
        expect_wire(&mut peer, &[INCR]);
        if cancel {
            drop(write);
        } else {
            tokio::time::advance(Duration::from_millis(5)).await;
            assert!(poll_once(Pin::new(&mut driver)).is_pending());
            assert_eq!(
                ready_now(write).unwrap_err(),
                Error::unanswered(Kind::TimedOut)
            );
        }
        let mut other = pin!(shared.drain(now + Duration::from_secs(1)));
        assert!(poll_once(other.as_mut()).is_pending());
        assert_eq!(driver.owed.len(), 1);
        ready_now(peer.write_all(b":1\r\n")).unwrap();
        tokio::time::advance(Duration::from_millis(10)).await;
        ready_now(&mut driver);
        let timeout = Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        assert_eq!(ready_now(drain), timeout);
        assert_eq!(ready_now(other), timeout);
        assert_eq!(ready_now(shared.drain(now)), timeout);
    }
}

#[tokio::test(start_paused = true)]
async fn drain_shortened_between_two_deliveries_from_one_read() {
    // A caller woken by the first result brings the cutoff forward while
    // the driver is still processing the same buffer.
    struct Stop(Shared);
    impl Wake for Stop {
        fn wake(self: Arc<Self>) {
            assert!(poll_once(pin!(self.0.drain(Instant::now()))).is_pending());
        }
    }
    for in_place in [false, true] {
        let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
        let far = Instant::now() + Duration::from_secs(60);
        let waker = Waker::from(Arc::new(Stop(shared.clone())));
        let mut context = Context::from_waker(&waker);
        let mut first = pin!(shared.run(Request::new("INCR").arg("k"), far));
        let mut second = pin!(shared.run(Request::new("INCR").arg("k"), far));
        assert!(first.as_mut().poll(&mut context).is_pending());
        assert!(second.as_mut().poll(&mut context).is_pending());
        let mut drain = pin!(shared.drain(far));
        assert!(poll_once(drain.as_mut()).is_pending());
        assert!(poll_once(Pin::new(&mut driver)).is_pending());
        expect_wire(&mut peer, &[INCR, INCR]);
        let bytes = &mut driver.owed[0].parcel.as_mut().unwrap().bytes;
        if in_place {
            bytes.reserve(BUSY_INPUT);
        } else {
            bytes.shrink_to_fit();
        }
        ready_now(peer.write_all(b":1\r\n:2\r\n")).unwrap();
        ready_now(&mut driver);
        let results = [ready_now(first), ready_now(second)];
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        for (index, result) in results.into_iter().enumerate() {
            match result {
                Ok(reply) => {
                    assert!(matches!(reply.value(), Value::Integer(n) if n == index as i64 + 1))
                }
                Err(error) => assert_eq!(error, Error::unanswered(Kind::TimedOut)),
            }
        }
        assert_eq!(
            ready_now(drain),
            Err(Error::unsent(Kind::TimedOut, Stage::Reply))
        );
    }
}

fn assert_credit(shared: &Shared, charged_commands: usize, charged_bytes: usize) {
    // Admission is permanently closed. Probe the underlying command and
    // byte counters by filling exactly the remaining space.
    let free = Taken::share(
        shared.config.queue_commands - charged_commands,
        shared.config.queue_bytes - charged_bytes,
    );
    assert!(shared.room.taken.enter(free));
    assert!(!shared.room.taken.enter(Taken::share(1, 0)));
    assert!(!shared.room.taken.enter(Taken::share(0, 1)));
    shared.room.leave(free);
}

#[tokio::test(start_paused = true)]
async fn drain_cleanup_rejects_in_mailbox_order_even_when_interrupted() {
    #[derive(Debug, Clone, Copy)]
    enum Finish {
        Resume,
        Drop,
        Publishing(usize),
    }
    for finish in [
        Finish::Resume,
        Finish::Drop,
        Finish::Publishing(3), // before B
        Finish::Publishing(2), // at the cutoff
        Finish::Publishing(1), // after the cutoff
    ] {
        let (shared, mut driver, mut peer) = fixture(SharedConfig {
            queue_commands: 4,
            queue_bytes: 3 * PING.len() + INCR.len(),
            ..SharedConfig::default()
        });
        let far = Instant::now() + Duration::from_secs(60);
        let mut head = pin!(shared.run(Request::new("PING"), far));
        let waker = Waker::from(Arc::new(SpendBudget));
        assert!(
            head.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );

        // While gathering A, publish B, reserve C, then publish the cutoff
        // and C. A's timeout consumes the budget before the final receive.
        let other = shared.clone();
        let (retain, mut held) = tokio::sync::oneshot::channel();
        driver.before_dispatch = Some(Box::new(move || {
            let writer = other.clone();
            let mut before =
                Box::pin(async move { writer.run(Request::new("PING").and("PING"), far).await });
            assert!(poll_once(before.as_mut()).is_pending());
            let mut after = Request::new("INCR").arg("k").close().unwrap();
            let parcel = after.hand_over(far).unwrap();
            ready_now(other.room.enter(parcel.commands, parcel.bytes.len(), far)).unwrap();
            let observer = other.clone();
            let mut drain = Box::pin(async move { observer.drain(Instant::now()).await });
            assert!(poll_once(drain.as_mut()).is_pending());
            assert!(other.publish(Mail::Command(parcel)).is_ok());
            assert!(retain.send((before, after, drain)).is_ok());
        }));
        assert!(poll_once(Pin::new(&mut driver)).is_pending());
        assert_eq!(driver.ended, Some(Err(Kind::TimedOut)));
        assert_eq!(driver.mailbox.len(), 3);
        let (mut before, mut after, drain) = held.try_recv().unwrap();
        let publishers = match finish {
            Finish::Resume => {
                tokio::task::yield_now().await;
                ready_now(&mut driver);
                None
            }
            Finish::Drop => None,
            Finish::Publishing(remaining) => {
                // Keep two sends in progress on this same thread. Drop
                // must return before either can release its guard.
                driver.pending_at = Some(remaining);
                let active = shared.room.publishers.upgrade().unwrap();
                Some((remaining, Arc::clone(&active), active))
            }
        };
        drop(driver);
        tokio::task::yield_now().await;

        let expired = Error::unsent(Kind::TimedOut, Stage::Queue);
        assert_eq!(ready_now(head).unwrap_err(), expired);
        assert_eq!(
            ready_now(drain),
            Err(Error::unsent(Kind::TimedOut, Stage::Reply))
        );
        ready_now(shared.ended());
        assert_eq!(ready_now(peer.read(&mut [0])).unwrap(), 0);
        let mut early = None;
        if let Some((remaining, first, last)) = publishers {
            if remaining == 3 {
                assert!(poll_once(before.as_mut()).is_pending());
                assert_credit(&shared, 3, 2 * PING.len() + INCR.len());
            } else {
                early = Some(ready_now(&mut before).unwrap_err());
                assert_credit(&shared, 1, INCR.len());
            }
            drop(first);
            assert!(poll_once(pin!(after.come_back())).is_pending());
            drop(last);
        }
        assert!(shared.room.publishers.upgrade().is_none());
        let earlier = early.unwrap_or_else(|| ready_now(before).unwrap_err());
        let later = &ready_now(after.come_back()).unwrap().outcome;
        assert_eq!(earlier, expired, "{finish:?}");
        assert_eq!(
            later,
            &Err(Error::unsent(Kind::Closed, Stage::Queue)),
            "{finish:?}"
        );
        assert!(!after.had_left());
        assert_credit(&shared, 0, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn driver_drop_guards_every_publication_only_until_send_returns() {
    // A synchronous wake runs inside the real mailbox send. At that point
    // the driver and this publisher must both own the cleanup guard.
    struct Observe(Weak<Publishers>, AtomicBool);
    impl Wake for Observe {
        fn wake(self: Arc<Self>) {
            assert_eq!(self.0.strong_count(), 2);
            self.1.store(true, Ordering::Release);
        }
    }
    let (shared, mut driver, _peer) = fixture(SharedConfig::default());
    let far = Instant::now() + Duration::from_secs(60);
    let observed = Arc::new(Observe(
        shared.room.publishers.clone(),
        AtomicBool::new(false),
    ));
    let waker = Waker::from(Arc::clone(&observed));
    let mut context = Context::from_waker(&waker);
    let sent = || {
        assert!(observed.1.swap(false, Ordering::Acquire));
        assert_eq!(observed.0.strong_count(), 1);
    };
    driver.collect(&mut context);
    let mut request = Box::pin(shared.run(Request::new("PING"), far));
    assert!(poll_once(request.as_mut()).is_pending());
    sent();
    driver.collect(&mut context);
    drop(request);
    sent();
    driver.collect(&mut context);
    let mut drain = pin!(shared.drain(far));
    assert!(poll_once(drain.as_mut()).is_pending());
    sent();
    ready_now(&mut driver);
    drop(driver);
    assert_eq!(observed.0.strong_count(), 0);
    assert_eq!(ready_now(drain), Ok(()));
    assert_credit(&shared, 0, 0);
}

#[tokio::test(start_paused = true)]
async fn driver_drop_refunds_waiting_and_uncollected_commands_only_once() {
    let (shared, mut driver, mut peer) = fixture(SharedConfig {
        batches: 1,
        far_batches: 1,
        queue_commands: 2,
        queue_bytes: 2 * PING.len(),
        ..SharedConfig::default()
    });
    let far = Instant::now() + Duration::from_secs(60);
    let mut sent = pin!(shared.run(Request::new("INCR").arg("k"), far));
    assert!(poll_once(sent.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    expect_wire(&mut peer, &[INCR]);
    let mut waiting = pin!(shared.run(Request::new("PING"), far));
    let mut incoming = pin!(shared.run(Request::new("PING"), far));
    assert!(poll_once(waiting.as_mut()).is_pending());
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
    assert_eq!(driver.waiting.len(), 1);
    assert!(poll_once(incoming.as_mut()).is_pending());
    assert_eq!(driver.mailbox.len(), 1);
    drop(driver);
    assert_eq!(
        ready_now(sent).unwrap_err(),
        Error::unanswered(Kind::Closed)
    );
    let closed = Error::unsent(Kind::Closed, Stage::Queue);
    assert_eq!(ready_now(waiting).unwrap_err(), closed);
    assert_eq!(ready_now(incoming).unwrap_err(), closed);
    assert_eq!(ready_now(peer.read(&mut [0])).unwrap(), 0);
    assert_credit(&shared, 0, 0);
}

#[test]
fn driver_drop_before_first_poll_releases_cancelled_mail_without_a_runtime() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let entered = runtime.enter();
    let (shared, mut driver, mut peer) = fixture(SharedConfig {
        queue_commands: 3,
        queue_bytes: 3 * PING.len(),
        ..SharedConfig::default()
    });
    let far = Instant::now() + Duration::from_secs(60);
    let ask = || Box::pin(shared.run(Request::new("PING"), far));
    let mut first = ask();
    let mut second = ask();
    let mut live = ask();
    assert!(poll_once(first.as_mut()).is_pending());
    drop(first); // The sweep is between the first and second parcels.
    assert!(poll_once(second.as_mut()).is_pending());
    assert!(poll_once(live.as_mut()).is_pending());
    assert_eq!(driver.mailbox.len(), 4);
    let sender = shared.room.publishers.upgrade().unwrap();
    driver.pending_at = Some(3);
    drop(entered);
    drop(runtime);
    drop(driver);
    ready_now(shared.ended());
    assert_credit(&shared, 2, 2 * PING.len());
    drop(second);
    assert!(poll_once(live.as_mut()).is_pending());
    drop(sender);
    assert_eq!(
        ready_now(live).unwrap_err(),
        Error::unsent(Kind::Closed, Stage::Queue)
    );
    assert_credit(&shared, 0, 0);
    assert_eq!(ready_now(peer.read(&mut [0])).unwrap(), 0);
}
