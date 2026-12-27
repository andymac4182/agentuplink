//! Drive the real mailbox and socket one poll at a time. No scheduler or
//! timer can rescue a missed wake.
use std::{
    sync::atomic::AtomicBool,
    task::{Wake, Waker},
};

use tokio::io::{AsyncWriteExt, DuplexStream, duplex};

use super::*;

fn fixture(config: SharedConfig) -> (Shared, Driver<DuplexStream>, DuplexStream) {
    let (stream, peer) = duplex(256);
    let (mailbox, incoming) = unbounded_channel();
    let room = Arc::new(Room::new(config));
    let driver = Driver::new(stream, Inbox(incoming), Arc::clone(&room), config);
    (
        Shared {
            mailbox,
            room,
            config,
        },
        driver,
        peer,
    )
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
    assert!(poll_once(Pin::new(&mut driver)).is_pending());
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
