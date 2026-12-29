//! The same prefix must be visible whether the timer or the socket is
//! polled first. Bytes still have to be consumed for the next caller.

use super::*;

#[tokio::test(start_paused = true)]
async fn pipeline_expiry_keeps_only_replies_completed_before_the_cutoff() {
    for in_place in [false, true] {
        for (before, at, completed) in [
            (&b":1\r\n:2"[..], &b"\r\n:3\r\n"[..], 1),
            (&b""[..], &b":1\r\n:2\r\n:3\r\n"[..], 0),
        ] {
            for timer_first in [false, true] {
                let (shared, mut driver, mut peer) = fixture(SharedConfig::default());
                let now = Instant::now();
                let short = Duration::from_millis(20);
                let mut group = pin!(shared.run(Request::new("PING").and("PING"), now + short));
                let mut next = pin!(shared.run(Request::new("PING"), now + Duration::from_secs(1)));
                assert!(poll_once(group.as_mut()).is_pending());
                assert!(poll_once(next.as_mut()).is_pending());
                assert!(poll_once(Pin::new(&mut driver)).is_pending());
                expect_wire(&mut peer, &[PING, PING, PING]);
                if !before.is_empty() {
                    ready_now(peer.write_all(before)).unwrap();
                    assert!(poll_once(Pin::new(&mut driver)).is_pending());
                    assert!(poll_once(group.as_mut()).is_pending());
                }
                let bytes = &mut driver.owed[0].parcel.as_mut().unwrap().bytes;
                if in_place {
                    bytes.reserve(BUSY_INPUT);
                } else {
                    bytes.shrink_to_fit();
                }
                assert_eq!(driver.owed[0].left, 2 - completed);
                tokio::time::advance(short).await;
                if timer_first {
                    // Run the expiry transition directly at the boundary,
                    // independent of the timer wheel's wake-up granularity.
                    driver.expire(Instant::now());
                    assert!(driver.owed[0].parcel.is_none());
                }
                ready_now(peer.write_all(at)).unwrap();
                assert!(poll_once(Pin::new(&mut driver)).is_pending());
                assert_eq!(
                    ready_now(group).unwrap_err(),
                    Error::unanswered(Kind::TimedOut).with_completed(completed),
                    "in_place={in_place}, timer_first={timer_first}"
                );
                assert!(matches!(
                    ready_now(next).unwrap().value(),
                    Value::Integer(3)
                ));
                assert!(driver.owed.is_empty());
                assert_eq!(driver.batches, 0);
                assert!(poll_once(pin!(peer.read_u8())).is_pending());
            }
        }
    }
}
