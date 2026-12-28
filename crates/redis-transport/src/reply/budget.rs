//! A peer that stays open after sending a scripted reply or prefix.
//! Use the production shared driver and the same Line::run as a leased caller.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    time::{Instant, timeout},
};

use super::{Scan, Scanner};
use crate::{
    Error, Kind, Place, Reply, ReplyLimits, Request, Sent, SharedConfig, Stage, Value, Violation,
    line::Line, share_verified,
};

const PING: &[u8] = b"*1\r\n$4\r\nPING\r\n";
const FIRST: &[u8] = b":1\r\n";
const SECOND: &[u8] = b"*2\r\n*1\r\n$-1\r\n-ERR x\r\n";
const THIRD: &[u8] = b"*1\r\n$3\r\nxyz\r\n";
const WAIT: Duration = Duration::from_millis(100);

fn limits(bytes: usize) -> ReplyLimits {
    ReplyLimits {
        bytes,
        ..ReplyLimits::default()
    }
}

fn pipeline() -> Request {
    Request::new("PING").and("PING").and("PING")
}

async fn receive(peer: &mut DuplexStream, count: usize) {
    let mut bytes = vec![0; count * PING.len()];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, PING.repeat(count));
}

// Only the request and its scripted prefix can make progress here.
// Bound both sides in case the request itself never leaves.
async fn exchange(
    query: impl Future<Output = Result<Reply, Error>>,
    peer: &mut DuplexStream,
    commands: usize,
    prefix: &[u8],
) -> Result<Reply, Error> {
    let start = Instant::now();
    let (reply, ()) = timeout(WAIT, async {
        tokio::join!(query, async {
            receive(peer, commands).await;
            peer.write_all(prefix).await.unwrap();
        })
    })
    .await
    .expect("missing dispatch or delayed reply");
    assert_eq!(start.elapsed(), Duration::ZERO, "cut at {}", prefix.len());
    reply
}

#[track_caller]
fn exhausted(error: Error) {
    assert_eq!(error.sent(), Sent::Unknown);
    assert_eq!(error.stage(), Stage::Reply);
    assert_eq!(error.kind(), &Kind::Protocol(Violation::Limit));
}

fn exact(reply: Reply) {
    let mut values = reply.values();
    assert!(matches!(values.next(), Some(Value::Integer(1))));
    let Some(Value::Array(mut pair)) = values.next() else {
        panic!("missing nested reply")
    };
    let Some(Value::Array(mut inner)) = pair.next() else {
        panic!("missing inner array")
    };
    assert!(matches!(inner.next(), Some(Value::Null)));
    assert!(inner.next().is_none());
    assert!(matches!(pair.next(), Some(Value::Error(e)) if e.text() == b"ERR x"));
    assert!(pair.next().is_none());
    let Some(Value::Array(mut last)) = values.next() else {
        panic!("missing final array")
    };
    assert!(matches!(last.next(), Some(Value::Bulk(b"xyz"))));
    assert!(last.next().is_none());
    assert!(values.next().is_none());
}

async fn check_prefix(
    mut run: impl AsyncFnMut(Request, Instant) -> Result<Reply, Error>,
    mut peer: DuplexStream,
    prefix: &[u8],
    complete: bool,
) {
    let deadline = Instant::now() + WAIT;
    let answer = exchange(run(pipeline(), deadline), &mut peer, 3, prefix).await;
    if complete {
        exact(answer.unwrap());
        let next = run(Request::new("PING"), deadline);
        let again = exchange(next, &mut peer, 1, b":7\r\n").await;
        assert!(matches!(again.unwrap().value(), Value::Integer(7)));
    } else {
        exhausted(answer.unwrap_err());
        let error = run(Request::new("PING"), deadline).await.unwrap_err();
        assert_eq!(error.sent(), Sent::No);
    }
}

// The first decisive byte must give the same native violation whether
// the rest of the read has arrived or not. Repeat after a previous reply
// so a scan using the original limit instead of the balance also fails.
async fn reject_at_every_split(wire: &[u8], cap: usize, decisive: usize, why: Violation) {
    for split in 1..=wire.len() {
        let (first, rest) = wire.split_at(split);
        let mut scanner = Scanner::new(limits(FIRST.len() + cap));
        assert_eq!(scanner.scan(FIRST, 2), Ok(Scan::Whole(FIRST.len())));
        let mut result = scanner.scan(first, 1);
        if split < decisive {
            assert_eq!(result, Ok(Scan::More), "premature failure at {split}");
            result = scanner.scan(rest, 1);
        }
        assert_eq!(result, Err(why), "limit {cap}, split {split}");

        for leased in [false, true] {
            // The first read cannot cross the split. The second stream
            // stays open even for an empty suffix. No EOF or clock advance
            // can turn a missing decision into a passing assertion.
            let (io, mut peer) = duplex(128);
            let (read, write) = tokio::io::split(io);
            let (tail, mut sender) = duplex(128);
            sender.write_all(rest).await.unwrap();
            let io = tokio::io::join(read.take(split as u64).chain(tail), write);
            let request = Request::new("PING");
            let deadline = Instant::now() + WAIT;
            let reply = limits(cap);
            let error = if leased {
                let mut line = Line::new(io, reply);
                let query = line.run(request, Place::Leased, deadline, Stage::Reply);
                let error = exchange(query, &mut peer, 1, first).await.unwrap_err();
                assert!(!line.is_clean());
                error
            } else {
                let shared = share_verified(
                    io,
                    SharedConfig {
                        reply,
                        ..SharedConfig::default()
                    },
                );
                let query = shared.run(request, deadline);
                let error = exchange(query, &mut peer, 1, first).await.unwrap_err();
                assert!(shared.protocol_failed());
                error
            };
            assert_eq!(error.sent(), Sent::Unknown);
            assert_eq!(error.stage(), Stage::Reply);
            assert_eq!(
                error.kind(),
                &Kind::Protocol(why),
                "limit {cap}, split {split}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn only_bytes_inside_the_cap_can_determine_the_violation() {
    for (wire, why) in [
        (b":123x".as_slice(), Violation::Syntax),
        (b"+abc\n", Violation::Framing),
        (b"-abc\n", Violation::Framing),
        (b":12\rx", Violation::Framing),
        (b"*1\r\n:123x", Violation::Syntax),
    ] {
        let cap = wire.len() - 1;
        reject_at_every_split(wire, cap, cap, Violation::Limit).await;
        reject_at_every_split(&wire[..cap], cap, cap, Violation::Limit).await;
        reject_at_every_split(wire, wire.len(), wire.len(), why).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_bulk_header_must_leave_room_for_the_body_and_both_trailer_bytes() {
    for (header, length) in [
        (b"$3\r\n".as_slice(), 3),
        (b"$0\r\n", 0),
        (b"$003\r\n", 3),
        (b"*1\r\n$3\r\n", 3),
    ] {
        for spare in 0..=1 {
            let cap = header.len() + length + spare;
            reject_at_every_split(header, cap, header.len(), Violation::Limit).await;
        }
    }
    // A body already in the buffer cannot postpone or mask the decision.
    reject_at_every_split(b"$3\r\nabc\r", 8, 4, Violation::Limit).await;
    reject_at_every_split(b"$3\r\nabc!", 8, 4, Violation::Limit).await;
    reject_at_every_split(b"$3\r\nabc!", 9, 8, Violation::Framing).await;
}

#[test]
fn only_the_last_reply_can_fill_the_budget_at_every_split() {
    for frame in [
        FIRST,
        SECOND,
        THIRD,
        b":+00042\r\n",
        b"+OK\r\n",
        b"-ERR x\r\n",
        b"$0\r\n\r\n",
        b"$3\r\nxyz\r\n",
        b"$003\r\nxyz\r\n",
        b"$-1\r\n",
        b"*-1\r\n",
        b"*0\r\n",
        b"*1\r\n*0\r\n",
    ] {
        let limits = limits(frame.len());
        for split in 0..frame.len() {
            for owed in 1..=3 {
                let mut scanner = Scanner::new(limits);
                assert_eq!(scanner.scan(&frame[..split], owed), Ok(Scan::More));
                // The trailer must fit at the header, but the budget is
                // debited only for the portion actually read.
                assert_eq!(scanner.bytes, frame.len() - split);
                let result = scanner.scan(&frame[split..], owed);
                if owed == 1 {
                    assert_eq!(result, Ok(Scan::Whole(frame.len() - split)));
                } else {
                    assert_eq!(result, Err(Violation::Limit));
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn every_budget_through_three_replies_with_the_peer_held_open() {
    let wire = [FIRST, SECOND, THIRD].concat();
    for bytes in 1..=wire.len() {
        let reply = limits(bytes);
        let prefix = &wire[..bytes];
        // Coalesce every possible prefix. At each whole reply also force
        // one byte per read, including the two non-final boundaries.
        let whole = [FIRST.len(), FIRST.len() + SECOND.len(), wire.len()];
        for room in [128, 1] {
            if room == 1 && !whole.contains(&bytes) {
                continue;
            }
            let (io, peer) = duplex(room);
            let shared = share_verified(
                io,
                SharedConfig {
                    reply,
                    ..SharedConfig::default()
                },
            );
            check_prefix(
                async |r, d| shared.run(r, d).await,
                peer,
                prefix,
                bytes == wire.len(),
            )
            .await;
            let (io, peer) = duplex(room);
            let mut line = Line::new(io, reply);
            check_prefix(
                async |r, d| line.run(r, Place::Leased, d, Stage::Reply).await,
                peer,
                prefix,
                bytes == wire.len(),
            )
            .await;
            assert_eq!(line.is_clean(), bytes == wire.len());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_departed_caller_leaves_its_reply_count_and_budget() {
    for expire in [false, true] {
        for complete in [false, true] {
            let (io, mut peer) = duplex(128);
            let shared = share_verified(
                io,
                SharedConfig {
                    reply: limits(9),
                    ..SharedConfig::default()
                },
            );
            let mut first =
                Box::pin(shared.run(Request::new("PING").and("PING"), Instant::now() + WAIT));
            tokio::select! {
                biased;
                _ = &mut first => panic!("completed before any reply"),
                () = receive(&mut peer, 2) => {}
            }
            if expire {
                let error = first.await.unwrap_err();
                assert_eq!(error.sent(), Sent::Unknown);
                assert_eq!(error.kind(), &Kind::TimedOut);
            } else {
                drop(first);
            }
            let wire = if complete {
                b":2\r\n:30\r\n:7\r\n".as_slice()
            } else {
                b":123456\r\n"
            };
            let query = shared.run(Request::new("PING"), Instant::now() + WAIT);
            let next = exchange(query, &mut peer, 1, wire).await;
            if complete {
                assert!(matches!(next.unwrap().value(), Value::Integer(7)));
            } else {
                exhausted(next.unwrap_err());
                assert!(shared.protocol_failed());
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_blocked_lease_write_cannot_hide_an_exhausted_reply() {
    // After reading one command the peer can buffer only one more. The
    // third command still needs to be written when the reply arrives.
    let (io, mut peer) = duplex(PING.len());
    let mut line = Line::new(io, limits(FIRST.len()));
    let query = line.run(
        pipeline(),
        Place::Leased,
        Instant::now() + WAIT,
        Stage::Reply,
    );
    exhausted(exchange(query, &mut peer, 1, FIRST).await.unwrap_err());
    assert!(!line.is_clean());
}

#[tokio::test(start_paused = true)]
async fn lease_keeps_early_answers_and_a_partial_frame_across_flush() {
    let wire = [FIRST, SECOND, THIRD].concat();
    for split in 1..=wire.len() {
        // With a one-byte pipe every byte before the split but the last
        // must be consumed before the peer resumes reading commands.
        let (io, mut peer) = duplex(1);
        let mut line = Line::new(io, limits(wire.len()));
        let start = Instant::now();
        let (answer, ()) = timeout(WAIT, async {
            tokio::join!(
                line.run(pipeline(), Place::Leased, start + WAIT, Stage::Reply),
                async {
                    receive(&mut peer, 1).await;
                    peer.write_all(&wire[..split]).await.unwrap();
                    receive(&mut peer, 2).await;
                    peer.write_all(&wire[split..]).await.unwrap();
                }
            )
        })
        .await
        .unwrap();
        exact(answer.unwrap());
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(line.is_clean());
    }
}
