//! The contract of a shared connection, against a server that the test plays.
//!
//! The clock is the test's own, so seconds of silence take none.

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker, ready},
    time::Duration,
};

use redis_transport::{
    Error, Kind, Reply, ReplyLimits, Request, Script, Sent, Shared, SharedConfig, Stage, Value,
    Violation, share_verified,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    sync::mpsc::{UnboundedSender, unbounded_channel},
    task::{JoinHandle, coop, yield_now},
    time::{Instant, sleep},
};

const SECOND: Duration = Duration::from_secs(1);

struct Peer(DuplexStream);

impl Peer {
    /// Read exactly these commands, each given as words.
    async fn expect(&mut self, commands: &[&str]) {
        for command in commands {
            let words: Vec<_> = command.split(' ').collect();
            let mut wire = format!("*{}\r\n", words.len());
            for word in words {
                wire += &format!("${}\r\n{word}\r\n", word.len());
            }
            let mut got = vec![0; wire.len()];
            tokio::time::timeout(SECOND, self.0.read_exact(&mut got))
                .await
                .unwrap_or_else(|_| panic!("{command} did not come"))
                .unwrap();
            assert_eq!(String::from_utf8_lossy(&got), wire);
        }
    }

    async fn say(&mut self, bytes: &str) {
        self.0.write_all(bytes.as_bytes()).await.unwrap();
    }

    /// Nothing comes for a moment.
    async fn quiet(&mut self) {
        let next = tokio::time::timeout(Duration::from_millis(20), self.0.read_u8()).await;
        assert!(next.is_err(), "{next:?}");
    }
}

fn connect_with(config: SharedConfig) -> (Shared, Peer) {
    let (ours, theirs) = duplex(64 * 1024);
    (share_verified(ours, config), Peer(theirs))
}

fn connect() -> (Shared, Peer) {
    connect_with(SharedConfig::default())
}

type Asked = JoinHandle<Result<Reply, Error>>;

fn ask_for(shared: &Shared, command: &str, wait: Duration) -> Asked {
    let mut words = command.split(' ');
    let request = Request::new(words.next().unwrap()).args(words);
    let shared = shared.clone();
    let deadline = Instant::now() + wait;
    tokio::spawn(async move { shared.run(request, deadline).await })
}

fn ask(shared: &Shared, command: &str) -> Asked {
    ask_for(shared, command, 60 * SECOND)
}

async fn settle() {
    for _ in 0..20 {
        yield_now().await;
    }
}

fn number(reply: &Reply) -> i64 {
    match reply.value() {
        Value::Integer(number) => number,
        other => panic!("{other:?}"),
    }
}

async fn number_of(asked: Asked) -> i64 {
    number(&asked.await.unwrap().unwrap())
}

async fn error_of(asked: Asked) -> Error {
    asked.await.unwrap().unwrap_err()
}

#[tokio::test(start_paused = true)]
async fn what_waits_goes_together_and_each_has_its_own_answer() {
    let (shared, mut redis) = connect();
    let first = ask(&shared, "GET 1");
    redis.expect(&["GET 1"]).await;
    let second = ask(&shared, "GET 2");
    redis.expect(&["GET 2"]).await;
    let rest: Vec<_> = (3..8).map(|n| ask(&shared, &format!("GET {n}"))).collect();
    // Two batches are on their way: the others wait for one of them.
    redis.quiet().await;
    redis.say(":1\r\n").await;
    redis
        .expect(&["GET 3", "GET 4", "GET 5", "GET 6", "GET 7"])
        .await;
    redis.say(":2\r\n:3\r\n-ERR 4\r\n$1\r\n").await;
    settle().await;
    redis.say("5\r\n*2\r\n:6\r\n-ERR in\r\n:7\r\n").await;
    assert_eq!(number_of(first).await, 1);
    assert_eq!(number_of(second).await, 2);
    let mut rest = rest.into_iter();
    assert_eq!(number_of(rest.next().unwrap()).await, 3);
    let refused = error_of(rest.next().unwrap()).await;
    assert_eq!(
        (refused.sent(), refused.stage()),
        (Sent::Answered, Stage::Reply)
    );
    assert_eq!(refused.server().unwrap().code(), Some("ERR"));
    let five = rest.next().unwrap().await.unwrap().unwrap();
    assert!(matches!(five.value(), Value::Bulk(b"5")));
    let six = rest.next().unwrap().await.unwrap().unwrap();
    let Value::Array(mut inside) = six.value() else {
        panic!("{six:?}");
    };
    assert!(matches!(inside.next(), Some(Value::Integer(6))));
    assert!(matches!(inside.next(), Some(Value::Error(error)) if error.code() == Some("ERR")));
    assert_eq!(number_of(rest.next().unwrap()).await, 7);
    assert!(!shared.is_lost());
}

#[tokio::test(start_paused = true)]
async fn a_batch_ends_at_its_limits_and_a_large_request_goes_alone() {
    let (shared, mut redis) = connect_with(SharedConfig {
        batches: 1,
        far_batches: 1,
        batch_commands: 3,
        batch_bytes: 60,
        ..SharedConfig::default()
    });
    let mut all = vec![ask(&shared, "GET 0")];
    redis.expect(&["GET 0"]).await;
    let large = "x".repeat(50);
    let commands = [
        "GET 1",
        "GET 2",
        "GET 3",
        "GET 4",
        &format!("GET {large}"),
        "GET 5",
    ];
    for command in commands {
        all.push(ask(&shared, command));
        settle().await;
    }
    // 20 bytes each: three fill the bytes and the commands.
    for batch in [
        &commands[..3],
        &commands[3..4],
        &commands[4..5],
        &commands[5..],
    ] {
        redis.quiet().await;
        redis
            .say(":7\r\n".repeat(all.len()).get(..4).unwrap())
            .await;
        redis.expect(batch).await;
        // All but the last answer of the batch: the next one still waits.
        redis.say(&":7\r\n".repeat(batch.len() - 1)).await;
    }
    redis.say(":7\r\n").await;
    for asked in all {
        assert_eq!(number_of(asked).await, 7);
    }
}

#[tokio::test(start_paused = true)]
async fn several_commands_in_one_request_stay_together_and_keep_their_errors() {
    let (shared, mut redis) = connect();
    let request = Request::new("SET")
        .args(["a", "1"])
        .and("GET")
        .arg("a")
        .and("BAD");
    let asked = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.run(request, Instant::now() + SECOND).await })
    };
    redis.expect(&["SET a 1", "GET a", "BAD"]).await;
    redis.say("+OK\r\n$-1\r\n-ERR unknown\r\n").await;
    let reply = asked.await.unwrap().unwrap();
    let values: Vec<_> = reply.values().collect();
    assert!(matches!(
        values[..],
        [Value::Status(b"OK"), Value::Null, Value::Error(_)]
    ));
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_leaves_takes_no_other_answer_with_it() {
    let (shared, mut redis) = connect();
    // Gone after its command left, and gone while it waited.
    let gone = ask(&shared, "GET 1");
    redis.expect(&["GET 1"]).await;
    let other = ask(&shared, "GET 2");
    redis.expect(&["GET 2"]).await;
    let withdrawn = ask(&shared, "SET never 3");
    let last = ask(&shared, "GET 4");
    settle().await;
    gone.abort();
    withdrawn.abort();
    settle().await;
    redis.say(":1\r\n").await;
    redis.expect(&["GET 4"]).await;
    redis.say(":2\r\n:4\r\n").await;
    assert_eq!(number_of(other).await, 2);
    assert_eq!(number_of(last).await, 4);
    redis.quiet().await;
}

#[tokio::test(start_paused = true)]
async fn time_up_says_whether_the_command_left() {
    let (shared, mut redis) = connect();
    let start = Instant::now();
    let left = ask_for(&shared, "SET 1", SECOND);
    redis.expect(&["SET 1"]).await;
    let other = ask(&shared, "GET 2");
    redis.expect(&["GET 2"]).await;
    let waits = ask_for(&shared, "SET 3", SECOND / 2);
    let error = error_of(waits).await;
    assert_eq!((error.sent(), error.stage()), (Sent::No, Stage::Queue));
    assert!(error.timed_out() && start.elapsed() < SECOND * 6 / 10);
    let error = error_of(left).await;
    assert_eq!((error.sent(), error.stage()), (Sent::Unknown, Stage::Reply));
    assert!(error.timed_out() && start.elapsed() < SECOND * 11 / 10);
    // One whose time is already up never leaves.
    let late = error_of(ask_for(&shared, "SET 4", Duration::ZERO)).await;
    assert_eq!((late.sent(), late.timed_out()), (Sent::No, true));
    // The late answer to the first is nobody else's.
    redis.say(":1\r\n:2\r\n").await;
    assert_eq!(number_of(other).await, 2);
    redis.quiet().await;
    assert!(!shared.is_lost());
}

#[tokio::test(start_paused = true)]
async fn silence_ends_the_connection_with_and_without_a_caller() {
    for stays in [true, false] {
        let (shared, mut redis) = connect();
        let start = Instant::now();
        let asked = ask(&shared, "SET 1");
        redis.expect(&["SET 1"]).await;
        // A part of an answer is still silence.
        redis.say("$9\r\nabc").await;
        let second = ask(&shared, "SET 2");
        redis.expect(&["SET 2"]).await;
        let waits = ask(&shared, "SET 3");
        settle().await;
        if !stays {
            asked.abort();
        }
        sleep(Duration::from_millis(1_900)).await;
        assert!(!shared.is_lost());
        redis.say("d").await;
        sleep(Duration::from_millis(60)).await;
        assert!(shared.is_lost(), "nobody new so shortly before the end");
        shared.ended().await;
        assert!(start.elapsed() <= Duration::from_millis(2_010));
        if stays {
            let error = error_of(asked).await;
            assert_eq!((error.sent(), error.timed_out()), (Sent::Unknown, true));
        }
        assert_eq!(error_of(second).await.sent(), Sent::Unknown);
        for request in [waits, ask(&shared, "PING")] {
            let error = error_of(request).await;
            assert_eq!(
                (error.kind(), error.stage(), error.sent()),
                (&Kind::TimedOut, Stage::Queue, Sent::No)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn slow_but_steady_is_not_silent() {
    let (shared, mut redis) = connect();
    let all: Vec<_> = (0..20).map(|_| ask(&shared, "GET 1")).collect();
    for _ in 0..20 {
        sleep(Duration::from_millis(1_500)).await;
        redis.say(":1\r\n").await;
        settle().await;
    }
    for asked in all {
        assert_eq!(number_of(asked).await, 1);
    }
    // Quiet for an hour with nothing owed is no silence either.
    sleep(3_600 * SECOND).await;
    assert!(!shared.is_lost());
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_closes_while_idle_is_not_used_again() {
    let (shared, redis) = connect();
    drop(redis);
    settle().await;
    assert!(shared.is_lost());
    let error = error_of(ask(&shared, "SET 1")).await;
    assert_eq!((error.sent(), error.kind()), (Sent::No, &Kind::Closed));

    let (shared, mut redis) = connect();
    redis.say("+unasked\r\n").await;
    settle().await;
    assert!(shared.is_lost());
}

/// A server that answers more often than it was asked cannot be believed.  An
/// answer that is here before a command leaves is not taken for its answer.
#[tokio::test(start_paused = true)]
async fn an_answer_that_was_here_before_goes_to_no_command() {
    let (shared, mut redis) = connect();
    assert_eq!(
        {
            let asked = ask(&shared, "GET a");
            redis.expect(&["GET a"]).await;
            redis.say(":1\r\n").await;
            number_of(asked).await
        },
        1
    );
    // The next command and an answer too many come in the same step.
    let asked = ask(&shared, "SET b");
    redis.say(":1\r\n").await;
    let error = error_of(asked).await;
    assert_eq!((error.sent(), error.kind()), (Sent::No, &Kind::Closed));
    assert!(shared.is_lost());
    let mut rest = Vec::new();
    redis.0.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "{rest:?}");
}

/// The same between two batches: two answers to one command, each in a read
/// of its own, while the next command waits for the first to be answered.
/// With `spent`, the first one takes the last step that Tokio allows a task
/// in its turn, and from then on a stream says that nothing is there.
struct TwoForOne {
    written: UnboundedSender<Vec<u8>>,
    asked: bool,
    answers: VecDeque<&'static [u8]>,
    spent: bool,
}

impl AsyncRead for TwoForOne {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let step = ready!(coop::poll_proceed(context));
        if !self.asked {
            return Poll::Pending;
        }
        let Some(answer) = self.answers.pop_front() else {
            return Poll::Pending;
        };
        step.made_progress();
        buffer.put_slice(&answer[..answer.len().min(buffer.remaining())]);
        if std::mem::take(&mut self.spent) {
            while let Poll::Ready(step) = coop::poll_proceed(context) {
                step.made_progress();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TwoForOne {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.asked = true;
        self.written.send(bytes.to_vec()).unwrap();
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_too_many_is_not_the_next_ones() {
    for spent in [false, true] {
        let (written, mut commands) = unbounded_channel();
        let stream = TwoForOne {
            written,
            asked: false,
            answers: VecDeque::from([b":1\r\n".as_slice(), b":2\r\n"]),
            spent,
        };
        let config = SharedConfig {
            batches: 1,
            far_batches: 1,
            batch_commands: 1,
            ..SharedConfig::default()
        };
        let shared = share_verified(stream, config);
        let first = ask(&shared, "PING");
        let second = ask(&shared, "GET b");
        assert_eq!(number_of(first).await, 1, "{spent}");
        let error = error_of(second).await;
        assert_eq!(error.sent(), Sent::No, "{spent}: {error}");
        assert_eq!(commands.recv().await.unwrap(), b"*1\r\n$4\r\nPING\r\n");
        assert_eq!(commands.recv().await, None, "{spent}");
    }
}

struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A caller that leaves takes the way to wake it along at once, wherever it
/// waited, and not only when Redis answers.
#[tokio::test(start_paused = true)]
async fn a_caller_that_leaves_is_not_remembered() {
    let config = SharedConfig {
        batches: 1,
        far_batches: 1,
        batch_commands: 1,
        queue_commands: 1,
        ..SharedConfig::default()
    };
    let (shared, mut redis) = connect_with(config);
    let count = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&count));
    let deadline = Instant::now() + SECOND;
    // One on its way, one that waits here, one that waits to get in.
    let mut callers = Vec::new();
    for key in ["a", "b", "c"] {
        let mut caller = Box::pin(shared.run(Request::new("GET").arg(key), deadline));
        assert!(
            caller
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        settle().await;
        callers.push(caller);
    }
    redis.expect(&["GET a"]).await;
    for (left, caller) in callers.into_iter().enumerate() {
        let before = Arc::strong_count(&count);
        drop(caller);
        assert!(Arc::strong_count(&count) < before, "caller {left}");
    }
    assert_eq!(Arc::strong_count(&count), 2);
}

/// Cut the answers after each byte: every caller hears the truth about its
/// own command and nobody gets another's answer.
#[tokio::test(start_paused = true)]
async fn a_cut_at_every_byte_leaves_the_whole_answers_and_no_other() {
    let answers = [
        "$3\r\none\r\n",
        "*2\r\n:2\r\n$-1\r\n",
        "-ERR 3\r\n",
        ":4\r\n",
    ];
    let all = answers.concat();
    for cut in 0..all.len() {
        let (shared, mut redis) = connect();
        let asked: Vec<_> = (0..4).map(|n| ask(&shared, &format!("SET {n}"))).collect();
        redis.expect(&["SET 0", "SET 1", "SET 2", "SET 3"]).await;
        redis.say(&all[..cut]).await;
        settle().await;
        drop(redis);
        let mut end = 0;
        for (index, asked) in asked.into_iter().enumerate() {
            end += answers[index].len();
            let answer = asked.await.unwrap();
            let sent = answer.as_ref().err().map(Error::sent);
            match (end <= cut, index) {
                (true, 2) => assert_eq!(sent, Some(Sent::Answered)),
                (true, _) => assert_eq!(sent, None),
                (false, _) => assert_eq!(sent, Some(Sent::Unknown), "{cut} {index}"),
            }
        }
        assert_eq!(error_of(ask(&shared, "SET 9")).await.sent(), Sent::No);
    }
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_answer_ends_the_connection_for_all_that_wait() {
    let limits = SharedConfig {
        reply: ReplyLimits {
            bytes: 100,
            ..ReplyLimits::default()
        },
        ..SharedConfig::default()
    };
    for (bytes, violation) in [
        ("!\r\n", Violation::Syntax),
        ("$1\r\nab", Violation::Framing),
        ("$1000\r\n", Violation::Limit),
        (":1\r\n:2\r\n:3\r\n:4\r\n", Violation::Unasked),
    ] {
        let (shared, mut redis) = connect_with(limits);
        let asked: Vec<_> = (0..3).map(|_| ask(&shared, "SET 1")).collect();
        redis.expect(&["SET 1"; 3]).await;
        redis.say(bytes).await;
        for asked in asked {
            match asked.await.unwrap() {
                Ok(_) => assert_eq!(violation, Violation::Unasked),
                Err(error) => {
                    assert_eq!(error.kind(), &Kind::Protocol(violation));
                    assert_eq!(error.sent(), Sent::Unknown);
                }
            }
        }
        shared.ended().await;
        assert!(shared.protocol_failed());
    }
}

#[tokio::test(start_paused = true)]
async fn a_full_queue_waits_in_line_and_is_bounded_in_bytes_too() {
    for bytes in [false, true] {
        let (shared, mut redis) = connect_with(SharedConfig {
            batches: 1,
            far_batches: 1,
            batch_commands: 1,
            queue_commands: if bytes { 100 } else { 2 },
            queue_bytes: if bytes { 45 } else { 4096 },
            ..SharedConfig::default()
        });
        let first = ask(&shared, "GET 0");
        redis.expect(&["GET 0"]).await;
        let mut all = Vec::new();
        for n in 1..6 {
            all.push(ask(&shared, &format!("GET {n}")));
            settle().await;
        }
        // Two wait inside and three in line, of whom one leaves and one is
        // out of time.
        let late = ask_for(&shared, "GET 9", SECOND / 10);
        let error = error_of(late).await;
        assert_eq!((error.sent(), error.stage()), (Sent::No, Stage::Queue));
        all.remove(3).abort();
        settle().await;
        for n in [0, 1, 2, 3, 5] {
            redis.quiet().await;
            redis.say(&format!(":{n}\r\n")).await;
            if n != 5 {
                let next = if n == 3 { 5 } else { n + 1 };
                redis.expect(&[&format!("GET {next}")]).await;
            }
        }
        assert_eq!(number_of(first).await, 0);
        for (asked, n) in all.into_iter().zip([1, 2, 3, 5]) {
            assert_eq!(number_of(asked).await, n);
        }
        let large = error_of(ask(&shared, &format!("GET {}", "x".repeat(5_000)))).await;
        assert_eq!((large.kind(), large.sent()), (&Kind::TooLarge, Sent::No));
    }
}

/// Callers that leave while Redis is stuck make room for others at once.
#[tokio::test(start_paused = true)]
async fn who_leaves_the_queue_takes_no_room_there() {
    let (shared, mut redis) = connect_with(SharedConfig {
        batches: 1,
        far_batches: 1,
        queue_commands: 40,
        queue_bytes: 100_000,
        ..SharedConfig::default()
    });
    let stuck = ask(&shared, "GET 0");
    redis.expect(&["GET 0"]).await;
    let large = "x".repeat(4_000);
    let mut waits = Vec::new();
    for round in 0..50 {
        // Twenty of these fill the queue, so all but the first round needs
        // what the last one had.
        let some: Vec<_> = (0..20)
            .map(|_| ask(&shared, &format!("GET {large}")))
            .collect();
        settle().await;
        let first = ask_for(&shared, &format!("GET {round}"), SECOND);
        settle().await;
        waits.push(first);
        for one in some {
            one.abort();
        }
        settle().await;
    }
    // The fifty that stayed are more than the queue takes, and none of those
    // that left is sent.
    redis.say(":0\r\n").await;
    assert_eq!(number_of(stuck).await, 0);
    for n in 0..40 {
        redis.expect(&[&format!("GET {n}")]).await;
    }
    redis.say(&":7\r\n".repeat(40)).await;
    for n in 40..50 {
        redis.expect(&[&format!("GET {n}")]).await;
    }
    redis.say(&":7\r\n".repeat(10)).await;
    for wait in waits {
        assert_eq!(number_of(wait).await, 7);
    }
}

/// A peer that reads the next command only when it could write the answer to
/// the last one.
#[tokio::test(start_paused = true)]
async fn large_batches_and_answers_do_not_wait_for_each_other() {
    let (ours, mut theirs) = duplex(4096);
    let shared = share_verified(ours, SharedConfig::default());
    tokio::spawn(async move {
        let mut command =
            vec![0; format!("*2\r\n$3\r\nGET\r\n$900\r\n{}\r\n", "k".repeat(900)).len()];
        let answer = format!("$6000\r\n{}\r\n", "x".repeat(6000));
        while theirs.read_exact(&mut command).await.is_ok() {
            theirs.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let all: Vec<_> = (0..100)
        .map(|_| ask(&shared, &format!("GET {}", "k".repeat(900))))
        .collect();
    for asked in all {
        assert!(asked.await.unwrap().is_ok());
    }
}

#[tokio::test(start_paused = true)]
async fn only_an_unknown_script_is_sent_again_and_only_once() {
    let script = Script {
        source: "return",
        hash: "63143b6f8007b98c53ca2149822777b3566f9241",
    };
    for (answer, again) in [
        ("-NOSCRIPT none\r\n", true),
        ("-NOPERM no\r\n", false),
        ("-ERR NOSCRIPT\r\n", false),
        (":1\r\n", false),
    ] {
        let (shared, mut redis) = connect();
        let run = {
            let shared = shared.clone();
            tokio::spawn(async move {
                let deadline = Instant::now() + SECOND;
                shared.script(script, &["k"], &["a"], deadline).await
            })
        };
        redis
            .expect(&["EVALSHA 63143b6f8007b98c53ca2149822777b3566f9241 1 k a"])
            .await;
        sleep(SECOND * 6 / 10).await;
        redis.say(answer).await;
        if again {
            redis.expect(&["EVAL return 1 k a"]).await;
            // The deadline is still the first one.
            let start = Instant::now();
            let error = error_of(run).await;
            assert!(error.timed_out() && start.elapsed() < SECOND / 2);
            assert_eq!(error.sent(), Sent::Unknown);
        } else {
            let _ = run.await.unwrap();
            redis.quiet().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn what_needs_its_own_connection_is_refused_before_it_leaves() {
    let (shared, mut redis) = connect();
    for command in [
        "WATCH k",
        "MULTI",
        "blpop k 0",
        "WAIT 1 0",
        "SELECT 1",
        "SUBSCRIBE c",
        "CLIENT NO-EVICT ON",
        "CLIENT NO-EVICT OFF",
        "CLIENT NO-TOUCH ON",
        "CLIENT NO-TOUCH OFF",
        "CLIENT TRACKING ON",
        "CLIENT CACHING YES",
        "SCRIPT DEBUG YES",
    ] {
        let error = error_of(ask(&shared, command)).await;
        assert_eq!((error.sent(), error.stage()), (Sent::No, Stage::Check));
    }
    redis.quiet().await;
    let ping = ask(&shared, "PING");
    redis.expect(&["PING"]).await;
    redis.say("+PONG\r\n").await;
    assert!(matches!(
        ping.await.unwrap().unwrap().value(),
        Value::Status(b"PONG")
    ));
    assert!(!shared.is_lost());
}

#[tokio::test(start_paused = true)]
async fn draining_answers_what_was_taken_and_nothing_after() {
    let (shared, mut redis) = connect_with(SharedConfig {
        batches: 1,
        ..SharedConfig::default()
    });
    let taken = [ask(&shared, "GET 1"), ask(&shared, "GET 2")];
    settle().await;
    let drain = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.drain(Instant::now() + SECOND).await })
    };
    settle().await;
    assert_eq!(error_of(ask(&shared, "GET 3")).await.sent(), Sent::No);
    redis.expect(&["GET 1", "GET 2"]).await;
    assert!(!drain.is_finished());
    redis.say(":1\r\n:2\r\n").await;
    drain.await.unwrap().unwrap();
    for (asked, n) in taken.into_iter().zip([1, 2]) {
        assert_eq!(number_of(asked).await, n);
    }
    assert_eq!(redis.0.read(&mut [0; 1]).await.unwrap(), 0);

    // Not in time: the connection ends and says what it does not know.
    let (shared, mut redis) = connect();
    let asked = ask(&shared, "SET 1");
    redis.expect(&["SET 1"]).await;
    let error = shared.drain(Instant::now() + SECOND).await.unwrap_err();
    assert!(error.timed_out());
    assert_eq!(error_of(asked).await.sent(), Sent::Unknown);
}

#[tokio::test(start_paused = true)]
async fn concurrent_drains_wait_for_a_cancelled_writes_reply() {
    let (shared, mut redis) = connect();
    let write = ask(&shared, "INCR k");
    redis.expect(&["INCR k"]).await;
    write.abort();
    assert!(write.await.unwrap_err().is_cancelled());

    let join = || {
        let shared = shared.clone();
        tokio::spawn(async move { shared.drain(Instant::now() + SECOND).await })
    };
    let first = join();
    settle().await;
    assert!(shared.is_lost());
    assert!(!first.is_finished());
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());

    let ended = {
        let shared = shared.clone();
        tokio::spawn(async move { shared.ended().await })
    };
    let others = [(); 8].map(|()| join());
    settle().await;
    assert!(!ended.is_finished());
    assert!(others.iter().all(|drain| !drain.is_finished()));
    assert_eq!(error_of(ask(&shared, "INCR k")).await.sent(), Sent::No);
    redis.say(":1\r\n").await;
    for drain in others {
        drain.await.unwrap().unwrap();
    }
    ended.await.unwrap();
    assert_eq!(redis.0.read(&mut [0; 1]).await.unwrap(), 0);
    assert_eq!(shared.drain(Instant::now()).await, Ok(()));
}

#[tokio::test(start_paused = true)]
async fn the_last_handle_ends_the_connection_after_the_answers() {
    let (shared, mut redis) = connect();
    let asked = ask(&shared, "GET 1");
    drop(shared);
    redis.expect(&["GET 1"]).await;
    redis.say(":1\r\n").await;
    assert_eq!(number_of(asked).await, 1);
    assert_eq!(redis.0.read(&mut [0; 1]).await.unwrap(), 0);
}

/// Many callers on many threads, some of whom leave, and a peer that splits
/// its answers anywhere: each answer is the caller's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_storm_mixes_nothing_up() {
    let (ours, theirs) = duplex(3_000);
    let shared = share_verified(ours, SharedConfig::default());
    let server = tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(theirs);
        let (sender, mut answers) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::spawn(async move {
            let mut cut = 1;
            while let Some(answer) = answers.recv().await {
                for piece in answer.chunks(cut) {
                    if write.write_all(piece).await.is_err() {
                        return;
                    }
                }
                cut = cut % 97 + 7;
            }
        });
        let mut input = Vec::new();
        let mut buffer = [0; 4096];
        while let Ok(count @ 1..) = read.read(&mut buffer).await {
            input.extend_from_slice(&buffer[..count]);
            // ECHO <word>, always of one length.
            while input.len() >= 26 {
                assert_eq!(&input[..18], b"*2\r\n$4\r\nECHO\r\n$6\r\n");
                let word = input[18..24].to_vec();
                input.drain(..26);
                let _ = sender.send([b"$6\r\n", word.as_slice(), b"\r\n"].concat());
            }
        }
        drop(sender);
        let _ = writer.await;
    });
    let mut callers = Vec::new();
    for caller in 0..64_u32 {
        let shared = shared.clone();
        callers.push(tokio::spawn(async move {
            for round in 0..300_u32 {
                let word = format!("{:06}", caller * 1_000 + round);
                let request = Request::new("ECHO").arg(&word);
                let run = shared.run(request, Instant::now() + 20 * SECOND);
                if (caller + round) % 5 == 0 {
                    // Leaves at some moment of its own.
                    let wait = Duration::from_micros(u64::from(round % 7) * 30);
                    if let Ok(answer) = tokio::time::timeout(wait, run).await {
                        assert!(matches!(answer.unwrap().value(), Value::Bulk(got) if got == word.as_bytes()));
                    }
                } else {
                    let reply = run.await.unwrap();
                    assert!(matches!(reply.value(), Value::Bulk(got) if got == word.as_bytes()));
                }
            }
        }));
    }
    for caller in callers {
        caller.await.unwrap();
    }
    drop(shared);
    server.await.unwrap();
}

/// Both sides have room for a few bytes only, and the peer answers one
/// command before it reads the next.
#[tokio::test(start_paused = true)]
async fn a_burst_gets_through_the_narrowest_pipe() {
    for room in [1, 2, 4, 8, 16] {
        let (ours, theirs) = duplex(room);
        let shared = share_verified(ours, SharedConfig::default());
        let mut redis = Peer(theirs);
        tokio::spawn(async move {
            for n in 0..9 {
                redis.expect(&[&format!("GET {n}")]).await;
                redis.say(&format!("$1\r\n{n}\r\n")).await;
            }
            redis.quiet().await;
        });
        let start = Instant::now();
        let all: Vec<_> = (0..9).map(|n| ask(&shared, &format!("GET {n}"))).collect();
        for (n, asked) in all.into_iter().enumerate() {
            let reply = asked.await.unwrap().unwrap();
            assert!(matches!(reply.value(), Value::Bulk(got) if got == n.to_string().as_bytes()));
        }
        assert!(start.elapsed() < Duration::from_millis(100), "{room}");
    }
}

/// The silence counts from when a command began to leave, also when the peer
/// takes it late, takes a part of it or takes nothing.
#[tokio::test(start_paused = true)]
async fn a_stalled_write_is_silence_too() {
    for (first, rest) in [(0, false), (5, false), (5, true)] {
        let (ours, mut theirs) = duplex(8);
        let shared = share_verified(ours, SharedConfig::default());
        let start = Instant::now();
        let asked = ask(&shared, "SET something");
        let command = "*2\r\n$3\r\nSET\r\n$9\r\nsomething\r\n".len();
        theirs.read_exact(&mut vec![0; first]).await.unwrap();
        sleep(Duration::from_millis(1_400)).await;
        if rest {
            theirs
                .read_exact(&mut vec![0; command - first])
                .await
                .unwrap();
        }
        let error = error_of(asked).await;
        assert_eq!((error.sent(), error.timed_out()), (Sent::Unknown, true));
        assert!(start.elapsed() <= Duration::from_millis(2_010));
    }
}

/// The connection ends while callers are on their way in.
/// Each of them hears of it, and never that the command may have run when it
/// did not leave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn callers_that_come_as_the_connection_ends_all_hear_of_it() {
    for round in 0..400_u64 {
        let (ours, theirs) = duplex(64);
        let shared = share_verified(ours, SharedConfig::default());
        let callers: Vec<_> = (0..16)
            .map(|_| {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let deadline = Instant::now() + 20 * SECOND;
                    loop {
                        let request = Request::new("GET").arg("k");
                        let error = shared.run(request, deadline).await.unwrap_err();
                        assert!(!error.timed_out(), "{error:?}");
                        if error.sent() == Sent::No {
                            return;
                        }
                    }
                })
            })
            .collect();
        for _ in 0..round % 50 {
            tokio::task::yield_now().await;
        }
        drop(theirs);
        for caller in callers {
            tokio::time::timeout(5 * SECOND, caller)
                .await
                .expect("a caller waits for ever")
                .unwrap();
        }
    }
}

/// How long 24 callers need for 200 commands each, when a batch travels for
/// `travel` and Redis works on one at a time for `turn`.
async fn time_with(far_batches: usize, travel: Duration, turn: Duration) -> Duration {
    let (ours, theirs) = duplex(1 << 16);
    let config = SharedConfig {
        far_batches,
        ..SharedConfig::default()
    };
    let shared = share_verified(ours, config);
    let (mut read, mut write) = tokio::io::split(theirs);
    let (sender, mut batches) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        while let Ok(count @ 1..) = read.read(&mut buffer).await {
            let _ = sender.send((Instant::now() + travel, count));
        }
    });
    tokio::spawn(async move {
        while let Some((due, count)) = batches.recv().await {
            tokio::time::sleep_until(due).await;
            sleep(turn).await;
            let answers = "+PONG\r\n".repeat(count / "*1\r\n$4\r\nPING\r\n".len());
            let _ = write.write_all(answers.as_bytes()).await;
        }
    });
    let start = Instant::now();
    let callers: Vec<_> = (0..24)
        .map(|caller| {
            let shared = shared.clone();
            tokio::spawn(async move {
                sleep(Duration::from_millis(caller % 7)).await;
                for _ in 0..200 {
                    let request = Request::new("PING");
                    let reply = shared.run(request, Instant::now() + SECOND).await;
                    drop(reply.unwrap());
                }
            })
        })
        .collect();
    for caller in callers {
        caller.await.unwrap();
    }
    start.elapsed()
}

/// A distant Redis gets more batches at once, so nobody waits for a batch
/// that only travels.  One that is busy with each batch gets no more than
/// before, as they would only queue there.
#[tokio::test(start_paused = true)]
async fn a_distant_redis_gets_more_batches_and_a_busy_one_does_not() {
    let compare = async |travel, turn| {
        let (travel, turn) = (Duration::from_millis(travel), Duration::from_millis(turn));
        let two = time_with(2, travel, turn).await.as_secs_f64();
        time_with(32, travel, turn).await.as_secs_f64() / two
    };
    let distant = compare(8, 0).await;
    assert!(distant < 0.7, "{distant}");
    for (travel, turn) in [(0, 4), (1, 4)] {
        let busy = compare(travel, turn).await;
        assert!((0.9..1.05).contains(&busy), "{travel} {turn}: {busy}");
    }
}

fn paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

#[test]
fn runtime_drop_before_first_poll_wakes_capacity_waiters() {
    drop_owner_with_a_full_queue(false);
}

#[test]
fn runtime_drop_with_an_unanswered_request_wakes_capacity_waiters() {
    drop_owner_with_a_full_queue(true);
}

fn drop_owner_with_a_full_queue(dispatched: bool) {
    let owner = paused_runtime();
    let (shared, mut peer) = {
        // Entering a current-thread runtime does not poll spawned tasks.
        let _entered = owner.enter();
        connect_with(SharedConfig {
            batches: 1,
            far_batches: 1,
            queue_commands: 1,
            ..SharedConfig::default()
        })
    };
    let callers = paused_runtime();
    let _entered = callers.enter();
    let start = Instant::now();
    let ask = || Box::pin(shared.run(Request::new("PING"), start + 60 * SECOND));
    let mut context = Context::from_waker(Waker::noop());
    let mut head = dispatched.then(ask);
    if let Some(head) = &mut head {
        assert!(head.as_mut().poll(&mut context).is_pending());
        owner.block_on(peer.expect(&["PING"]));
    }
    let mut queued = ask();
    assert!(queued.as_mut().poll(&mut context).is_pending());
    if dispatched {
        // Move the queued parcel from the mailbox to the driver's waiting list.
        owner.block_on(settle());
    }
    // The first waits for a release. The second waits for the first's turn.
    let mut waiters = [ask(), ask()];
    let wakes = [(); 2].map(|()| Arc::new(WakeFlag(AtomicBool::new(false))));
    for (waiter, wake) in waiters.iter_mut().zip(&wakes) {
        let waker = Waker::from(wake.clone());
        assert!(
            waiter
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(!wake.0.load(Ordering::SeqCst));
    }
    drop(owner);
    assert!(shared.is_lost());
    for (index, wake) in wakes.iter().enumerate() {
        assert!(
            wake.0.load(Ordering::SeqCst),
            "capacity waiter {index} was not woken"
        );
    }
    // A caller that arrives after shutdown must also fail immediately.
    for mut request in [queued, ask()].into_iter().chain(waiters) {
        let Poll::Ready(Err(error)) = request.as_mut().poll(&mut context) else {
            panic!("expected immediate closure before dispatch");
        };
        assert_eq!(
            (error.kind(), error.stage(), error.sent()),
            (&Kind::Closed, Stage::Queue, Sent::No)
        );
    }
    if let Some(mut head) = head {
        let Poll::Ready(Err(error)) = head.as_mut().poll(&mut context) else {
            panic!("expected immediate closure after dispatch");
        };
        assert_eq!(
            (error.kind(), error.stage(), error.sent()),
            (&Kind::Closed, Stage::Reply, Sent::Unknown)
        );
        assert_eq!(callers.block_on(peer.0.read(&mut [0; 1])).unwrap(), 0);
    }
    assert_eq!(Instant::now(), start);
}

/// The runtime with the connection's task stops while callers of another one
/// are sending.  Each of them hears of it, and none waits for an answer that
/// nobody can give.  In a longer run without the wait in `inbox.rs`, one did after
/// some hundred to some thousand rounds.
#[test]
fn a_runtime_that_stops_leaves_nobody_waiting() {
    let callers = runtime(3);
    for round in 0..60 {
        let own = runtime(1);
        let (ours, theirs) = duplex(1 << 16);
        let shared = {
            let _inside = own.enter();
            share_verified(ours, SharedConfig::default())
        };
        own.spawn(answer_all(theirs));
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let shared = shared.clone();
                callers.spawn(async move {
                    let mut answered = 0;
                    loop {
                        let far = Instant::now() + Duration::from_secs(3600);
                        match shared.run(Request::new("PING"), far).await {
                            Ok(_) => answered += 1,
                            Err(error) => {
                                assert_eq!(error.kind(), &Kind::Closed);
                                return answered;
                            }
                        }
                    }
                })
            })
            .collect();
        std::thread::sleep(Duration::from_micros(500 + round * 40));
        own.shutdown_background();
        callers.block_on(async {
            for task in tasks {
                let ended = tokio::time::timeout(Duration::from_secs(5), task).await;
                ended.expect("a caller still waits").unwrap();
            }
        });
    }
}

fn runtime(threads: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .unwrap()
}

async fn answer_all(mut stream: DuplexStream) {
    let mut input = [0; 4096];
    while let Ok(count @ 1..) = stream.read(&mut input).await {
        // One star for each command.
        let commands = input[..count].iter().filter(|byte| **byte == b'*').count();
        if stream
            .write_all(&b"+PONG\r\n".repeat(commands))
            .await
            .is_err()
        {
            return;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ready_bytes_do_not_beat_an_expired_deadline() {
    for in_place in [false, true] {
        let (shared, mut peer) = connect();
        let first = ask_for(&shared, "GET a", SECOND);
        peer.expect(&["GET a"]).await;
        if in_place {
            peer.say("$8192\r\nx").await;
            settle().await;
        }
        // No yield between making the reply readable and advancing the clock.
        if in_place {
            peer.say(&format!("{}\r\n", "x".repeat(8191))).await;
        } else {
            peer.say(":1\r\n").await;
        }
        tokio::time::advance(SECOND + Duration::from_millis(1)).await;
        let error = error_of(first).await;
        assert_eq!((error.timed_out(), error.sent()), (true, Sent::Unknown));
        let second = ask(&shared, "GET b");
        peer.expect(&["GET b"]).await;
        peer.say(":2\r\n").await;
        assert_eq!(number_of(second).await, 2);
    }
}
