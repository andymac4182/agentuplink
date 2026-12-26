//! Commands that wait for one lane go out together.
//!
//! Over TLS, Redis takes one TLS record from a connection in each turn of its
//! loop, and with `appendfsync always` a turn ends with a sync of the disk.
//! A command in a record of its own costs its lane a whole sync, so a lane
//! did 100 commands a second on a disk that takes 10 ms, however many
//! callers it had.  Here the first commands go at once, and those that come
//! while [`OUTSTANDING`] batches are unanswered go in one record after them.
//! A lane with little to do waits for nothing.
//!
//! Each caller has the reply to its own command, an error included, and
//! nothing is sent twice.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use redis::{
    Cmd, Pipeline, RedisError, RedisFuture, RedisResult, Value,
    aio::{ConnectionLike, MultiplexedConnection},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};

/// Batches on their way at once.  The second keeps the wait of a command
/// below one round trip.
const OUTSTANDING: usize = 2;
/// Most commands in a batch.
const COMMANDS: usize = 64;
/// Most bytes in a batch of more than one: one TLS record, which is also
/// what Redis reads at a time.
const BYTES: usize = 16 * 1024;
/// Commands that wait here.  More of them wait to get in, each under its
/// own deadline.
const QUEUE: usize = 256;

struct Waiting {
    command: Cmd,
    reply: oneshot::Sender<RedisResult<Value>>,
}

/// One physical connection, shared by the callers of a lane.
#[derive(Clone)]
pub(super) struct BatchedConnection {
    commands: mpsc::Sender<Waiting>,
    connection: MultiplexedConnection,
    answers: Arc<AtomicU64>,
}

impl BatchedConnection {
    pub(super) fn new(connection: MultiplexedConnection) -> Self {
        let (commands, waiting) = mpsc::channel(QUEUE);
        let answers = Arc::new(AtomicU64::new(0));
        tokio::spawn(run(connection.clone(), waiting, Arc::clone(&answers)));
        Self {
            commands,
            connection,
            answers,
        }
    }

    /// How often Redis has answered here.  A connection on which this grows
    /// while a command misses its deadline is slow, not lost.
    pub(super) fn answers(&self) -> u64 {
        self.answers.load(Ordering::Acquire)
    }
}

impl ConnectionLike for BatchedConnection {
    fn req_packed_command<'a>(&'a mut self, command: &'a Cmd) -> RedisFuture<'a, Value> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            let command = command.clone();
            self.commands
                .send(Waiting { command, reply })
                .await
                .map_err(|_| closed())?;
            answer.await.map_err(|_| closed())?
        })
    }

    fn req_packed_commands<'a>(
        &'a mut self,
        pipeline: &'a Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let values = self
                .connection
                .send_packed_commands(pipeline, offset, count)
                .await?;
            self.answers.fetch_add(1, Ordering::AcqRel);
            Ok(values)
        })
    }

    fn get_db(&self) -> i64 {
        self.connection.get_db()
    }
}

fn closed() -> RedisError {
    RedisError::from(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "Redis authority connection closed",
    ))
}

/// Ends when the last handle to the connection is gone.
async fn run(
    connection: MultiplexedConnection,
    mut waiting: mpsc::Receiver<Waiting>,
    answers: Arc<AtomicU64>,
) {
    let mut sent = JoinSet::new();
    let mut left_over = None;
    loop {
        while sent.len() >= OUTSTANDING {
            sent.join_next().await;
        }
        let first = match left_over.take() {
            Some(first) => first,
            None => match waiting.recv().await {
                Some(first) => first,
                None => return,
            },
        };
        while sent.try_join_next().is_some() {}
        let mut bytes = size(&first.command);
        let mut batch = vec![first];
        while batch.len() < COMMANDS
            && let Ok(next) = waiting.try_recv()
        {
            bytes += size(&next.command);
            if bytes > BYTES {
                left_over = Some(next);
                break;
            }
            batch.push(next);
        }
        sent.spawn(send(connection.clone(), batch, Arc::clone(&answers)));
    }
}

/// About what a command takes on the wire.
fn size(command: &Cmd) -> usize {
    command
        .args_iter()
        .map(|argument| match argument {
            redis::Arg::Simple(bytes) => bytes.len() + 16,
            _ => 32,
        })
        .sum()
}

async fn send(mut connection: MultiplexedConnection, batch: Vec<Waiting>, answers: Arc<AtomicU64>) {
    // A caller that has gone before its command went out sends none.
    let batch = batch.into_iter().filter(|one| !one.reply.is_closed());
    let (commands, replies): (Vec<_>, Vec<_>) = batch.map(|one| (one.command, one.reply)).unzip();
    let results = match commands.as_slice() {
        [] => return,
        [command] => connection
            .send_packed_command(command)
            .await
            .map(|value| vec![value]),
        _ => {
            let count = commands.len();
            let mut pipeline = Pipeline::with_capacity(count);
            for command in commands {
                pipeline.add_command(command);
            }
            connection.send_packed_commands(&pipeline, 0, count).await
        }
    };
    match results {
        Ok(values) => {
            answers.fetch_add(1, Ordering::AcqRel);
            // An error of one command is its value, and its caller's alone.
            for (reply, value) in replies.into_iter().zip(values) {
                let _ = reply.send(Ok(value));
            }
        }
        Err(error) => {
            for reply in replies {
                let _ = reply.send(Err(error.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    const DEADLINE: Duration = Duration::from_secs(5);

    /// A connection to a Redis that takes one write in each turn of its loop,
    /// as it does over TLS, and `turn` for a turn.
    async fn connect(turn: Duration) -> (BatchedConnection, tokio::task::JoinHandle<Vec<usize>>) {
        let (ours, theirs) = tokio::io::duplex(256 * 1024);
        let redis = tokio::spawn(serve(theirs, turn));
        let (opened, connection) = oneshot::channel();
        tokio::spawn(async move {
            // redis-rs keeps the information borrowed as long as it runs.
            let info = redis::RedisConnectionInfo::default().set_skip_set_lib_name();
            let (connection, driver) = MultiplexedConnection::new(&info, ours).await.unwrap();
            assert!(opened.send(connection).is_ok());
            driver.await;
        });
        (BatchedConnection::new(connection.await.unwrap()), redis)
    }

    /// How many commands each turn had.  `ECHO` answers its argument, and an
    /// error if that is `bad`.
    async fn serve(mut stream: DuplexStream, turn: Duration) -> Vec<usize> {
        let mut turns = Vec::new();
        let mut input = Vec::new();
        loop {
            let mut read = vec![0; BYTES];
            let count = stream.read(&mut read).await.unwrap_or(0);
            if count == 0 {
                return turns;
            }
            tokio::time::sleep(turn).await;
            input.extend_from_slice(&read[..count]);
            let mut replies = Vec::new();
            let mut commands = 0;
            while let Some((words, rest)) = command(&input) {
                let reply = match words[1].as_str() {
                    "bad" => "-ERR bad\r\n".to_owned(),
                    word => format!("${}\r\n{word}\r\n", word.len()),
                };
                replies.extend_from_slice(reply.as_bytes());
                input.drain(..rest);
                commands += 1;
            }
            turns.push(commands);
            if stream.write_all(&replies).await.is_err() {
                return turns;
            }
        }
    }

    /// The first whole command and where it ends.
    fn command(input: &[u8]) -> Option<(Vec<String>, usize)> {
        fn line(input: &[u8], from: usize) -> Option<(usize, usize)> {
            let end = from + input[from..].windows(2).position(|two| two == b"\r\n")?;
            let number = std::str::from_utf8(&input[from + 1..end]).ok()?;
            Some((number.parse().ok()?, end + 2))
        }
        let (count, mut at) = (!input.is_empty()).then(|| line(input, 0))??;
        let mut words = Vec::new();
        for _ in 0..count {
            let (length, start) = (at < input.len()).then(|| line(input, at))??;
            let word = input.get(start..start + length)?;
            words.push(String::from_utf8(word.to_vec()).unwrap());
            at = start + length + 2;
        }
        (at <= input.len()).then_some((words, at))
    }

    async fn echo(connection: &BatchedConnection, word: &str) -> RedisResult<String> {
        let mut connection = connection.clone();
        redis::cmd("ECHO")
            .arg(word)
            .query_async(&mut connection)
            .await
    }

    /// 300 callers at once: each had cost a turn of its own.
    #[tokio::test(start_paused = true)]
    async fn commands_that_wait_go_out_together() {
        let (connection, redis) = connect(Duration::from_millis(10)).await;
        let started = tokio::time::Instant::now();
        let callers: Vec<_> = (0..300)
            .map(|number| {
                let connection = connection.clone();
                tokio::spawn(async move {
                    let word = format!("word-{number}");
                    assert_eq!(echo(&connection, &word).await.unwrap(), word);
                })
            })
            .collect();
        for caller in callers {
            caller.await.expect("each has its own answer");
        }
        assert!(started.elapsed() < Duration::from_millis(100));
        assert!(connection.answers() >= 5);
        drop(connection);
        let turns = tokio::time::timeout(DEADLINE, redis)
            .await
            .unwrap()
            .unwrap();
        assert!(turns.len() < 10, "{turns:?}");
        assert_eq!(turns.iter().sum::<usize>(), 300);
    }

    /// One command goes at once, and the second does not wait for it.
    #[tokio::test(start_paused = true)]
    async fn a_quiet_lane_waits_for_nothing() {
        let (connection, _redis) = connect(Duration::from_millis(10)).await;
        let started = tokio::time::Instant::now();
        echo(&connection, "one").await.unwrap();
        assert_eq!(started.elapsed().as_millis(), 10);
        let (one, two) = tokio::join!(echo(&connection, "one"), echo(&connection, "two"));
        assert_eq!((one.unwrap(), two.unwrap()), ("one".into(), "two".into()));
        assert!(started.elapsed() <= Duration::from_millis(31));
    }

    /// An error is its own caller's, and a caller that has gone is skipped.
    #[tokio::test(start_paused = true)]
    async fn a_batch_keeps_its_callers_apart() {
        let (connection, redis) = connect(Duration::from_millis(10)).await;
        let first = tokio::join!(echo(&connection, "a"), echo(&connection, "b"));
        assert!(first.0.is_ok() && first.1.is_ok());
        let (a, b, good, bad, last) = tokio::join!(
            echo(&connection, "a"),
            echo(&connection, "b"),
            echo(&connection, "good"),
            echo(&connection, "bad"),
            echo(&connection, "last"),
        );
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(good.unwrap(), "good");
        assert!(bad.unwrap_err().to_string().contains("bad"));
        assert_eq!(last.unwrap(), "last");

        // Two batches are on their way when the third gives up in the queue.
        let after = async |milliseconds, word| {
            tokio::time::sleep(Duration::from_millis(milliseconds)).await;
            let wait = Duration::from_millis(if word == "gone" { 1 } else { 100 });
            tokio::time::timeout(wait, echo(&connection, word)).await
        };
        let (a, b, gone) = tokio::join!(after(0, "a"), after(1, "b"), after(2, "gone"));
        assert!(a.is_ok() && b.is_ok() && gone.is_err());
        echo(&connection, "end").await.unwrap();
        drop(connection);
        let turns = tokio::time::timeout(DEADLINE, redis)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(turns.iter().sum::<usize>(), 2 + 5 + 2 + 1, "{turns:?}");
    }

    /// A caller that goes after its command went out: Redis runs it, its reply
    /// goes nowhere, and the others in the batch have theirs.
    #[tokio::test(start_paused = true)]
    async fn a_caller_that_leaves_takes_no_other_reply_with_it() {
        let (connection, redis) = connect(Duration::from_millis(10)).await;
        let ask = |word: &'static str| {
            let connection = connection.clone();
            tokio::spawn(async move { echo(&connection, word).await })
        };
        let first = [ask("a"), ask("b"), ask("c"), ask("d")];
        tokio::time::sleep(Duration::from_millis(5)).await;
        // All four are on their way.  The second goes.
        first[1].abort();
        let second = [ask("e"), ask("f"), ask("g")];
        for (caller, word) in first.into_iter().zip(["a", "b", "c", "d"]) {
            match caller.await {
                Ok(answer) => assert_eq!(answer.unwrap(), word),
                Err(gone) => assert!(gone.is_cancelled() && word == "b"),
            }
        }
        for (caller, word) in second.into_iter().zip(["e", "f", "g"]) {
            assert_eq!(caller.await.unwrap().unwrap(), word);
        }
        drop(connection);
        let turns = tokio::time::timeout(DEADLINE, redis)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(turns.iter().sum::<usize>(), 7, "{turns:?}");
    }

    /// The connection ends with commands on their way and in the queue: each
    /// caller hears of it, and at once.
    #[tokio::test(start_paused = true)]
    async fn a_lost_connection_fails_every_caller() {
        let (connection, redis) = connect(Duration::from_secs(3)).await;
        let callers: Vec<_> = (0..200)
            .map(|_| {
                let connection = connection.clone();
                tokio::spawn(async move { echo(&connection, "word").await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(5)).await;
        redis.abort();
        for caller in callers {
            let error = tokio::time::timeout(Duration::from_millis(5), caller)
                .await
                .expect("at once")
                .unwrap()
                .expect_err("the connection is gone");
            assert!(
                error.is_connection_dropped() || error.is_io_error(),
                "{error}"
            );
        }
    }
}
