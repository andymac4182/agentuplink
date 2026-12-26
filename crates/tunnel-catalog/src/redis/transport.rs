//! A lane's connection by `redis-transport`, behind the types of redis-rs.
//!
//! Only what travels changes: a command is written into the transport's own
//! request, and its answer is translated into the [`Value`] that the catalog
//! decodes.  The transport's task ends every wait at the caller's deadline
//! and says whether the command had left, so nothing here has to guess it.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use redis::{Arg, Cmd, ErrorKind, Pipeline, RedisError, RedisResult, Value};
use redis_transport::{Error, Kind, Request, Sent, Shared, Stage, Value as Answer};
use tokio::time::{Duration, Instant};

use super::{REDIS_OPERATION_TIMEOUT, redis_timeout};
use crate::error::DnsLookupFailed;

/// How long after its deadline a caller waits for the transport's word on it.
/// It comes at the deadline, unless its task has no turn.
pub(super) const PATIENCE: Duration = Duration::from_millis(50);

/// One caller's handle.
#[derive(Clone)]
pub(super) struct Transport {
    shared: Shared,
    /// The last command of this handle left, or nobody can say that it did
    /// not.
    may_have_run: bool,
    /// Someone had an answer here that the transport could not read.
    unreadable: Arc<AtomicBool>,
}

impl Transport {
    pub(super) fn new(shared: Shared) -> Self {
        Self {
            shared,
            may_have_run: false,
            unreadable: Arc::default(),
        }
    }

    pub(super) fn is_unreadable(&self) -> bool {
        self.unreadable.load(Ordering::Relaxed)
    }

    pub(super) fn is_lost(&self) -> bool {
        self.shared.is_lost()
    }

    pub(super) fn forget(&mut self) {
        self.may_have_run = false;
    }

    pub(super) fn may_have_run(&self) -> bool {
        self.may_have_run
    }

    pub(super) async fn command(
        &mut self,
        command: &Cmd,
        deadline: Option<Instant>,
    ) -> RedisResult<Vec<Value>> {
        let request = add(None, command)?;
        self.ask(request, deadline).await
    }

    /// The commands of a pipeline that is not a transaction, which redis-rs
    /// tells by the replies it wants to skip.
    pub(super) async fn pipeline(
        &mut self,
        pipeline: &Pipeline,
        skipped: usize,
        deadline: Option<Instant>,
    ) -> RedisResult<Vec<Value>> {
        self.may_have_run = false;
        if skipped > 0 || pipeline.is_transaction() {
            return Err(refused("a transaction needs a connection of its own"));
        }
        let mut request = None;
        for command in pipeline.cmd_iter() {
            request = Some(add(request, command)?);
        }
        match request {
            Some(request) => self.ask(request, deadline).await,
            None => Ok(Vec::new()),
        }
    }

    async fn ask(
        &mut self,
        request: Request,
        deadline: Option<Instant>,
    ) -> RedisResult<Vec<Value>> {
        // Without a deadline, Redis's silence ends the wait first.
        let deadline = deadline.unwrap_or_else(|| Instant::now() + REDIS_OPERATION_TIMEOUT * 5);
        // It counts if this future is dropped before the answer.
        self.may_have_run = true;
        match self.shared.run(request, deadline).await {
            Ok(reply) => reply.values().map(value).collect(),
            Err(error) => {
                self.may_have_run = error.sent() != Sent::No;
                if matches!(error.kind(), Kind::Protocol(_)) {
                    self.unreadable.store(true, Ordering::Relaxed);
                }
                match error.server() {
                    // The answer to one command is its value, an error too.
                    Some(answered) => Ok(vec![server_error(answered.line().text())?]),
                    None => Err(translate(&error)),
                }
            }
        }
    }
}

fn add(request: Option<Request>, command: &Cmd) -> RedisResult<Request> {
    let mut arguments = command.args_iter().map(|argument| match argument {
        Arg::Simple(bytes) => Ok(bytes),
        _ => Err(refused("a cursor belongs to an iterator of redis-rs")),
    });
    let name = arguments.next().unwrap_or(Ok(b""))?;
    let name = std::str::from_utf8(name).map_err(|_| refused("the name of a command"))?;
    let request = match request {
        Some(request) => request.and(name),
        None => Request::new(name),
    };
    arguments.try_fold(request, |request, argument| Ok(request.arg(argument?)))
}

/// Said here, before anything was sent.
fn refused(why: &'static str) -> RedisError {
    (ErrorKind::Client, why).into()
}

fn value(answer: Answer<'_>) -> RedisResult<Value> {
    Ok(match answer {
        Answer::Status(b"OK") => Value::Okay,
        Answer::Status(line) => Value::SimpleString(String::from_utf8_lossy(line).into_owned()),
        Answer::Integer(number) => Value::Int(number),
        Answer::Bulk(bytes) => Value::BulkString(bytes.to_vec()),
        Answer::Null | Answer::NullArray => Value::Nil,
        Answer::Array(values) => Value::Array(values.map(value).collect::<RedisResult<_>>()?),
        Answer::Error(line) => server_error(line.text())?,
    })
}

/// Let redis-rs read Redis's line, so that it means the same as ever.
fn server_error(line: &[u8]) -> RedisResult<Value> {
    redis::parse_redis_value(&[b"-", line, b"\r\n"].concat())
}

pub(super) fn translate(error: &Error) -> RedisError {
    let io = |kind| RedisError::from(std::io::Error::new(kind, "Redis authority connection"));
    match error.kind() {
        Kind::TimedOut => redis_timeout(),
        Kind::Closed => io(std::io::ErrorKind::BrokenPipe),
        // The same mark as the resolver that redis-rs is given.
        Kind::Io(_) if error.stage() == Stage::Resolve => {
            std::io::Error::other(DnsLookupFailed).into()
        }
        Kind::Io(kind) => io(*kind),
        Kind::Tls(_) => io(std::io::ErrorKind::InvalidData),
        Kind::Refused(why) => refused(why),
        Kind::TooLarge => refused("too large for a Redis lane"),
        // The connection is given up with it, as after a parse error.
        Kind::Protocol(_) => (ErrorKind::Parse, "unreadable Redis answer").into(),
        Kind::Server(answered) => match server_error(answered.line().text()) {
            Ok(Value::ServerError(error)) => error.into(),
            Ok(_) => (ErrorKind::Parse, "unreadable Redis error").into(),
            Err(error) => error,
        },
    }
}

#[cfg(test)]
mod tests {
    use redis::FromRedisValue;
    use redis_transport::{SharedConfig, share_verified};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// What a server that says `answer` gives through the transport, and
    /// whether the command may have run.
    async fn through(answer: &[u8], commands: usize) -> (RedisResult<Vec<Value>>, bool) {
        let (ours, mut theirs) = tokio::io::duplex(1 << 20);
        let mut transport = Transport::new(share_verified(ours, SharedConfig::default()));
        let mut pipeline = redis::pipe();
        for _ in 0..commands {
            pipeline.cmd("GET").arg("key").arg(b"\0\r\n".as_slice());
        }
        let serve = async {
            let mut input = [0; 4096];
            let count = theirs.read(&mut input).await.unwrap();
            assert_eq!(&input[..count], pipeline.get_packed_pipeline());
            theirs.write_all(answer).await.unwrap();
            drop(theirs);
        };
        let (answer, ()) = tokio::join!(transport.pipeline(&pipeline, 0, None), serve);
        (answer, transport.may_have_run())
    }

    /// Both read the same into the same types, errors inside included.
    #[tokio::test]
    async fn an_answer_is_what_redis_rs_reads() {
        for answer in [
            "+OK\r\n",
            "+PONG\r\n",
            "+\r\n",
            ":-7\r\n",
            "$-1\r\n",
            "*-1\r\n",
            "*0\r\n",
            "$0\r\n\r\n",
            "$4\r\n\r\n\0x\r\n",
            "*3\r\n:1\r\n*2\r\n$1\r\na\r\n$-1\r\n+OK\r\n",
            "*2\r\n-WRONGTYPE Operation against a key\r\n:2\r\n",
            "-NOSCRIPT No matching script. Please use EVAL.\r\n",
            "-LOADING Redis is loading the dataset in memory\r\n",
            "-NOPERM this user has no permissions\r\n",
            "-ERR user_script:12: broken\r\n",
            "-READONLY You can't write against a read only replica.\r\n",
            "-Custom thing\r\n",
        ] {
            let theirs = redis::parse_redis_value(answer.as_bytes()).unwrap();
            let (ours, ran) = through(answer.as_bytes(), 1).await;
            let ours = ours.unwrap().pop().unwrap();
            assert_eq!(ours, theirs, "{answer:?}");
            assert!(ran);
            match (ours.extract_error(), theirs.extract_error()) {
                (Ok(ours), Ok(theirs)) => assert_eq!(ours, theirs),
                (Err(ours), Err(theirs)) => {
                    assert_eq!(ours.kind(), theirs.kind(), "{answer:?}");
                    assert_eq!(ours.code(), theirs.code(), "{answer:?}");
                    assert_eq!(ours.to_string(), theirs.to_string());
                }
                other => panic!("{answer:?}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_pipeline_keeps_its_values_and_an_error_its_place() {
        let (values, _) = through(b":1\r\n-ERR no\r\n$1\r\nx\r\n", 3).await;
        let values = values.unwrap();
        assert_eq!(values[0], Value::Int(1));
        assert!(matches!(values[1], Value::ServerError(_)));
        assert_eq!(String::from_redis_value_ref(&values[2]).unwrap(), "x");
    }

    /// The lane asks these of an error, so they have to say the same.
    #[tokio::test]
    async fn an_error_has_the_class_that_the_lane_looks_for() {
        use super::super::lane::lane_lost;
        for (answer, parse) in [("", false), ("$5\r\nab", false), ("?what\r\n", true)] {
            let (error, ran) = through(answer.as_bytes(), 1).await;
            let error = error.unwrap_err();
            assert!(lane_lost(&error) && ran && !error.is_timeout(), "{error}");
            assert_eq!(error.kind() == ErrorKind::Parse, parse, "{answer:?}");
        }
    }

    #[tokio::test]
    async fn a_transaction_is_refused_and_never_sent() {
        let (ours, _theirs) = tokio::io::duplex(64);
        let mut transport = Transport::new(share_verified(ours, SharedConfig::default()));
        let mut pipeline = redis::pipe();
        pipeline.atomic().cmd("GET").arg("key");
        for skipped in [0, 2] {
            let error = transport.pipeline(&pipeline, skipped, None).await;
            assert_eq!(error.unwrap_err().kind(), ErrorKind::Client);
            assert!(!transport.may_have_run());
        }
        let mut watch = redis::cmd("WATCH");
        let error = transport.command(watch.arg("key"), None).await;
        assert_eq!(error.unwrap_err().kind(), ErrorKind::Client);
        assert!(!transport.may_have_run() && !transport.is_lost());
    }
}
