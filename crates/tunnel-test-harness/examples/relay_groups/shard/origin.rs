//! Own the loopback origin for the whole trial. Stop its possible senders
//! first, accept connections already queued by the OS, then read to EOF.
//! A timeout or an incomplete head invalidates the trial.

use std::{io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

use super::{Outcome, Trial};

const MAX_HEAD: usize = 8 * 1_024;
const DRAIN: Duration = Duration::from_secs(5);

pub struct Origin(TcpListener);

impl Origin {
    pub async fn bind() -> Outcome<(u16, Self)> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        Ok((port, Self(listener)))
    }

    /// The accept loop is scoped to the measurement, never detached.
    pub async fn during<T>(self, trial: &Arc<Trial>, work: impl Future<Output = T>) -> (T, bool) {
        let mut handlers = JoinSet::new();
        let mut ok = true;
        tokio::pin!(work);
        let result = loop {
            tokio::select! {
                result = &mut work => break result,
                Some(done) = handlers.join_next(), if !handlers.is_empty() => {
                    ok &= matches!(done, Ok(true));
                }
                socket = self.0.accept() => match socket {
                    Ok((stream, _)) => ok &= start(&mut handlers, trial, stream),
                    Err(_) => {
                        ok = false;
                        break work.await;
                    }
                }
            }
        };
        // At this point the callers and exits have stopped. Check the
        // kernel backlog directly, even if Tokio has not signalled it yet.
        ok &= self.backlog(&mut handlers, trial).is_ok();
        ok &= join(&mut handlers).await;
        (result, ok)
    }

    fn backlog(self, handlers: &mut JoinSet<bool>, trial: &Arc<Trial>) -> io::Result<()> {
        let listener = self.0.into_std()?;
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(true)?;
                    if !start(handlers, trial, TcpStream::from_std(socket)?) {
                        return Err(io::Error::other("too many origin connections"));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}

fn start(handlers: &mut JoinSet<bool>, trial: &Arc<Trial>, stream: TcpStream) -> bool {
    // At most one new origin connection for each possible submitted call.
    if handlers.len() >= trial.calls.capacity() {
        return false;
    }
    let _ = stream.set_nodelay(true);
    handlers.spawn(serve(stream, trial.clone()));
    true
}

async fn join(handlers: &mut JoinSet<bool>) -> bool {
    let drained = async {
        let mut ok = true;
        while let Some(done) = handlers.join_next().await {
            ok &= matches!(done, Ok(true));
        }
        ok
    };
    match timeout(DRAIN, drained).await {
        Ok(ok) => ok,
        Err(_) => {
            // shutdown aborts AND joins all remaining writers.
            handlers.shutdown().await;
            false
        }
    }
}

async fn serve(mut stream: impl AsyncRead + AsyncWrite + Unpin, trial: Arc<Trial>) -> bool {
    let mut head = Vec::new();
    let mut buffer = [0; 1_024];
    let mut ok = true;
    loop {
        let Some(end) = head.windows(4).position(|it| it == b"\r\n\r\n") else {
            if head.len() >= MAX_HEAD {
                return false;
            }
            match stream.read(&mut buffer).await {
                Ok(0) => return ok && head.is_empty(),
                Ok(n) => head.extend_from_slice(&buffer[..n]),
                Err(_) => return false,
            }
            continue;
        };
        let Ok(request) = std::str::from_utf8(&head[..end]) else {
            return false;
        };
        let (line, headers) = request.split_once("\r\n").unwrap_or((request, ""));
        let Some(path) = line
            .strip_prefix("GET ")
            .and_then(|s| s.strip_suffix(" HTTP/1.1"))
        else {
            return false;
        };
        if end > MAX_HEAD {
            return false;
        }
        trial.calls.receipt(path, headers);
        let length = path.len();
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {length}\r\n\r\n{path}"
        );
        head.drain(..end + 4);
        ok &= stream.write_all(answer.as_bytes()).await.is_ok();
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::OnceLock, time::Instant};

    use super::*;
    use crate::run::shard::{
        Config,
        accounting::{Answer, Ledger, TOTAL, Window},
    };
    use tokio::{io::duplex, sync::Barrier};

    fn fixture() -> Arc<Trial> {
        Arc::new(Trial {
            config: Config { exits: 1, rps: 1 },
            start: Instant::now(),
            window: OnceLock::new(),
            calls: Ledger::new(2, vec!["device.invalid".into()], 1_000_000),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn join_includes_a_delayed_first_and_duplicate_on_a_reused_connection() {
        let trial = fixture();
        let (mut sender, stream) = duplex(1_024);
        let mut handlers = JoinSet::new();
        let gate = Arc::new(Barrier::new(2));
        let writer = trial.clone();
        let release = gate.clone();
        handlers.spawn(async move {
            release.wait().await;
            serve(stream, writer).await
        });
        for answer in [Answer::Expired, Answer::Echo(0)] {
            let id = trial.calls.offer(0, 0xab, 10, true).unwrap();
            assert!(trial.calls.submit(id, 11, 0));
            if id == 1 {
                trial.calls.receipt("/ab/1/0/0", "Host: device.invalid");
            }
            trial.calls.finish(id, 12, answer);
        }
        let late = async {
            gate.wait().await;
            for id in 0..2 {
                let request = format!("GET /ab/{id}/0/0 HTTP/1.1\r\nhost: device.invalid\r\n\r\n");
                sender.write_all(request.as_bytes()).await.unwrap();
            }
            sender.shutdown().await.unwrap();
        };
        let (ok, ()) = tokio::join!(join(&mut handlers), late);
        assert!(ok && handlers.is_empty());
        let mut trial = Arc::into_inner(trial).expect("last writer joined");
        let rows = trial.calls.rows(Window {
            start_ms: 0,
            seconds: 2,
        });
        let t = &rows[1][TOTAL];
        assert_eq!((t.receipts, t.duplicates, t.unverified_receipts), (3, 1, 3));
        assert!(t.micros.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_or_partial_heads_cannot_leave_a_writer_or_pass_the_drain() {
        for partial in [false, true] {
            let mut trial = fixture();
            let (mut sender, stream) = duplex(128);
            let mut handlers = JoinSet::new();
            handlers.spawn(serve(stream, trial.clone()));
            if partial {
                sender
                    .write_all(b"GET /ab/0/0/0 HTTP/1.1\r\n")
                    .await
                    .unwrap();
                sender.shutdown().await.unwrap();
            }
            assert!(!join(&mut handlers).await);
            assert!(handlers.is_empty() && Arc::get_mut(&mut trial).is_some());
        }
    }
}
