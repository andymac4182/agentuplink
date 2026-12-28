//! Bounded loopback-only RESP proxy. Cut a committed membership publication
//! and its same-version siblings, or withhold all successful adoption replies
//! for one relay and one Redis restart. Tests check the commit independently.
//! No credentials, scripts or signed payloads are retained in diagnostics.
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

type Result<T = ()> = std::result::Result<T, &'static str>;
const IO_BOUND: Duration = Duration::from_secs(5);
const MAX_RESP_FRAME: usize = 256 * 1024;
const MAX_RESP_ITEMS: usize = 256;
/// Most publication attempts the fixture records; a connection that would
/// exceed it is closed instead.
const MAX_ATTEMPTS: usize = 128;
/// Connections the proxy serves at once.
/// The authority's catalog twice over, for reconnects.
const MAX_CONNECTIONS: usize = 2 * (1 + tunnel_catalog::LANE_CONNECTIONS);

#[derive(Clone)]
struct Control {
    armed: Arc<AtomicBool>,
    ever_armed: Arc<AtomicBool>,
    cuts: Arc<AtomicUsize>,
    cut: Arc<Notify>,
    restart: Arc<OnceLock<MissedRestart>>,
    /// Slots left in the attempt record. A connection takes one before it
    /// reports an attempt, so `attempts` (sized to the same bound) is never
    /// full when it sends.
    attempt_slots: Arc<AtomicUsize>,
    attempts: mpsc::Sender<(String, u64)>,
    /// The publication lane. Each connection has at most one exchange
    /// outstanding and the proxy serves `MAX_CONNECTIONS` connections, so a
    /// queue of that size never makes a connection wait to enqueue.
    publications: mpsc::Sender<Publication>,
}

/// Keep the sole participant on A after Redis commits A to B. Every lane
/// must lose the success reply, including a retry on a new connection.
struct MissedRestart {
    initial: String,
    missed: String,
    observe_next: OnceLock<String>,
    refused: Notify,
}

enum RestartProbe<'a> {
    LoseSuccess,
    ObserveRefusal(&'a Notify),
}

impl MissedRestart {
    /// Select the probe before forwarding the request. A reply from an
    /// earlier attempt still in flight when C publishes must not count.
    fn probe(&self, request: &[u8]) -> Option<RestartProbe<'_>> {
        // SCRIPT_GROUP_RESTART uses EVAL, six keys and five arguments.
        // ARGV[2] is the verified destination and ARGV[3] the source.
        let args = bulk_array(request, 14)?;
        if args[0] != b"EVAL"
            || args[2] != b"6"
            || !args[5].ends_with(b":meta:group_restart")
            || args[11] != self.initial.as_bytes()
        {
            return None;
        }
        if args[10] == self.missed.as_bytes() {
            return Some(RestartProbe::LoseSuccess);
        }
        (args[10] == self.observe_next.get()?.as_bytes())
            .then_some(RestartProbe::ObserveRefusal(&self.refused))
    }
}

impl RestartProbe<'_> {
    fn cut_reply(self, response: &[u8]) -> bool {
        let Some(reply) = bulk_array(response, 2) else {
            return false;
        };
        match self {
            Self::LoseSuccess => reply[0] == b"ok",
            Self::ObserveRefusal(event) => {
                if reply[0] == b"run" {
                    event.notify_one();
                }
                false
            }
        }
    }
}

/// One membership publication handed to the lane, with both of its sockets.
struct Publication {
    request: Vec<u8>,
    version: u64,
    client: TcpStream,
    server: TcpStream,
    /// The sockets come back when the exchange completed and the connection
    /// should carry on; a dropped sender means the connection was severed.
    done: oneshot::Sender<(TcpStream, TcpStream)>,
}

pub struct FaultProxy {
    address: SocketAddr,
    control: Control,
    /// Publication attempts in the order connections reported them; the test
    /// drains new ones into `seen_attempts` whenever it asks.
    attempts: mpsc::Receiver<(String, u64)>,
    seen_attempts: Vec<(String, u64)>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl FaultProxy {
    pub async fn start(upstream: SocketAddr) -> Result<Self> {
        if !upstream.ip().is_loopback() {
            return Err("fault proxy requires loopback Redis");
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "bind fault proxy")?;
        let address = listener.local_addr().map_err(|_| "fault proxy address")?;
        let (record_attempt, attempts) = mpsc::channel(MAX_ATTEMPTS);
        let (publications, publication_queue) = mpsc::channel(MAX_CONNECTIONS);
        let control = Control {
            armed: Arc::new(AtomicBool::new(false)),
            ever_armed: Arc::new(AtomicBool::new(false)),
            cuts: Arc::new(AtomicUsize::new(0)),
            cut: Arc::new(Notify::new()),
            restart: Arc::new(OnceLock::new()),
            attempt_slots: Arc::new(AtomicUsize::new(MAX_ATTEMPTS)),
            attempts: record_attempt,
            publications,
        };
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(run(
            listener,
            upstream,
            control.clone(),
            publication_queue,
            stopped,
        ));
        Ok(Self {
            address,
            control,
            attempts,
            seen_attempts: Vec::new(),
            stop: Some(stop),
            task: Some(task),
        })
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn arm_next_committed_publish(&self) -> Result {
        if self.control.ever_armed.swap(true, Ordering::SeqCst) {
            return Err("fault proxy already armed");
        }
        self.control.armed.store(true, Ordering::SeqCst);
        Ok(())
    }
    pub fn lose_restart_replies(&self, initial: &str, missed: &str) -> Result {
        if self.control.ever_armed.swap(true, Ordering::SeqCst) {
            return Err("fault proxy already armed");
        }
        self.control
            .restart
            .set(MissedRestart {
                initial: initial.to_owned(),
                missed: missed.to_owned(),
                observe_next: OnceLock::new(),
                refused: Notify::new(),
            })
            .map_err(|_| "restart fault already armed")
    }

    /// Start observing only after the test confirms publication on C.
    /// A refusal while C was still waiting for approval cannot satisfy it.
    pub async fn wait_for_stale_source_refusal(&self, next: &str) -> Result {
        let restart = self.control.restart.get().ok_or("restart fault missing")?;
        restart
            .observe_next
            .set(next.to_owned())
            .map_err(|_| "already observing restart")?;
        timeout(Duration::from_secs(10), restart.refused.notified())
            .await
            .map_err(|_| "no fresh refusal for the relay still bound to its initial run")
    }

    pub fn cut_count(&self) -> usize {
        self.control.cuts.load(Ordering::SeqCst)
    }
    pub fn attempts(&mut self) -> Vec<(String, u64)> {
        while let Ok(attempt) = self.attempts.try_recv() {
            self.seen_attempts.push(attempt);
        }
        self.seen_attempts.clone()
    }
    pub async fn wait_committed_cut(&self) -> Result {
        timeout(Duration::from_secs(10), async {
            loop {
                let notified = self.control.cut.notified();
                if self.cut_count() > 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| "no committed Redis reply was cut")
    }
    pub async fn shutdown(mut self) -> Result {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(mut task) = self.task.take() {
            match timeout(IO_BOUND, &mut task).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err("fault proxy cleanup failed"),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    return Err("fault proxy cleanup failed");
                }
            }
        }
        Ok(())
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn run(
    listener: TcpListener,
    upstream: SocketAddr,
    control: Control,
    publications: mpsc::Receiver<Publication>,
    mut stopped: oneshot::Receiver<()>,
) {
    let mut tasks = JoinSet::new();
    // The lane lives in the same set so shutdown aborts and joins it with the
    // connections; it is not counted against the connection bound below.
    tasks.spawn(publication_lane(publications, control.clone()));
    loop {
        while tasks.try_join_next().is_some() {}
        tokio::select! {
            _ = &mut stopped => break,
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else { break; };
                if tasks.len() > MAX_CONNECTIONS { continue; }
                tasks.spawn(connection(socket, upstream, control.clone()));
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn connection(mut client: TcpStream, upstream: SocketAddr, control: Control) {
    let Ok(Ok(mut server)) = timeout(IO_BOUND, TcpStream::connect(upstream)).await else {
        return;
    };
    loop {
        // No artificial idle timer: the healthy publisher refreshes every20s.
        // Once a frame starts, each complete request/reply is bounded.
        let mut first = [0];
        if !client.peek(&mut first).await.is_ok_and(|count| count > 0) {
            return;
        }
        let Ok(Ok(request)) = timeout(IO_BOUND, read_resp_frame(&mut client, 0)).await else {
            return;
        };
        let publish = publication(&request);
        if let Some(attempt) = &publish {
            let slot =
                control
                    .attempt_slots
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |slots| {
                        slots.checked_sub(1)
                    });
            if slot.is_err() || control.attempts.try_send(attempt.clone()).is_err() {
                return;
            }
        }
        // A failed round may have up to four concurrent requests. Their
        // forwarding goes through the one publication lane so the selected
        // commit is observable as a partial inventory, and the lane severs
        // that round's remaining version before forwarding it.
        // A strictly higher recovery round is unaffected. This avoids making
        // the partial-round witness depend on executor/connection scheduling.
        if let Some((_, version)) = publish {
            let (done, exchanged) = oneshot::channel();
            let publication = Publication {
                request,
                version,
                client,
                server,
                done,
            };
            if control.publications.send(publication).await.is_err() {
                return;
            }
            let Ok(sockets) = exchanged.await else {
                return;
            };
            (client, server) = sockets;
            continue;
        }
        let probe = control
            .restart
            .get()
            .and_then(|fault| fault.probe(&request));
        if !matches!(
            timeout(IO_BOUND, server.write_all(&request)).await,
            Ok(Ok(()))
        ) {
            return;
        }
        let Ok(Ok(response)) = timeout(IO_BOUND, read_resp_frame(&mut server, 0)).await else {
            return;
        };
        if probe.is_some_and(|probe| probe.cut_reply(&response)) {
            control.cuts.fetch_add(1, Ordering::SeqCst);
            control.cut.notify_one();
            return;
        }
        if !matches!(
            timeout(IO_BOUND, client.write_all(&response)).await,
            Ok(Ok(()))
        ) {
            return;
        }
    }
}

/// Forward membership publications one at a time, in the order connections
/// handed them over.
///
/// The lane alone decides which committed reply is cut and remembers that
/// round's version, so "is this version already cut" and "cut this one" can
/// never interleave between connections. A publication it severs is dropped
/// with both sockets, which closes that connection.
async fn publication_lane(mut publications: mpsc::Receiver<Publication>, control: Control) {
    // No real publication uses version zero, so nothing matches before a cut.
    let mut cut_version = 0_u64;
    while let Some(publication) = publications.recv().await {
        let Publication {
            request,
            version,
            mut client,
            mut server,
            done,
        } = publication;
        if cut_version == version {
            continue;
        }
        if !matches!(
            timeout(IO_BOUND, server.write_all(&request)).await,
            Ok(Ok(()))
        ) {
            continue;
        }
        let Ok(Ok(response)) = timeout(IO_BOUND, read_resp_frame(&mut server, 0)).await else {
            continue;
        };
        // This exact Lua success reply is received only after Redis committed.
        // The one-shot exchange ensures other concurrent replies pass through.
        if response == b"*1\r\n$2\r\nok\r\n"
            && control
                .armed
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            cut_version = version;
            control.cuts.fetch_add(1, Ordering::SeqCst);
            control.cut.notify_one();
            continue;
        }
        if !matches!(
            timeout(IO_BOUND, client.write_all(&response)).await,
            Ok(Ok(()))
        ) {
            continue;
        }
        let _ = done.send((client, server));
    }
}

fn bulk_array(request: &[u8], expected: usize) -> Option<Vec<&[u8]>> {
    if request.first() != Some(&b'*') {
        return None;
    }
    let (count, mut cursor) = raw_line(request, 1)?;
    let count = std::str::from_utf8(count).ok()?.parse::<usize>().ok()?;
    if count != expected {
        return None;
    }
    let mut args = Vec::new();
    for _ in 0..count {
        if request.get(cursor) != Some(&b'$') {
            return None;
        }
        let (length, next) = raw_line(request, cursor + 1)?;
        let length = std::str::from_utf8(length).ok()?.parse::<usize>().ok()?;
        let end = next.checked_add(length)?;
        if request.get(end..end.checked_add(2)?)? != b"\r\n" {
            return None;
        }
        args.push(request.get(next..end)?);
        cursor = end + 2;
    }
    (cursor == request.len()).then_some(args)
}

fn publication(request: &[u8]) -> Option<(String, u64)> {
    let args = bulk_array(request, 9)?;
    if args[0] != b"EVAL"
        || args[2] != b"1"
        || !args[3].ends_with(b":membership:operator:directory")
    {
        return None;
    }
    let node = std::str::from_utf8(args[4]).ok()?;
    if node.len() > 128 {
        return None;
    }
    let version = std::str::from_utf8(args[5]).ok()?.parse().ok()?;
    Some((node.to_owned(), version))
}

fn raw_line(bytes: &[u8], start: usize) -> Option<(&[u8], usize)> {
    let relative = bytes
        .get(start..)?
        .windows(2)
        .position(|pair| pair == b"\r\n")?;
    let end = start.checked_add(relative)?;
    Some((&bytes[start..end], end.checked_add(2)?))
}

fn read_resp_frame<'a, R>(
    reader: &'a mut R,
    depth: usize,
) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + 'a>>
where
    R: AsyncRead + Unpin + Send + 'a,
{
    Box::pin(async move {
        if depth > 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RESP nesting bound",
            ));
        }
        let mut raw = Vec::new();
        let mut marker = [0_u8; 1];
        reader.read_exact(&mut marker).await?;
        raw.push(marker[0]);
        match marker[0] {
            b'+' | b'-' | b':' | b',' | b'#' | b'_' | b'(' => {
                read_resp_line(reader, &mut raw).await?;
            }
            b'$' | b'!' | b'=' => {
                let line = read_resp_line(reader, &mut raw).await?;
                let length = parse_resp_integer(&line)?;
                if length < -1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid RESP bulk length",
                    ));
                }
                if length >= 0 {
                    let length = usize::try_from(length).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "RESP bulk length overflow")
                    })?;
                    if length > MAX_RESP_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RESP bulk frame bound",
                        ));
                    }
                    let mut payload = vec![0_u8; length.saturating_add(2)];
                    reader.read_exact(&mut payload).await?;
                    if payload[length..] != *b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RESP bulk terminator",
                        ));
                    }
                    raw.extend(payload);
                }
            }
            b'*' | b'~' | b'>' => {
                let line = read_resp_line(reader, &mut raw).await?;
                let count = parse_resp_integer(&line)?;
                if count < -1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid RESP array count",
                    ));
                }
                if count == -1 {
                    return Ok(raw);
                }
                let count = usize::try_from(count).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "RESP array count overflow")
                })?;
                if count > MAX_RESP_ITEMS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "RESP array bound",
                    ));
                }
                for _ in 0..count {
                    raw.extend(read_resp_frame(reader, depth + 1).await?);
                    if raw.len() > MAX_RESP_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RESP frame bound",
                        ));
                    }
                }
            }
            b'%' => {
                let line = read_resp_line(reader, &mut raw).await?;
                let count = parse_resp_integer(&line)?;
                if count < -1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid RESP map count",
                    ));
                }
                if count == -1 {
                    return Ok(raw);
                }
                let count = usize::try_from(count)
                    .ok()
                    .and_then(|count| count.checked_mul(2))
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "RESP map count overflow")
                    })?;
                if count > MAX_RESP_ITEMS {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "RESP map bound"));
                }
                for _ in 0..count {
                    raw.extend(read_resp_frame(reader, depth + 1).await?);
                    if raw.len() > MAX_RESP_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RESP frame bound",
                        ));
                    }
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported RESP marker",
                ));
            }
        }
        if raw.len() > MAX_RESP_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RESP frame bound",
            ));
        }
        Ok(raw)
    })
}

async fn read_resp_line<R>(reader: &mut R, raw: &mut Vec<u8>) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte).await?;
        raw.push(byte[0]);
        line.push(byte[0]);
        if line.len() > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RESP line bound",
            ));
        }
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
}

fn parse_resp_integer(line: &[u8]) -> io::Result<i64> {
    let line = line
        .strip_suffix(b"\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "RESP line terminator"))?;
    std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "RESP integer encoding"))?
        .parse::<i64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "RESP integer"))
}

#[tokio::test]
async fn restart_fault_drops_only_the_selected_success_and_watches_later_attempts() {
    let fault = MissedRestart {
        initial: "a".into(),
        missed: "b".into(),
        observe_next: OnceLock::new(),
        refused: Notify::new(),
    };
    let attempt = |from: &str, to: &str| {
        redis::cmd("EVAL")
            .arg("restart")
            .arg(6)
            .arg("active")
            .arg("binding")
            .arg("test:meta:group_restart")
            .arg("generation")
            .arg("directory")
            .arg("witness")
            .arg("incarnation")
            .arg(to)
            .arg(from)
            .arg("node")
            .arg(9)
            .get_packed_command()
    };
    let success = b"*2\r\n$2\r\nok\r\n$1\r\n9\r\n";
    let refusal = b"*2\r\n$3\r\nrun\r\n$1\r\n9\r\n";
    assert!(fault.probe(&attempt("a", "b")).unwrap().cut_reply(success));
    assert!(!fault.probe(&attempt("a", "b")).unwrap().cut_reply(refusal));
    assert!(fault.probe(&attempt("", "b")).is_none());
    let early = fault.probe(&attempt("a", "c"));
    fault.observe_next.set("c".into()).unwrap();
    assert!(early.is_none());
    assert!(fault.probe(&attempt("b", "c")).is_none());
    assert!(!fault.probe(&attempt("a", "c")).unwrap().cut_reply(refusal));
    timeout(IO_BOUND, fault.refused.notified()).await.unwrap();
}
