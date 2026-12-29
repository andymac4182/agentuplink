//! One loopback Redis per test. The supervisor owns the OS child through
//! reaping. A fresh socket must pass a live-child check on each side of the
//! connect and match the child's INFO before it can carry fixture writes.
use std::{
    env, fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant as Clock},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    time::{Instant, timeout_at},
};

const START: Duration = Duration::from_secs(5);
const STOP: Duration = Duration::from_secs(3);
const TICK: Duration = Duration::from_millis(10);
const MAX_CONFIG: usize = 256 * 1024;
const MAX_LOG: u64 = 128 * 1024;
const MAX_INFO: usize = 64 * 1024;
const INFO: &[u8] = b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n";
// The command stream and, on Redis 8, a separate snapshot channel.
const REPLICATION_SOCKETS: usize = 2;
const ROLE: &str = "REDIS_TEST_SUPERVISOR_ROLE";
const HELLO: &[u8; 8] = b"fixture\0";

pub struct Redis {
    supervisor: Option<Child>,
    stop_budget: Duration,
    relay: tokio::task::JoinSet<io::Result<(u64, u64)>>,
    pub replication_port: Option<u16>,
    pub addr: SocketAddr,
    pub owner: Owner,
}

#[derive(Clone, Copy)]
pub struct TlsFiles<'a> {
    pub ca: &'a str,
    pub chain: &'a str,
    pub key: &'a str,
}

/// Cloning a factory must never prolong the life of a fixture or make an
/// old address usable again. Only the supervisor can attest to this child.
#[derive(Clone)]
pub struct Owner {
    pid: u32,
    run: Arc<OnceLock<String>>,
    closed: Arc<AtomicBool>,
    requests: mpsc::SyncSender<Check>,
}

enum Check {
    Live(oneshot::Sender<bool>),
    Kill(oneshot::Sender<bool>),
    Stop,
}

impl Owner {
    /// Only for scripted streams. No supervisor can ever approve a TCP dial.
    pub(crate) fn disconnected(pid: u32) -> Self {
        Self {
            pid,
            run: Arc::new(OnceLock::new()),
            closed: Arc::new(AtomicBool::new(false)),
            requests: mpsc::sync_channel(1).0,
        }
    }

    pub async fn live(&self, deadline: Instant) -> io::Result<()> {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let (tx, rx) = oneshot::channel();
        if self.closed.load(Ordering::Acquire)
            || self.requests.try_send(Check::Live(tx)).is_err()
            || !matches!(timeout_at(deadline, rx).await, Ok(Ok(true)))
            || self.closed.load(Ordering::Acquire)
        {
            return Err(io::Error::other("disposable Redis is unavailable"));
        }
        Ok(())
    }

    pub fn verify(&self, info: &[u8]) -> Option<String> {
        let run = identity(info, self.pid)?;
        let pinned = self.run.get_or_init(|| run.to_owned());
        (pinned == run && !self.closed.load(Ordering::Acquire)).then(|| pinned.clone())
    }

    /// The default user can attest to a connection before AUTH switches to
    /// an ACL user that cannot run INFO. Keep the same socket throughout.
    pub async fn verify_stream(
        &self,
        socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
        deadline: Instant,
    ) -> io::Result<()> {
        let info = request_info(socket, INFO, deadline).await?;
        self.verify(&info).ok_or(io::ErrorKind::InvalidData)?;
        Ok(())
    }
}

fn identity(info: &[u8], pid: u32) -> Option<&str> {
    if info.len() > MAX_INFO {
        return None;
    }
    let info = std::str::from_utf8(info).ok()?;
    let unique = |prefix: &str| {
        let mut fields = info.lines().filter_map(|line| line.strip_prefix(prefix));
        let value = fields.next()?;
        fields.next().is_none().then_some(value)
    };
    let process = unique("process_id:")?;
    let run = unique("run_id:")?;
    (pid != 0
        && process == pid.to_string()
        && run.len() == 40
        && run.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(run)
}

// Read exactly one nonempty RESP2 bulk reply. The header is bounded even
// if a peer only sends zeroes. Never read ahead into the client's stream.
async fn request_info(
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
    command: &[u8],
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    timeout_at(deadline, async {
        socket.write_all(command).await?;
        let invalid = io::ErrorKind::InvalidData;
        if socket.read_u8().await? != b'$' {
            return Err(invalid.into());
        }
        let mut size = 0;
        for _ in 0..6 {
            match socket.read_u8().await? {
                b'\r' if size > 0 && size <= MAX_INFO => {
                    if socket.read_u8().await? != b'\n' {
                        return Err(invalid.into());
                    }
                    let mut info = vec![0; size];
                    socket.read_exact(&mut info).await?;
                    if socket.read_u16().await? != 0x0d0a {
                        return Err(invalid.into());
                    }
                    return Ok(info);
                }
                digit @ b'0'..=b'9' => size = size * 10 + usize::from(digit - b'0'),
                _ => break,
            }
        }
        Err(invalid.into())
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

impl Redis {
    // Model a lost supervisor without starting a process. No connection to
    // the listener at addr can pass the first live-child check.
    pub(super) fn disconnected(addr: SocketAddr, pid: u32) -> Self {
        assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
        Self {
            supervisor: None,
            stop_budget: STOP,
            relay: tokio::task::JoinSet::new(),
            replication_port: None,
            addr,
            owner: Owner::disconnected(pid),
        }
    }

    /// For synthetic ACL tests that must log in before INFO. After AUTH,
    /// verify the same session with owner.verify before permitting use.
    pub async fn login_stream(&self, deadline: Instant) -> io::Result<TcpStream> {
        self.owner.live(deadline).await?;
        let socket = timeout_at(deadline, TcpStream::connect(self.addr))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        self.owner.live(deadline).await?;
        socket.set_nodelay(true)?;
        Ok(socket)
    }

    /// Plain RESP2 callers get the same socket that answered INFO. Never
    /// probe on one connection and hand a second one to the client.
    pub async fn checked_stream(&self, deadline: Instant) -> io::Result<TcpStream> {
        let mut socket = self.login_stream(deadline).await?;
        self.owner.verify_stream(&mut socket, deadline).await?;
        Ok(socket)
    }

    pub async fn launch(options: &[&str], tls: Option<TlsFiles<'_>>) -> Self {
        Self::start_with(options, tls, None).await
    }

    /// Exercise child loss without closing the fixture or its factories.
    pub(super) async fn kill_child(&self) {
        let (reply, result) = oneshot::channel();
        self.owner
            .requests
            .try_send(Check::Kill(reply))
            .expect("fixture supervisor gone");
        assert!(matches!(
            tokio::time::timeout(STOP, result).await,
            Ok(Ok(false))
        ));
        assert!(!self.owner.closed.load(Ordering::Acquire));
    }

    /// Redis normally reconnects to its primary without consulting a test.
    /// Give it a supervised bridge with a fixed set of checked sockets.
    pub async fn replica(&self, options: &[&str]) -> Self {
        Self::start_with(options, None, Some(self)).await
    }

    async fn start_with(
        options: &[&str],
        tls: Option<TlsFiles<'_>>,
        primary: Option<&Redis>,
    ) -> Self {
        for _ in 0..5 {
            let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            if let Some(server) = Self::start_on(options, tls, reservation, primary).await {
                return server;
            }
        }
        panic!("disposable Redis repeatedly lost the reserved loopback port")
    }

    pub(super) async fn launch_on(
        options: &[&str],
        tls: Option<TlsFiles<'_>>,
        reservation: TcpListener,
    ) -> Option<Self> {
        Self::start_on(options, tls, reservation, None).await
    }

    async fn start_on(
        options: &[&str],
        tls: Option<TlsFiles<'_>>,
        reservation: TcpListener,
        primary: Option<&Redis>,
    ) -> Option<Self> {
        let addr = reservation.local_addr().unwrap();
        assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
        assert!(
            fixture_options(options),
            "unsupported fixture option, use Redis::replica for replication"
        );
        let deadline = Instant::now() + START;
        let mut upstreams = Vec::new();
        if let Some(primary) = primary {
            for _ in 0..REPLICATION_SOCKETS {
                upstreams.push(
                    primary
                        .checked_stream(deadline)
                        .await
                        .expect("unverified primary"),
                );
            }
        }
        let replicate = primary.is_some();
        let port = addr.port().to_string();
        let files = tls.map_or([""; 3], |files| [files.ca, files.chain, files.key]);
        let mut fields = vec![
            port.as_str(),
            if replicate { "replica" } else { "standalone" },
        ];
        fields.extend(files);
        fields.extend_from_slice(options);
        assert!(fields.iter().all(|field| !field.contains('\0')));
        let config = fields.join("\0");
        assert!(config.len() <= MAX_CONFIG);

        let mut child = worker("supervisor");
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stderr.take().unwrap();
        let (requests, inbox) = mpsc::sync_channel(16);
        let closed = Arc::new(AtomicBool::new(false));
        let mut redis = Self {
            supervisor: Some(child),
            // A cancelled launch may still be reading the bounded startup log.
            stop_budget: START + STOP,
            relay: tokio::task::JoinSet::new(),
            replication_port: None,
            addr,
            owner: Owner {
                pid: 0,
                run: Arc::new(OnceLock::new()),
                closed: closed.clone(),
                requests,
            },
        };
        // Serialize the private pipe. A timed-out check cannot leave its
        // acknowledgement for a later socket. Dropping the writer means stop.
        let (tx, ready) = oneshot::channel();
        let supervisor = redis.supervisor.as_ref().unwrap().id();
        thread::spawn(move || -> io::Result<()> {
            if env::var(ROLE).as_deref() == Ok("owner") {
                // The forced-exit runner must know what to check even if
                // startup fails. Do not start Redis before acknowledgement.
                register_owner(supervisor, addr.port())?;
            }
            input.write_all(&(config.len() as u32).to_be_bytes())?;
            drop(reservation);
            input.write_all(config.as_bytes())?;
            read_hello(&mut output)?;
            let mut bridges = Vec::new();
            if replicate {
                let mut port = [0; 2];
                output.read_exact(&mut port)?;
                let address = (Ipv4Addr::LOCALHOST, u16::from_be_bytes(port)).into();
                for _ in 0..REPLICATION_SOCKETS {
                    let bridge =
                        std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
                    input.write_all(&bridge.local_addr()?.port().to_be_bytes())?;
                    bridges.push(bridge);
                }
            }
            let mut bytes = [0; 4];
            output.read_exact(&mut bytes)?;
            let pid = u32::from_be_bytes(bytes);
            if tx.send((pid, bridges)).is_err() || pid == 0 {
                return Ok(());
            }
            while let Ok(request) = inbox.recv() {
                if closed.load(Ordering::Acquire) {
                    break;
                }
                let (command, reply) = match request {
                    Check::Live(reply) => (b"?", reply),
                    Check::Kill(reply) => (b"!", reply),
                    Check::Stop => break,
                };
                input.write_all(command)?;
                let mut answer = [0];
                output.read_exact(&mut answer)?;
                let _ = reply.send(answer == [1]);
            }
            Ok(())
        });
        let (pid, bridges) = match timeout_at(deadline, ready).await {
            Ok(Ok(started)) => started,
            result => {
                let timed_out = result.is_err();
                let status = redis.stop();
                panic!(
                    "disposable Redis startup failed (replica {replicate}, timed out {timed_out}, supervisor {status:?})"
                );
            }
        };
        if pid == 0 {
            redis
                .close()
                .expect("failed to clean up after port collision");
            return None;
        }
        redis.owner.pid = pid;
        redis.stop_budget = STOP;
        redis
            .owner
            .live(deadline)
            .await
            .expect("Redis exited at startup");
        for (mut upstream, bridge) in upstreams.into_iter().zip(bridges) {
            redis.replication_port = Some(bridge.peer_addr().unwrap().port());
            bridge.set_nonblocking(true).unwrap();
            let mut bridge = TcpStream::from_std(bridge).unwrap();
            redis.relay.spawn(async move {
                tokio::io::copy_bidirectional(&mut upstream, &mut bridge).await
            });
        }
        Some(redis)
    }

    pub fn close(mut self) -> io::Result<()> {
        self.stop()
    }

    fn stop(&mut self) -> io::Result<()> {
        let Some(child) = self.supervisor.take() else {
            return Ok(());
        };
        self.owner.closed.store(true, Ordering::Release);
        self.relay.abort_all();
        // A full queue already wakes the pipe owner, which checks closed.
        let _ = self.owner.requests.try_send(Check::Stop);
        reap_supervisor(child, self.stop_budget)
    }
}

fn reap_supervisor(mut child: Child, budget: Duration) -> io::Result<()> {
    match wait_until(&mut child, Clock::now() + budget) {
        Ok(status) => check_cleanup(child.id(), status),
        Err(error) => Err(defer_reap(child, error)),
    }
}

fn check_cleanup(pid: u32, status: ExitStatus) -> io::Result<()> {
    let residue = home(pid).try_exists()?;
    if !status.success() || residue {
        return Err(io::Error::other(format!(
            "Redis supervisor exited with {status}, directory remains: {residue}"
        )));
    }
    Ok(())
}

// Never kill a supervisor to satisfy its caller's deadline. It may still
// be the only process able to reap Redis and remove its private directory.
// The waiter owns the Child even when the caller drops the error or runtime.
#[derive(Debug)]
struct DeferredReap {
    cause: io::Error,
    waiter: thread::JoinHandle<io::Result<()>>,
}

impl std::fmt::Display for DeferredReap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (supervisor reap deferred)", self.cause)
    }
}

impl std::error::Error for DeferredReap {}

fn defer_reap(mut child: Child, cause: io::Error) -> io::Error {
    let waiter = thread::spawn(move || {
        let result = child
            .wait()
            .and_then(|status| check_cleanup(child.id(), status));
        if let Err(error) = &result {
            eprintln!("Deferred Redis fixture cleanup failed ({:?})", error.kind());
        }
        result
    });
    io::Error::new(cause.kind(), DeferredReap { cause, waiter })
}

impl Drop for Redis {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            if thread::panicking() {
                eprintln!("Redis fixture cleanup failed ({:?})", error.kind());
            } else {
                panic!("Redis fixture cleanup failed ({:?})", error.kind());
            }
        }
    }
}

// The launcher owns bind, ports, directories, logging, foreground execution
// and replication. Only the in-tree synthetic profiles select other options.
fn fixture_options(options: &[&str]) -> bool {
    options.iter().all(|option| {
        !option.contains(['\r', '\n', '\0'])
            && (!option.starts_with("--")
                || matches!(
                    *option,
                    "--user"
                        | "--requirepass"
                        | "--tls-auth-clients"
                        | "--tls-auth-clients-user"
                        | "--cluster-enabled"
                        | "--cluster-announce-ip"
                        | "--loadmodule"
                        | "--repl-diskless-sync-delay"
                        | "--repl-diskless-load"
                ))
    })
}

fn wait_until(child: &mut Child, end: Clock) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Clock::now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(TICK.min(end.saturating_duration_since(Clock::now())));
    }
}

fn terminate(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_none() {
        if let Err(error) = child.kill()
            && child.try_wait()?.is_none()
        {
            return Err(error);
        }
        wait_until(child, Clock::now() + Duration::from_secs(1))?;
    }
    Ok(())
}

fn home(pid: u32) -> PathBuf {
    env::temp_dir().join(format!("redis-contract-{pid}"))
}

// A runner diagnostic on stderr must not be interpreted as a port or PID.
fn read_hello(output: &mut impl Read) -> io::Result<()> {
    let mut hello = [0; HELLO.len()];
    output.read_exact(&mut hello)?;
    if hello != *HELLO {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

// Each role re-enters one exact test in the current binary. Scripted roles
// have a separate, non-ignored entry point that cannot launch Redis.
fn worker(role: &str) -> Child {
    let module = module_path!().split_once("::").unwrap().1;
    let mut cmd = Command::new(env::current_exe().unwrap());
    let entry = match role {
        "supervisor" | "owner" => {
            cmd.arg("--ignored");
            "forced_owner_exit_cleans_up_redis"
        }
        "scripted-supervisor" => "stalled_close_defers_reaping",
        "scripted-owner" | "failed-owner" => "simulated_owner_exits_on_parent_eof",
        _ => unreachable!(),
    };
    #[cfg(unix)]
    if matches!(role, "supervisor" | "scripted-supervisor") {
        use std::os::unix::process::CommandExt;
        // Only the reaper should survive a timeout of the runner's group.
        cmd.process_group(0);
    }
    cmd.args(["--exact", "--nocapture", "--test-threads=1"])
        .arg(format!("{module}::{entry}"))
        .env(ROLE, role)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start Redis fixture supervisor")
}

fn supervise() -> io::Result<()> {
    let mut input = io::stdin();
    let mut len = [0; 4];
    input.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_CONFIG {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut config = vec![0; len];
    input.read_exact(&mut config)?;
    let config = std::str::from_utf8(&config).map_err(|_| io::ErrorKind::InvalidData)?;
    let fields: Vec<_> = config.split('\0').collect();
    let [port, mode, ca, chain, key, options @ ..] = fields.as_slice() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    if !matches!(port.parse::<u16>(), Ok(1..))
        || !matches!(*mode, "standalone" | "replica")
        || !fixture_options(options)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    io::stderr().write_all(HELLO)?;
    let relay = if *mode == "replica" {
        Some(replication_listener(&mut input)?)
    } else {
        None
    };
    let files = TlsFiles { ca, chain, key };
    let home = home(std::process::id());
    private_directory(&home)?;
    let mut child = match start_child(&home, port, files, options, relay.as_ref()) {
        Ok(child) => child,
        Err(error) => {
            fs::remove_dir_all(&home)?;
            return Err(error);
        }
    };
    let result = serve(&mut child, &home, input);
    let stopped = terminate(&mut child);
    if stopped.is_err() {
        // Keep the only child handle and the reserved bridge while a
        // delayed kill completes. The runner has its own close deadline.
        child.wait()?;
    }
    drop(relay);
    fs::remove_dir_all(&home)?;
    stopped?;
    result
}

fn private_directory(home: &Path) -> io::Result<()> {
    let mut directory = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    // Never reuse or delete a directory we did not create.
    directory.create(home)
}

// Hold the address until the replica is reaped, even on owner death.
// Each replica connection consumes one already checked upstream.
fn replication_listener(input: &mut io::Stdin) -> io::Result<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    io::stderr().write_all(&listener.local_addr()?.port().to_be_bytes())?;
    listener.set_nonblocking(true)?;
    let mut upstreams = Vec::new();
    for _ in 0..REPLICATION_SOCKETS {
        let mut port = [0; 2];
        input.read_exact(&mut port)?;
        // On macOS connect can finish before the socket enters the accept
        // queue. Keep the listener reserved throughout this bounded handoff.
        let end = Clock::now() + Duration::from_secs(1);
        let (upstream, peer) = loop {
            match listener.accept() {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && Clock::now() < end => {
                    thread::sleep(TICK);
                }
                result => break result?,
            }
        };
        if peer != (Ipv4Addr::LOCALHOST, u16::from_be_bytes(port)).into() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        upstream.set_nonblocking(true)?;
        upstreams.push(upstream);
    }
    let accept = listener.try_clone()?;
    thread::spawn(move || -> io::Result<()> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let accept = tokio::net::TcpListener::from_std(accept)?;
                let mut relays = tokio::task::JoinSet::new();
                let deadline = Instant::now() + START;
                for upstream in upstreams {
                    let Ok(Ok((mut replica, _))) = timeout_at(deadline, accept.accept()).await
                    else {
                        break;
                    };
                    let mut upstream = TcpStream::from_std(upstream)?;
                    relays.spawn(async move {
                        tokio::io::copy_bidirectional(&mut upstream, &mut replica).await
                    });
                }
                while relays.join_next().await.is_some() {}
                Ok(())
            })
    });
    Ok(listener)
}

fn start_child(
    home: &Path,
    port: &str,
    files: TlsFiles<'_>,
    options: &[&str],
    relay: Option<&TcpListener>,
) -> io::Result<Child> {
    let TlsFiles { ca, chain, key } = files;
    let mut cmd = Command::new("redis-server");
    cmd.current_dir(home).args([
        "--bind",
        "127.0.0.1",
        "--save",
        "",
        "--appendonly",
        "no",
        "--logfile",
        "server.log",
    ]);
    if ca.is_empty() {
        cmd.args(["--port", port]);
    } else {
        for (name, contents) in [("ca.pem", ca), ("server.pem", chain), ("server.key", key)] {
            fs::write(home.join(name), contents)?;
        }
        cmd.args([
            "--port",
            "0",
            "--tls-port",
            port,
            "--tls-cert-file",
            "server.pem",
            "--tls-key-file",
            "server.key",
            "--tls-ca-cert-file",
            "ca.pem",
        ]);
    }
    if options
        .windows(2)
        .any(|w| w == ["--cluster-enabled", "yes"])
    {
        let bus = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        cmd.arg("--cluster-port")
            .arg(bus.local_addr()?.port().to_string());
    }
    if let Some(listener) = relay {
        cmd.args(["--replicaof", "127.0.0.1"])
            .arg(listener.local_addr()?.port().to_string());
    }
    cmd.args(options)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

// Only an exited child with a logged bind conflict permits another
// reservation (zero on the private pipe). Never echo the private log.
pub(super) fn startup_pid(pid: u32, exited: bool, log: &str) -> io::Result<Option<u32>> {
    if exited {
        if log
            .lines()
            .any(|s| s.contains("Address already in use") && s.contains("bind"))
        {
            return Ok(Some(0));
        }
        return Err(io::Error::other("Redis exited during startup"));
    }
    Ok(log.contains("Ready to accept connections").then_some(pid))
}

fn serve(child: &mut Child, home: &Path, mut input: io::Stdin) -> io::Result<()> {
    let mut output = io::stderr();
    let end = Clock::now() + Duration::from_secs(3);
    let mut log = String::new();
    loop {
        let exited = child.try_wait()?.is_some();
        log.clear();
        match fs::File::open(home.join("server.log")) {
            Ok(file) => {
                file.take(MAX_LOG + 1).read_to_string(&mut log)?;
                if log.len() as u64 > MAX_LOG {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if let Some(pid) = startup_pid(child.id(), exited, &log)? {
            output.write_all(&pid.to_be_bytes())?;
            if pid == 0 {
                return Ok(());
            }
            break;
        }
        if Clock::now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(TICK);
    }
    // A child that has exited remains distinguishable even if its PID or
    // port is reused. EOF also occurs after SIGKILL of the test process.
    let mut request = [0];
    while input.read(&mut request)? != 0 {
        match request[0] {
            b'!' => terminate(child)?,
            b'?' => {}
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        output.write_all(&[u8::from(child.try_wait()?.is_none())])?;
    }
    Ok(())
}

const PARENT_GONE: i32 = 204;

// The report precedes startup. Until the runner acknowledges it, the
// supervisor has no configuration and cannot have spawned Redis.
fn register_owner(pid: u32, port: u16) -> io::Result<()> {
    write_report(pid, port)?;
    read_ack(&mut io::stdin())?;
    thread::spawn(|| {
        // The runner can disappear on its own, even on platforms without
        // process groups. Exit without destructors just like the kill case.
        let eof = matches!(io::stdin().read(&mut [0]), Ok(0));
        std::process::exit(if eof { PARENT_GONE } else { 205 });
    });
    Ok(())
}

fn read_ack(input: &mut impl Read) -> io::Result<()> {
    let mut ack = [0];
    input.read_exact(&mut ack)?;
    if ack != [1] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn write_report(pid: u32, port: u16) -> io::Result<()> {
    let mut output = io::stderr();
    output.write_all(HELLO)?;
    output.write_all(&pid.to_be_bytes())?;
    output.write_all(&port.to_be_bytes())
}

fn bounded_read<T: Send + 'static>(
    read: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = tx.send(read());
    });
    rx.recv_timeout(START + Duration::from_secs(1))
        .map_err(|_| io::ErrorKind::TimedOut)?
}

struct Report {
    directory: PathBuf,
    addr: SocketAddr,
}

impl Report {
    fn read(worker: &mut Child) -> io::Result<(Self, std::process::ChildStderr)> {
        let mut pipe = worker.stderr.take().unwrap();
        bounded_read(move || {
            read_hello(&mut pipe)?;
            let mut pid = [0; 4];
            let mut port = [0; 2];
            pipe.read_exact(&mut pid)?;
            pipe.read_exact(&mut port)?;
            let pid = u32::from_be_bytes(pid);
            let port = u16::from_be_bytes(port);
            if pid == 0 || port == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let report = Self {
                directory: home(pid),
                addr: (Ipv4Addr::LOCALHOST, port).into(),
            };
            Ok((report, pipe))
        })
    }

    fn occupied(&self) -> io::Result<()> {
        if !self.directory.join("server.log").is_file()
            || !matches!(TcpListener::bind(self.addr), Err(e) if e.kind() == io::ErrorKind::AddrInUse)
        {
            return Err(io::Error::other(
                "missing startup evidence before owner exit",
            ));
        }
        Ok(())
    }

    fn released(&self) -> io::Result<()> {
        let end = Clock::now() + STOP;
        while self.directory.try_exists()? {
            if Clock::now() >= end {
                return Err(io::Error::other("fixture survived its owner"));
            }
            thread::sleep(TICK);
        }
        TcpListener::bind(self.addr)?;
        Ok(())
    }
}

enum OwnerExit {
    Kill,
    PipeClosed,
}

impl OwnerExit {
    fn finish(self, stopped: io::Result<ExitStatus>, started: io::Result<()>) -> io::Result<()> {
        // Only the original wait can prove the requested exit. In particular,
        // a fallback kill must never qualify as a response to pipe EOF.
        let status = stopped?;
        let expected = match self {
            Self::PipeClosed => status.code() == Some(PARENT_GONE),
            #[cfg(unix)]
            Self::Kill => {
                use std::os::unix::process::ExitStatusExt;
                const SIGKILL: i32 = 9;
                status.signal() == Some(SIGKILL)
            }
            #[cfg(not(unix))]
            Self::Kill => !status.success() && status.code() != Some(PARENT_GONE),
        };
        if !expected {
            return Err(io::Error::other(format!("unexpected owner exit: {status}")));
        }
        started
    }
}

fn exercise_owner(mut owner: Child, exit: OwnerExit) -> io::Result<()> {
    let mut input = owner.stdin.take().unwrap();
    let (report, mut output) = match Report::read(&mut owner) {
        Ok(report) => report,
        Err(error) => {
            drop(input);
            terminate(&mut owner)?;
            // A bad registration cannot satisfy the later bad-ack test.
            return Err(io::Error::other(format!(
                "owner registration failed: {error}"
            )));
        }
    };
    let ack = input
        .write_all(&[1])
        .and_then(|()| bounded_read(move || read_ack(&mut output)));
    // Even a malformed acknowledgement must come from an occupied fixture.
    let started = report.occupied().and(ack);
    let kill = match exit {
        OwnerExit::Kill => owner.kill(),
        OwnerExit::PipeClosed => Ok(()),
    };
    // Keep the writer alive through a successful kill. If the kill failed,
    // close it immediately so the owner still gets a shutdown signal.
    if matches!(exit, OwnerExit::PipeClosed) || kill.is_err() {
        drop(input);
    }
    let stopped = wait_until(&mut owner, Clock::now() + STOP);
    let fallback = if stopped.is_err() {
        terminate(&mut owner)
    } else {
        Ok(())
    };
    // Check both resources even when startup, the kill or the wait failed.
    report.released()?;
    fallback?;
    kill?;
    exit.finish(stopped, started)
}

#[cfg(unix)]
#[test]
fn owner_exit_precedes_readiness_error() {
    use OwnerExit::{Kill, PipeClosed};
    use std::io::ErrorKind::{InvalidData, Other, TimedOut};
    use std::os::unix::process::ExitStatusExt;

    // Model a bad acknowledgement followed by each wait outcome without
    // stalling a worker. A normal exit encodes its code in the high byte.
    let status = |raw| Ok(ExitStatus::from_raw(raw));
    for (exit, stopped, expected) in [
        (PipeClosed, Err(TimedOut.into()), TimedOut),
        (PipeClosed, status(9), Other),
        (PipeClosed, status(205 << 8), Other),
        (PipeClosed, status(PARENT_GONE << 8), InvalidData),
        (Kill, status(1 << 8), Other),
        (Kill, status(15), Other),
        (Kill, status(9), InvalidData),
    ] {
        let error = exit.finish(stopped, Err(InvalidData.into())).unwrap_err();
        assert_eq!(error.kind(), expected);
    }
}

#[test]
#[ignore = "requires redis-server"]
fn forced_owner_exit_cleans_up_redis() {
    match env::var(ROLE).as_deref() {
        Ok("supervisor") => std::process::exit(match supervise() {
            Ok(()) => 0,
            Err(error) => error.raw_os_error().unwrap_or_else(|| match error.kind() {
                io::ErrorKind::InvalidData => 200,
                io::ErrorKind::TimedOut => 201,
                io::ErrorKind::UnexpectedEof => 202,
                _ => 203,
            }),
        }),
        Ok("owner") => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let redis = runtime
                .block_on(Redis::launch_on(&[], None, reservation))
                .unwrap();
            io::stderr().write_all(&[1]).unwrap();
            thread::sleep(START + STOP);
            redis.close().unwrap();
        }
        _ => {
            exercise_owner(worker("owner"), OwnerExit::Kill).unwrap();
            exercise_owner(worker("owner"), OwnerExit::PipeClosed).unwrap();
        }
    }
}

// A blank private log and a held (never accepted) listener model the
// supervisor's resources. Nothing in the scripted roles can launch Redis.
fn scripted_supervisor() -> io::Result<()> {
    let pid = std::process::id();
    let directory = home(pid);
    private_directory(&directory)?;
    let result = (|| {
        fs::write(directory.join("server.log"), [])?;
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        write_report(pid, held.local_addr()?.port())?;
        if io::stdin().read(&mut [0])? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    })();
    fs::remove_dir_all(&directory)?;
    result
}

fn scripted_fixture() -> io::Result<(Child, Report)> {
    let mut child = worker("scripted-supervisor");
    match Report::read(&mut child) {
        Ok((report, _)) => Ok((child, report)),
        Err(error) => {
            drop(child.stdin.take());
            reap_supervisor(child, STOP)?;
            Err(error)
        }
    }
}

#[test]
fn stalled_close_defers_reaping() {
    if env::var(ROLE).as_deref() == Ok("scripted-supervisor") {
        scripted_supervisor().unwrap();
        return;
    }
    let (mut child, report) = scripted_fixture().unwrap();
    let gate = child.stdin.take().unwrap();
    let mut redis = Redis::disconnected(report.addr, child.id());
    let owner = redis.owner.clone();
    redis.supervisor = Some(child);
    redis.stop_budget = TICK * 2;
    let start = Clock::now();
    let error = redis.close().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() < STOP);
    assert!(owner.closed.load(Ordering::Acquire));
    let pending = error
        .into_inner()
        .unwrap()
        .downcast::<DeferredReap>()
        .unwrap();
    report.occupied().unwrap();
    assert!(!pending.waiter.is_finished());
    drop(gate);
    let end = Clock::now() + STOP;
    while !pending.waiter.is_finished() {
        assert!(Clock::now() < end, "deferred supervisor was not reaped");
        thread::sleep(TICK);
    }
    pending.waiter.join().unwrap().unwrap();
    report.released().unwrap();
}

#[test]
fn simulated_owner_exits_on_parent_eof() {
    if let Ok(role @ ("scripted-owner" | "failed-owner")) = env::var(ROLE).as_deref() {
        let (mut supervisor, report) = scripted_fixture().unwrap();
        let started = register_owner(supervisor.id(), report.addr.port())
            .and_then(|()| io::stderr().write_all(&[u8::from(role == "scripted-owner")]));
        if started.is_ok() {
            thread::sleep(START + STOP);
        }
        drop(supervisor.stdin.take());
        reap_supervisor(supervisor, STOP).unwrap();
        started.unwrap();
        return;
    }
    exercise_owner(worker("scripted-owner"), OwnerExit::Kill).unwrap();
    exercise_owner(worker("scripted-owner"), OwnerExit::PipeClosed).unwrap();
    // A malformed readiness report still owes both cleanup and the
    // parent-pipe exit code before returning the acknowledgement error.
    let error = exercise_owner(worker("failed-owner"), OwnerExit::PipeClosed).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires redis-server"]
async fn teardown_reports_a_deadline_and_a_missing_directory() {
    let mut redis = Redis::launch(&[], None).await;
    let worker = redis.supervisor.as_mut().unwrap();
    assert_eq!(
        wait_until(worker, Clock::now()).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );

    // Move only this fixture under a new private directory. The supervisor
    // must report removal failure even though it can still reap its child.
    let original = home(worker.id());
    let moved = original.with_extension("moved");
    fs::create_dir(&moved).unwrap();
    fs::rename(&original, moved.join("fixture")).unwrap();
    let outcome = redis.close();
    fs::remove_dir_all(&moved).unwrap();
    assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::Other);
}

#[test]
fn child_identity_is_unambiguous() {
    let run = "a".repeat(40);
    let info = format!("# Server\r\nprocess_id:123\r\nrun_id:{run}\r\n");
    assert_eq!(identity(info.as_bytes(), 123), Some(run.as_str()));
    assert_eq!(identity(info.as_bytes(), 124), None);
    for bad in [
        format!("{info}process_id:123\r\n"),
        format!("{info}run_id:{run}\r\n"),
        format!("run_id:{run}\r\n"),
        format!("process_id:123\r\nrun_id:{run}g\r\n"),
        format!("process_id:123\r\nrun_id:{}\r\n", "g".repeat(40)),
        format!("{info}{}", "x".repeat(MAX_INFO)),
        "process_id:123\r\nrun_id:short\r\n".into(),
    ] {
        assert!(identity(bad.as_bytes(), 123).is_none());
    }
    let owner = Owner::disconnected(123);
    let clone = owner.clone();
    assert_eq!(owner.verify(info.as_bytes()), Some(run.clone()));
    let changed = info.replace(&run, &"b".repeat(40));
    assert_eq!(clone.verify(changed.as_bytes()), None);
    assert_eq!(clone.verify(info.as_bytes()), Some(run));
    owner.closed.store(true, Ordering::Release);
    assert_eq!(clone.verify(info.as_bytes()), None);
}

#[tokio::test(start_paused = true)]
async fn identity_reply_has_a_byte_limit_and_one_deadline() {
    use io::ErrorKind::{InvalidData, TimedOut};
    for (reply, kind) in [
        ("+OK\r\n", InvalidData),
        ("$000000", InvalidData),
        ("$65537\r\n", InvalidData),
        ("$1\rx", InvalidData),
        ("$1\r\nx\n\n", InvalidData),
        ("$8\r\nabc", TimedOut),
    ] {
        let (mut socket, mut peer) = tokio::io::duplex(128);
        peer.write_all(reply.as_bytes()).await.unwrap();
        let deadline = Instant::now() + START;
        let error = request_info(&mut socket, INFO, deadline).await.unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(Instant::now() >= deadline, kind == TimedOut);
        drop(socket);
        let mut sent = Vec::new();
        peer.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, INFO);
    }
}

#[test]
fn fixture_controls_its_own_addresses_and_storage() {
    for option in [
        "--port",
        "--tls-port",
        "--bind",
        "--dir",
        "--logfile",
        "--replicaof",
        "--slaveof",
        "--daemonize",
        "--include",
        "on\nport 1",
    ] {
        assert!(!fixture_options(&[option]));
    }
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn primary_loss_cannot_redirect_raw_connections_or_replication() {
    async fn link(socket: &mut TcpStream, port: u16, status: &str) {
        let deadline = Instant::now() + START;
        let master = format!("master_port:{port}");
        let expected = format!("master_link_status:{status}");
        let replication = b"*2\r\n$4\r\nINFO\r\n$11\r\nreplication\r\n";
        loop {
            assert!(Instant::now() < deadline, "replica did not report {status}");
            let bytes = request_info(socket, replication, deadline).await.unwrap();
            let info = std::str::from_utf8(&bytes).unwrap();
            assert!(info.lines().any(|line| line == "master_host:127.0.0.1"));
            assert!(info.lines().any(|line| line == master));
            if info.lines().any(|line| line == expected) {
                return;
            }
            tokio::time::sleep(TICK).await;
        }
    }

    let primary = Redis::launch(&["--repl-diskless-sync-delay", "0"], None).await;
    let replica = primary.replica(&[]).await;
    let bridge = (Ipv4Addr::LOCALHOST, replica.replication_port.unwrap());
    assert_ne!(primary.addr.port(), bridge.1);
    let mut socket = replica
        .checked_stream(Instant::now() + START)
        .await
        .unwrap();
    link(&mut socket, bridge.1, "up").await;
    primary.kill_child().await;
    let held = TcpListener::bind(primary.addr).unwrap();
    assert!(
        primary
            .checked_stream(Instant::now() + START)
            .await
            .is_err()
    );
    // The replica must keep targeting the reserved bridge after losing
    // its primary, even with a new listener on the old Redis port.
    link(&mut socket, bridge.1, "down").await;
    drop(socket);
    assert_eq!(
        TcpListener::bind(bridge).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    held.set_nonblocking(true).unwrap();
    assert_eq!(held.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);

    let other = Redis::launch_on(&[], None, held).await.unwrap();
    assert_eq!(primary.addr, other.addr);
    assert!(
        primary
            .checked_stream(Instant::now() + START)
            .await
            .is_err()
    );
    let checked = other.checked_stream(Instant::now() + START).await.unwrap();
    assert_ne!(primary.owner.run.get(), other.owner.run.get());
    drop(checked);
    replica.close().unwrap();
    other.close().unwrap();
    primary.close().unwrap();
}
