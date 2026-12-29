//! Owned loopback Redis process fixtures for opt-in integration qualifications.
//!
//! A persistent fixture uses one private data directory with AOF `always`
//! fsync. [`RedisProcess::restart`] kills and reaps the original process, then
//! starts a new process on the same loopback port and data directory. It never
//! contacts a configured or production Redis endpoint.

use std::{
    fs, io,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

const START_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(50);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const START_ATTEMPTS: usize = 8;
const MAX_INFO_BYTES: usize = 16 * 1024;
static TEMP_DIRECTORY_ID: AtomicU64 = AtomicU64::new(1);

/// One loopback-only Redis server process whose exact child is reaped on stop.
pub struct RedisProcess {
    child: Option<Child>,
    address: SocketAddr,
    data_dir: PathBuf,
    append_only: bool,
}

/// Timing and process identity around an actual Redis process restart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestartObservation {
    pub pid_before: u32,
    pub pid_after: u32,
    /// Time from killing the old child until the new process accepts a socket.
    pub outage: Duration,
}

impl RedisProcess {
    /// Whether a `redis-server` executable can be started from `PATH`.
    pub fn available() -> bool {
        Command::new("redis-server")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    /// Start a disposable Redis process with persistence disabled and a new
    /// private temporary directory that is removed when the owner is dropped.
    pub fn start_ephemeral() -> io::Result<Self> {
        for _ in 0..START_ATTEMPTS {
            let id = TEMP_DIRECTORY_ID.fetch_add(1, Ordering::Relaxed);
            let data_dir = std::env::temp_dir().join(format!(
                "mesh-test-support-redis-{}-{id}",
                std::process::id()
            ));
            match Self::start(data_dir, false) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                result => return result,
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve a private temporary Redis directory",
        ))
    }

    /// Start a disposable Redis process with AOF and `appendfsync always`.
    /// The path must not already exist; this fixture creates and removes that
    /// exact directory when the owner is dropped.
    pub fn start_persistent(data_dir: impl AsRef<Path>) -> io::Result<Self> {
        Self::start(data_dir.as_ref().to_path_buf(), true)
    }

    fn start(data_dir: PathBuf, append_only: bool) -> io::Result<Self> {
        if let Some(parent) = data_dir
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut directory = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory.mode(0o700);
        }
        directory.create(&data_dir)?;
        let mut last_error = None;
        for _ in 0..START_ATTEMPTS {
            let reservation = match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) {
                Ok(reservation) => reservation,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            let address = match reservation.local_addr() {
                Ok(address) => address,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            drop(reservation);

            let mut child = match spawn(address, &data_dir, append_only) {
                Ok(child) => child,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            match wait_until_ready(&mut child, address) {
                Ok(()) => {
                    return Ok(Self {
                        child: Some(child),
                        address,
                        data_dir,
                        append_only,
                    });
                }
                Err(error) => {
                    let _ = terminate_and_reap(&mut child);
                    let should_retry = error.kind() != io::ErrorKind::TimedOut;
                    last_error = Some(error);
                    if !should_retry {
                        break;
                    }
                }
            }
        }
        let error =
            last_error.unwrap_or_else(|| io::Error::other("could not start loopback Redis"));
        let _ = fs::remove_dir_all(&data_dir);
        Err(error)
    }

    /// The loopback listener address owned by this fixture.
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// PID of the currently owned Redis child process.
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Kill and reap the current process, then restart it on the same port and
    /// with the same data directory and persistence mode.
    pub fn restart(&mut self) -> io::Result<RestartObservation> {
        let pid_before = self
            .pid()
            .ok_or_else(|| io::Error::other("Redis fixture is already stopped"))?;
        let started = Instant::now();
        self.stop()?;
        Ok(RestartObservation {
            pid_before,
            pid_after: self.resume()?,
            outage: started.elapsed(),
        })
    }

    /// Start the stopped fixture on its original port and data directory.
    /// Use this after [`Self::stop`] to exercise requests during an outage.
    /// Refuse to replace a running child, even if its port is unreachable.
    pub fn resume(&mut self) -> io::Result<u32> {
        if self.child.is_some() {
            return Err(io::Error::other("Redis fixture is already running"));
        }
        let mut child = spawn(self.address, &self.data_dir, self.append_only)?;
        if let Err(error) = wait_until_ready(&mut child, self.address) {
            let _ = terminate_and_reap(&mut child);
            return Err(error);
        }
        let pid_after = child.id();
        self.child = Some(child);
        Ok(pid_after)
    }

    /// Stop and reap the fixture child. Repeated calls are safe.
    pub fn stop(&mut self) -> io::Result<()> {
        if let Some(child) = self.child.as_mut() {
            terminate_and_reap(child)?;
            let _ = self.child.take();
        }
        Ok(())
    }
}

impl Drop for RedisProcess {
    fn drop(&mut self) {
        if self.stop().is_ok() {
            let _ = fs::remove_dir_all(&self.data_dir);
        }
    }
}

fn spawn(address: SocketAddr, data_dir: &Path, append_only: bool) -> io::Result<Child> {
    let mut command = Command::new("redis-server");
    command
        .arg("--bind")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(address.port().to_string())
        .arg("--dir")
        .arg(data_dir)
        .arg("--save")
        .arg("")
        .arg("--appendonly")
        .arg(if append_only { "yes" } else { "no" })
        .arg("--protected-mode")
        .arg("yes")
        .arg("--daemonize")
        .arg("no")
        .arg("--loglevel")
        .arg("warning")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if append_only {
        command.arg("--appendfsync").arg("always");
    }
    command.spawn()
}

fn wait_until_ready(child: &mut Child, address: SocketAddr) -> io::Result<()> {
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!(
                "owned Redis process exited before loopback readiness: {status}"
            )));
        }
        if TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
            .and_then(|stream| listener_matches_child(stream, child.id()))
            .unwrap_or(false)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = terminate_and_reap(child);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "owned Redis process did not confirm its identity on loopback",
            ));
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn listener_matches_child(mut stream: TcpStream, child_pid: u32) -> io::Result<bool> {
    stream.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    stream.write_all(b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n")?;

    let mut reader = BufReader::new(stream);
    let mut header = String::new();
    reader.by_ref().take(32).read_line(&mut header)?;
    let Some(size) = header
        .strip_prefix('$')
        .and_then(|length| length.strip_suffix("\r\n"))
        .and_then(|length| length.parse::<usize>().ok())
        .filter(|size| *size <= MAX_INFO_BYTES)
    else {
        return Ok(false);
    };
    let mut body = vec![0; size];
    reader.read_exact(&mut body)?;
    Ok(std::str::from_utf8(&body).is_ok_and(|info| {
        info.lines().any(|line| {
            line.strip_prefix("process_id:")
                .and_then(|pid| pid.parse::<u32>().ok())
                == Some(child_pid)
        })
    }))
}

fn terminate_and_reap(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_none() {
        child.kill()?;
        child.wait()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a disposable loopback redis-server on PATH"]
    fn stop_and_resume_preserve_the_endpoint_and_one_live_child() -> io::Result<()> {
        let mut redis = RedisProcess::start_ephemeral()?;
        let address = redis.address();
        let first = redis.pid().unwrap();
        assert!(redis.resume().is_err());
        assert_eq!(redis.pid(), Some(first));
        redis.stop()?;
        assert!(redis.pid().is_none());
        assert!(redis.restart().is_err());
        assert!(TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).is_err());
        let second = redis.resume()?;
        assert_ne!(first, second);
        assert_eq!(redis.pid(), Some(second));
        assert_eq!(address, redis.address());
        let restart = redis.restart()?;
        assert_eq!(restart.pid_before, second);
        assert_eq!(redis.pid(), Some(restart.pid_after));
        assert_ne!(restart.pid_before, restart.pid_after);
        redis.stop()?;
        redis.stop()
    }
}
