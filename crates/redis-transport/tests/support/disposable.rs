//! Shared by the isolated contract probes and the opt-in certificate test.
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

pub struct Redis {
    server: Option<Child>,
    home: PathBuf,
    pub addr: SocketAddr,
}

#[derive(Clone, Copy)]
pub struct TlsFiles<'a> {
    pub ca: &'a str,
    pub chain: &'a str,
    pub key: &'a str,
}

impl Drop for Redis {
    fn drop(&mut self) {
        if let Some(server) = &mut self.server {
            let _ = server.kill();
            let _ = server.wait();
        }
        let _ = fs::remove_dir_all(&self.home);
    }
}

impl Redis {
    pub async fn launch(options: &[&str], tls: Option<TlsFiles<'_>>) -> Self {
        for _ in 0..5 {
            let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            if let Some(server) = Self::launch_on(options, tls, reservation).await {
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
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let addr = reservation.local_addr().unwrap();
        let home = std::env::temp_dir().join(format!(
            "redis-contract-{}-{}-{sequence}",
            std::process::id(),
            addr.port()
        ));
        let mut directory = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory.mode(0o700);
        }
        directory.create(&home).unwrap();
        let mut redis = Self {
            server: None,
            home,
            addr,
        };
        let mut cmd = Command::new("redis-server");
        cmd.current_dir(&redis.home).args([
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
            "--logfile",
            "server.log",
        ]);
        let port = addr.port().to_string();
        if let Some(files) = tls {
            for (name, contents) in [
                ("ca.pem", files.ca),
                ("server.pem", files.chain),
                ("server.key", files.key),
            ] {
                fs::write(redis.home.join(name), contents).unwrap();
            }
            cmd.args([
                "--port",
                "0",
                "--tls-port",
                &port,
                "--tls-cert-file",
                "server.pem",
                "--tls-key-file",
                "server.key",
                "--tls-ca-cert-file",
                "ca.pem",
            ]);
        } else {
            cmd.args(["--port", &port]);
        }
        let bus = options
            .windows(2)
            .any(|w| w == ["--cluster-enabled", "yes"])
            .then(|| {
                let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                cmd.arg("--cluster-port")
                    .arg(socket.local_addr().unwrap().port().to_string());
                socket
            });
        cmd.args(options)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        drop(bus);
        drop(reservation);
        let child = redis
            .server
            .insert(cmd.spawn().expect("cannot start redis-server"));
        // A port probe could accept somebody else's listener. Wait for our
        // own child to report readiness after binding.
        for _ in 0..300 {
            let status = child.try_wait().unwrap();
            let log = fs::read_to_string(redis.home.join("server.log")).unwrap_or_default();
            if let Some(exit) = status {
                // Redis cannot inherit these reservations. Another process can
                // claim a port in the gap before Redis binds. Never connect to
                // that listener, or retry an unrelated configuration failure.
                if log
                    .lines()
                    .any(|s| s.contains("Address already in use") && s.contains("bind"))
                {
                    return None;
                }
                // Logs can include process arguments such as synthetic ACLs.
                panic!(
                    "disposable Redis exited during startup ({exit}, port {}, {} log bytes)",
                    addr.port(),
                    log.len()
                );
            }
            if log.contains("Ready to accept connections") {
                return Some(redis);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("disposable Redis did not become ready")
    }
}
