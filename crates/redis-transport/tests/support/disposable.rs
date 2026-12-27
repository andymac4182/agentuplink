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
        let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = reservation.local_addr().unwrap();
        let home = std::env::temp_dir().join(format!(
            "redis-contract-{}-{}",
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
        cmd.args(options)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        drop(reservation);
        let child = redis
            .server
            .insert(cmd.spawn().expect("cannot start redis-server"));
        // A port probe could accept somebody else's listener. Wait for our
        // own child to report readiness after binding.
        for _ in 0..300 {
            assert!(
                child.try_wait().unwrap().is_none(),
                "disposable Redis exited during startup"
            );
            if fs::read_to_string(redis.home.join("server.log"))
                .is_ok_and(|s| s.contains("Ready to accept connections"))
            {
                return redis;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("disposable Redis did not become ready")
    }
}
