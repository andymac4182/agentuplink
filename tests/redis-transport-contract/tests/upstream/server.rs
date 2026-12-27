//! One child per live test. No URL, existing database or shared directory.
use super::{Lane, open};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{net::TcpStream, time::sleep};

pub struct Redis {
    server: Child,
    home: PathBuf,
    pub addr: SocketAddr,
}

impl Drop for Redis {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = fs::remove_dir_all(&self.home);
    }
}

impl Redis {
    pub async fn start() -> Self {
        Self::with(&[]).await
    }

    pub async fn with(options: &[&str]) -> Self {
        let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let home = std::env::temp_dir().join(format!(
            "redis-contract-{}-{}",
            std::process::id(),
            addr.port()
        ));
        fs::create_dir(&home).unwrap();
        let child = Command::new("redis-server")
            .current_dir(&home)
            .args(["--bind", "127.0.0.1", "--port", &addr.port().to_string()])
            .args([
                "--save",
                "",
                "--appendonly",
                "no",
                "--logfile",
                "server.log",
            ])
            .args(options)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap_or_else(|err| {
                let _ = fs::remove_dir(&home);
                panic!("cannot start redis-server: {err}")
            });
        let mut redis = Self {
            server: child,
            home,
            addr,
        };
        // Never accept another listener that beat our child to the port.
        for _ in 0..300 {
            assert!(
                redis.server.try_wait().unwrap().is_none(),
                "disposable Redis exited during startup"
            );
            if fs::read_to_string(redis.home.join("server.log"))
                .is_ok_and(|s| s.contains("Ready to accept connections"))
            {
                return redis;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("disposable Redis did not become ready")
    }

    pub async fn stream(&self) -> TcpStream {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        stream
    }

    pub async fn lane(&self) -> Lane {
        open(self.stream().await)
    }
}
