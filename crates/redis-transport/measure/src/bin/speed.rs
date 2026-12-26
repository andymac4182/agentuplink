//! Commands a second and how long each takes, against a real Redis.
//!
//! `speed <host:port> [ca.pem]`, over TLS if there is a CA.  `speed.py` starts
//! the server and the delays.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use redis_transport_measure::{Case, Client, Ours, Plain, Today, multiplexed};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const CONNECTIONS: usize = 4;
const WINDOW: Duration = Duration::from_millis(250);
const ROUNDS: usize = 5;

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

#[derive(Clone)]
struct Server {
    address: String,
    tls: Option<tokio_rustls::TlsConnector>,
}

impl Server {
    async fn connect(&self) -> Box<dyn Io> {
        let stream = TcpStream::connect(&self.address).await.unwrap();
        stream.set_nodelay(true).unwrap();
        match &self.tls {
            Some(tls) => {
                let name = "localhost".try_into().unwrap();
                Box::new(tls.connect(name, stream).await.unwrap())
            }
            None => Box::new(stream),
        }
    }
}

/// Processor time of this process so far, in microseconds.
fn processor() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let fields: Vec<_> = stat
        .rsplit(')')
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    let ticks: f64 = fields[11..13]
        .iter()
        .map(|ticks| ticks.parse::<f64>().unwrap())
        .sum();
    ticks * 10_000.0
}

/// The time each command took, in nanoseconds, and the processor's for all.
async fn window<C: Client>(clients: &[C], case: &Arc<Case>, callers: usize) -> (Vec<u64>, f64) {
    let stop = Arc::new(AtomicBool::new(false));
    let before = processor();
    let tasks: Vec<_> = (0..callers)
        .map(|caller| {
            let mut client = clients[caller % clients.len()].clone();
            let (case, stop) = (Arc::clone(case), Arc::clone(&stop));
            tokio::spawn(async move {
                let mut took = Vec::with_capacity(1 << 16);
                while !stop.load(Ordering::Relaxed) {
                    let start = Instant::now();
                    assert_eq!(client.run(&case).await, (case.values, case.bytes));
                    took.push(u64::try_from(start.elapsed().as_nanos()).unwrap());
                }
                took
            })
        })
        .collect();
    tokio::time::sleep(WINDOW).await;
    stop.store(true, Ordering::Relaxed);
    let mut all = Vec::new();
    for task in tasks {
        all.extend(task.await.unwrap());
    }
    (all, processor() - before)
}

fn row(name: &str, mut took: Vec<u64>, processor: f64) -> String {
    took.sort_unstable();
    let count = took.len();
    let at = |share: f64| took[((count - 1) as f64 * share) as usize] as f64 / 1_000.0;
    format!(
        "{name} | {:.0} | {:.0} | {:.0} | {:.0} | {:.1} |",
        count as f64 / (WINDOW.as_secs_f64() * ROUNDS as f64),
        at(0.5),
        at(0.99),
        at(1.0),
        processor / count as f64,
    )
}

async fn compare(server: &Server, case: &Arc<Case>) {
    let (mut ours, mut today, mut plain) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..CONNECTIONS {
        ours.push(Ours::new(server.connect().await));
        today.push(Today::over(multiplexed(server.connect().await).await));
        plain.push(Plain(multiplexed(server.connect().await).await));
    }
    for callers in [1, 8, 32, 128, 512] {
        let mut found: [(Vec<u64>, f64); 3] = Default::default();
        window(&ours, case, callers).await;
        window(&today, case, callers).await;
        window(&plain, case, callers).await;
        for round in 0..ROUNDS {
            // Each goes first in turn.
            for turn in 0..3 {
                let which = (round + turn) % 3;
                let (took, processor) = match which {
                    0 => window(&ours, case, callers).await,
                    1 => window(&today, case, callers).await,
                    _ => window(&plain, case, callers).await,
                };
                found[which].0.extend(took);
                found[which].1 += processor;
            }
        }
        for (name, (took, processor)) in [Ours::NAME, Today::NAME, Plain::NAME].iter().zip(found) {
            println!(
                "| {} | {callers} | {}",
                case.name,
                row(name, took, processor)
            );
        }
    }
}

/// Pass everything on, answers later by `delay`.
async fn proxy(from: &str, to: String, delay: Duration) {
    let listener = TcpListener::bind(from).await.unwrap();
    loop {
        let (near, _) = listener.accept().await.unwrap();
        let far = TcpStream::connect(&to).await.unwrap();
        near.set_nodelay(true).unwrap();
        far.set_nodelay(true).unwrap();
        let (mut near_read, mut near_write) = near.into_split();
        let (mut far_read, mut far_write) = far.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut near_read, &mut far_write).await;
        });
        let (sender, mut chunks) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buffer = vec![0; 64 * 1024];
            while let Ok(count @ 1..) = far_read.read(&mut buffer).await {
                let _ = sender.send((
                    tokio::time::Instant::now() + delay,
                    buffer[..count].to_vec(),
                ));
            }
        });
        tokio::spawn(async move {
            while let Some((due, chunk)) = chunks.recv().await {
                tokio::time::sleep_until(due).await;
                if near_write.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        });
    }
}

#[tokio::main(worker_threads = 4)]
async fn main() {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if let [word, from, to, delay] = arguments.as_slice()
        && word == "proxy"
    {
        let delay = Duration::from_millis(delay.parse().unwrap());
        return proxy(from, to.clone(), delay).await;
    }
    let tls = arguments.get(1).map(|path| {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(path).unwrap())
            .unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        Arc::new(config).into()
    });
    let server = Server {
        address: arguments[0].clone(),
        tls,
    };
    let all = Case::all();
    // What the cases read.
    let mut setup = Plain(multiplexed(server.connect().await).await).0;
    let set = |key: String, size: usize| {
        let mut command = redis::cmd("SET");
        command.arg(key).arg(vec![b'v'; size]);
        command
    };
    for number in 0..257 {
        set(format!("measure:item:{number:08}"), 256)
            .exec_async(&mut setup)
            .await
            .unwrap();
    }
    set("measure:large".into(), 65_536)
        .exec_async(&mut setup)
        .await
        .unwrap();
    let source = "return redis.call('MGET', KEYS[1], KEYS[2], KEYS[3])";
    let hash: String = redis::cmd("SCRIPT")
        .arg("LOAD")
        .arg(source)
        .query_async(&mut setup)
        .await
        .unwrap();
    let wanted: Vec<usize> = arguments.get(2).map_or(vec![0, 1], |list| {
        list.split(',')
            .map(|index| index.parse().unwrap())
            .collect()
    });
    for (index, mut case) in all.into_iter().enumerate() {
        if wanted.contains(&index) {
            if index == 1 {
                case.words[1] = hash.clone().into_bytes();
            }
            compare(&server, &Arc::new(case)).await;
        }
    }
}
