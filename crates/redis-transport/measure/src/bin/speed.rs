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

use redis_transport::{Dial, Error};
use redis_transport_measure::{Alone, Case, Client, Ours, Plain, Today, Twin, multiplexed};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};

const CONNECTIONS: usize = 4;
const WINDOW: Duration = Duration::from_millis(250);
const ROUNDS: usize = 9;

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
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

fn row(name: &str, rounds: Vec<Vec<u64>>, processor: f64) -> String {
    let mut worst: Vec<u64> = rounds
        .iter()
        .filter_map(|round| round.iter().max().copied())
        .collect();
    worst.sort_unstable();
    let mut took = rounds.concat();
    took.sort_unstable();
    let count = took.len();
    let at = |share: f64| took[((count - 1) as f64 * share) as usize] as f64 / 1_000.0;
    format!(
        "{name} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.1} |",
        count as f64 / (WINDOW.as_secs_f64() * ROUNDS as f64),
        at(0.5),
        at(0.99),
        at(0.999),
        worst[worst.len() / 2] as f64 / 1_000.0,
        at(1.0),
        processor / count as f64,
    )
}

impl Dial for Server {
    type Stream = Box<dyn Io>;

    async fn dial(&self, _: tokio::time::Instant) -> Result<Box<dyn Io>, Error> {
        Ok(self.connect().await)
    }
}

/// One caller, or as many as there are connections, each on its own.
async fn leased(server: &Server, case: &Arc<Case>) {
    let shared: Vec<_> = {
        let mut all = Vec::new();
        for _ in 0..CONNECTIONS {
            all.push(Ours::new(server.connect().await));
        }
        all
    };
    let kept = [Alone::<_, true>::new(server.clone())];
    let each = [Alone::<_, false>::new(server.clone())];
    for callers in [1, CONNECTIONS] {
        let mut found: [(Vec<Vec<u64>>, f64); 3] = Default::default();
        for round in 0..=ROUNDS {
            for (which, found) in found.iter_mut().enumerate() {
                let (took, processor) = match which {
                    0 => window(&shared, case, callers).await,
                    1 => window(&kept, case, callers).await,
                    _ => window(&each, case, callers).await,
                };
                // The first makes the connections.
                if round > 0 {
                    found.0.push(took);
                    found.1 += processor;
                }
            }
        }
        for (name, (took, processor)) in ["shared", "leased once", "leased for each"]
            .iter()
            .zip(found)
        {
            println!(
                "| {} | {callers} | {}",
                case.name,
                row(name, took, processor)
            );
        }
    }
}

async fn compare(server: &Server, case: &Arc<Case>, callers: &[usize]) {
    let (mut ours, mut twin) = (Vec::new(), Vec::new());
    let (mut today, mut plain) = (Vec::new(), Vec::new());
    for _ in 0..CONNECTIONS {
        ours.push(Ours::new(server.connect().await));
        twin.push(Twin::new(server.connect().await));
        today.push(Today::over(multiplexed(server.connect().await).await));
        plain.push(Plain(multiplexed(server.connect().await).await));
    }
    for &callers in callers {
        let mut found: [(Vec<Vec<u64>>, f64); 4] = Default::default();
        window(&ours, case, callers).await;
        window(&twin, case, callers).await;
        window(&today, case, callers).await;
        window(&plain, case, callers).await;
        for round in 0..ROUNDS {
            // Each goes first in turn.
            for turn in 0..4 {
                let which = (round + turn) % 4;
                let (took, processor) = match which {
                    0 => window(&ours, case, callers).await,
                    1 => window(&twin, case, callers).await,
                    2 => window(&today, case, callers).await,
                    _ => window(&plain, case, callers).await,
                };
                found[which].0.push(took);
                found[which].1 += processor;
            }
        }
        let names = [Ours::NAME, Twin::NAME, Today::NAME, Plain::NAME];
        for (name, (took, processor)) in names.iter().zip(found) {
            println!(
                "| {} | {callers} | {}",
                case.name,
                row(name, took, processor)
            );
        }
    }
}

/// Pass everything on, answers later by `delay`.  With threads, whose sleep
/// is much finer than the runtime's.
fn proxy(from: &str, to: &str, delay: Duration) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(from).unwrap();
    for near in listener.incoming() {
        let near = near.unwrap();
        let Ok(far) = std::net::TcpStream::connect(to) else {
            continue;
        };
        near.set_nodelay(true).unwrap();
        far.set_nodelay(true).unwrap();
        let (mut near_read, mut far_write) = (near.try_clone().unwrap(), far.try_clone().unwrap());
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut near_read, &mut far_write);
            let _ = far_write.shutdown(std::net::Shutdown::Both);
        });
        let (sender, chunks) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
        let mut far_read = far;
        std::thread::spawn(move || {
            let mut buffer = vec![0; 64 * 1024];
            while let Ok(count @ 1..) = far_read.read(&mut buffer) {
                let _ = sender.send((Instant::now() + delay, buffer[..count].to_vec()));
            }
        });
        let mut near_write = near;
        std::thread::spawn(move || {
            for (due, chunk) in chunks {
                std::thread::sleep(due.saturating_duration_since(Instant::now()));
                if near_write.write_all(&chunk).is_err() {
                    return;
                }
            }
        });
    }
}

/// As many threads as the cores it was given.
#[tokio::main]
async fn main() {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if let [word, from, to, delay] = arguments.as_slice()
        && word == "proxy"
    {
        let delay = Duration::from_secs_f64(delay.parse::<f64>().unwrap() / 1_000.0);
        return proxy(from, to, delay);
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
    let numbers = |at: usize, otherwise: &[usize]| -> Vec<usize> {
        arguments.get(at).map_or(otherwise.to_vec(), |list| {
            list.split(',')
                .map(|number| number.parse().unwrap())
                .collect()
        })
    };
    let wanted = numbers(2, &[0, 1]);
    let callers = numbers(3, &[1, 8, 32, 128, 512]);
    for (index, mut case) in all.into_iter().enumerate() {
        if wanted.contains(&index) {
            if index == 1 {
                case.words[1] = hash.clone().into_bytes();
            }
            let case = Arc::new(case);
            if callers == [0] {
                leased(&server, &case).await;
            } else {
                compare(&server, &case, &callers).await;
            }
        }
    }
}
