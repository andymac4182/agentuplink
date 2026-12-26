//! Real sockets and the real kernel, as an ordinary user.

use std::{
    net::Ipv6Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Instant,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use super::*;
use crate::{StartStream, TcpStart, shared::Process};

/// Loopback is a short link, so most tests allow any round-trip time.
fn start(long_link: Duration) -> TcpStart {
    let start = TcpStart::with(Box::leak(Box::new(Process::new())), long_link);
    assert!(
        start.is_on(),
        "this kernel must allow reno, cubic and sock_diag"
    );
    start
}

async fn pair_on(address: &str) -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(address).await.unwrap();
    pair_to(&listener, listener.local_addr().unwrap()).await
}

async fn pair_to(listener: &TcpListener, address: SocketAddr) -> (TcpStream, TcpStream) {
    let (client, server) = tokio::join!(TcpStream::connect(address), listener.accept());
    let client = client.unwrap();
    // The host's default may be another, as `bbr`.
    sockopt::set_tcp_congestion(&client, "cubic").unwrap();
    (client, server.unwrap().0)
}

fn algorithm(stream: &StartStream) -> String {
    sockopt::tcp_congestion(stream.get_ref()).unwrap()
}

/// The peer speaks first, and the stream answers. That runs the check.
async fn greet(stream: &mut StartStream, peer: &mut TcpStream) {
    peer.write_all(b"hello").await.unwrap();
    stream.read_exact(&mut [0; 5]).await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    peer.read_exact(&mut [0; 5]).await.unwrap();
}

fn result(start: &TcpStart, name: &str) -> u64 {
    let snapshot = start.snapshot();
    let mut all = snapshot.results.iter().chain(&snapshot.handovers);
    all.find(|entry| entry.0 == name).unwrap().1
}

/// A kernel without TCP diagnostics says "not found" to every request, and an
/// old one sends too little. Neither can ever answer for a real socket.
#[test]
fn the_startup_check_needs_the_state_of_a_real_socket() {
    probe().unwrap();
    for error in [ReplyError::Kernel(2), ReplyError::Short] {
        assert!(probe_with(|_| Ok(Err(error))).is_err(), "{error:?}");
    }
}

/// Counts the log lines of one thread.
#[derive(Default)]
struct Lines(AtomicUsize);

impl tracing::Subscriber for Lines {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {
        self.0.fetch_add(1, Relaxed);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn the_startup_line_appears_once_for_the_process() {
    let lines = Arc::new(Lines::default());
    tracing::subscriber::with_default(lines.clone(), || {
        let process: &Process = Box::leak(Box::new(Process::new()));
        for _ in 0..2 {
            assert!(TcpStart::with(process, Duration::ZERO).is_on());
        }
    });
    assert_eq!(lines.0.load(Relaxed), 1);
}

#[tokio::test]
async fn a_live_socket_goes_to_reno_and_back() {
    let start = start(Duration::ZERO);
    let (client, mut server) = pair_on("127.0.0.1:0").await;
    let mut client = start.wrap(client);
    client.write_all(b"first").await.unwrap();
    server.read_exact(&mut [0; 5]).await.unwrap();
    assert_eq!(algorithm(&client), "cubic");
    greet(&mut client, &mut server).await;
    assert_eq!(algorithm(&client), "reno");
    assert_eq!((result(&start, "reno"), start.snapshot().active), (1, 1));

    // Return on the live connection. Data flows before and after.
    client.get_ref().set(Algorithm::Cubic).unwrap();
    assert_eq!(algorithm(&client), "cubic");
    greet(&mut client, &mut server).await;
    drop(client);
    assert_eq!(start.snapshot().active, 0);
}

#[tokio::test]
async fn another_algorithm_is_left_alone() {
    let available = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control");
    for name in ["reno", "bbr"] {
        let (client, mut server) = pair_on("127.0.0.1:0").await;
        if sockopt::set_tcp_congestion(&client, name).is_err() {
            assert_ne!(name, "reno");
            eprintln!("NOT TESTED: {name} is not usable here ({available:?})");
            continue;
        }
        let start = start(Duration::ZERO);
        let mut client = start.wrap(client);
        greet(&mut client, &mut server).await;
        assert_eq!(algorithm(&client), name);
        assert_eq!(
            (result(&start, "not_cubic"), start.snapshot().active),
            (1, 0)
        );
    }
}

#[tokio::test]
async fn a_short_link_stays_on_cubic() {
    let start = TcpStart::new(crate::Mode::UntilLoss);
    let (client, mut server) = pair_on("127.0.0.1:0").await;
    let mut client = start.wrap(client);
    greet(&mut client, &mut server).await;
    assert_eq!(algorithm(&client), "cubic");
    assert_eq!(result(&start, "short_rtt"), 1);
}

#[tokio::test]
async fn both_ends_are_found_by_ipv4_ipv6_and_mapped_addresses() {
    let mut pairs = vec![pair_on("127.0.0.1:0").await];
    // A container without IPv6 cannot run these two.
    match TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)).await {
        Ok(both) => {
            let port = both.local_addr().unwrap().port();
            pairs.push(pair_to(&both, (Ipv4Addr::LOCALHOST, port).into()).await);
            assert!(
                pairs[1].1.peer_addr().unwrap().is_ipv6(),
                "a mapped address"
            );
            if TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.is_ok() {
                pairs.push(pair_to(&both, (Ipv6Addr::LOCALHOST, port).into()).await);
            } else {
                eprintln!("NOT TESTED: no IPv6 loopback address");
            }
        }
        Err(error) => eprintln!("NOT TESTED: IPv6 and mapped addresses: {error}"),
    }
    for (client, server) in &pairs {
        for stream in [client, server] {
            let sample = stream.lookup(&mut None).unwrap();
            assert!(
                sample
                    .min_rtt
                    .is_some_and(|rtt| rtt < Duration::from_secs(1))
            );
            assert!(sample.cwnd > 0 && sample.open && sample.ssthresh.is_none());
        }
    }
}

#[tokio::test]
async fn a_lookup_never_finds_another_socket() {
    let (client, _server) = pair_on("127.0.0.1:0").await;
    let (local, peer) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
    let cookie = sockopt::socket_cookie(&client).unwrap();
    let ask = |cookie| exchange(&Request::new(local, peer, cookie).unwrap()).unwrap();
    assert!(ask(cookie).is_ok());
    assert!(matches!(ask(cookie + 1), Err(ReplyError::Kernel(_))));
}

#[tokio::test]
async fn a_closed_connection_is_a_failed_lookup() {
    let (client, server) = pair_on("127.0.0.1:0").await;
    let mut request = None;
    client.lookup(&mut request).unwrap();
    // Unread data makes the close a reset.
    client.try_write(b"x").unwrap();
    server.readable().await.unwrap();
    drop(server);
    assert!(client.readable().await.is_ok());
    assert!(client.lookup(&mut request).is_err());
    client.set(Algorithm::Cubic).unwrap();
}

/// The cost of one lookup. `TCP_START_SOCKETS` sets the number of other open
/// connections. Run it alone, with `--release`.
#[tokio::test]
#[ignore = "a measurement"]
async fn measure_one_lookup() {
    let others: usize =
        std::env::var("TCP_START_SOCKETS").map_or(0, |count| count.parse().unwrap());
    let mut held = Vec::new();
    for _ in 0..others.div_ceil(10_000) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        for _ in 0..others.saturating_sub(held.len()).min(10_000) {
            held.push(pair_to(&listener, address).await);
        }
    }
    let (client, _server) = pair_on("127.0.0.1:0").await;
    let mut request = None;
    client.lookup(&mut request).unwrap();
    let mut times: Vec<_> = (0..50_000)
        .map(|_| {
            let start = Instant::now();
            client.lookup(&mut request).unwrap();
            start.elapsed().as_nanos()
        })
        .collect();
    times.sort_unstable();
    let new = Instant::now();
    for _ in 0..10_000 {
        client.is_cubic().unwrap();
        client.lookup(&mut None).unwrap();
        client.set(Algorithm::Cubic).unwrap();
    }
    eprintln!(
        "one lookup with {} other connections: mean {} ns, p50 {} ns, p99 {} ns, max {} ns; a new socket's calls: {} ns",
        held.len(),
        times.iter().sum::<u128>() / times.len() as u128,
        times[times.len() / 2],
        times[times.len() * 99 / 100],
        times[times.len() - 1],
        new.elapsed().as_nanos() / 10_000,
    );
}
