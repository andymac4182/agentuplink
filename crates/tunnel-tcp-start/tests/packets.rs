//! Real links in a network namespace that the caller has prepared. Each test
//! needs its own setup; docs/testing.md has the commands. They use the public
//! interface and the real limits, as an ordinary user.
#![cfg(target_os = "linux")]

use std::time::{Duration, Instant};

use rustix::{
    net::sockopt::tcp_congestion,
    process::{Resource, Rlimit, getrlimit, setrlimit},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tunnel_tcp_start::{Mode, StartStream, TcpStart};

static BLOCK: [u8; 65_536] = [7; 65_536];

/// A wrapped socket that has passed its check, and a peer that reads
/// everything and returns the number of bytes.
async fn connect(start: &TcpStart) -> (StartStream, JoinHandle<u64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap());
    let (client, server) = tokio::join!(client, listener.accept());
    let (mut client, mut server) = (start.wrap(client.unwrap()), server.unwrap().0);
    let reader = tokio::spawn(async move {
        server.write_all(b"hello").await.unwrap();
        tokio::io::copy(&mut server, &mut tokio::io::sink())
            .await
            .unwrap()
    });
    client.read_exact(&mut [0; 5]).await.unwrap();
    client.write_all(&BLOCK).await.unwrap();
    (client, reader)
}

fn algorithm(stream: &StartStream) -> String {
    tcp_congestion(stream.get_ref()).unwrap()
}

/// Write until the socket is back on CUBIC or the time is over.
async fn write_until_cubic(client: &mut StartStream, limit: Duration) -> (u64, Duration) {
    let start = Instant::now();
    let mut sent = BLOCK.len() as u64;
    while algorithm(client) == "reno" && start.elapsed() < limit {
        client.write_all(&BLOCK).await.unwrap();
        sent += BLOCK.len() as u64;
    }
    (sent, start.elapsed())
}

/// Setup: 30 ms each way, 100 Mbit/s and a queue of 200 packets.
#[tokio::test]
#[ignore = "needs a slow long link"]
async fn a_forced_loss_returns_to_cubic() {
    let start = TcpStart::new(Mode::UntilLoss);
    let (mut client, reader) = connect(&start).await;
    assert_eq!(algorithm(&client), "reno", "{:?}", start.snapshot());
    let (mut sent, time) = write_until_cubic(&mut client, Duration::from_secs(60)).await;
    let snapshot = start.snapshot();
    eprintln!("on Reno for {time:?} and {sent} bytes: {snapshot:?}");
    assert_eq!(algorithm(&client), "cubic");
    let losses: u64 = snapshot.handovers[..2].iter().map(|entry| entry.1).sum();
    assert_eq!((losses, snapshot.active, snapshot.sets_failed), (1, 0, 0));
    // The connection goes on, and no byte is lost or added.
    for _ in 0..100 {
        client.write_all(&BLOCK).await.unwrap();
        sent += BLOCK.len() as u64;
    }
    client.shutdown().await.unwrap();
    assert_eq!(reader.await.unwrap(), sent);
}

/// Setup: 30 ms each way and no loss.
#[tokio::test]
#[ignore = "needs a clean long link"]
async fn a_clean_link_keeps_reno_until_lookups_are_blocked() {
    let start = TcpStart::new(Mode::UntilLoss);
    let (mut client, reader) = connect(&start).await;
    let (mut sent, _) = write_until_cubic(&mut client, Duration::from_secs(5)).await;
    assert_eq!(algorithm(&client), "reno", "{:?}", start.snapshot());
    assert_eq!(
        (start.snapshot().lookups_failed, start.snapshot().active),
        (0, 1)
    );

    // With no free descriptor, no netlink socket can be opened.
    let limit = getrlimit(Resource::Nofile);
    let none = Rlimit {
        current: Some(0),
        maximum: limit.maximum,
    };
    setrlimit(Resource::Nofile, none).unwrap();
    let (more, time) = write_until_cubic(&mut client, Duration::from_secs(60)).await;
    setrlimit(Resource::Nofile, limit).unwrap();
    sent += more - BLOCK.len() as u64;
    let snapshot = start.snapshot();
    eprintln!("back after {time:?}, {sent} bytes in all: {snapshot:?}");
    assert_eq!(algorithm(&client), "cubic");
    assert!(snapshot.handovers.contains(&("sample_failed", 1)));
    assert_eq!((snapshot.lookups_failed, snapshot.active), (3, 0));
    client.shutdown().await.unwrap();
    assert_eq!(reader.await.unwrap(), sent);
}

/// Setup: 10 ms each way and no loss.
#[tokio::test]
#[ignore = "needs a nearer link"]
async fn a_nearer_link_stays_on_cubic() {
    let start = TcpStart::new(Mode::UntilLoss);
    let (client, _reader) = connect(&start).await;
    assert_eq!(algorithm(&client), "cubic");
    assert!(start.snapshot().results.contains(&("short_rtt", 1)));
}

/// Setup: 30 ms each way, and one packet in 3,000 overtakes all others. TCP
/// takes that for a loss and later finds the late packets.
#[tokio::test]
#[ignore = "needs a long link that reorders packets"]
async fn a_loss_that_the_kernel_takes_back_keeps_reno() {
    let start = TcpStart::new(Mode::UntilLoss);
    let (mut client, reader) = connect(&start).await;
    let (sent, time) = write_until_cubic(&mut client, Duration::from_secs(10)).await;
    let snapshot = start.snapshot();
    eprintln!("after {time:?} and {sent} bytes: {snapshot:?}");
    assert_eq!(algorithm(&client), "reno");
    client.shutdown().await.unwrap();
    assert_eq!(reader.await.unwrap(), sent);
}

/// Setup: a seccomp profile that refuses `socket(AF_NETLINK, ...)`.
#[tokio::test]
#[ignore = "needs a system that refuses netlink sockets"]
async fn blocked_netlink_keeps_the_feature_off() {
    let start = TcpStart::new(Mode::UntilLoss);
    assert!(!start.is_on());
    let (client, _reader) = connect(&start).await;
    assert_eq!(algorithm(&client), "cubic");
    let snapshot = start.snapshot();
    assert!(snapshot.results.contains(&("unsupported", 1)));
    assert_eq!((snapshot.lookups_failed, snapshot.active), (0, 0));
}
