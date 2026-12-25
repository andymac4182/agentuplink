//! The wrapper on loopback sockets. These run on every system.

use std::{sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use super::*;
use crate::shared::{Process, Shared};

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap());
    let (client, server) = tokio::join!(client, listener.accept());
    (client.unwrap(), server.unwrap().0)
}

/// A wrapped socket with its control still running, and its plain peer.
async fn wrapped() -> (StartStream, TcpStream) {
    let (client, server) = pair().await;
    let process: &'static Process = Box::leak(Box::new(Process::new()));
    process.usable.set(true).unwrap();
    let shared = Arc::new(Shared::new(process, Duration::ZERO));
    let control = Control::new(shared);
    (StartStream::new(client, Some(Box::new(control))), server)
}

#[tokio::test]
async fn bytes_pass_unchanged_in_both_directions() {
    let (client, server) = wrapped().await;
    client.get_ref().set_nodelay(true).unwrap();
    assert_eq!(client.local_addr().unwrap(), server.peer_addr().unwrap());
    assert_eq!(client.peer_addr().unwrap(), server.local_addr().unwrap());
    let data: Vec<u8> = (0..3_000_000_u32)
        .map(|value| (value % 251) as u8)
        .collect();
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut server_read, mut server_write) = server.into_split();
    let echo = async {
        tokio::io::copy(&mut server_read, &mut server_write)
            .await
            .unwrap();
        server_write.shutdown().await.unwrap();
    };
    let send = async {
        client_write.write_all(&data).await.unwrap();
        client_write.shutdown().await.unwrap();
    };
    let mut back = Vec::new();
    let ((), (), result) = tokio::join!(echo, send, client_read.read_to_end(&mut back));
    result.unwrap();
    assert!(back == data);
}

#[tokio::test]
async fn vectored_writes_stay_vectored_and_are_counted() {
    let (mut client, mut server) = wrapped().await;
    assert!(client.is_write_vectored());
    let parts = [
        IoSlice::new(b"one "),
        IoSlice::new(b"two "),
        IoSlice::new(b"three"),
    ];
    // One call takes all parts. The default method would take only the first.
    assert_eq!(client.write_vectored(&parts).await.unwrap(), 13);
    assert_eq!(client.control.as_ref().unwrap().written, 13);
    client.write_all(b"!").await.unwrap();
    client.flush().await.unwrap();
    assert_eq!(client.control.as_ref().unwrap().written, 14);
    let mut read = [0; 14];
    server.read_exact(&mut read).await.unwrap();
    assert_eq!(&read, b"one two three!");
}

#[tokio::test]
async fn only_received_bytes_count_as_a_first_read() {
    let (mut client, mut server) = wrapped().await;
    let mut byte = [0; 1];
    assert!(
        timeout(Duration::from_millis(20), client.read(&mut byte))
            .await
            .is_err()
    );
    assert!(!client.control.as_ref().unwrap().heard);
    server.write_all(b"x").await.unwrap();
    client.read_exact(&mut byte).await.unwrap();
    assert!(client.control.as_ref().unwrap().heard);
}

#[tokio::test]
async fn a_half_closed_socket_still_reads() {
    let (mut client, mut server) = wrapped().await;
    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();
    let mut request = Vec::new();
    // The end arrives although the client is still open.
    timeout(Duration::from_secs(5), server.read_to_end(&mut request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request, b"request");
    server.write_all(b"answer").await.unwrap();
    drop(server);
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert_eq!(answer, b"answer");
    assert!(client.write_all(b"late").await.is_err());
}

#[tokio::test]
async fn a_cancelled_write_sends_nothing_extra() {
    let (mut client, mut server) = wrapped().await;
    let block = [7; 65_536];
    let mut sent = 0;
    // Fill both socket buffers, until a write has to wait and is dropped.
    while let Ok(result) = timeout(Duration::from_millis(50), client.write(&block)).await {
        sent += result.unwrap();
    }
    assert_eq!(client.control.as_ref().unwrap().written, sent as u64);
    let read = async {
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        received
    };
    let finish = async {
        client.write_all(b"end").await.unwrap();
        client.shutdown().await.unwrap();
    };
    let (received, ()) = tokio::join!(read, finish);
    assert_eq!(received.len(), sent + 3);
    assert!(received.ends_with(&[7, b'e', b'n', b'd']));
}

#[tokio::test]
async fn dropping_the_stream_closes_the_socket_at_once() {
    let (client, mut server) = wrapped().await;
    drop(client);
    let read = timeout(Duration::from_secs(5), server.read(&mut [0; 1])).await;
    assert_eq!(read.unwrap().unwrap(), 0);
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn other_systems_only_count() {
    use crate::{Mode, TcpStart};
    let start = TcpStart::new(Mode::UntilLoss);
    assert!(!start.is_on());
    let (client, mut server) = pair().await;
    let mut client = start.wrap(client);
    assert!(client.control.is_none());
    client.write_all(b"x").await.unwrap();
    server.read_exact(&mut [0; 1]).await.unwrap();
    let snapshot = start.snapshot();
    assert!(snapshot.results.contains(&("unsupported", 1)));
    assert_eq!(
        snapshot.results.iter().map(|result| result.1).sum::<u64>(),
        1
    );
}
