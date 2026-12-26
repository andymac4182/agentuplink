//! A process with no free descriptor cannot ask the kernel, so the socket
//! stays on CUBIC. This changes a limit of the whole process, so the file
//! holds one test only.
#![cfg(target_os = "linux")]

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tunnel_tcp_start::{Mode, TcpStart};

#[tokio::test]
async fn a_blocked_lookup_leaves_cubic() {
    let start = TcpStart::new(Mode::UntilLoss);
    assert!(
        start.is_on(),
        "this kernel must allow reno, cubic and sock_diag"
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap());
    let (client, server) = tokio::join!(client, listener.accept());
    let client = client.unwrap();
    // The host's default may be another, as `bbr`.
    rustix::net::sockopt::set_tcp_congestion(&client, "cubic").unwrap();
    let (mut client, mut server) = (start.wrap(client), server.unwrap().0);
    server.write_all(b"hello").await.unwrap();
    client.read_exact(&mut [0; 5]).await.unwrap();

    let limit = getrlimit(Resource::Nofile);
    let none = Rlimit {
        current: Some(0),
        maximum: limit.maximum,
    };
    setrlimit(Resource::Nofile, none).unwrap();
    client.write_all(b"hello").await.unwrap();
    setrlimit(Resource::Nofile, limit).unwrap();

    server.read_exact(&mut [0; 5]).await.unwrap();
    let algorithm = rustix::net::sockopt::tcp_congestion(client.get_ref()).unwrap();
    assert_eq!(algorithm, "cubic");
    let snapshot = start.snapshot();
    assert!(snapshot.results.contains(&("lookup_failed", 1)));
    assert_eq!((snapshot.lookups_failed, snapshot.active), (1, 0));
}
