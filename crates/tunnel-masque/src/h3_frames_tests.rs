//! Our copies of `h3` and `h3-quinn` join small writes, share large ones and
//! join packets on a read. Whatever the sizes, the bytes must stay the same.

use crate::{quic_runtime, udp::tests::configs};
use bytes::{Buf, Bytes, BytesMut};
use http::{Request, Response};
use std::time::Duration;
use tokio::time::timeout;

/// Around every size at which a write or a read changes its way.
const SIZES: [usize; 15] = [
    1,
    900,
    1_023,
    1_024,
    1_200,
    5_000,
    16 * 1024 - 5,
    16 * 1024 - 1,
    16 * 1024,
    16 * 1024 + 1,
    48 * 1024,
    65_535,
    200_000,
    3,
    1 << 20,
];

fn body(size: usize) -> Bytes {
    (0..size).map(|at| (at / 3 + size) as u8).collect()
}

/// Two ends of one connection. A small window has every large frame go in
/// pieces.
async fn connection(window: Option<u32>) -> (quinn::Connection, quinn::Connection) {
    let (mut server, mut client) = configs();
    if let Some(window) = window {
        let mut transport = quinn::TransportConfig::default();
        transport
            .stream_receive_window(window.into())
            .send_window(u64::from(window) / 3);
        let transport = std::sync::Arc::new(transport);
        server.transport_config(transport.clone());
        client.transport_config(transport);
    }
    let endpoint = |server| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            server,
            socket,
            quic_runtime(),
        )
        .unwrap()
    };
    let (listener, dialler) = (endpoint(Some(server)), endpoint(None));
    let dial = dialler
        .connect_with(client, listener.local_addr().unwrap(), "localhost")
        .unwrap();
    let accept = async { listener.accept().await.unwrap().await.unwrap() };
    let (dialled, accepted) = tokio::join!(dial, accept);
    (dialled.unwrap(), accepted)
}

async fn echo(connection: quinn::Connection) {
    let mut server: h3::server::Connection<_, Bytes> =
        h3::server::Connection::new(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
    while let Ok(Some(resolver)) = server.accept().await {
        tokio::spawn(async move {
            let (_, mut stream) = resolver.resolve_request().await.unwrap();
            stream.send_response(Response::new(())).await.unwrap();
            while let Some(mut piece) = stream.recv_data().await.unwrap() {
                let piece = piece.copy_to_bytes(piece.remaining());
                stream.send_data(piece).await.unwrap();
            }
            stream.finish().await.unwrap();
        });
    }
}

async fn check(window: Option<u32>) {
    let (dialled, accepted) = connection(window).await;
    tokio::spawn(echo(accepted));
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(dialled))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|context| driver.poll_close(context)).await });
    let request = Request::post("https://localhost/echo").body(()).unwrap();
    let (mut send, mut receive) = sender.send_request(request).await.unwrap().split();
    let sending = async {
        for size in SIZES {
            send.send_data(body(size)).await.unwrap();
        }
        send.finish().await.unwrap();
    };
    let receiving = async {
        receive.recv_response().await.unwrap();
        let mut all = BytesMut::new();
        while let Some(piece) = receive.recv_data().await.unwrap() {
            all.extend_from_slice(piece.chunk());
        }
        all
    };
    let ((), received) = timeout(Duration::from_secs(20), async {
        tokio::join!(sending, receiving)
    })
    .await
    .expect("the whole body comes back");
    let sent: Vec<u8> = SIZES.into_iter().flat_map(body).collect();
    assert!(received == sent, "{} of {}", received.len(), sent.len());
}

#[tokio::test]
async fn frames_of_every_size_arrive_as_they_were_sent() {
    check(None).await;
}

#[tokio::test]
async fn frames_that_go_in_pieces_arrive_as_they_were_sent() {
    check(Some(10_000)).await;
}
