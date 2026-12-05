//! `serve_io`: the router served over a byte stream the caller supplies, with
//! no TLS accept, for a host process that terminates TLS itself.

use std::time::Duration;

use axum::{
    Extension, Router,
    extract::ws::{Message, WebSocketUpgrade},
    response::IntoResponse,
    routing::get,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{ListenerTimeouts, TlsIdentity, serve_io};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

async fn identity_presence(identity: Option<Extension<TlsIdentity>>) -> &'static str {
    if identity.is_some() {
        "identity"
    } else {
        "anonymous"
    }
}

async fn echo_socket(upgrade: WebSocketUpgrade) -> impl IntoResponse {
    upgrade.on_upgrade(|mut socket| async move {
        while let Some(Ok(message)) = socket.recv().await {
            if matches!(message, Message::Binary(_) | Message::Text(_))
                && socket.send(message).await.is_err()
            {
                break;
            }
        }
    })
}

fn router() -> Router {
    Router::new()
        .route("/who", get(identity_presence))
        .route("/ws", get(echo_socket))
}

async fn read_until(
    stream: &mut (impl AsyncReadExt + Unpin),
    needle: &[u8],
) -> TestResult<Vec<u8>> {
    let mut received = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !received
        .windows(needle.len())
        .any(|window| window == needle)
    {
        let read = timeout(Duration::from_secs(5), stream.read(&mut buffer)).await??;
        if read == 0 {
            return Err("stream closed before the expected bytes".into());
        }
        received.extend_from_slice(&buffer[..read]);
    }
    Ok(received)
}

#[tokio::test]
async fn a_plain_request_is_served_without_a_transport_identity() -> TestResult {
    let (mut client, server) = duplex(64 * 1024);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(serve_io(
        server,
        router(),
        None,
        cancel.clone(),
        ListenerTimeouts::default(),
    ));

    client
        .write_all(b"GET /who HTTP/1.1\r\nHost: relay.test\r\nConnection: close\r\n\r\n")
        .await?;
    let response = read_until(&mut client, b"anonymous").await?;
    assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");

    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test]
async fn a_websocket_upgrade_runs_over_the_supplied_stream() -> TestResult {
    let (mut client, server) = duplex(64 * 1024);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(serve_io(
        server,
        router(),
        None,
        cancel.clone(),
        ListenerTimeouts::default(),
    ));

    client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: relay.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await?;
    let head = read_until(&mut client, b"\r\n\r\n").await?;
    assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");

    // One masked client text frame carrying "ping", echoed unmasked.
    let mask = [0x11_u8, 0x22, 0x33, 0x44];
    let mut frame = vec![0x81, 0x80 | 4];
    frame.extend_from_slice(&mask);
    frame.extend(
        b"ping"
            .iter()
            .zip(mask.iter().cycle())
            .map(|(byte, key)| byte ^ key),
    );
    client.write_all(&frame).await?;
    let echoed = read_until(&mut client, b"ping").await?;
    assert_eq!(&echoed[..2], &[0x81, 4]);

    // The upgraded socket outlives the pre-request deadline's reach; closing
    // the client ends the connection task.
    drop(client);
    timeout(Duration::from_secs(5), task).await???;
    drop(cancel);
    Ok(())
}

#[tokio::test]
async fn a_silent_stream_is_closed_at_the_pre_request_deadline() -> TestResult {
    let (mut client, server) = duplex(1024);
    let timeouts = ListenerTimeouts {
        pre_request_timeout: Duration::from_millis(200),
        http1_header_read_timeout: Duration::from_millis(150),
        ..ListenerTimeouts::default()
    };
    let task = tokio::spawn(serve_io(
        server,
        router(),
        None,
        CancellationToken::new(),
        timeouts,
    ));

    timeout(Duration::from_secs(5), task).await???;
    let mut buffer = [0_u8; 8];
    assert_eq!(client.read(&mut buffer).await?, 0, "server side closed");
    Ok(())
}

#[tokio::test]
async fn invalid_deadlines_are_refused_before_serving() {
    let (_client, server) = duplex(1024);
    let timeouts = ListenerTimeouts {
        pre_request_timeout: Duration::from_millis(1),
        ..ListenerTimeouts::default()
    };
    let result = serve_io(server, router(), None, CancellationToken::new(), timeouts).await;
    assert!(result.is_err());
}
