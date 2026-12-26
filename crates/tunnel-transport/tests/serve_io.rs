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
use tunnel_transport::{
    ListenerTimeouts, ServeIoOptions, TlsIdentity, serve_io, serve_io_with_options,
};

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

const REFUSED_UPGRADE_THEN_SECOND_REQUEST: &[u8] =
    b"GET /who HTTP/1.1\r\nHost: relay.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
      Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\
      GET /who HTTP/1.1\r\nHost: relay.test\r\n\r\n";

/// `serve_io` keeps HTTP/1.1 keep-alive, as the relay's own listeners do: a
/// request that asked for an upgrade and did not get one is followed by the
/// next request on the same stream.
#[tokio::test]
async fn keep_alive_serves_a_second_request_after_an_upgrade_that_was_not_made() -> TestResult {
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
        .write_all(REFUSED_UPGRADE_THEN_SECOND_REQUEST)
        .await?;
    let mut received = Vec::new();
    while received
        .windows(b"anonymous".len())
        .filter(|window| window == b"anonymous")
        .count()
        < 2
    {
        received.extend(read_until(&mut client, b"anonymous").await?);
    }
    drop(client);
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

/// With `single_request`, a stream that was not upgraded carries exactly one
/// answer: the second request is never read and the stream closes.
#[tokio::test]
async fn single_request_closes_the_stream_after_an_upgrade_that_was_not_made() -> TestResult {
    let (mut client, server) = duplex(64 * 1024);
    let task = tokio::spawn(serve_io_with_options(
        server,
        router(),
        None,
        CancellationToken::new(),
        ListenerTimeouts::default(),
        ServeIoOptions {
            single_request: true,
        },
    ));
    client
        .write_all(REFUSED_UPGRADE_THEN_SECOND_REQUEST)
        .await?;
    let mut received = Vec::new();
    timeout(Duration::from_secs(5), client.read_to_end(&mut received)).await??;
    let received = String::from_utf8_lossy(&received).into_owned();
    assert!(received.starts_with("HTTP/1.1 200"), "{received}");
    assert_eq!(received.matches("HTTP/1.1 ").count(), 1, "{received}");
    assert!(
        received.to_ascii_lowercase().contains("connection: close"),
        "{received}"
    );
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

/// `single_request` leaves a real upgrade alone.
#[tokio::test]
async fn single_request_still_upgrades() -> TestResult {
    let (mut client, server) = duplex(64 * 1024);
    let task = tokio::spawn(serve_io_with_options(
        server,
        router(),
        None,
        CancellationToken::new(),
        ListenerTimeouts::default(),
        ServeIoOptions {
            single_request: true,
        },
    ));
    client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: relay.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await?;
    let head = read_until(&mut client, b"\r\n\r\n").await?;
    assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
    // The switch is announced as one: a strict client refuses a `101` whose
    // `Connection` header says `close`.
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(head.contains("connection: upgrade"), "{head}");
    assert!(!head.contains("connection: close"), "{head}");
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
    drop(client);
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

/// `single_request` speaks HTTP/1.1 only: an HTTP/2 preface, which would
/// carry any number of requests, is not served.
#[tokio::test]
async fn single_request_refuses_an_http2_preface() -> TestResult {
    let (mut client, server) = duplex(64 * 1024);
    let task = tokio::spawn(serve_io_with_options(
        server,
        router(),
        None,
        CancellationToken::new(),
        ListenerTimeouts::default(),
        ServeIoOptions {
            single_request: true,
        },
    ));
    client
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await?;
    let mut received = Vec::new();
    timeout(Duration::from_secs(5), client.read_to_end(&mut received)).await??;
    // No HTTP/2 SETTINGS frame (type 4) comes back.
    assert!(
        received.len() < 9 || received[3] != 4,
        "an HTTP/2 connection was opened: {received:?}"
    );
    let _ = timeout(Duration::from_secs(5), task).await??;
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
async fn malformed_input_before_dispatch_is_still_a_transport_error() -> TestResult {
    let (mut client, server) = duplex(1024);
    let task = tokio::spawn(serve_io(
        server,
        router(),
        None,
        CancellationToken::new(),
        ListenerTimeouts::default(),
    ));

    client
        .write_all(b"GET / HTTP/1.1\r\ninvalid header\r\n\r\n")
        .await?;
    let result = timeout(Duration::from_secs(5), task).await??;
    assert!(matches!(
        result,
        Err(tunnel_transport::TransportError::Http(_))
    ));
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

/// Answer how many fields the head had, after looking at a copy of it as a
/// relay in a cluster makes one for a call that may have to be sent again.
async fn copied_head(request: axum::extract::Request) -> String {
    let (parts, _) = request.into_parts();
    let copy = parts.clone();
    for ((name, value), (_, copied)) in parts.headers.iter().zip(&copy.headers) {
        assert_eq!(
            value.as_bytes().as_ptr(),
            copied.as_bytes().as_ptr(),
            "the value of {name} was copied"
        );
    }
    parts.headers.len().to_string()
}

/// Send a head with `fields` fields of `size` bytes each.
async fn send_head(http2: bool, fields: usize, size: usize) -> Option<(u16, String)> {
    use http_body_util::{BodyExt as _, Empty};
    use hyper::{body::Bytes, client::conn};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let (client, server) = duplex(64 * 1024);
    let router = Router::new().route("/", get(copied_head));
    let cancel = CancellationToken::new();
    let options = ListenerTimeouts::default();
    let served = tokio::spawn(serve_io(server, router, None, cancel.clone(), options));
    let mut request = http::Request::get("http://relay.test/");
    for at in 0..fields {
        // Names are twelve bytes long.
        request = request.header(format!("x-filler-{at:03}"), "v".repeat(size));
    }
    let request = request.body(Empty::<Bytes>::new()).expect("a request");
    let answer = async {
        let answer = if http2 {
            let (mut sender, connection) =
                conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .ok()?;
            tokio::spawn(connection);
            sender.send_request(request).await.ok()?
        } else {
            let (mut sender, connection) =
                conn::http1::handshake(TokioIo::new(client)).await.ok()?;
            tokio::spawn(connection);
            sender.send_request(request).await.ok()?
        };
        let status = answer.status().as_u16();
        let body = answer.into_body().collect().await.ok()?.to_bytes();
        Some((status, String::from_utf8_lossy(&body).into_owned()))
    };
    let answer = timeout(Duration::from_secs(5), answer)
        .await
        .expect("in time");
    cancel.cancel();
    let _ = timeout(Duration::from_secs(5), served).await;
    answer
}

/// Task row M7-C238. A relay in a cluster copies the head of every call it
/// sends on. That stays cheap because the copy holds no value a second time,
/// and because the listener takes only so many fields: 100 over HTTP/1.1, and
/// over HTTP/2 32 KiB of them, where each counts 32 bytes more than it has.
#[tokio::test]
async fn a_head_that_is_copied_is_small_enough() {
    const FIELDS: usize = tunnel_transport::DEFAULT_MAX_HTTP1_HEADERS;
    const LIST: usize = tunnel_transport::DEFAULT_MAX_HTTP2_HEADER_LIST_BYTES as usize;
    // Whoever raises a limit has to look at what is copied.
    const { assert!(FIELDS <= 100 && LIST <= 32 * 1024, "the limits have grown") };

    let most = (200, FIELDS.to_string());
    assert_eq!(send_head(false, FIELDS, 1_000).await, Some(most));
    let refused = send_head(false, FIELDS + 1, 1).await;
    assert_eq!(refused.map(|it| it.0), Some(431));

    // An empty value: the most fields that fit.
    let fits = (LIST - 512) / (12 + 32);
    let some = send_head(true, fits, 0).await;
    assert_eq!(some, Some((200, fits.to_string())));
    let refused = send_head(true, LIST / (12 + 32) + 1, 0).await;
    assert_ne!(refused.map(|it| it.0), Some(200));
}
