//! As much of WebSocket framing as the measurements need: whole binary
//! messages over an HTTP/2 stream (RFC 8441).  A product takes a library.

use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::{
    RecvStream, SendStream,
    client::{ResponseFuture, SendRequest},
    ext::Protocol,
};
use http::{Method, Request, Version};

pub struct WebSocket {
    send: SendStream<Bytes>,
    receive: Receive,
    buffer: BytesMut,
}

/// The answer to the request is read with the first message, so opening one
/// costs no round trip of its own.
enum Receive {
    Asked(ResponseFuture),
    Open(RecvStream),
}

fn frame(payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(payload.len() + 14);
    out.put_u8(0x82);
    match payload.len() {
        length @ ..=125 => out.put_u8(0x80 | length as u8),
        length @ 126..=0xffff => {
            out.put_u8(0x80 | 126);
            out.put_u16(length as u16);
        }
        length => {
            out.put_u8(0x80 | 127);
            out.put_u64(length as u64);
        }
    }
    // The mask protects proxies that would read the bytes.  TLS is outside.
    out.put_u32(0);
    out.extend_from_slice(payload);
    out.freeze()
}

/// The first whole message in `buffer`, if there is one.
fn message(buffer: &mut BytesMut) -> Option<Bytes> {
    let (length, head) = match buffer.get(1)? & 0x7f {
        126 => (
            u16::from_be_bytes(buffer.get(2..4)?.try_into().ok()?) as usize,
            4,
        ),
        127 => (
            u64::from_be_bytes(buffer.get(2..10)?.try_into().ok()?) as usize,
            10,
        ),
        length => (length as usize, 2),
    };
    if buffer.len() < head + length {
        return None;
    }
    buffer.advance(head);
    Some(buffer.split_to(length).freeze())
}

/// Everything of `data`, as the far end makes room for it.
pub async fn send_all(
    stream: &mut SendStream<Bytes>,
    mut data: Bytes,
    end: bool,
) -> io::Result<()> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let room = std::future::poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?
            .map_err(io::Error::other)?;
        let part = data.split_to(room.min(data.len()));
        let last = end && data.is_empty();
        stream.send_data(part, last).map_err(io::Error::other)?;
        if last {
            return Ok(());
        }
    }
    if end {
        stream
            .send_data(Bytes::new(), true)
            .map_err(io::Error::other)?;
    }
    Ok(())
}

impl WebSocket {
    pub async fn open(http: SendRequest<Bytes>, path: &str) -> io::Result<Self> {
        let mut http = http.ready().await.map_err(io::Error::other)?;
        let request = Request::builder()
            .method(Method::CONNECT)
            .version(Version::HTTP_2)
            .uri(format!("https://machine.invalid{path}"))
            .extension(Protocol::from_static("websocket"))
            .header("sec-websocket-version", "13")
            .body(())
            .map_err(io::Error::other)?;
        let (response, send) = http
            .send_request(request, false)
            .map_err(io::Error::other)?;
        Ok(Self {
            send,
            receive: Receive::Asked(response),
            buffer: BytesMut::new(),
        })
    }

    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        send_all(&mut self.send, frame(payload), false).await
    }

    pub async fn next(&mut self) -> io::Result<Bytes> {
        if let Receive::Asked(response) = &mut self.receive {
            let response = response.await.map_err(io::Error::other)?;
            if !response.status().is_success() {
                return Err(io::Error::other(format!("refused: {}", response.status())));
            }
            self.receive = Receive::Open(response.into_body());
        }
        let Receive::Open(receive) = &mut self.receive else {
            unreachable!("opened above");
        };
        loop {
            if let Some(message) = message(&mut self.buffer) {
                return Ok(message);
            }
            let part = receive
                .data()
                .await
                .ok_or(io::ErrorKind::UnexpectedEof)?
                .map_err(io::Error::other)?;
            let _ = receive.flow_control().release_capacity(part.len());
            self.buffer.extend_from_slice(&part);
        }
    }
}
