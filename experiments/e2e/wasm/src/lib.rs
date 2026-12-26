//! [`e2e_core`] over a browser's WebSocket.

use std::{
    cell::RefCell,
    collections::VecDeque,
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use bytes::{Buf, Bytes};
use e2e_core::websocket;
use h2::client::SendRequest;
use js_sys::{ArrayBuffer, Uint8Array};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::spawn_local;

/// A browser says how much of what it was given is still unsent, and nothing
/// when that changes.
const UNSENT: u32 = 4 << 20;
const LOOK_AGAIN_MS: i32 = 4;

#[derive(Default)]
struct Line {
    open: bool,
    over: bool,
    received: VecDeque<Bytes>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

struct Socket {
    socket: web_sys::WebSocket,
    line: Rc<RefCell<Line>>,
    /// Kept for as long as the browser may call them.
    _on: [Closure<dyn FnMut(web_sys::MessageEvent)>; 3],
    _again: Rc<Closure<dyn FnMut()>>,
}

impl Socket {
    fn new(url: &str) -> Result<Self, JsValue> {
        let socket = web_sys::WebSocket::new(url)?;
        socket.set_binary_type(web_sys::BinaryType::Arraybuffer);
        let line = Rc::new(RefCell::new(Line::default()));
        let on = |act: fn(&mut Line, web_sys::MessageEvent)| {
            let line = line.clone();
            Closure::<dyn FnMut(_)>::new(move |event| {
                let mut line = line.borrow_mut();
                act(&mut line, event);
                let wakers = [line.reader.take(), line.writer.take()];
                drop(line);
                wakers.into_iter().flatten().for_each(Waker::wake);
            })
        };
        let opened = on(|line, _| line.open = true);
        let message = on(|line, event| {
            if let Ok(buffer) = event.data().dyn_into::<ArrayBuffer>() {
                line.received
                    .push_back(Uint8Array::new(&buffer).to_vec().into());
            }
        });
        let closed = on(|line, _| line.over = true);
        socket.set_onopen(Some(opened.as_ref().unchecked_ref()));
        socket.set_onmessage(Some(message.as_ref().unchecked_ref()));
        socket.set_onclose(Some(closed.as_ref().unchecked_ref()));
        let waiting = line.clone();
        let again = Rc::new(Closure::<dyn FnMut()>::new(move || {
            let writer = waiting.borrow_mut().writer.take();
            writer.into_iter().for_each(Waker::wake);
        }));
        Ok(Self {
            socket,
            line,
            _on: [opened, message, closed],
            _again: again,
        })
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.socket.set_onopen(None);
        self.socket.set_onmessage(None);
        self.socket.set_onclose(None);
        let _ = self.socket.close();
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut line = self.line.borrow_mut();
        while out.remaining() > 0 {
            let Some(first) = line.received.front_mut() else {
                break;
            };
            let part = first.len().min(out.remaining());
            out.put_slice(&first[..part]);
            first.advance(part);
            if first.is_empty() {
                line.received.pop_front();
            }
        }
        if !out.filled().is_empty() || line.over {
            return Poll::Ready(Ok(()));
        }
        line.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut line = self.line.borrow_mut();
        if line.over {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !line.open {
            line.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if self.socket.buffered_amount() > UNSENT {
            line.writer = Some(cx.waker().clone());
            let window = web_sys::window().ok_or(io::ErrorKind::Unsupported)?;
            let again = self._again.as_ref().as_ref().unchecked_ref();
            let _ =
                window.set_timeout_with_callback_and_timeout_and_arguments_0(again, LOOK_AGAIN_MS);
            return Poll::Pending;
        }
        drop(line);
        self.socket
            .send_with_u8_array(data)
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.socket.close();
        Poll::Ready(Ok(()))
    }
}

fn js(error: impl std::fmt::Display) -> JsValue {
    js_sys::Error::new(&error.to_string()).into()
}

#[wasm_bindgen]
pub struct Machine(SendRequest<Bytes>);

/// Open one connection to a machine whose key has this SHA-256.  `hello` gets
/// the bytes that the app's key signs, and gives what the app says first.
#[wasm_bindgen]
pub async fn connect(
    url: String,
    sha256: Vec<u8>,
    hello: js_sys::Function,
) -> Result<Machine, JsValue> {
    let pin = <[u8; 32]>::try_from(sha256).map_err(|_| js("a digest has 32 bytes"))?;
    let (http, connection) = e2e_core::connect(Socket::new(&url)?, pin, async |bytes| {
        let failed = |_| io::Error::other("the app's key did not sign");
        let asked = hello
            .call1(&JsValue::NULL, &Uint8Array::from(&bytes[..]))
            .map_err(failed)?;
        let said = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&asked)).await;
        said.map_err(failed)?
            .as_string()
            .ok_or_else(|| failed(JsValue::NULL))
    })
    .await
        .map_err(js)?;
    spawn_local(async move {
        let _ = connection.await;
    });
    Ok(Machine(http))
}

#[wasm_bindgen]
impl Machine {
    /// The status and the body.
    pub fn fetch(&self, method: String, path: String, body: Option<Vec<u8>>) -> js_sys::Promise {
        let http = self.0.clone();
        wasm_bindgen_futures::future_to_promise(async move {
            let mut http = http.ready().await.map_err(js)?;
            let request = http::Request::builder()
                .method(method.as_str())
                .uri(format!("https://machine.invalid{path}"))
                .body(())
                .map_err(js)?;
            let (response, mut send) = http.send_request(request, body.is_none()).map_err(js)?;
            if let Some(body) = body {
                websocket::send_all(&mut send, body.into(), true)
                    .await
                    .map_err(js)?;
            }
            let response = response.await.map_err(js)?;
            let status = response.status().as_u16();
            let mut receive = response.into_body();
            let mut parts = Vec::new();
            while let Some(part) = receive.data().await {
                let part = part.map_err(js)?;
                let _ = receive.flow_control().release_capacity(part.len());
                parts.push(part);
            }
            let whole =
                Uint8Array::new_with_length(parts.iter().map(Bytes::len).sum::<usize>() as u32);
            let mut at = 0;
            for part in parts {
                whole.subarray(at, at + part.len() as u32).copy_from(&part);
                at += part.len() as u32;
            }
            Ok(js_sys::Array::of2(&status.into(), &whole).into())
        })
    }

    pub async fn websocket(&self, path: String) -> Result<Stream, JsValue> {
        let http = self.0.clone();
        websocket::WebSocket::open(http, &path)
            .await
            .map(Stream)
            .map_err(js)
    }
}

#[wasm_bindgen]
pub struct Stream(websocket::WebSocket);

#[wasm_bindgen]
impl Stream {
    pub async fn send(&mut self, payload: Vec<u8>) -> Result<(), JsValue> {
        self.0.send(&payload).await.map_err(js)
    }

    pub async fn next(&mut self) -> Result<Uint8Array, JsValue> {
        self.0
            .next()
            .await
            .map(|bytes| Uint8Array::from(&bytes[..]))
            .map_err(js)
    }
}
