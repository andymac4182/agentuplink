//! What every lane shares: TLS, HTTP heads and WebSocket frames as plain
//! functions on buffers. No socket, no task, no timer.
use std::{io, sync::Arc, time::Duration};

use bytes::{Buf, Bytes, BytesMut};
use rustls::{Connection, ServerConfig, pki_types::pem::PemObject};

/// Bytes of an answer that may be under way without the caller having them.
pub const WINDOW: u64 = 256 * 1024;
/// Largest piece of an answer in one frame.
pub const PIECE: usize = 32 * 1024;
/// One read from a socket.
pub const READ: usize = 32 * 1024;
/// How long a call, or a quiet connection, may take.
pub const PATIENCE: Duration = Duration::from_secs(300);

pub const OPEN: u8 = 1;
pub const HEAD: u8 = 2;
pub const DATA: u8 = 3;
pub const CREDIT: u8 = 4;
pub const CANCEL: u8 = 5;

pub struct Tls(pub Connection);

impl Tls {
    pub fn server(config: &Arc<ServerConfig>) -> Self {
        let mut it = rustls::ServerConnection::new(config.clone()).expect("a TLS connection");
        it.set_buffer_limit(None);
        Self(it.into())
    }

    /// Takes what came from the socket, adds what it says to `plain`.
    pub fn feed(&mut self, mut came: &[u8], plain: &mut BytesMut) -> io::Result<()> {
        while !came.is_empty() {
            self.0.read_tls(&mut came)?;
            let state = self.0.process_new_packets().map_err(io::Error::other)?;
            let n = state.plaintext_bytes_to_read();
            if n > 0 {
                let old = plain.len();
                plain.resize(old + n, 0);
                io::Read::read_exact(&mut self.0.reader(), &mut plain[old..])?;
            }
        }
        Ok(())
    }

    pub fn say(&mut self, plain: &[u8]) {
        io::Write::write_all(&mut self.0.writer(), plain).expect("no limit");
    }

    pub fn drain(&mut self, out: &mut Vec<u8>) {
        while self.0.wants_write() {
            self.0.write_tls(out).expect("a vector takes all");
        }
    }
}

pub fn server_config(dir: &str) -> Arc<ServerConfig> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certs = rustls::pki_types::CertificateDer::pem_file_iter(format!("{dir}/cert.pem"))
        .expect("cert.pem")
        .collect::<Result<Vec<_>, _>>()
        .expect("certificates");
    let key =
        rustls::pki_types::PrivateKeyDer::from_pem_file(format!("{dir}/key.pem")).expect("key.pem");
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("a certificate that fits its key");
    Arc::new(config)
}

/// A whole request, once it is there.
pub struct Request {
    pub exit: usize,
    pub kind: u8,
    pub body: Bytes,
}

pub enum Asked {
    Call(Request),
    /// An exit that wants its WebSocket.
    Join(usize),
}

pub fn request(plain: &mut BytesMut) -> io::Result<Option<Asked>> {
    let bad = || io::Error::other("a bad request");
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut head = httparse::Request::new(&mut headers);
    let httparse::Status::Complete(size) = head.parse(plain).map_err(io::Error::other)? else {
        return Ok(None);
    };
    let mut parts = head
        .path
        .ok_or_else(bad)?
        .trim_start_matches('/')
        .split('/');
    let what = parts.next().ok_or_else(bad)?;
    let exit: usize = parts
        .next()
        .and_then(|it| it.parse().ok())
        .ok_or_else(bad)?;
    if what == "join" {
        plain.advance(size);
        return Ok(Some(Asked::Join(exit)));
    }
    let kind: u8 = parts
        .next()
        .and_then(|it| it.parse().ok())
        .ok_or_else(bad)?;
    let mut length = 0;
    for it in head.headers.iter() {
        if it.name.eq_ignore_ascii_case("content-length") {
            length = std::str::from_utf8(it.value)
                .ok()
                .and_then(|it| it.parse().ok())
                .ok_or_else(bad)?;
        }
    }
    if plain.len() < size + length {
        return Ok(None);
    }
    plain.advance(size);
    let body = plain.split_to(length).freeze();
    Ok(Some(Asked::Call(Request { exit, kind, body })))
}

pub const JOINED: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n";

pub fn answer_head(length: u64) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\nserver: trial\r\ncontent-length: {length}\r\n\r\n")
        .into_bytes()
}

/// One frame of ours in one binary WebSocket message. `mask` as a client does.
pub fn frame(out: &mut Vec<u8>, mask: Option<[u8; 4]>, kind: u8, call: u32, parts: &[&[u8]]) {
    let length = 5 + parts.iter().map(|it| it.len()).sum::<usize>();
    out.push(0x82);
    let bit = if mask.is_some() { 0x80 } else { 0 };
    match length {
        0..126 => out.push(bit | length as u8),
        126..65536 => {
            out.push(bit | 126);
            out.extend_from_slice(&(length as u16).to_be_bytes());
        }
        _ => {
            out.push(bit | 127);
            out.extend_from_slice(&(length as u64).to_be_bytes());
        }
    }
    if let Some(key) = mask {
        out.extend_from_slice(&key);
    }
    let start = out.len();
    out.push(kind);
    out.extend_from_slice(&call.to_be_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    if let Some(key) = mask {
        turn(&mut out[start..], key);
    }
}

fn turn(data: &mut [u8], key: [u8; 4]) {
    let wide = u64::from_ne_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ]);
    let mut chunks = data.chunks_exact_mut(8);
    for it in &mut chunks {
        let turned = u64::from_ne_bytes((&*it).try_into().expect("eight")) ^ wide;
        it.copy_from_slice(&turned.to_ne_bytes());
    }
    for (at, it) in chunks.into_remainder().iter_mut().enumerate() {
        *it ^= key[at % 4];
    }
}

pub struct Frame {
    pub kind: u8,
    pub call: u32,
    pub body: Bytes,
}

pub fn next_frame(plain: &mut BytesMut) -> Option<Frame> {
    let second = *plain.get(1)?;
    let masked = second & 0x80 != 0;
    let (length, mut head) = match second & 0x7f {
        126 => (
            usize::from(u16::from_be_bytes(plain.get(2..4)?.try_into().ok()?)),
            4,
        ),
        127 => (
            u64::from_be_bytes(plain.get(2..10)?.try_into().ok()?) as usize,
            10,
        ),
        it => (usize::from(it), 2),
    };
    let mut key = [0; 4];
    if masked {
        key.copy_from_slice(plain.get(head..head + 4)?);
        head += 4;
    }
    if plain.len() < head + length {
        plain.reserve(head + length - plain.len());
        return None;
    }
    plain.advance(head);
    let mut body = plain.split_to(length);
    if masked {
        turn(&mut body, key);
    }
    let kind = body[0];
    let call = u32::from_be_bytes(body[1..5].try_into().expect("four"));
    body.advance(5);
    Some(Frame {
        kind,
        call,
        body: body.freeze(),
    })
}
