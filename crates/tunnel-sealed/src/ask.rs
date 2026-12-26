//! The request for the WebSocket, for those who come to the machine itself.
//! It is read whole before a byte is answered, because only the pass in it says
//! whether there is anything to answer.

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::handshake::{
    machine::TryParse,
    server::{Request, create_response, write_response},
};

use crate::{FIRST, FIRST_READ, link::Io};

/// An app asks with about 2,500 bytes, most of them how its TLS begins.
const MOST: usize = 16 * 1024;

pub(crate) async fn read(io: &mut impl Io) -> io::Result<Request> {
    let mut asked = Vec::with_capacity(4096);
    let mut io = io.take(MOST as u64);
    // An app sends nothing more before it has the answer.
    while !asked.ends_with(b"\r\n\r\n") {
        if io.read_buf(&mut asked).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    match Request::try_parse(&asked).map_err(io::Error::other)? {
        Some((length, request)) if length == asked.len() => Ok(request),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Say yes, and that how TLS begins was read with the request.
pub(crate) async fn answer(io: &mut impl Io, request: &Request) -> io::Result<()> {
    let mut answer = create_response(request).map_err(io::Error::other)?;
    let read = http::HeaderValue::from_static(FIRST_READ);
    answer.headers_mut().insert(FIRST, read);
    let mut said = Vec::new();
    write_response(&mut said, &answer).map_err(io::Error::other)?;
    io.write_all(&said).await?;
    io.flush().await
}
