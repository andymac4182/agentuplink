//! HTTP/1.1 helpers for the loopback listener tests. The caller supplies TLS.
//! These fixtures send one request at a time and never pipeline responses.

use std::{
    io::{self, ErrorKind},
    time::Duration,
};
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    time::timeout,
};

const HEAD_LIMIT: usize = 16 * 1024;
const BODY_LIMIT: usize = 1024 * 1024;

#[derive(Debug)]
pub struct Http1Response {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
}

impl Http1Response {
    pub fn closes(&self) -> bool {
        self.head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
            .flat_map(|(_, value)| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("close"))
    }
}

fn field<'a>(head: &'a str, key: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(name, value)| name.eq_ignore_ascii_case(key).then(|| value.trim()))
}

fn invalid() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        "unexpected listener fixture response",
    )
}

async fn line(reader: &mut (impl AsyncBufRead + Unpin), out: &mut String) -> io::Result<()> {
    let remaining = HEAD_LIMIT.checked_sub(out.len()).ok_or_else(invalid)?;
    if remaining == 0 {
        return Err(invalid());
    }
    let n = reader.take(remaining as u64).read_line(out).await?;
    if n == 0 || !out.ends_with("\r\n") {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

async fn append(
    reader: &mut (impl AsyncRead + Unpin),
    body: &mut Vec<u8>,
    len: usize,
) -> io::Result<()> {
    let at = body.len();
    if len > BODY_LIMIT - at {
        return Err(invalid());
    }
    body.resize(at + len, 0);
    reader.read_exact(&mut body[at..]).await?;
    Ok(())
}

async fn response(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Http1Response>> {
    let mut reader = BufReader::new(stream);
    if reader.fill_buf().await?.is_empty() {
        return Ok(None);
    }
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        line(&mut reader, &mut head).await?;
    }
    let status = head
        .lines()
        .next()
        .and_then(|s| s.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(invalid)?;
    let mut body = Vec::new();
    if status == 101 {
        // Preserve any bytes the upgrade delivered with its response head.
        body.extend_from_slice(reader.buffer());
    } else if let Some(encoding) = field(&head, "transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(invalid());
        }
        let mut size = String::new();
        loop {
            size.clear();
            line(&mut reader, &mut size).await?;
            let size_hex = size.split(';').next().ok_or_else(invalid)?.trim();
            let n = usize::from_str_radix(size_hex, 16).map_err(|_| invalid())?;
            if n == 0 {
                // Consume any trailers through the terminating blank line.
                loop {
                    let before = size.len();
                    line(&mut reader, &mut size).await?;
                    if size.len() == before + 2 {
                        break;
                    }
                }
                break;
            }
            append(&mut reader, &mut body, n).await?;
            let mut terminator = [0; 2];
            reader.read_exact(&mut terminator).await?;
            if terminator != *b"\r\n" {
                return Err(invalid());
            }
        }
    } else if let Some(len) = field(&head, "content-length") {
        append(&mut reader, &mut body, len.parse().map_err(|_| invalid())?).await?;
    } else if !(100..200).contains(&status) && !matches!(status, 204 | 304) {
        (&mut reader)
            .take(BODY_LIMIT as u64 + 1)
            .read_to_end(&mut body)
            .await?;
        if body.len() > BODY_LIMIT {
            return Err(invalid());
        }
    }
    // The next request hasn't been sent. Don't hide a second response or
    // extra payload in the temporary reader when the test checks for EOF.
    if status != 101 && !reader.buffer().is_empty() {
        return Err(invalid());
    }
    Ok(Some(Http1Response { status, head, body }))
}

pub async fn read_http1(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Http1Response> {
    response(stream)
        .await?
        .ok_or_else(|| ErrorKind::UnexpectedEof.into())
}

/// A refused socket may close before sending anything, but a partial response is an error.
pub async fn read_response(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let Some(mut reply) = response(stream).await? else {
        return Ok(String::new());
    };
    reply.head.push_str(&String::from_utf8_lossy(&reply.body));
    Ok(reply.head)
}

pub async fn write_get(stream: &mut (impl AsyncWrite + Unpin), path: &str) -> io::Result<()> {
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await
}

pub async fn get_http1(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    path: &str,
) -> io::Result<Http1Response> {
    write_get(stream, path).await?;
    read_http1(stream).await
}

pub async fn closed_within(stream: &mut (impl AsyncRead + Unpin), wait: Duration) -> bool {
    matches!(
        timeout(wait, stream.read(&mut [0; 1])).await,
        Ok(Ok(0) | Err(_))
    )
}

/// The documented refusal: status, retry hint, stable code, not dispatched,
/// and the connection closed after it.
pub fn assert_connection_limit_refusal(response: &str) {
    let lower = response.to_ascii_lowercase();
    assert!(
        response.starts_with("HTTP/1.1 503"),
        "the over-limit connection did not get 503: {response}"
    );
    assert!(
        lower.contains("\r\nretry-after: 1\r\n"),
        "the refusal carries no Retry-After: {response}"
    );
    assert!(
        lower.contains("\r\nconnection: close\r\n"),
        "the refusal does not announce the close: {response}"
    );
    for field in [
        "\"code\":\"CONNECTION_LIMIT\"",
        "\"execution\":\"not_dispatched\"",
        "\"retryable\":true",
        "\"retry_after_ms\":1000",
    ] {
        assert!(
            response.contains(field),
            "the refusal body lacks {field}: {response}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fragmented_keep_alive_does_not_need_eof() {
        let (mut tx, mut rx) = tokio::io::duplex(1);
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\naBc";
        let (sent, response) = tokio::join!(tx.write_all(wire), read_response(&mut rx));
        sent.unwrap();
        assert_eq!(response.unwrap().as_bytes(), wire);
    }

    #[tokio::test]
    async fn a_non_pipelined_response_cannot_hide_extra_data() {
        for wire in [
            "HTTP/1.1 503 Busy\r\nContent-Length: 1\r\n\r\nxunexpected",
            "HTTP/1.1 503 Busy\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nunexpected",
        ] {
            assert_eq!(
                read_response(&mut wire.as_bytes())
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[tokio::test]
    async fn a_second_connection_field_can_close_an_upgrade() {
        let mut stream = &b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nConnection: x-extra, Close\r\n\r\n"[..];
        assert!(read_http1(&mut stream).await.unwrap().closes());
    }

    #[tokio::test]
    async fn chunk_extensions_trailers_and_upgrade() {
        let mut stream = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\nConnection: Close\r\n\r\n2;x=y\r\nab\r\n1\r\nc\r\n0\r\nX-T: t\r\n\r\n"[..];
        let response = read_http1(&mut stream).await.unwrap();
        assert!(response.closes());
        assert_eq!(response.body, b"abc");
        let mut stream = &b"HTTP/1.1 101 Switching Protocols\r\n\r\nhello"[..];
        assert_eq!(read_http1(&mut stream).await.unwrap().body, b"hello");
    }

    #[tokio::test]
    async fn distinguish_clean_close_from_truncation_and_reject_oversized_frames() {
        assert!(read_response(&mut &b""[..]).await.unwrap().is_empty());
        for wire in [
            "HTTP/1.1 200 OK\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na",
            "HTTP/1.1 200 OK\r\nContent-Length: 9000000\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\naXX0\r\n\r\n",
        ] {
            assert!(read_response(&mut wire.as_bytes()).await.is_err());
        }
    }
}
