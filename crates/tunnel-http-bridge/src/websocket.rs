//! WebSockets over one exchange, for profiles that accept them.
//!
//! Neither `upgrade` nor a 101 crosses the tunnel.  The ingress sends the
//! opening as a `GET` with the consumer's `sec-websocket-*` fields and a body
//! that stays open.  A device whose origin switched answers 200 with
//! `sec-websocket-accept`, and from then on the two bodies are the two
//! directions of the connection.  Any other answer is an ordinary response.

use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http::header::{CONNECTION, SEC_WEBSOCKET_ACCEPT, UPGRADE};
use http_body::Body;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::{BodySender, BridgeConfig, ConfigError, MAX_DEADLINE, ProgressBudgets};

/// How long a WebSocket may wait for an end that stopped reading, such as a
/// suspended browser tab, before it is closed.
const STALL_BUDGET: Duration = Duration::from_secs(10 * 60);
/// The longest a WebSocket lives.
const LONGEST: Duration = if cfg!(feature = "short-limits") {
    Duration::from_secs(90)
} else {
    MAX_DEADLINE
};
const RECORD_BUDGET: Duration = Duration::from_secs(60);
/// How long one direction may go on after the other has ended.
const LINGER: Duration = Duration::from_secs(10);
/// How long a consumer has to take the close of a cut connection.
const LAST_WORD: Duration = Duration::from_secs(1);
const CHUNK: usize = 16 * 1024;

/// The limits of an exchange that is a WebSocket.  Both ends use them.
///
/// # Errors
/// Never for these constants; the setters are fallible.
///
/// A service that passes requests through uses them for every exchange: its
/// answers may be streams that last as long as a WebSocket.
pub fn bridge_config(config: BridgeConfig) -> Result<BridgeConfig, ConfigError> {
    let budgets = ProgressBudgets::default()
        .with_record(RECORD_BUDGET)?
        .with_credit_stall(STALL_BUDGET)?;
    config.with_progress(budgets).with_deadline(LONGEST)
}

/// Whether `connection` nominates `upgrade`.
fn nominates_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|option| option.trim().eq_ignore_ascii_case("upgrade"))
}

/// Whether these headers switch an HTTP/1.1 connection to a WebSocket and to
/// nothing else.
#[must_use]
pub fn switches(headers: &HeaderMap) -> bool {
    let mut protocols = headers.get_all(UPGRADE).iter();
    let is_websocket = protocols
        .next()
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"));
    is_websocket && protocols.next().is_none() && nominates_upgrade(headers)
}

/// Whether an answer from the tunnel says that the WebSocket is open.
#[must_use]
pub fn is_open<B>(response: &http::Response<B>) -> bool {
    response.status() == http::StatusCode::OK
        && response.headers().contains_key(SEC_WEBSOCKET_ACCEPT)
}

/// The close that a consumer gets when its exchange breaks: 1012, "service
/// restart".  It says that the connection was cut and may be opened again,
/// not that the service was done.
const CUT: [u8; 4] = [0x88, 2, 0x03, 0xf4];

/// Follows the frames that a service sends, only to know where one ends.  A
/// close may not be put into the middle of another frame.
#[derive(Debug, Default)]
struct Frames {
    /// The header read so far.
    header: [u8; 14],
    filled: usize,
    /// What is still to come of the payload.
    payload: u64,
    closed: bool,
}

impl Frames {
    fn pass(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.payload > 0 {
                let here =
                    usize::try_from(self.payload).map_or(bytes.len(), |n| n.min(bytes.len()));
                self.payload -= here as u64;
                bytes = &bytes[here..];
                continue;
            }
            self.header[self.filled] = bytes[0];
            self.filled += 1;
            bytes = &bytes[1..];
            if self.filled < 2 {
                continue;
            }
            let [first, second, ..] = self.header;
            let mask = if second & 0x80 == 0 { 0 } else { 4 };
            let wide = match second & 0x7f {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            if self.filled < 2 + wide + mask {
                continue;
            }
            self.payload = match wide {
                0 => u64::from(second & 0x7f),
                _ => (self.header[2..2 + wide].iter())
                    .fold(0, |length, byte| length << 8 | u64::from(*byte)),
            };
            self.filled = 0;
            self.closed |= first & 0x0f == 8;
        }
    }

    /// Whether a close may follow what went out so far.
    fn may_close(&self) -> bool {
        self.filled == 0 && self.payload == 0 && !self.closed
    }
}

/// Carry a switched connection over the two bodies of its exchange, until
/// either end closes it or the exchange ends.
///
/// Bytes that reached one side are never turned into an orderly end that the
/// other side did not send: when the exchange fails, the connection is dropped.
///
/// # Errors
/// What ended the connection, if it was not an end.
pub async fn splice<I, B>(connection: I, to_tunnel: BodySender, from_tunnel: B) -> io::Result<()>
where
    I: AsyncRead + AsyncWrite,
    B: Body<Data = Bytes>,
{
    let never = CancellationToken::new();
    carry(connection, to_tunnel, from_tunnel, None::<()>, never).await
}

/// [`splice`] for the consumer's end.  Once the service has ended the
/// connection, nothing that the consumer still sends can reach it, and `place`
/// is dropped: a consumer that ignores the end keeps nobody else out.  When
/// the exchange fails between two frames, the consumer gets a close with code
/// 1012 before its connection ends.  In the middle of a frame it is dropped.
/// Whoever cancels `ended` makes the exchange fail.
///
/// # Errors
/// As [`splice`].
pub async fn splice_consumer<I, B, P>(
    connection: I,
    to_tunnel: BodySender,
    from_tunnel: B,
    place: P,
    ended: CancellationToken,
) -> io::Result<()>
where
    I: AsyncRead + AsyncWrite,
    B: Body<Data = Bytes>,
{
    carry(connection, to_tunnel, from_tunnel, Some(place), ended).await
}

async fn carry<I, B, P>(
    connection: I,
    to_tunnel: BodySender,
    from_tunnel: B,
    place: Option<P>,
    ended: CancellationToken,
) -> io::Result<()>
where
    I: AsyncRead + AsyncWrite,
    B: Body<Data = Bytes>,
{
    let (mut reader, mut writer) = tokio::io::split(connection);
    let answered = AtomicBool::new(false);
    let over = CancellationToken::new();
    let outbound = async {
        let mut buffer = BytesMut::new();
        loop {
            buffer.reserve(CHUNK);
            let read = over.run_until_cancelled(reader.read_buf(&mut buffer));
            match read.await.unwrap_or(Ok(0)) {
                Ok(0) => {
                    to_tunnel.finish();
                    return Ok(());
                }
                Ok(_) => {}
                // The far end has already left, so nothing depends on how
                // this one does: many clients just drop the connection.
                Err(_) if answered.load(Ordering::Relaxed) => {
                    to_tunnel.finish();
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
            let chunk = buffer.split().freeze();
            match over.run_until_cancelled(to_tunnel.send(chunk)).await {
                Some(Ok(())) => {}
                Some(Err(_)) => return Err(io::ErrorKind::BrokenPipe.into()),
                None => {
                    to_tunnel.finish();
                    return Ok(());
                }
            }
        }
    };
    let mut frames = Frames::default();
    // Whether the exchange broke, with nothing of the service's half written.
    let mut cut = false;
    let inbound = async {
        let mut body = std::pin::pin!(from_tunnel);
        loop {
            let next = std::future::poll_fn(|context| body.as_mut().poll_frame(context));
            match ended.run_until_cancelled(next).await {
                Some(None) => {
                    answered.store(true, Ordering::Relaxed);
                    return writer.shutdown().await;
                }
                None | Some(Some(Err(_))) => {
                    cut = true;
                    return Err(io::ErrorKind::ConnectionReset.into());
                }
                Some(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        frames.pass(&data);
                        let write = async {
                            writer.write_all(&data).await?;
                            writer.flush().await
                        };
                        match ended.run_until_cancelled(write).await {
                            Some(written) => written?,
                            None => return Err(io::ErrorKind::ConnectionReset.into()),
                        }
                    }
                }
            }
        }
    };
    let late = |_| io::Error::from(io::ErrorKind::TimedOut);
    let over = {
        let (mut outbound, mut inbound) = (std::pin::pin!(outbound), std::pin::pin!(inbound));
        tokio::select! {
            first = &mut outbound => match first {
                Ok(()) => return tokio::time::timeout(LINGER, inbound).await.map_err(late)?,
                broken => broken,
            },
            first = &mut inbound => match first {
                Ok(()) if place.is_none() => {
                    return tokio::time::timeout(LINGER, outbound).await.map_err(late)?;
                }
                Ok(()) => {
                    over.cancel();
                    outbound.await
                }
                broken => broken,
            }
        }
    };
    if let Err(error) = over {
        // The service has been let go with `outbound`. Whoever waits for the
        // place does not wait for the consumer's last word either.
        let is_consumer = place.is_some();
        drop(place);
        if cut && is_consumer && frames.may_close() {
            let close = async {
                writer.write_all(&CUT).await?;
                writer.shutdown().await
            };
            let _ = tokio::time::timeout(LAST_WORD, close).await;
        }
        return Err(error);
    }
    drop(place);
    // Unread bytes would reset the connection, and the end of what the
    // consumer was sent could be lost on its way.
    let mut unread = vec![0; CHUNK];
    let rest = async { while matches!(reader.read(&mut unread).await, Ok(1..)) {} };
    let _ = tokio::time::timeout(LINGER, rest).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChannelBody;
    use http::HeaderValue;

    fn headers(fields: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in fields {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn only_a_websocket_and_nothing_beside_it_switches() {
        for good in [
            [("upgrade", "websocket"), ("connection", "Upgrade")],
            [
                ("upgrade", "WebSocket"),
                ("connection", "keep-alive, upgrade"),
            ],
        ] {
            assert!(switches(&headers(&good)));
        }
        for bad in [
            vec![("upgrade", "websocket")],
            vec![("connection", "upgrade")],
            vec![("upgrade", "h2c"), ("connection", "upgrade")],
            vec![("upgrade", "websocket, h2c"), ("connection", "upgrade")],
            vec![
                ("upgrade", "websocket"),
                ("upgrade", "h2c"),
                ("connection", "upgrade"),
            ],
        ] {
            assert!(!switches(&headers(&bad)), "{bad:?}");
        }
    }

    #[test]
    fn the_limits_are_valid() {
        let config = bridge_config(BridgeConfig::default()).expect("limits");
        assert_eq!(config.deadline(), LONGEST);
    }

    #[tokio::test]
    async fn bytes_cross_both_ways_until_one_end_closes() {
        let (near, mut far) = tokio::io::duplex(64);
        let (to_tunnel, mut sent) = ChannelBody::channel(4, None, None);
        let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
        let spliced = tokio::spawn(splice(near, to_tunnel, from_tunnel));
        far.write_all(b"ping").await.expect("write");
        let next = std::future::poll_fn(|cx| std::pin::Pin::new(&mut sent).poll_frame(cx)).await;
        let data = next.expect("frame").expect("data").into_data();
        assert_eq!(data.expect("data"), "ping");
        arrives
            .send(Bytes::from_static(b"pong"))
            .await
            .expect("send");
        let mut answer = [0; 4];
        far.read_exact(&mut answer).await.expect("read");
        assert_eq!(&answer, b"pong");
        arrives.finish();
        assert_eq!(far.read(&mut answer).await.expect("end"), 0);
        drop(far);
        spliced.await.expect("join").expect("a clean end");
        let end = std::future::poll_fn(|cx| std::pin::Pin::new(&mut sent).poll_frame(cx)).await;
        assert!(end.is_none(), "an end, not a failure");
    }

    #[tokio::test(start_paused = true)]
    async fn a_consumer_that_ignores_the_end_keeps_no_place() {
        let (near, mut far) = tokio::io::duplex(64);
        let (to_tunnel, mut sent) = ChannelBody::channel(4, None, None);
        let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
        let (place, free) = tokio::sync::oneshot::channel::<()>();
        let never = CancellationToken::new();
        let spliced = tokio::spawn(splice_consumer(near, to_tunnel, from_tunnel, place, never));
        arrives.send(Bytes::from_static(b"last")).await.unwrap();
        arrives.finish();
        let began = tokio::time::Instant::now();
        assert!(free.await.is_err(), "dropped");
        let end = std::future::poll_fn(|cx| std::pin::Pin::new(&mut sent).poll_frame(cx)).await;
        assert!(end.is_none(), "the service's end is let go as well");
        assert_eq!(began.elapsed(), Duration::ZERO);
        // It still gets all that was for it, whatever it sends meanwhile.
        far.write_all(&[1; 1000]).await.unwrap();
        let mut last = Vec::new();
        far.read_to_end(&mut last).await.unwrap();
        assert_eq!(last, b"last");
        assert!(!spliced.is_finished());
        spliced.await.unwrap().unwrap();
        assert_eq!(began.elapsed(), LINGER);
    }

    #[tokio::test]
    async fn a_failed_exchange_ends_the_connection_with_an_error() {
        let (near, _far) = tokio::io::duplex(64);
        let (to_tunnel, _sent) = ChannelBody::channel(4, None, None);
        let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
        arrives.fail(crate::HttpErrorCode::StreamInterrupted);
        let ended = splice(near, to_tunnel, from_tunnel).await;
        assert_eq!(
            ended.expect_err("failed").kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    /// A consumer whose exchange breaks is told so, unless a frame or a close
    /// of the service went out just before.
    #[tokio::test]
    async fn a_consumer_is_told_that_its_connection_was_cut() {
        let long = [&[0x82, 126, 0x01, 0x00][..], &[7; 256]].concat();
        let longest = [&[0x82, 127, 0, 0, 0, 0, 0, 0, 0, 3][..], b"abc"].concat();
        for (sent, told, by_the_relay) in [
            (vec![], true),
            (vec![0x81, 2, b'h', b'i'], true),
            (long.clone(), true),
            (longest, true),
            (vec![0x01, 1, b'h'], true),
            (long[..200].to_vec(), false),
            (long[..3].to_vec(), false),
            (vec![0x81], false),
            (vec![0x88, 2, 0x03, 0xe8], false),
        ]
        .into_iter()
        .flat_map(|(sent, told)| [(sent.clone(), told, false), (sent, told, true)])
        {
            let (near, mut far) = tokio::io::duplex(1024);
            let (to_tunnel, _sent) = ChannelBody::channel(4, None, None);
            let (arrives, from_tunnel) = ChannelBody::channel(400, None, None);
            // However the frames are cut up on their way.
            for byte in &sent {
                let byte = Bytes::copy_from_slice(&[*byte]);
                arrives.send(byte).await.expect("send");
            }
            let over = CancellationToken::new();
            let mut got = Vec::new();
            if by_the_relay {
                let ended = over.clone();
                let spliced = splice_consumer(near, to_tunnel, from_tunnel, (), ended);
                let read = async {
                    let mut first = vec![0; sent.len()];
                    far.read_exact(&mut first).await.expect("read");
                    over.cancel();
                    got = first;
                };
                assert!(tokio::join!(spliced, read).0.is_err());
                drop(arrives);
            } else {
                arrives.fail(crate::HttpErrorCode::StreamInterrupted);
                let spliced = splice_consumer(near, to_tunnel, from_tunnel, (), over);
                assert!(spliced.await.is_err());
            }
            far.read_to_end(&mut got).await.expect("read");
            let expected = [&sent[..], if told { &CUT } else { &[] }].concat();
            assert_eq!(got, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_end_that_the_other_side_ignores_is_final() {
        let (near, mut far) = tokio::io::duplex(64);
        let (to_tunnel, _sent) = ChannelBody::channel(4, None, None);
        let (_arrives, from_tunnel) = ChannelBody::channel(4, None, None);
        far.shutdown().await.expect("shutdown");
        let ended = splice(near, to_tunnel, from_tunnel).await;
        assert_eq!(ended.expect_err("late").kind(), io::ErrorKind::TimedOut);
    }
}
