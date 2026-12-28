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
    carry(connection, to_tunnel, from_tunnel, None::<()>, None).await
}

/// [`splice`] for the consumer's end.  Once the service has ended the
/// connection, nothing that the consumer still sends can reach it, and `place`
/// is dropped: a consumer that ignores the end keeps nobody else out.
///
/// # Errors
/// As [`splice`].
pub async fn splice_consumer<I, B, P>(
    connection: I,
    to_tunnel: BodySender,
    from_tunnel: B,
    place: P,
) -> io::Result<()>
where
    I: AsyncRead + AsyncWrite,
    B: Body<Data = Bytes>,
{
    carry(connection, to_tunnel, from_tunnel, Some(place), None).await
}

/// Like [`splice_consumer`], with a best-effort 1012 close on a cut exchange
/// or cancellation. A partial frame or a service close suppresses that close.
///
/// # Errors
/// As [`splice`].
pub async fn splice_consumer_with_restart<I, B, P>(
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
    carry(connection, to_tunnel, from_tunnel, Some(place), Some(ended)).await
}

async fn carry<I, B, P>(
    connection: I,
    to_tunnel: BodySender,
    from_tunnel: B,
    place: Option<P>,
    ended: Option<CancellationToken>,
) -> io::Result<()>
where
    I: AsyncRead + AsyncWrite,
    B: Body<Data = Bytes>,
{
    let notify_restart = ended.is_some();
    let ended = ended.unwrap_or_default();
    let (mut reader, mut writer) = tokio::io::split(connection);
    let answered = AtomicBool::new(false);
    let over = CancellationToken::new();
    let late = |_| io::Error::from(io::ErrorKind::TimedOut);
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
                    // A consumer that reads nothing more can hold this up.
                    let end = tokio::time::timeout(LINGER, writer.shutdown());
                    return end.await.map_err(late)?;
                }
                None | Some(Some(Err(_))) => {
                    cut = true;
                    return Err(io::ErrorKind::ConnectionReset.into());
                }
                Some(Some(Ok(frame))) => {
                    if let Ok(mut data) = frame.into_data() {
                        if notify_restart {
                            frames.pass(&data);
                        }
                        // A cancellation during a write can leave a partial frame.
                        // Drop that connection without appending a close. Bound each
                        // write separately so a slow reader can keep making progress.
                        let write = async {
                            while !data.is_empty() {
                                let some =
                                    tokio::time::timeout(STALL_BUDGET, writer.write_buf(&mut data));
                                if some.await.map_err(late)?? == 0 {
                                    return Err(io::ErrorKind::WriteZero.into());
                                }
                            }
                            tokio::time::timeout(STALL_BUDGET, writer.flush())
                                .await
                                .map_err(late)?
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
    let mut linger_until = None;
    let result = {
        let (mut outbound, mut inbound) = (std::pin::pin!(outbound), std::pin::pin!(inbound));
        tokio::select! {
            first = &mut outbound => match first {
                Ok(()) => {
                    // The consumer may still be reading. A cut during this
                    // half-close uses only what remains of the same linger.
                    let until = tokio::time::Instant::now() + LINGER;
                    linger_until = Some(until);
                    match tokio::time::timeout_at(until, inbound).await.map_err(late)? {
                        Ok(()) => return Ok(()),
                        broken => broken,
                    }
                }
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
    if let Err(error) = result {
        // The service has been let go with `outbound`. Whoever waits for the
        // place does not wait for the consumer's last word either.
        let is_consumer = place.is_some();
        drop(place);
        if notify_restart && cut && is_consumer && frames.may_close() {
            let close = async {
                writer.write_all(&CUT).await?;
                writer.shutdown().await
            };
            let until = tokio::time::Instant::now() + LAST_WORD;
            let until = linger_until.map_or(until, |linger| linger.min(until));
            if tokio::time::Instant::now() < until {
                let _ = tokio::time::timeout_at(until, close).await;
            }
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
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use super::*;
    use crate::ChannelBody;
    use http::HeaderValue;
    use tokio::io::ReadBuf;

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
        let spliced = tokio::spawn(splice_consumer(near, to_tunnel, from_tunnel, place));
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

    /// A connection whose end never gets out, as with a consumer that reads
    /// nothing more.
    struct NoEnd(tokio::io::DuplexStream);

    impl AsyncRead for NoEnd {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(context, buffer)
        }
    }

    impl AsyncWrite for NoEnd {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(context, bytes)
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(context)
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    /// The service has ended its half, and the end does not reach the consumer:
    /// its place is free again after a while, whatever it still sends.
    #[tokio::test(start_paused = true)]
    async fn an_end_that_cannot_be_written_keeps_no_place_for_long() {
        let (near, mut far) = tokio::io::duplex(64);
        let (to_tunnel, sent) = ChannelBody::channel(4, None, None);
        let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
        arrives.finish();
        let place = std::sync::Arc::new(());
        let held = place.clone();
        let spliced = splice_consumer(NoEnd(near), to_tunnel, from_tunnel, held);
        let began = tokio::time::Instant::now();
        let took = tokio::select! {
            result = spliced => {
                assert_eq!(result.expect_err("no end").kind(), io::ErrorKind::TimedOut);
                began.elapsed()
            }
            () = async {
                let mut sent = std::pin::pin!(sent);
                loop {
                    let _ = far.write_all(b"more").await;
                    let next = std::future::poll_fn(|context| sent.as_mut().poll_frame(context));
                    let _ = tokio::time::timeout(Duration::from_millis(100), next).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if began.elapsed() > LINGER * 10 {
                        return;
                    }
                }
            } => panic!("the place is still held"),
        };
        assert_eq!(took, LINGER);
        assert_eq!(std::sync::Arc::strong_count(&place), 1);
    }

    /// Bytes still wait for a consumer that reads nothing. Whether the service
    /// has ended its half or the exchange has failed, the place is free again
    /// once nothing has moved for the time that a stalled end has.
    #[tokio::test(start_paused = true)]
    async fn bytes_that_nobody_reads_keep_no_place_for_good() {
        for ends in [true, false] {
            let (near, _far) = tokio::io::duplex(64);
            let (to_tunnel, _sent) = ChannelBody::channel(4, None, None);
            let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
            arrives.send(Bytes::from(vec![7; 4096])).await.unwrap();
            if ends {
                arrives.finish();
            } else {
                drop(arrives);
            }
            let place = std::sync::Arc::new(());
            let spliced = splice_consumer(near, to_tunnel, from_tunnel, place.clone());
            let began = tokio::time::Instant::now();
            let ended = tokio::time::timeout(STALL_BUDGET * 3, spliced).await;
            let ended = ended.expect("the place is still held").expect_err("no end");
            assert_eq!(ended.kind(), io::ErrorKind::TimedOut);
            assert_eq!(began.elapsed(), STALL_BUDGET);
            assert_eq!(std::sync::Arc::strong_count(&place), 1);
        }
    }

    /// A consumer that is only slow gets everything, however long it takes.
    #[tokio::test(start_paused = true)]
    async fn a_slow_consumer_gets_everything() {
        let (near, mut far) = tokio::io::duplex(64);
        let (to_tunnel, _sent) = ChannelBody::channel(4, None, None);
        let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
        arrives.send(Bytes::from(vec![7; 1024])).await.unwrap();
        arrives.finish();
        let spliced = tokio::spawn(splice_consumer(near, to_tunnel, from_tunnel, ()));
        let mut got = 0;
        let mut some = [0; 64];
        loop {
            tokio::time::sleep(STALL_BUDGET - Duration::from_secs(1)).await;
            match far.read(&mut some).await.unwrap() {
                0 => break,
                read => got += read,
            }
        }
        assert_eq!(got, 1024);
        drop(far);
        spliced.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn default_consumer_drops_a_cut_connection_without_a_synthetic_close() {
        let (near, mut far) = tokio::io::duplex(64);
        let (to_tunnel, _sent) = ChannelBody::channel(4, None, None);
        let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
        arrives.fail(crate::HttpErrorCode::StreamInterrupted);
        assert!(
            splice_consumer(near, to_tunnel, from_tunnel, ())
                .await
                .is_err()
        );
        let mut got = Vec::new();
        far.read_to_end(&mut got).await.expect("read");
        assert!(got.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn restart_notification_cannot_bypass_the_stalled_write_budget() {
        let (near, _far) = tokio::io::duplex(2);
        let (to_tunnel, _sent) = ChannelBody::channel(4, None, None);
        let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
        arrives
            .send(Bytes::from_static(&[0x81, 1, b'a']))
            .await
            .unwrap();
        let began = tokio::time::Instant::now();
        let result = splice_consumer_with_restart(
            near,
            to_tunnel,
            from_tunnel,
            (),
            CancellationToken::new(),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(began.elapsed(), STALL_BUDGET);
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
                let spliced = splice_consumer_with_restart(near, to_tunnel, from_tunnel, (), ended);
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
                let spliced = splice_consumer_with_restart(near, to_tunnel, from_tunnel, (), over);
                assert!(spliced.await.is_err());
            }
            far.read_to_end(&mut got).await.expect("read");
            let expected = [&sent[..], if told { &CUT } else { &[] }].concat();
            assert_eq!(got, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_consumer_gets_a_restart_only_between_frames() {
        for (frame, may_close) in [
            (&[0x81, 1, b'x'][..], true),
            (&[0x81][..], false),
            (&[0x81, 2, b'x'][..], false),
            (&[0x88, 2, 0x03, 0xe8][..], false),
        ] {
            for (notify, cancel) in [(true, false), (true, true), (false, false)] {
                let (near, mut far) = tokio::io::duplex(64);
                let (to_tunnel, mut sent) = ChannelBody::channel(4, None, None);
                let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
                let ended = CancellationToken::new();
                far.shutdown().await.expect("half-close");
                let spliced = if notify {
                    tokio::spawn(splice_consumer_with_restart(
                        near,
                        to_tunnel,
                        from_tunnel,
                        (),
                        ended.clone(),
                    ))
                } else {
                    tokio::spawn(splice_consumer(near, to_tunnel, from_tunnel, ()))
                };
                // The outbound future has finished before the cut.
                let end = std::future::poll_fn(|cx| Pin::new(&mut sent).poll_frame(cx)).await;
                assert!(end.is_none());
                arrives
                    .send(Bytes::copy_from_slice(frame))
                    .await
                    .expect("send");
                let mut got = vec![0; frame.len()];
                far.read_exact(&mut got).await.expect("read service bytes");
                if cancel {
                    ended.cancel();
                } else {
                    arrives.fail(crate::HttpErrorCode::StreamInterrupted);
                }
                let error = spliced.await.expect("join").expect_err("cut");
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                far.read_to_end(&mut got).await.expect("read to close");
                let expected = [frame, if notify && may_close { &CUT } else { &[] }].concat();
                assert_eq!(got, expected, "notify={notify} cancel={cancel}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_consumer_cannot_extend_linger_for_a_restart() {
        for delay in [Duration::ZERO, LINGER - Duration::from_millis(250)] {
            let (near, mut far) = tokio::io::duplex(64);
            let (to_tunnel, mut sent) = ChannelBody::channel(4, None, None);
            let (arrives, from_tunnel) = ChannelBody::channel(4, None, None);
            let (place, free) = tokio::sync::oneshot::channel::<()>();
            far.shutdown().await.expect("half-close");
            let began = tokio::time::Instant::now();
            let spliced = tokio::spawn(splice_consumer_with_restart(
                NoEnd(near),
                to_tunnel,
                from_tunnel,
                place,
                CancellationToken::new(),
            ));
            let end = std::future::poll_fn(|cx| Pin::new(&mut sent).poll_frame(cx)).await;
            assert!(end.is_none());
            tokio::time::advance(delay).await;
            arrives.fail(crate::HttpErrorCode::StreamInterrupted);
            assert!(free.await.is_err(), "released before the stalled shutdown");
            assert_eq!(began.elapsed(), delay);
            let error = spliced.await.expect("join").expect_err("cut");
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(began.elapsed(), LINGER.min(delay + LAST_WORD));
            let mut got = Vec::new();
            far.read_to_end(&mut got).await.expect("read close");
            assert_eq!(got, CUT);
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
