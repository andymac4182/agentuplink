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
    carry(connection, to_tunnel, from_tunnel, None::<()>).await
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
    carry(connection, to_tunnel, from_tunnel, Some(place)).await
}

async fn carry<I, B, P>(
    connection: I,
    to_tunnel: BodySender,
    from_tunnel: B,
    place: Option<P>,
) -> io::Result<()>
where
    I: AsyncRead + AsyncWrite,
    B: Body<Data = Bytes>,
{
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
    let inbound = async {
        let mut body = std::pin::pin!(from_tunnel);
        loop {
            match std::future::poll_fn(|context| body.as_mut().poll_frame(context)).await {
                None => {
                    answered.store(true, Ordering::Relaxed);
                    // A consumer that reads nothing more can hold this up.
                    let end = tokio::time::timeout(LINGER, writer.shutdown());
                    return end.await.map_err(late)?;
                }
                Some(Err(_)) => return Err(io::ErrorKind::ConnectionReset.into()),
                Some(Ok(frame)) => {
                    // Nobody looks at the body meanwhile, so neither its end
                    // nor its failure would free a consumer that reads nothing.
                    if let Ok(mut data) = frame.into_data() {
                        while !data.is_empty() {
                            let some =
                                tokio::time::timeout(STALL_BUDGET, writer.write_buf(&mut data));
                            if some.await.map_err(late)?? == 0 {
                                return Err(io::ErrorKind::WriteZero.into());
                            }
                        }
                        let flushed = tokio::time::timeout(STALL_BUDGET, writer.flush());
                        flushed.await.map_err(late)??;
                    }
                }
            }
        }
    };
    {
        let (mut outbound, mut inbound) = (std::pin::pin!(outbound), std::pin::pin!(inbound));
        tokio::select! {
            first = &mut outbound => {
                first?;
                return tokio::time::timeout(LINGER, inbound).await.map_err(late)?;
            }
            first = &mut inbound => {
                first?;
                if place.is_none() {
                    return tokio::time::timeout(LINGER, outbound).await.map_err(late)?;
                }
                over.cancel();
                outbound.await?;
            }
        }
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
