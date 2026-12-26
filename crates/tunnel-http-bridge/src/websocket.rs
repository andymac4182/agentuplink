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
    let (mut reader, mut writer) = tokio::io::split(connection);
    let answered = AtomicBool::new(false);
    let outbound = async {
        let mut buffer = BytesMut::new();
        loop {
            buffer.reserve(CHUNK);
            match reader.read_buf(&mut buffer).await {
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
            if to_tunnel.send(chunk).await.is_err() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
    };
    let inbound = async {
        let mut body = std::pin::pin!(from_tunnel);
        loop {
            match std::future::poll_fn(|context| body.as_mut().poll_frame(context)).await {
                None => {
                    answered.store(true, Ordering::Relaxed);
                    return writer.shutdown().await;
                }
                Some(Err(_)) => return Err(io::ErrorKind::ConnectionReset.into()),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        writer.write_all(&data).await?;
                        writer.flush().await?;
                    }
                }
            }
        }
    };
    let (mut outbound, mut inbound) = (std::pin::pin!(outbound), std::pin::pin!(inbound));
    let late = |_| io::Error::from(io::ErrorKind::TimedOut);
    tokio::select! {
        first = &mut outbound => {
            first?;
            tokio::time::timeout(LINGER, inbound).await.map_err(late)?
        }
        first = &mut inbound => {
            first?;
            tokio::time::timeout(LINGER, outbound).await.map_err(late)?
        }
    }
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
