//! Assertions for a pair of authenticated loopback QUIC endpoints.

use std::task::Poll;

/// Verify the receiver's advertised aggregate credit. Use a sending endpoint
/// whose local window exceeds the receiver's window. Set a timeout outside
/// this check so a failure to reopen credit fails the test.
pub async fn check_initial_credit(
    sender: &quinn::Connection,
    receiver: &quinn::Connection,
    window: usize,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // The sender's local send window is larger. Only the receiver's advertised
    // connection limit can block the very first byte on the third stream.
    assert!(window >= 2);
    let first_len = window.div_ceil(2);
    let second_len = window - first_len;
    let half = vec![0x5a; first_len];
    for len in [first_len, second_len] {
        let mut stream = sender.open_uni().await?;
        stream.write_all(&half[..len]).await?;
        stream.finish()?;
    }
    let mut tail = sender.open_uni().await?;
    {
        let mut write = std::pin::pin!(tail.write_all(b"!"));
        let status = std::future::poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await;
        assert!(
            status.is_pending(),
            "initial connection credit exceeded: {status:?}"
        );
        let mut first = receiver.accept_uni().await?;
        assert_eq!(first.read_to_end(half.len()).await?, half);
        // Draining only one stream must release credit even while the other
        // is still unread.
        write.await?;
    }
    tail.finish()?;
    let mut second = receiver.accept_uni().await?;
    assert_eq!(second.read_to_end(second_len).await?, half[..second_len]);
    let mut third = receiver.accept_uni().await?;
    assert_eq!(third.read_to_end(1).await?, b"!");
    Ok(())
}

/// Leave data unread, then fill the remaining control allowance before
/// reading anything. An extra byte must stall on each full data stream
/// while the next stream can still write its entire share.
pub async fn check_unread_streams(
    sender: &quinn::Connection,
    receiver: &quinn::Connection,
    count: usize,
    stream_bytes: usize,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut stalled = Vec::new();
    let body = vec![0x5a; stream_bytes];
    for _ in 0..count {
        let (mut tx, rx) = sender.open_bi().await?;
        tx.write_all(&body).await?;
        if count > 1 {
            let mut extra = std::pin::pin!(tx.write_all(b"!"));
            let result = std::future::poll_fn(|cx| Poll::Ready(extra.as_mut().poll(cx))).await;
            assert!(
                result.is_pending(),
                "one stream consumed sibling credit: {result:?}"
            );
        }
        stalled.push((tx, rx));
    }
    // Three unidirectional streams model HTTP/3 control and QPACK.
    for _ in 0..3 {
        let mut tx = sender.open_uni().await?;
        tx.write_all(&[0x33; 1024]).await?;
        tx.finish()?;
    }
    for _ in 0..3 {
        let mut rx = receiver.accept_uni().await?;
        assert_eq!(rx.read_to_end(1024).await?, [0x33; 1024]);
    }
    Ok(())
}

/// The three wire outcomes for a partially sent HTTP/3 upload.
#[derive(Clone, Copy, Debug)]
pub enum UploadEnd {
    /// Send all bytes, then FIN.
    Clean,
    /// An explicit stream-local abort.
    Reset,
    /// A legacy sender finishing a partial frame.
    Truncated,
}

/// Send raw HTTP/3 bytes, then wait until the handler has observed
/// part of the DATA payload before finishing or resetting the upload.
/// Keep the returned receive half alive through the sibling check.
/// A truncated FIN must close the link with H3_FRAME_ERROR (RFC 9114 §7.1).
pub async fn partial_upload(
    raw: &quinn::Connection,
    end: UploadEnd,
    received_prefix: impl std::future::Future<Output = ()>,
) -> Result<quinn::RecvStream, Box<dyn std::error::Error + Send + Sync>> {
    let (mut tx, rx) = raw.open_bi().await?;
    // Static QPACK POST https://localhost/ followed by a 64 KiB DATA header.
    tx.write_all(b"\x01\x10\x00\x00\xd4\xd7\xc1\x50\x09localhost\x00\x80\x01\x00\x00")
        .await?;
    tx.write_all(&[42; 8192]).await?;
    received_prefix.await;
    match end {
        UploadEnd::Truncated => {
            tx.finish()?;
            let reason = raw.closed().await;
            assert!(
                matches!(&reason, quinn::ConnectionError::ApplicationClosed(code)
                    if code.error_code.into_inner() == 0x106),
                "{reason:?}"
            );
        }
        UploadEnd::Reset => tx.reset(quinn::VarInt::from_u32(0x10c))?,
        UploadEnd::Clean => {
            for _ in 0..7 {
                tx.write_all(&[42; 8192]).await?;
            }
            tx.finish()?;
        }
    }
    Ok(rx)
}
