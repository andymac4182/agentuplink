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
    let half = vec![0x5a; window / 2];
    for _ in 0..2 {
        let mut stream = sender.open_uni().await?;
        stream.write_all(&half).await?;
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
    assert_eq!(second.read_to_end(half.len()).await?, half);
    let mut third = receiver.accept_uni().await?;
    assert_eq!(third.read_to_end(1).await?, b"!");
    Ok(())
}
