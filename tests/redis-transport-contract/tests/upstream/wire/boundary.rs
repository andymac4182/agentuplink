//! Hold back the next fragment until the client reads the entire preceding
//! prefix and its underlying AsyncRead actually reports Pending.
use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

struct Observed {
    io: DuplexStream,
    consumed: usize,
    stalled: watch::Sender<usize>,
}

impl AsyncRead for Observed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        self.consumed += buf.filled().len() - before;
        if result.is_pending() && *self.stalled.borrow() != self.consumed {
            self.stalled.send_replace(self.consumed);
        }
        result
    }
}

impl AsyncWrite for Observed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub(super) struct Peer {
    io: DuplexStream,
    written: usize,
    stalled: watch::Receiver<usize>,
}

pub(super) fn pair(capacity: usize) -> (Lane, Peer) {
    let (client, io) = duplex(capacity);
    let (tx, stalled) = watch::channel(0);
    let lane = open(Observed {
        io: client,
        consumed: 0,
        stalled: tx,
    });
    (
        lane,
        Peer {
            io,
            written: 0,
            stalled,
        },
    )
}

impl Peer {
    pub(super) async fn exchange<T>(
        &mut self,
        response: impl Future<Output = T>,
        requests: usize,
        wire: &[u8],
        sizes: &[usize],
    ) -> T {
        assert!(!sizes.is_empty() && !sizes.contains(&0) && !wire.is_empty());
        let start = Instant::now();
        let mut response = std::pin::pin!(response);
        let result = timeout(Duration::from_millis(50), async {
            let send = async {
                receive(&mut self.io, &PING.repeat(requests)).await;
                let mut rest = wire;
                for &n in sizes.iter().cycle() {
                    let (part, remaining) = rest.split_at(n.min(rest.len()));
                    self.io.write_all(part).await.unwrap();
                    self.written += part.len();
                    rest = remaining;
                    if rest.is_empty() {
                        break;
                    }
                    self.stalled
                        .wait_for(|&seen| seen == self.written)
                        .await
                        .expect("closed at incomplete prefix");
                }
            };
            tokio::select! {
                biased;
                _ = &mut response => panic!("answered an incomplete reply"),
                () = send => {}
            }
            response.await
        })
        .await
        .expect("missing read boundary or delayed answer");
        // All callers use paused time. No EOF, additional byte or timer was
        // necessary to deliver the answer after its last fragment.
        assert_eq!(start.elapsed(), Duration::ZERO);
        result
    }

    pub(super) async fn ping(
        &mut self,
        lane: &Lane,
        wire: &[u8],
        sizes: &[usize],
    ) -> Result<Value, Error> {
        self.exchange(command(lane, "PING"), 1, wire, sizes).await
    }
}
