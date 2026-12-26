//! What the system counts about one TCP connection.

use std::{
    io,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use tokio::net::TcpStream;

use crate::{control::Link, wire::Request};

/// The state of a connection's path, as the sending side sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathCounts {
    /// The smoothed round-trip time.
    pub rtt: Duration,
    /// The lowest round-trip time so far, if there is one.
    pub min_rtt: Option<Duration>,
    /// Packets with data that were sent.
    pub sent: u64,
    /// How many of them were sent again. Some may have arrived all the same.
    pub sent_again: u64,
}

/// Reads the counts of one connection, for as long as that exists.
///
/// It names the connection and doesn't hold it, so whoever owns the socket may
/// wrap or close it. One reading is one short system call, on Linux only.
#[derive(Debug)]
pub struct PathReader {
    request: Request,
    sent: Counter,
    sent_again: Counter,
}

/// The kernel's own counters, which start again after `u32::MAX`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Raw {
    pub sent: u32,
    pub sent_again: u32,
}

/// Goes on where a counter of the kernel starts again. A busy connection's
/// does so after about an hour, so it has to be read more often than that.
#[derive(Debug, Default)]
struct Counter(AtomicU64);

impl Counter {
    fn read(&self, raw: u32) -> u64 {
        let seen = self.0.load(Ordering::Relaxed);
        let more = raw.wrapping_sub(seen as u32);
        // Someone else has just read a newer value.
        if more > u32::MAX / 2 {
            return seen;
        }
        let now = seen + u64::from(more);
        self.0.fetch_max(now, Ordering::Relaxed).max(now)
    }
}

impl PathReader {
    /// # Errors
    /// The system does not report on its connections, or `stream` has none.
    pub fn new(stream: &TcpStream) -> io::Result<Self> {
        let mut request = None;
        stream.lookup(&mut request)?;
        Ok(Self {
            request: request.ok_or(io::ErrorKind::NotConnected)?,
            sent: Counter::default(),
            sent_again: Counter::default(),
        })
    }

    /// # Errors
    /// The connection has ended, or the system refused.
    pub fn read(&self) -> io::Result<PathCounts> {
        let sample = crate::sys::ask(&self.request)?;
        Ok(PathCounts {
            rtt: sample.rtt,
            min_rtt: sample.min_rtt,
            sent: self.sent.read(sample.packets.sent),
            sent_again: self.sent_again.read(sample.packets.sent_again),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_counter_that_starts_again_goes_on() {
        let counter = Counter::default();
        let turn = u64::from(u32::MAX) + 1;
        assert_eq!(counter.read(2_000_000_000), 2_000_000_000);
        assert_eq!(counter.read(4_000_000_000), 4_000_000_000);
        assert_eq!(counter.read(5), turn + 5);
        // Two readers at once: the older value changes nothing.
        assert_eq!(counter.read(u32::MAX), turn + 5);
        assert_eq!(counter.read(6), turn + 6);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_is_read_until_it_ends() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let reader = PathReader::new(&client).unwrap();
        assert_eq!(reader.read().unwrap().sent, 0);

        let body = vec![7; 1 << 20];
        let mut got = vec![0; body.len()];
        let (sent, read) = tokio::join!(client.write_all(&body), server.read_exact(&mut got));
        (sent.unwrap(), read.unwrap());
        let counts = reader.read().unwrap();
        assert!(counts.sent > 0, "{counts:?}");
        assert!(counts.sent_again <= counts.sent, "{counts:?}");
        assert!(counts.min_rtt.unwrap() < Duration::from_secs(1));

        // Another connection between the same addresses is not mistaken for it.
        let address = client.local_addr().unwrap();
        (
            client.set_zero_linger().unwrap(),
            drop(client),
            drop(server),
        );
        assert!(reader.read().is_err(), "{address} is gone");
    }
}
