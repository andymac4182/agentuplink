//! What the system counts about one TCP connection.

use std::{io, time::Duration};

use tokio::net::TcpStream;

use crate::{control::Link, wire::Request};

/// The state of a connection's path, as the sending side sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathCounts {
    /// The smoothed round-trip time.
    pub rtt: Duration,
    /// The lowest round-trip time so far, if there is one.
    pub min_rtt: Option<Duration>,
    /// Packets with data that were sent since the reader was made.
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
    last: Raw,
    sent: u64,
    sent_again: u64,
}

/// The kernel's own counters, which start again after `u32::MAX`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Raw {
    pub sent: u32,
    pub sent_again: u32,
}

impl PathReader {
    /// # Errors
    /// The system does not report on its connections, or `stream` has none.
    pub fn new(stream: &TcpStream) -> io::Result<Self> {
        let mut request = None;
        let last = stream.lookup(&mut request)?.packets;
        Ok(Self {
            request: request.ok_or(io::ErrorKind::NotConnected)?,
            last,
            sent: 0,
            sent_again: 0,
        })
    }

    /// # Errors
    /// The connection has ended, or the system refused.
    pub fn read(&mut self) -> io::Result<PathCounts> {
        let sample = crate::sys::ask(&self.request)?;
        self.count(sample.packets);
        Ok(PathCounts {
            rtt: sample.rtt,
            min_rtt: sample.min_rtt,
            sent: self.sent,
            sent_again: self.sent_again,
        })
    }

    fn count(&mut self, now: Raw) {
        self.sent += u64::from(now.sent.wrapping_sub(self.last.sent));
        self.sent_again += u64::from(now.sent_again.wrapping_sub(self.last.sent_again));
        self.last = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_that_start_again_go_on() {
        let address = |text: &str| text.parse().unwrap();
        let mut reader = PathReader {
            request: Request::new(address("10.0.0.1:1"), address("10.0.0.2:2"), 3).unwrap(),
            last: Raw {
                sent: u32::MAX - 9,
                sent_again: 7,
            },
            sent: 100,
            sent_again: 1,
        };
        reader.count(Raw {
            sent: 5,
            sent_again: 9,
        });
        assert_eq!((reader.sent, reader.sent_again), (115, 3));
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
        let mut reader = PathReader::new(&client).unwrap();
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
