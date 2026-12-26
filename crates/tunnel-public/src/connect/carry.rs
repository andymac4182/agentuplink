//! The bytes of an open connection, both ways, until it ends.

use std::{
    io,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const BUFFER: usize = 32 * 1024;
/// How long a client that is done sending waits for more to come.
const QUIET_END: Duration = Duration::from_secs(5 * 60);
/// While nothing comes, how often to look whether there is still someone to
/// give it to.  A stream of HTTP/2 that was cancelled ends like one that is
/// done sending, and only writing tells them apart.
const LOOK: Duration = Duration::from_secs(15);
/// What a client still sends when the target has closed would reset its
/// connection, and the end of what it was sent could be lost on its way.  So
/// it is read for a while and thrown away.
const LINGER: Duration = Duration::from_secs(10);

const TARGET_CLOSED: &str = "the target closed it";
const BOTH_CLOSED: &str = "the client closed it";

pub(super) struct Carried {
    pub sent: u64,
    pub received: u64,
    pub why: &'static str,
    /// Whether both sides were done.
    pub done: bool,
}

async fn one_way(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    count: &AtomicU64,
) -> io::Result<()> {
    let mut buffer = vec![0; BUFFER];
    loop {
        let Ok(length) = tokio::time::timeout(LOOK, from.read(&mut buffer)).await else {
            to.flush().await?;
            continue;
        };
        let length = length?;
        if length == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..length]).await?;
        to.flush().await?;
        count.fetch_add(length as u64, Ordering::Relaxed);
    }
}

/// Returns once `count` has not changed for a while.
async fn quiet(count: &AtomicU64) {
    let mut before = count.load(Ordering::Relaxed);
    loop {
        tokio::time::sleep(QUIET_END).await;
        let now = count.load(Ordering::Relaxed);
        if now == std::mem::replace(&mut before, now) {
            return;
        }
    }
}

pub(super) async fn carry(
    client: impl AsyncRead + AsyncWrite,
    device: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ends: impl Future<Output = &'static str>,
) -> Carried {
    let (sent, received) = (AtomicU64::new(0), AtomicU64::new(0));
    let client = std::pin::pin!(client);
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_device, mut to_device) = tokio::io::split(device);
    let both = async {
        let up = one_way(&mut from_client, &mut to_device, &sent);
        let down = one_way(&mut from_device, &mut to_client, &received);
        tokio::pin!(up, down);
        tokio::select! {
            // The device ends both ways when its target closes one.
            down = &mut down => match down {
                Ok(()) => TARGET_CLOSED,
                Err(_) => "it broke",
            },
            up = &mut up => match up {
                Err(_) => "the client left",
                Ok(()) => tokio::select! {
                    down = &mut down => match down {
                        Ok(()) => BOTH_CLOSED,
                        Err(_) => "the client left",
                    },
                    () = quiet(&received) => "the client closed it and nothing came",
                },
            },
        }
    };
    let why = tokio::select! {
        why = both => why,
        why = ends => why,
    };
    if why == TARGET_CLOSED {
        let mut unread = vec![0; BUFFER];
        let rest = async { while matches!(from_client.read(&mut unread).await, Ok(1..)) {} };
        let _ = tokio::time::timeout(LINGER, rest).await;
    }
    Carried {
        sent: sent.into_inner(),
        received: received.into_inner(),
        why,
        done: matches!(why, TARGET_CLOSED | BOTH_CLOSED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_client_that_is_done_still_gets_its_answer() {
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, mut target) = tokio::io::duplex(64);
        let client = async {
            client.write_all(b"question").await.unwrap();
            client.shutdown().await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            answer
        };
        let target = async {
            let mut question = Vec::new();
            target.read_to_end(&mut question).await.unwrap();
            assert_eq!(question, b"question");
            target.write_all(&[1; 1000]).await.unwrap();
            drop(target);
        };
        let carried = carry(near, &mut far, std::future::pending());
        let (answer, (), carried) = tokio::join!(client, target, carried);
        assert_eq!(answer.len(), 1000);
        assert_eq!((carried.sent, carried.received), (8, 1000));
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_client_still_sends_is_read_after_the_target_closed() {
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, target) = tokio::io::duplex(64);
        drop(target);
        let carried =
            tokio::spawn(async move { carry(near, &mut far, std::future::pending()).await });
        assert_eq!(client.read(&mut [0; 8]).await.unwrap(), 0);
        client.write_all(&[1; 1000]).await.unwrap();
        drop(client);
        assert_eq!(carried.await.unwrap().why, TARGET_CLOSED);
    }

    #[tokio::test(start_paused = true)]
    async fn it_ends_when_it_must() {
        let (_client, near) = tokio::io::duplex(64);
        let (mut far, _target) = tokio::io::duplex(64);
        let ends = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            "over"
        };
        assert_eq!(carry(near, &mut far, ends).await.why, "over");
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_ever_for_a_target_that_does_not_end() {
        let (mut client, near) = tokio::io::duplex(64);
        let (mut far, _target) = tokio::io::duplex(64);
        client.shutdown().await.unwrap();
        let carried = carry(near, &mut far, std::future::pending()).await;
        assert_eq!(carried.why, "the client closed it and nothing came");
    }
}
