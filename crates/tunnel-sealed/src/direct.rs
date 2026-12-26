//! What those may cost who come to the machine itself.  Everybody on its
//! network can, and nobody between turns them away, so all of it is bounded
//! before they have shown who they are.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

/// Connections that are open and not in yet.  Each is a file, of which macOS
/// allows a program 256, and the way by the relay needs some of the same.
pub(crate) const ARRIVING: usize = 80;
/// Connections of apps that are in.  An app has two.
pub(crate) const INSIDE: usize = 64;
/// Handshakes at once.  Each costs a signature and a key exchange, and only
/// those with a pass get this far.
const AT_ONCE: usize = 8;
/// One after another, a second, and as many that may come together.
const EVERY: Duration = Duration::from_millis(50);
const TOGETHER: u32 = 40;
/// The same, of those who only hear why they come in no more.
const PAST_EVERY: Duration = Duration::from_millis(500);
const PAST_TOGETHER: u32 = 4;

/// Taken before a connection is accepted, and given back once it is closed or
/// its app is in.
#[derive(Debug)]
pub struct Place {
    _held: OwnedSemaphorePermit,
}

#[derive(Debug)]
pub(crate) struct Bounds {
    arriving: Arc<Semaphore>,
    inside: Arc<Semaphore>,
    at_once: Arc<Semaphore>,
    pace: Pace,
    past: Pace,
}

/// So many a time, and some at once after a quiet while.
#[derive(Debug)]
struct Pace {
    /// When the next would be due if all had come one after another.
    due: watch::Sender<Instant>,
    every: Duration,
    together: u32,
}

impl Pace {
    fn new(every: Duration, together: u32) -> Self {
        Self {
            due: watch::Sender::new(Instant::now()),
            every,
            together,
        }
    }

    /// How long to wait for a turn, which is taken with this if `wait` says
    /// that so long is fine.
    fn turn(&self, fine: impl Fn(Duration) -> bool) -> Option<Duration> {
        let (now, mut wait) = (Instant::now(), None);
        self.due.send_if_modified(|due| {
            let next = (*due).max(now) + self.every;
            let longer = next.saturating_duration_since(now + self.every * self.together);
            if !fine(longer) {
                return false;
            }
            wait = Some(longer);
            *due = next;
            true
        });
        wait
    }
}

impl Bounds {
    pub(crate) fn new() -> Self {
        let of = |many| Arc::new(Semaphore::new(many));
        Self {
            arriving: of(ARRIVING),
            inside: of(INSIDE),
            at_once: of(AT_ONCE),
            pace: Pace::new(EVERY, TOGETHER),
            past: Pace::new(PAST_EVERY, PAST_TOGETHER),
        }
    }

    /// Waits for as long as all are taken.
    pub(crate) async fn place(&self) -> Place {
        match self.arriving.clone().acquire_owned().await {
            Ok(permit) => Place { _held: permit },
            // Nobody closes it.
            Err(_) => std::future::pending().await,
        }
    }

    /// `None` when all are taken.  Such an app goes by the relay.
    pub(crate) fn inside(&self) -> Option<OwnedSemaphorePermit> {
        self.inside.clone().try_acquire_owned().ok()
    }

    /// A handshake's turn, until what this gives is dropped.
    pub(crate) async fn handshake(&self) -> Option<OwnedSemaphorePermit> {
        let permit = self.at_once.clone().acquire_owned().await.ok();
        let wait = self.pace.turn(|_| true).unwrap_or_default();
        tokio::time::sleep(wait).await;
        permit
    }

    /// Whether one of those who come in no more has a turn now.
    pub(crate) fn past(&self) -> bool {
        self.past.turn(|wait| wait.is_zero()).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn some_come_at_once_and_the_rest_one_after_another() {
        let pace = Pace::new(Duration::from_secs(1), 3);
        let waits: Vec<_> = (0..5).filter_map(|_| pace.turn(|_| true)).collect();
        assert!(waits[..3].iter().all(Duration::is_zero), "{waits:?}");
        for (wait, seconds) in waits[3..].iter().zip([1.0, 2.0]) {
            assert!((wait.as_secs_f64() - seconds).abs() < 0.1, "{waits:?}");
        }
        // Who would have to wait and does not takes no turn.
        assert!(pace.turn(|wait| wait.is_zero()).is_none());
        let next = pace.turn(|_| true).unwrap();
        assert!((next.as_secs_f64() - 3.0).abs() < 0.1, "{next:?}");
    }
}
