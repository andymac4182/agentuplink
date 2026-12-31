//! Report ticket changes while a connector session is active.

use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use tunnel_connector::Door;

const CHECK_DOOR: Duration = Duration::from_secs(5);
const TELL_AGAIN: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const TRY_AGAIN: Duration = Duration::from_secs(60);

pub(super) async fn run<L, T>(
    done: &CancellationToken,
    load: impl Fn() -> L,
    tell: impl Fn(Door) -> T,
) where
    L: Future<Output = std::io::Result<Door>>,
    T: Future<Output = Option<Door>>,
{
    let mut told: Option<(Door, Instant)> = None;
    while !done.is_cancelled() {
        // Loading may create keys on a blocking thread. Finish that operation
        // even if the session ends. Network waits and timers can stop at once.
        let wait = match load().await {
            Ok(door)
                if told
                    .as_ref()
                    .is_none_or(|(known, at)| *known != door || at.elapsed() >= TELL_AGAIN) =>
            {
                match done.run_until_cancelled(tell(door)).await {
                    Some(Some(door)) => {
                        told = Some((door, Instant::now()));
                        continue;
                    }
                    Some(None) => TRY_AGAIN,
                    None => return,
                }
            }
            _ => CHECK_DOOR,
        };
        if done
            .run_until_cancelled(tokio::time::sleep(wait))
            .await
            .is_none()
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_connector::DoorKey;

    fn door() -> std::io::Result<Door> {
        Ok(Door {
            door_key: DoorKey::generate()?,
            refused: Vec::new(),
        })
    }

    #[tokio::test]
    async fn stop_waits_for_the_started_key_operation_without_publishing_it() {
        let done = CancellationToken::new();
        let release = tokio::sync::Notify::new();
        let load = || async {
            release.notified().await;
            door()
        };
        let reporting = run(&done, load, |_| async { panic!("reported after shutdown") });
        tokio::pin!(reporting);
        assert!(futures_util::poll!(&mut reporting).is_pending());
        done.cancel();
        assert!(futures_util::poll!(&mut reporting).is_pending());
        release.notify_one();
        assert!(futures_util::poll!(&mut reporting).is_ready());
    }

    #[tokio::test]
    async fn stop_interrupts_the_relay_and_retry_waits() {
        for stalled in [false, true] {
            let done = CancellationToken::new();
            let reporting = run(
                &done,
                || async { door() },
                |_| async {
                    if stalled {
                        std::future::pending().await
                    } else {
                        None
                    }
                },
            );
            tokio::pin!(reporting);
            assert!(futures_util::poll!(&mut reporting).is_pending());
            done.cancel();
            assert!(futures_util::poll!(&mut reporting).is_ready());
        }
    }
}
