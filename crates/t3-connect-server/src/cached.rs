//! What an identity provider publishes, kept so that a provider that is down
//! does not hold up what is known, and so that nobody can make the relay ask
//! more than now and then.

use std::{sync::Arc, time::Duration};

use tokio::{
    sync::{Semaphore, watch},
    time::Instant,
};

use crate::https::FetchError;

const TTL: Duration = Duration::from_secs(60 * 60);
/// The least time between two fetches.
const FETCH_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) struct Cached<T> {
    what: &'static str,
    value: watch::Sender<Option<(Arc<T>, Instant)>>,
    /// One fetch at a time, and when the last one began.
    turn: Semaphore,
    tried: watch::Sender<Option<Instant>>,
}

impl<T> Cached<T> {
    pub(crate) fn new(what: &'static str) -> Self {
        Self {
            what,
            value: watch::Sender::new(None),
            turn: Semaphore::new(1),
            tried: watch::Sender::new(None),
        }
    }

    /// The value, fetched again when it is old or not `usable`.  An unusable
    /// one is returned when it is too early to fetch again; `None` is no
    /// value at all.
    pub(crate) async fn get(
        &self,
        usable: impl Fn(&T) -> bool,
        fetch: impl Future<Output = Result<T, FetchError>>,
    ) -> Option<Arc<T>> {
        let fresh = |stored: &(Arc<T>, Instant)| usable(&stored.0) && stored.1.elapsed() < TTL;
        let stored = self.value.borrow().clone();
        if let Some(stored) = stored.filter(fresh) {
            return Some(stored.0);
        }
        let _turn = self.turn.acquire().await.ok()?;
        // Whoever had the turn before may have brought what is needed.
        let stored = self.value.borrow().clone();
        let tried = *self.tried.borrow();
        if stored.as_ref().is_some_and(fresh)
            || tried.is_some_and(|tried| tried.elapsed() < FETCH_INTERVAL)
        {
            return stored.map(|stored| stored.0);
        }
        self.tried.send_replace(Some(Instant::now()));
        match fetch.await {
            Ok(value) => {
                let value = Arc::new(value);
                self.value
                    .send_replace(Some((value.clone(), Instant::now())));
                Some(value)
            }
            Err(error) => {
                tracing::warn!("t3-connect: {}: {error}", self.what);
                stored.map(|stored| stored.0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_provider_is_asked_rarely_and_outages_are_bridged() {
        let cached = Cached::new("test");
        let down = || async { Err(FetchError::Body) };
        assert!(cached.get(|_| true, down()).await.is_none());
        // Too early to ask again, even though it would work now.
        assert!(cached.get(|_| true, async { Ok(1) }).await.is_none());
        tokio::time::advance(FETCH_INTERVAL).await;
        assert_eq!(
            cached.get(|_| true, async { Ok(1) }).await.as_deref(),
            Some(&1)
        );
        assert_eq!(
            cached.get(|_| true, async { Ok(2) }).await.as_deref(),
            Some(&1)
        );
        // Someone wants what is not there.
        assert_eq!(
            cached.get(|v| *v == 2, async { Ok(2) }).await.as_deref(),
            Some(&1)
        );
        tokio::time::advance(TTL).await;
        assert_eq!(cached.get(|_| true, down()).await.as_deref(), Some(&1));
        tokio::time::advance(FETCH_INTERVAL).await;
        assert_eq!(
            cached.get(|_| true, async { Ok(3) }).await.as_deref(),
            Some(&3)
        );
    }
}
