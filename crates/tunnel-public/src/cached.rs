//! What an identity provider publishes, kept so that a provider that is down
//! does not hold up what is known, and so that nobody can make the relay ask
//! more than now and then.

use std::{sync::Arc, time::Duration};

use arc_swap::ArcSwapOption;
use tokio::{sync::Semaphore, time::Instant};

use crate::https::FetchError;

const TTL: Duration = Duration::from_secs(60 * 60);
/// The least time between two fetches.
const FETCH_INTERVAL: Duration = Duration::from_secs(30);

pub struct Cached<T> {
    what: &'static str,
    value: ArcSwapOption<(Arc<T>, Instant)>,
    /// One fetch at a time, and when the last one began.
    turn: Semaphore,
    tried: ArcSwapOption<Instant>,
}

impl<T> Cached<T> {
    pub fn new(what: &'static str) -> Self {
        Self {
            what,
            value: ArcSwapOption::empty(),
            turn: Semaphore::new(1),
            tried: ArcSwapOption::empty(),
        }
    }

    /// The value, fetched again when it is old or not `usable`.  An unusable
    /// one is returned when it is too early to fetch again; `None` is no
    /// value at all.
    pub async fn get(
        &self,
        usable: impl Fn(&T) -> bool,
        fetch: impl Future<Output = Result<T, FetchError>>,
    ) -> Option<Arc<T>> {
        let fresh = |stored: &(Arc<T>, Instant)| usable(&stored.0) && stored.1.elapsed() < TTL;
        let stored = self.value.load_full();
        if let Some(stored) = stored.filter(|stored| fresh(stored)) {
            return Some(stored.0.clone());
        }
        let _turn = self.turn.acquire().await.ok()?;
        // Whoever had the turn before may have brought what is needed.
        let stored = self.value.load_full();
        let tried = self.tried.load_full();
        if stored.as_ref().is_some_and(|stored| fresh(stored))
            || tried
                .as_deref()
                .is_some_and(|tried| tried.elapsed() < FETCH_INTERVAL)
        {
            return stored.map(|stored| stored.0.clone());
        }
        self.tried.store(Some(Arc::new(Instant::now())));
        match fetch.await {
            Ok(value) => {
                let value = Arc::new(value);
                self.value
                    .store(Some(Arc::new((value.clone(), Instant::now()))));
                Some(value)
            }
            Err(error) => {
                tracing::warn!("public: {}: {error}", self.what);
                stored.map(|stored| stored.0.clone())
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
