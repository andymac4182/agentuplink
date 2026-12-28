use std::error::Error;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep, timeout};

use crate::{
    AcquireOutcome, BackendError, BackendErrorKind, BackendOperation, Lease, LeaseBackend,
    LeaseKey, LeaseToken, MAX_TTL, MAX_VALUE_BYTES, MIN_TTL, MutationOutcome, OperationCertainty,
    PublishedOutcome,
};

const MAX_ACTIVE_ORIGINS: usize = 256;
const MAX_ORIGIN_DURATION: Duration = Duration::from_secs(60 * 60);

/// Bounded timing and origin concurrency for a [`Singleflight`].
#[derive(Clone, Debug)]
pub struct SingleflightConfig {
    pub lease_ttl: Duration,
    pub publication_ttl: Duration,
    pub renew_interval: Duration,
    pub poll_interval: Duration,
    pub backend_timeout: Duration,
    pub origin_timeout: Duration,
    pub max_active_origins: usize,
}

impl Default for SingleflightConfig {
    fn default() -> Self {
        Self {
            lease_ttl: Duration::from_secs(15),
            publication_ttl: Duration::from_secs(30),
            renew_interval: Duration::from_secs(5),
            poll_interval: Duration::from_millis(20),
            backend_timeout: Duration::from_secs(2),
            origin_timeout: Duration::from_secs(5 * 60),
            max_active_origins: 64,
        }
    }
}

/// Invalid singleflight timing or concurrency configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SingleflightConfigError {
    InvalidLeaseTtl,
    InvalidPublicationTtl,
    InvalidRenewInterval,
    InvalidPollInterval,
    InvalidBackendTimeout,
    InvalidOriginTimeout,
    InvalidConcurrencyLimit,
}

impl fmt::Display for SingleflightConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLeaseTtl => "singleflight lease TTL must be between 1ms and 30s",
            Self::InvalidPublicationTtl => {
                "singleflight publication TTL must be between 1ms and 30s"
            }
            Self::InvalidRenewInterval => {
                "singleflight renewal interval must be positive and shorter than the lease TTL"
            }
            Self::InvalidPollInterval => "singleflight poll interval must be between 1ms and 30s",
            Self::InvalidBackendTimeout => {
                "singleflight backend timeout must be positive and shorter than the lease TTL"
            }
            Self::InvalidOriginTimeout => "singleflight origin timeout must be between 1ms and 1h",
            Self::InvalidConcurrencyLimit => {
                "singleflight active origin limit must be between 1 and 256"
            }
        })
    }
}

impl Error for SingleflightConfigError {}

/// The bounded, cross-process coordinator for one-shot byte results.
///
/// When this instance wins a lease, the expensive origin runs in a bounded
/// worker task. The worker observes caller cancellation, drops a pending origin,
/// and conditionally releases its lease. A process crash still recovers through
/// lease expiry. An operation that finishes concurrently with caller
/// cancellation may still publish, avoiding a duplicate fill after its side
/// effect has already completed.
pub struct Singleflight<B: LeaseBackend + ?Sized> {
    backend: Arc<B>,
    config: SingleflightConfig,
    origin_slots: Arc<Semaphore>,
}

impl<B: LeaseBackend + ?Sized + 'static> Singleflight<B> {
    /// Creates a singleflight coordinator with checked timing and task bounds.
    pub fn new(
        backend: Arc<B>,
        config: SingleflightConfig,
    ) -> Result<Self, SingleflightConfigError> {
        if !(MIN_TTL..=MAX_TTL).contains(&config.lease_ttl) {
            return Err(SingleflightConfigError::InvalidLeaseTtl);
        }
        if !(MIN_TTL..=MAX_TTL).contains(&config.publication_ttl) {
            return Err(SingleflightConfigError::InvalidPublicationTtl);
        }
        if config.renew_interval < MIN_TTL || config.renew_interval >= config.lease_ttl {
            return Err(SingleflightConfigError::InvalidRenewInterval);
        }
        if config.poll_interval < MIN_TTL || config.poll_interval > MAX_TTL {
            return Err(SingleflightConfigError::InvalidPollInterval);
        }
        if config.backend_timeout < MIN_TTL
            || config.backend_timeout >= config.lease_ttl
            || config.renew_interval.saturating_add(config.backend_timeout) >= config.lease_ttl
        {
            return Err(SingleflightConfigError::InvalidBackendTimeout);
        }
        if config.origin_timeout < MIN_TTL || config.origin_timeout > MAX_ORIGIN_DURATION {
            return Err(SingleflightConfigError::InvalidOriginTimeout);
        }
        if config.max_active_origins == 0 || config.max_active_origins > MAX_ACTIVE_ORIGINS {
            return Err(SingleflightConfigError::InvalidConcurrencyLimit);
        }
        let origin_slots = Arc::new(Semaphore::new(config.max_active_origins));
        Ok(Self {
            backend,
            config,
            origin_slots,
        })
    }

    /// Returns a cached publication or runs `origin` once under a renewable
    /// lease. Origin values and failures are opaque bounded byte payloads so
    /// every process can share the same representation.
    pub async fn run<F, Fut>(
        &self,
        key: LeaseKey,
        origin: F,
    ) -> Result<SingleflightResult, SingleflightError>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = PublishedOutcome> + Send + 'static,
    {
        let mut origin = Some(origin);
        loop {
            if let Some(published) = self.read_live_publication(&key).await? {
                return Ok(SingleflightResult::cached(published));
            }

            let acquired = bounded_backend(
                self.config.backend_timeout,
                BackendOperation::Acquire,
                OperationCertainty::Unknown,
                self.backend
                    .acquire(&key, LeaseToken::new(), self.config.lease_ttl),
            )
            .await
            .map_err(SingleflightError::Backend)?;

            match acquired {
                AcquireOutcome::Busy(advertisement) => {
                    let delay = if advertisement.expires_in.is_zero() {
                        self.config.poll_interval
                    } else {
                        advertisement.expires_in.min(self.config.poll_interval)
                    };
                    sleep(delay).await;
                }
                AcquireOutcome::Acquired(lease) => {
                    // A different leader may have published and released between
                    // our first read and this acquire. Recheck before running.
                    match self.read_live_publication(&key).await {
                        Ok(Some(published)) => {
                            let cleanup_error = bounded_backend(
                                self.config.backend_timeout,
                                BackendOperation::Release,
                                OperationCertainty::Unknown,
                                self.backend.release(&lease),
                            )
                            .await
                            .err();
                            return Ok(SingleflightResult {
                                outcome: published,
                                cleanup_error,
                            });
                        }
                        Ok(None) => {}
                        Err(error) => {
                            let _ = bounded_backend(
                                self.config.backend_timeout,
                                BackendOperation::Release,
                                OperationCertainty::Unknown,
                                self.backend.release(&lease),
                            )
                            .await;
                            return Err(error);
                        }
                    }

                    let permit = match self.origin_slots.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            bounded_backend(
                                self.config.backend_timeout,
                                BackendOperation::Release,
                                OperationCertainty::Unknown,
                                self.backend.release(&lease),
                            )
                            .await
                            .map_err(SingleflightError::Backend)?;
                            sleep(self.config.poll_interval).await;
                            continue;
                        }
                    };
                    let Some(origin) = origin.take() else {
                        return Err(SingleflightError::OwnerTaskEnded);
                    };
                    let backend = self.backend.clone();
                    let config = self.config.clone();
                    let (mut result_tx, result_rx) = oneshot::channel();
                    tokio::spawn(async move {
                        let result =
                            run_origin(backend, lease, config, origin, &mut result_tx).await;
                        let _ = result_tx.send(result);
                        drop(permit);
                    });
                    return result_rx
                        .await
                        .map_err(|_| SingleflightError::OwnerTaskEnded)?;
                }
            }
        }
    }

    async fn read_live_publication(
        &self,
        key: &LeaseKey,
    ) -> Result<Option<PublishedOutcome>, SingleflightError> {
        let published = bounded_backend(
            self.config.backend_timeout,
            BackendOperation::ReadPublished,
            OperationCertainty::NotApplied,
            self.backend.read_published(key),
        )
        .await
        .map_err(SingleflightError::Backend)?;
        Ok(published
            .filter(|value| !value.expires_in.is_zero())
            .map(|value| value.outcome))
    }
}

/// Published value plus any non-fatal cleanup uncertainty from a cached-result
/// race immediately after acquiring a lease.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SingleflightResult {
    pub outcome: PublishedOutcome,
    pub cleanup_error: Option<BackendError>,
}

impl SingleflightResult {
    fn cached(outcome: PublishedOutcome) -> Self {
        Self {
            outcome,
            cleanup_error: None,
        }
    }
}

/// Failure to acquire, renew, publish, or finish a singleflight operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SingleflightError {
    Backend(BackendError),
    Fenced,
    OwnerTaskEnded,
    OriginTimedOut,
    CallerCancelled,
    PayloadTooLarge { actual: usize, max: usize },
}

impl fmt::Display for SingleflightError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(error) => error.fmt(formatter),
            Self::Fenced => formatter.write_str("singleflight owner was fenced out"),
            Self::OwnerTaskEnded => {
                formatter.write_str("singleflight owner task ended before reporting")
            }
            Self::OriginTimedOut => {
                formatter.write_str("singleflight origin exceeded its configured timeout")
            }
            Self::CallerCancelled => formatter.write_str("singleflight caller was cancelled"),
            Self::PayloadTooLarge { actual, max } => {
                write!(
                    formatter,
                    "singleflight payload is {actual} bytes; maximum is {max}"
                )
            }
        }
    }
}

impl Error for SingleflightError {}

async fn run_origin<B, F, Fut>(
    backend: Arc<B>,
    lease: Lease,
    config: SingleflightConfig,
    origin: F,
    result_tx: &mut oneshot::Sender<Result<SingleflightResult, SingleflightError>>,
) -> Result<SingleflightResult, SingleflightError>
where
    B: LeaseBackend + ?Sized + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = PublishedOutcome> + Send + 'static,
{
    let mut origin_future = Box::pin(origin());
    let mut origin_deadline = Box::pin(sleep(config.origin_timeout));
    let mut renewals = interval_at(
        Instant::now() + config.renew_interval,
        config.renew_interval,
    );
    renewals.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let outcome = loop {
        tokio::select! {
            _ = result_tx.closed() => {
                let _ = bounded_backend(
                    config.backend_timeout,
                    BackendOperation::Release,
                    OperationCertainty::Unknown,
                    backend.release(&lease),
                ).await;
                return Err(SingleflightError::CallerCancelled);
            }
            _ = &mut origin_deadline => {
                let _ = bounded_backend(
                    config.backend_timeout,
                    BackendOperation::Release,
                    OperationCertainty::Unknown,
                    backend.release(&lease),
                ).await;
                return Err(SingleflightError::OriginTimedOut);
            }
            result = &mut origin_future => break result,
            _ = renewals.tick() => match bounded_backend(
                config.backend_timeout,
                BackendOperation::Renew,
                OperationCertainty::Unknown,
                backend.renew(&lease, config.lease_ttl),
            ).await {
                Ok(MutationOutcome::Applied) => {}
                Ok(MutationOutcome::NotOwner) => return Err(SingleflightError::Fenced),
                Err(error) => return Err(SingleflightError::Backend(error)),
            }
        }
    };

    let payload_len = outcome.payload().len();
    if payload_len > MAX_VALUE_BYTES {
        let _ = bounded_backend(
            config.backend_timeout,
            BackendOperation::Release,
            OperationCertainty::Unknown,
            backend.release(&lease),
        )
        .await;
        return Err(SingleflightError::PayloadTooLarge {
            actual: payload_len,
            max: MAX_VALUE_BYTES,
        });
    }
    let outcome = compact_outcome(outcome);
    match bounded_backend(
        config.backend_timeout,
        BackendOperation::Complete,
        OperationCertainty::Unknown,
        backend.complete(&lease, outcome.clone(), config.publication_ttl),
    )
    .await
    {
        Ok(MutationOutcome::Applied) => Ok(SingleflightResult {
            outcome,
            cleanup_error: None,
        }),
        Ok(MutationOutcome::NotOwner) => Err(SingleflightError::Fenced),
        Err(error) => Err(SingleflightError::Backend(error)),
    }
}

async fn bounded_backend<T, F>(
    duration: Duration,
    operation: BackendOperation,
    certainty_on_timeout: OperationCertainty,
    future: F,
) -> Result<T, BackendError>
where
    F: Future<Output = Result<T, BackendError>>,
{
    match timeout(duration, future).await {
        Ok(result) => result,
        Err(_) => Err(BackendError::new(
            operation,
            certainty_on_timeout,
            BackendErrorKind::Unavailable,
        )),
    }
}

fn compact_outcome(outcome: PublishedOutcome) -> PublishedOutcome {
    match outcome {
        PublishedOutcome::Success(payload) => {
            PublishedOutcome::Success(bytes::Bytes::copy_from_slice(&payload))
        }
        PublishedOutcome::Failure(payload) => {
            PublishedOutcome::Failure(bytes::Bytes::copy_from_slice(&payload))
        }
    }
}
