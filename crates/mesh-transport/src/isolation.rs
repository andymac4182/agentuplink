//! Bounded application-selected admission for short RPC and bulk streams.
//!
//! One [`IsolationBudget`] should be shared by the streams whose progress it
//! protects. Its two class limits partition the configured active-stream
//! ceiling; every admitted stream still owns the ordinary peer-and-global
//! [`AdmissionReservation`]. Waiting calls also reserve the ordinary shared
//! queued-work resource. Existing callers can keep using [`AdmissionBudget`]
//! directly under those same totals.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use thiserror::Error;
use tokio::{
    sync::{Notify, Semaphore},
    time::{Instant, sleep_until},
};

use crate::admission::{AdmissionBudget, AdmissionError, AdmissionReservation, AdmissionResource};

mod kernel;
#[cfg(test)]
mod tests;

/// Application-selected stream class.
///
/// The transport does not infer a class from a route, method or payload. The
/// caller marks work as `Rpc` or `Bulk` when it asks for admission.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WorkClass {
    /// Short request/reply work that should keep stream capacity under bulk load.
    Rpc,
    /// Longer transfers that retain their own capacity under RPC load.
    Bulk,
}

/// Per-class active-stream caps for one [`IsolationBudget`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IsolationLimits {
    /// Maximum admitted RPC streams.
    pub rpc_slots: usize,
    /// Maximum admitted bulk streams.
    pub bulk_slots: usize,
}

impl IsolationLimits {
    /// Set the RPC and bulk stream caps.
    #[must_use]
    pub const fn new(rpc_slots: usize, bulk_slots: usize) -> Self {
        Self {
            rpc_slots,
            bulk_slots,
        }
    }
}

/// Isolation-specific refusal or the underlying shared admission failure.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum IsolationError {
    /// A class cap is zero or both caps do not fit the shared stream budget.
    #[error(
        "RPC and bulk isolation slots {rpc_slots} + {bulk_slots} exceed the shared active-stream limit {active_stream_limit}"
    )]
    InvalidLimits {
        /// Configured RPC stream cap.
        rpc_slots: usize,
        /// Configured bulk stream cap.
        bulk_slots: usize,
        /// Smaller of the peer and global active-stream limits.
        active_stream_limit: usize,
    },
    /// The selected class has no free stream slot on the immediate path.
    #[error("{class:?} stream isolation slots are full (maximum {maximum})")]
    ClassSaturated {
        /// Class whose stream slots are full.
        class: WorkClass,
        /// Configured concurrent-stream cap for the class.
        maximum: usize,
    },
    /// A shared peer or global resource refused or timed out.
    #[error(transparent)]
    Admission(#[from] AdmissionError),
    /// The selected class remained full until the caller's deadline.
    #[error("{class:?} stream isolation remained full until the caller deadline")]
    ClassDeadline {
        /// Class whose stream slots remained full.
        class: WorkClass,
    },
}

/// Shared RPC and bulk admission for one peer's work.
///
/// Construct one instance for the stream population whose cross-class
/// progress should be isolated, then share clones of it among those callers.
/// The configured class caps must fit inside the smaller peer or global
/// `ActiveStreams` limit. A successful reservation also takes one ordinary
/// active-stream reservation from `AdmissionBudget`.
#[derive(Clone)]
pub struct IsolationBudget {
    admission: AdmissionBudget,
    rpc: Arc<ClassLane>,
    bulk: Arc<ClassLane>,
}

impl fmt::Debug for IsolationBudget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IsolationBudget")
            .field("rpc_slots", &self.rpc.maximum)
            .field("bulk_slots", &self.bulk.maximum)
            .field("usage", &self.usage())
            .finish_non_exhaustive()
    }
}

impl IsolationBudget {
    /// Bind class caps to an existing peer-and-global admission budget.
    ///
    /// The caps are subdivisions of the shared active-stream ceiling. They do
    /// not add stream capacity, and all admitted streams and waiters retain the
    /// existing RAII accounting. Use direct [`AdmissionBudget`] reservations
    /// for callers that remain on the unisolated path.
    pub fn new(
        admission: AdmissionBudget,
        limits: IsolationLimits,
    ) -> Result<Self, IsolationError> {
        let usage = admission.usage();
        let active_stream_limit = usage
            .peer
            .active_streams
            .maximum
            .min(usage.global.active_streams.maximum);
        if !kernel::partition_fits(limits.rpc_slots, limits.bulk_slots, active_stream_limit) {
            return Err(IsolationError::InvalidLimits {
                rpc_slots: limits.rpc_slots,
                bulk_slots: limits.bulk_slots,
                active_stream_limit,
            });
        }

        Ok(Self {
            admission,
            rpc: Arc::new(ClassLane::new(limits.rpc_slots)),
            bulk: Arc::new(ClassLane::new(limits.bulk_slots)),
        })
    }

    /// Try to reserve one class slot and one shared active stream immediately.
    pub fn try_reserve(&self, class: WorkClass) -> Result<IsolatedReservation, IsolationError> {
        let lane = self.lane(class);
        let mut token = lane
            .try_acquire(true)
            .ok_or(IsolationError::ClassSaturated {
                class,
                maximum: lane.maximum,
            })?;
        let admission = self
            .admission
            .try_reserve(AdmissionResource::ActiveStreams, 1)?;
        token.mark_active();
        Ok(IsolatedReservation {
            class,
            admission,
            isolation: IsolationPermit {
                class,
                _token: token,
            },
            waited: Duration::ZERO,
        })
    }

    /// Reserve one class slot and one shared active stream before `deadline`.
    ///
    /// The method first tries the full immediate path. Only work that cannot
    /// start immediately reserves a shared `QueuedWork` unit. It checks the
    /// immediate path again if that queue resource is full, so a saturated
    /// class queue cannot refuse work from the other class when that work can
    /// already start. Cancellation, timeout and setup failure drop every RAII
    /// reservation held by this future.
    pub async fn reserve_until(
        &self,
        class: WorkClass,
        deadline: Instant,
    ) -> Result<IsolatedReservation, IsolationError> {
        let started = Instant::now();
        if Instant::now() >= deadline {
            self.lane(class).counters.deadline_count.increment();
            return Err(IsolationError::ClassDeadline { class });
        }

        match self.try_reserve(class) {
            Ok(reservation) => return Ok(reservation),
            Err(error) if error.is_capacity() => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            self.lane(class).counters.deadline_count.increment();
            return Err(IsolationError::ClassDeadline { class });
        }

        let queued = match self.admission.try_reserve(AdmissionResource::QueuedWork, 1) {
            Ok(reservation) => reservation,
            Err(
                error @ AdmissionError::BudgetExceeded {
                    resource: AdmissionResource::QueuedWork,
                    ..
                },
            ) => {
                let lane = self.lane(class);
                // Capacity may have become free after the first immediate
                // attempt. It must not be hidden by a full shared queue.
                if let Ok(reservation) = self.try_reserve(class) {
                    return Ok(reservation);
                }
                if Instant::now() >= deadline {
                    lane.counters.deadline_count.increment();
                    return Err(IsolationError::ClassDeadline { class });
                }
                lane.counters.queue_refusal_count.increment();
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        };
        let lane = self.lane(class);
        let mut waiting = WaitGuard::new(queued, Arc::clone(&lane.counters));

        // From here, the lane's FIFO turnstile is the only class-acquisition
        // path. Retrying try_reserve here could let a newcomer bypass a waiter
        // that has already reserved shared queued work.
        let mut token = match lane.acquire_until(deadline).await {
            Some(token) => token,
            None => {
                waiting.finish(WaitOutcome::Deadline);
                return Err(IsolationError::ClassDeadline { class });
            }
        };
        let admission = match self
            .admission
            .reserve_until(AdmissionResource::ActiveStreams, 1, deadline)
            .await
        {
            Ok(reservation) => reservation,
            Err(error) => {
                let deadline_hit = matches!(
                    error,
                    AdmissionError::Deadline { .. } | AdmissionError::DeadlinePassed { .. }
                );
                waiting.finish(if deadline_hit {
                    WaitOutcome::Deadline
                } else {
                    WaitOutcome::Refused
                });
                return Err(error.into());
            }
        };
        token.mark_active();
        waiting.finish(WaitOutcome::Admitted);
        Ok(IsolatedReservation {
            class,
            admission,
            isolation: IsolationPermit {
                class,
                _token: token,
            },
            waited: started.elapsed(),
        })
    }

    /// Sample fixed-cardinality RPC and bulk queue and admission counters.
    #[must_use]
    pub fn usage(&self) -> IsolationUsage {
        IsolationUsage {
            rpc: self.rpc.counters.snapshot(),
            bulk: self.bulk.counters.snapshot(),
        }
    }

    fn lane(&self, class: WorkClass) -> &Arc<ClassLane> {
        match class {
            WorkClass::Rpc => &self.rpc,
            WorkClass::Bulk => &self.bulk,
        }
    }
}

impl IsolationError {
    fn is_capacity(self) -> bool {
        matches!(
            self,
            Self::ClassSaturated { .. }
                | Self::Admission(AdmissionError::BudgetExceeded {
                    resource: AdmissionResource::ActiveStreams,
                    ..
                })
        )
    }
}

/// A successful class and shared stream reservation.
#[must_use = "keep the reservation alive until the admitted stream finishes"]
pub struct IsolatedReservation {
    class: WorkClass,
    admission: AdmissionReservation,
    isolation: IsolationPermit,
    waited: Duration,
}

impl IsolatedReservation {
    /// The application-selected class of this stream.
    #[must_use]
    pub const fn class(&self) -> WorkClass {
        self.class
    }

    /// Time spent waiting for class or shared stream capacity.
    #[must_use]
    pub const fn waited(&self) -> Duration {
        self.waited
    }

    /// Split the shared admission reservation from the class permit.
    ///
    /// Pass the admission reservation to the transport's stream lease and
    /// retain the returned class permit for the same lifetime as that stream.
    pub fn into_parts(self) -> (AdmissionReservation, IsolationPermit) {
        (self.admission, self.isolation)
    }
}

impl fmt::Debug for IsolatedReservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IsolatedReservation")
            .field("class", &self.class)
            .field("waited", &self.waited)
            .finish_non_exhaustive()
    }
}

/// The class slot to retain alongside a transport stream lease.
#[must_use = "the class slot must live as long as the admitted stream"]
pub struct IsolationPermit {
    class: WorkClass,
    _token: LaneToken,
}

impl IsolationPermit {
    /// The class whose progress slot this permit holds.
    #[must_use]
    pub const fn class(&self) -> WorkClass {
        self.class
    }
}

impl fmt::Debug for IsolationPermit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IsolationPermit")
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

/// Current and high-water counters for one application-selected class.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClassUsage {
    /// Successfully admitted streams currently holding this class's slots.
    pub active: usize,
    /// Greatest successful active-stream count observed for this class.
    pub active_high_water: usize,
    /// Calls waiting for a class slot or shared active-stream capacity.
    pub queued: usize,
    /// Greatest admitted class queue depth observed.
    pub queued_high_water: usize,
    /// Immediate attempts that found the class cap full.
    pub saturation_count: usize,
    /// Calls refused because the shared queued-work budget was full.
    pub queue_refusal_count: usize,
    /// Calls refused by shared stream admission after taking a queue slot.
    pub admission_refusal_count: usize,
    /// Waits that reached their caller-supplied deadline.
    pub deadline_count: usize,
    /// Wait futures canceled while queued.
    pub cancellation_count: usize,
    /// Cumulative time spent queued, rounded down to microseconds.
    pub total_queue_delay: Duration,
    /// Longest observed queue delay, rounded down to microseconds.
    pub max_queue_delay: Duration,
}

/// Fixed-cardinality RPC and bulk isolation diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IsolationUsage {
    /// Short RPC class counters.
    pub rpc: ClassUsage,
    /// Bulk transfer class counters.
    pub bulk: ClassUsage,
}

struct ClassLane {
    maximum: usize,
    held: AtomicUsize,
    // Immediate attempts can probe different slots concurrently. A waiter
    // requests all entry permits in FIFO order, so new probes cannot bypass
    // it. The held counter alone limits the number of live streams.
    turn: Semaphore,
    turn_width: u32,
    available: Notify,
    counters: Arc<ClassCounters>,
}

impl ClassLane {
    fn new(maximum: usize) -> Self {
        let turn_width = kernel::turn_width(maximum, Semaphore::MAX_PERMITS);
        Self {
            maximum,
            held: AtomicUsize::new(0),
            turn: Semaphore::new(turn_width as usize),
            turn_width,
            available: Notify::new(),
            counters: Arc::new(ClassCounters::default()),
        }
    }

    fn try_acquire(self: &Arc<Self>, count_saturation: bool) -> Option<LaneToken> {
        let Ok(_turn) = self.turn.try_acquire() else {
            if count_saturation {
                self.counters.saturation_count.increment();
            }
            return None;
        };
        self.try_acquire_held(count_saturation)
    }

    fn try_acquire_held(self: &Arc<Self>, count_saturation: bool) -> Option<LaneToken> {
        let mut current = self.held.load(Ordering::Acquire);
        loop {
            let Some(next) = kernel::transition(
                kernel::LaneState {
                    held: current,
                    maximum: self.maximum,
                },
                kernel::LaneEvent::Acquire,
            )
            .map(|state| state.held) else {
                if count_saturation {
                    self.counters.saturation_count.increment();
                }
                return None;
            };
            match self.held.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(LaneToken {
                        lane: Arc::clone(self),
                        active: false,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    async fn acquire_until(self: &Arc<Self>, deadline: Instant) -> Option<LaneToken> {
        let _turn = tokio::select! {
            biased;
            _ = sleep_until(deadline) => return None,
            permit = self.turn.acquire_many(self.turn_width) => permit.ok()?,
        };
        loop {
            let notice = self.available.notified();
            tokio::pin!(notice);
            notice.as_mut().enable();
            if let Some(token) = self.try_acquire_held(false) {
                return Some(token);
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::select! {
                biased;
                _ = sleep_until(deadline) => return None,
                _ = &mut notice => {}
            }
        }
    }
}

struct LaneToken {
    lane: Arc<ClassLane>,
    active: bool,
}

impl LaneToken {
    fn mark_active(&mut self) {
        if self.active {
            return;
        }
        self.active = true;
        let active = self.lane.counters.active.fetch_add(1, Ordering::AcqRel) + 1;
        self.lane
            .counters
            .active_high_water
            .fetch_max(active, Ordering::AcqRel);
    }
}

impl Drop for LaneToken {
    fn drop(&mut self) {
        if self.active {
            self.lane.counters.active.fetch_sub(1, Ordering::AcqRel);
        }
        let mut current = self.lane.held.load(Ordering::Acquire);
        loop {
            let Some(next) = kernel::transition(
                kernel::LaneState {
                    held: current,
                    maximum: self.lane.maximum,
                },
                kernel::LaneEvent::Release,
            )
            .map(|state| state.held) else {
                debug_assert!(false, "class lane token released without a held slot");
                break;
            };
            match self.lane.held.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        self.lane.available.notify_one();
    }
}

#[derive(Default)]
struct ClassCounters {
    active: AtomicUsize,
    active_high_water: AtomicUsize,
    queued: AtomicUsize,
    queued_high_water: AtomicUsize,
    saturation_count: SaturatingCounter,
    queue_refusal_count: SaturatingCounter,
    admission_refusal_count: SaturatingCounter,
    deadline_count: SaturatingCounter,
    cancellation_count: SaturatingCounter,
    total_queue_delay_micros: SaturatingCounter,
    max_queue_delay_micros: AtomicUsize,
}

impl ClassCounters {
    fn snapshot(&self) -> ClassUsage {
        ClassUsage {
            active: self.active.load(Ordering::Acquire),
            active_high_water: self.active_high_water.load(Ordering::Acquire),
            queued: self.queued.load(Ordering::Acquire),
            queued_high_water: self.queued_high_water.load(Ordering::Acquire),
            saturation_count: self.saturation_count.load(),
            queue_refusal_count: self.queue_refusal_count.load(),
            admission_refusal_count: self.admission_refusal_count.load(),
            deadline_count: self.deadline_count.load(),
            cancellation_count: self.cancellation_count.load(),
            total_queue_delay: Duration::from_micros(
                u64::try_from(self.total_queue_delay_micros.load()).unwrap_or(u64::MAX),
            ),
            max_queue_delay: Duration::from_micros(
                u64::try_from(self.max_queue_delay_micros.load(Ordering::Acquire))
                    .unwrap_or(u64::MAX),
            ),
        }
    }
}

#[derive(Default)]
struct SaturatingCounter(AtomicUsize);

impl SaturatingCounter {
    fn increment(&self) {
        self.add(1);
    }

    fn add(&self, amount: usize) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(amount))
            });
    }

    fn load(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

struct WaitGuard {
    reservation: Option<AdmissionReservation>,
    counters: Arc<ClassCounters>,
    started: Instant,
}

impl WaitGuard {
    fn new(reservation: AdmissionReservation, counters: Arc<ClassCounters>) -> Self {
        let queued = counters.queued.fetch_add(1, Ordering::AcqRel) + 1;
        counters
            .queued_high_water
            .fetch_max(queued, Ordering::AcqRel);
        Self {
            reservation: Some(reservation),
            counters,
            started: Instant::now(),
        }
    }

    fn finish(&mut self, outcome: WaitOutcome) {
        if self.reservation.take().is_none() {
            return;
        }
        self.counters.queued.fetch_sub(1, Ordering::AcqRel);
        let delay_micros = duration_micros(self.started.elapsed());
        self.counters.total_queue_delay_micros.add(delay_micros);
        self.counters
            .max_queue_delay_micros
            .fetch_max(delay_micros, Ordering::AcqRel);
        match outcome {
            WaitOutcome::Admitted => {}
            WaitOutcome::Refused => self.counters.admission_refusal_count.increment(),
            WaitOutcome::Deadline => self.counters.deadline_count.increment(),
            WaitOutcome::Cancelled => self.counters.cancellation_count.increment(),
        }
    }
}

impl Drop for WaitGuard {
    fn drop(&mut self) {
        self.finish(WaitOutcome::Cancelled);
    }
}

#[derive(Clone, Copy)]
enum WaitOutcome {
    Admitted,
    Refused,
    Deadline,
    Cancelled,
}

fn duration_micros(duration: Duration) -> usize {
    usize::try_from(duration.as_micros()).unwrap_or(usize::MAX)
}
