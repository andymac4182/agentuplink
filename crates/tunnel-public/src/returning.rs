//! Devices that will be back in a moment.
//!
//! When a relay restarts, or a network breaks, every device leaves and is back
//! a second or three later.  Its apps are faster.  An app that is told that its
//! device is away waits before it tries again, longer each time, and so it
//! comes back long after its device did.  With
//! [`HttpForward::device_return_seconds`] the opening of a WebSocket waits for
//! the device instead.
//!
//! It waits only for a device that may be on its way: one that left this relay
//! within that time, or any that has not been here yet while the relay itself
//! is no older.  For a device that is off the answer is as fast as ever.  No
//! wait ends later than that time after the device left or the relay started,
//! so nothing piles up.
//!
//! What waits is a request's head on a connection that is there anyway.  It has
//! none of the places that a request to a device takes, and no more may wait
//! than [`WAITING`], [`PER_TENANT`] and [`PER_DEVICE`] say.  One too many gets
//! the answer that it would have got without the setting.
//!
//! [`HttpForward::device_return_seconds`]: crate::HttpForward::device_return_seconds

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{Arc, OnceLock},
    time::Duration,
};

use tokio::{
    sync::{OnceCell, mpsc, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::tunnels::TunnelError;

/// A quarter of the listener's connections.
const WAITING: usize = 1_024;
const PER_TENANT: usize = 512;
const PER_DEVICE: usize = 16;
/// Device events run on the relay actor. Expiry checks must not turn a
/// single event into a scan of every device lost during an outage.
const HISTORY_BATCH: usize = 256;

/// A device of a tenant's.
type Device = (Uuid, Uuid);

/// Which devices this relay lost a moment ago, and who waits for them.
#[derive(Debug)]
pub struct Returning {
    limit: Duration,
    max_devices: usize,
    started: Instant,
    state: watch::Sender<State>,
    /// One bounded writer per cluster member, never a Redis call on the actor.
    reports: OnceLock<mpsc::Sender<Ready>>,
}

#[derive(Debug)]
pub(crate) struct Ready {
    pub tenant: Uuid,
    pub device: Uuid,
    pub epoch: u64,
    pub session_id: String,
    pub arrived: Instant,
}

#[derive(Debug, Default)]
struct State {
    /// Every device that has been here, while the relay is new.
    seen: HashSet<Device>,
    left: HashMap<Device, Instant>,
    /// One entry per departed device, even if it leaves many times.
    order: BTreeSet<(Instant, Device)>,
    waiting: HashMap<Device, (usize, Arc<Arrival>)>,
    of_tenant: HashMap<Uuid, usize>,
    all: usize,
}

/// One local notification and at most one owner lookup in flight for
/// everyone waiting for this device. If the caller doing the lookup leaves,
/// OnceCell lets another waiter take over.
#[derive(Debug, Default)]
struct Arrival {
    local: CancellationToken,
    elsewhere: OnceCell<()>,
}

impl State {
    fn remove_departure(&mut self, device: Device) {
        if let Some(at) = self.left.remove(&device) {
            self.order.remove(&(at, device));
        }
    }

    fn forget_older(&mut self, than: Option<Instant>, max_devices: usize) {
        for _ in 0..HISTORY_BATCH {
            let Some(&(at, device)) = self.order.first() else {
                break;
            };
            if self.order.len() <= max_devices && than.is_none_or(|than| at > than) {
                break;
            }
            self.order.pop_first();
            self.left.remove(&device);
        }
        if self.left.is_empty() {
            self.left = HashMap::new();
        }
    }
}

impl Returning {
    /// `None` when nothing is to wait.
    pub(crate) fn new(limit: Duration, max_devices: usize) -> Option<Arc<Self>> {
        (!limit.is_zero() && max_devices != 0).then(|| {
            Arc::new(Self {
                limit,
                max_devices,
                started: Instant::now(),
                state: watch::Sender::default(),
                reports: OnceLock::new(),
            })
        })
    }

    fn is_new(&self) -> bool {
        self.started.elapsed() < self.limit
    }

    fn change<T>(&self, change: impl FnOnce(&mut State) -> T) -> Option<T> {
        let mut answer = None;
        self.state.send_if_modified(|state| {
            answer = Some(change(state));
            false
        });
        answer
    }

    /// A device's connection ended.
    pub fn left(&self, tenant: Uuid, device: Uuid) {
        let device = (tenant, device);
        self.change(|state| {
            let now = Instant::now();
            state.remove_departure(device);
            // Evict before insertion so equal clock readings can never
            // displace the new departure in favour of an older one.
            state.forget_older(now.checked_sub(self.limit), self.max_devices - 1);
            state.left.insert(device, now);
            state.order.insert((now, device));
        });
    }

    pub(crate) fn reports(&self) -> mpsc::Receiver<Ready> {
        let (tx, rx) = mpsc::channel(WAITING);
        let _ = self.reports.set(tx);
        rx
    }

    /// Only a successful active data handoff can notify other relays. A full
    /// writer queue leaves them on their ordinary bounded wait.
    pub fn came_on(&self, tenant: Uuid, device: Uuid, epoch: u64, session_id: &str) {
        self.came(tenant, device);
        if let Some(reports) = self.reports.get()
            && let Ok(permit) = reports.try_reserve()
        {
            permit.send(Ready {
                tenant,
                device,
                epoch,
                session_id: session_id.to_owned(),
                arrived: Instant::now(),
            });
        }
    }

    /// A device can be called here.
    pub fn came(&self, tenant: Uuid, device: Uuid) {
        let device = (tenant, device);
        let waited = self.change(|state| {
            state.remove_departure(device);
            state.forget_older(Instant::now().checked_sub(self.limit), self.max_devices);
            if self.is_new() {
                if state.seen.len() < self.max_devices {
                    state.seen.insert(device);
                }
            } else if state.seen.capacity() > 0 {
                state.seen = HashSet::new();
            }
            // Whoever comes after it left again waits for the next time.
            let waiting = state.waiting.get_mut(&device);
            waiting.map(|(_, came)| std::mem::take(came))
        });
        if let Some(came) = waited.flatten() {
            came.local.cancel();
        }
    }

    /// A place to wait for a device, if it may be back in a moment.
    pub(crate) fn wait_for(self: &Arc<Self>, tenant: Uuid, device: Uuid) -> Option<Wait> {
        let device = (tenant, device);
        self.change(|state| {
            let since = match state.left.get(&device) {
                Some(left) => *left,
                // At capacity startup history can no longer distinguish a
                // new device from a connected one. Fall back to normal routing.
                None if self.is_new()
                    && state.seen.len() < self.max_devices
                    && !state.seen.contains(&device) =>
                {
                    self.started
                }
                None => return None,
            };
            let until = since + self.limit;
            let here = state.waiting.get(&device).map_or(0, |(count, _)| *count);
            let of_tenant = state.of_tenant.get(&tenant).copied().unwrap_or(0);
            if until <= Instant::now()
                || here >= PER_DEVICE
                || of_tenant >= PER_TENANT
                || state.all >= WAITING
            {
                return None;
            }
            let (count, came) = state.waiting.entry(device).or_default();
            *count += 1;
            let came = came.clone();
            *state.of_tenant.entry(tenant).or_default() += 1;
            state.all += 1;
            Some(Wait {
                returning: Arc::clone(self),
                device,
                came,
                until,
            })
        })
        .flatten()
    }

    #[cfg(test)]
    fn sizes(&self) -> (usize, usize, usize, usize) {
        let state = self.state.borrow();
        let tenants = state.of_tenant.len();
        (state.all, state.waiting.len(), tenants, state.left.len())
    }
}

/// A place among those that wait, which is given back when it is dropped.
#[derive(Debug)]
pub(crate) struct Wait {
    returning: Arc<Returning>,
    device: Device,
    came: Arc<Arrival>,
    until: Instant,
}

impl Wait {
    /// Stop and expiry take priority even if a late arrival is already
    /// available when the runtime next polls this request.
    pub(crate) async fn outcome(
        &self,
        stopping: &CancellationToken,
        streams: &CancellationToken,
        elsewhere: impl Future<Output = ()>,
    ) -> Result<bool, TunnelError> {
        tokio::select! {
            biased;
            () = stopping.cancelled() => Err(TunnelError::Down),
            () = streams.cancelled() => Err(TunnelError::Down),
            () = tokio::time::sleep_until(self.until) => Ok(false),
            () = self.came.local.cancelled() => Ok(true),
            _ = self.came.elsewhere.get_or_init(|| elsewhere) => Ok(true),
        }
    }

    #[cfg(test)]
    async fn is_back(&self) -> bool {
        let live = CancellationToken::new();
        self.outcome(&live, &live, std::future::pending())
            .await
            .unwrap()
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        let (device, tenant) = (self.device, self.device.0);
        self.returning.change(|state| {
            if let Some((count, _)) = state.waiting.get_mut(&device) {
                *count -= 1;
                if *count == 0 {
                    state.waiting.remove(&device);
                }
            }
            if let Some(count) = state.of_tenant.get_mut(&tenant) {
                *count -= 1;
                if *count == 0 {
                    state.of_tenant.remove(&tenant);
                }
            }
            state.all -= 1;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(5);

    async fn seconds(seconds: u64) {
        tokio::time::advance(Duration::from_secs(seconds)).await;
    }

    /// One that has run for long enough to know its devices.
    async fn settled() -> Arc<Returning> {
        let returning = Returning::new(LIMIT, WAITING).unwrap();
        seconds(60).await;
        returning
    }

    #[tokio::test(start_paused = true)]
    async fn local_waiters_survive_a_full_or_closed_peer_report_queue() {
        let returning = settled().await;
        let tenant = Uuid::new_v4();
        let device = Uuid::new_v4();
        let mut reports = returning.reports();
        for epoch in 1..=WAITING {
            returning.came_on(tenant, device, u64::try_from(epoch).unwrap(), "first");
        }
        let wakes = async || {
            returning.left(tenant, device);
            let wait = returning.wait_for(tenant, device).unwrap();
            returning.came_on(tenant, device, 2_000, "current");
            assert!(wait.is_back().await);
            drop(wait);
            assert_eq!(returning.sizes(), (0, 0, 0, 0));
        };
        wakes().await;
        assert_eq!(reports.len(), WAITING);
        let first = reports.try_recv().unwrap();
        assert_eq!(
            (first.tenant, first.device, first.epoch),
            (tenant, device, 1)
        );
        assert_eq!(first.session_id, "first");
        drop(reports);
        wakes().await;
    }

    #[test]
    fn nothing_waits_without_the_setting() {
        assert!(Returning::new(Duration::ZERO, WAITING).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_device_that_left_a_moment_ago_is_waited_for() {
        let returning = settled().await;
        let (tenant, here, off) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        returning.came(tenant, here);
        assert!(returning.wait_for(tenant, here).is_none());
        assert!(returning.wait_for(tenant, off).is_none());
        returning.left(tenant, here);
        // Another tenant's device of the same name is another device.
        assert!(returning.wait_for(Uuid::new_v4(), here).is_none());
        assert!(returning.wait_for(tenant, here).is_some());
        seconds(5).await;
        assert!(returning.wait_for(tenant, here).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_ends_when_the_device_is_back_and_at_the_limit() {
        let returning = settled().await;
        let (tenant, device) = (Uuid::new_v4(), Uuid::new_v4());
        returning.left(tenant, device);
        seconds(2).await;
        let wait = returning.wait_for(tenant, device).unwrap();
        // From when the device left, not from when the request came.
        let began = Instant::now();
        assert!(!wait.is_back().await);
        assert_eq!(began.elapsed(), Duration::from_secs(3));
        drop(wait);

        returning.left(tenant, device);
        let wait = returning.wait_for(tenant, device).unwrap();
        let (back, ()) = tokio::join!(wait.is_back(), async {
            seconds(1).await;
            returning.came(tenant, device);
        });
        assert!(back);
        // It leaves again before the one that waited is gone.
        returning.left(tenant, device);
        let next = returning.wait_for(tenant, device).unwrap();
        assert!(!next.is_back().await);
        drop((wait, next));
        returning.came(tenant, device);
        assert_eq!(returning.sizes(), (0, 0, 0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_relay_waits_for_every_device_that_has_not_been_here() {
        let returning = Returning::new(LIMIT, WAITING).unwrap();
        let (tenant, back, not_yet) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        returning.came(tenant, back);
        seconds(4).await;
        assert!(returning.wait_for(tenant, back).is_none());
        let wait = returning.wait_for(tenant, not_yet).unwrap();
        let began = Instant::now();
        assert!(!wait.is_back().await);
        assert_eq!(began.elapsed(), Duration::from_secs(1));
        assert!(returning.wait_for(tenant, not_yet).is_none());
        returning.came(tenant, back);
        assert_eq!(returning.state.borrow().seen.capacity(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_churn_cannot_grow_history_or_hold_a_connected_device() {
        let returning = Returning::new(LIMIT, 2).unwrap();
        let tenant = Uuid::new_v4();
        let first = Uuid::new_v4();
        let busy = Uuid::new_v4();
        let last = Uuid::new_v4();
        returning.came(tenant, first);
        returning.left(tenant, first);
        seconds(1).await;
        for _ in 0..100 {
            returning.came(tenant, busy);
            returning.left(tenant, busy);
            returning.left(tenant, busy);
        }
        assert_eq!(returning.state.borrow().order.len(), 2);
        seconds(1).await;
        returning.came(tenant, last);
        assert!(returning.wait_for(tenant, last).is_none());
        returning.left(tenant, last);
        assert!(returning.wait_for(tenant, first).is_none());
        assert!(returning.wait_for(tenant, busy).is_some());
        assert!(returning.wait_for(tenant, last).is_some());
        let state = returning.state.borrow();
        assert_eq!(
            (state.seen.len(), state.order.len(), state.left.len()),
            (2, 2, 2)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_departure_survives_an_equal_timestamp_at_capacity() {
        let returning = Returning::new(LIMIT, 1).unwrap();
        seconds(60).await;
        let tenant = Uuid::new_v4();
        let (old, new) = (Uuid::from_u128(2), Uuid::from_u128(1));
        returning.left(tenant, old);
        returning.left(tenant, new);
        assert!(returning.wait_for(tenant, old).is_none());
        assert!(returning.wait_for(tenant, new).is_some());
        assert_eq!(returning.sizes().3, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_outage_expires_in_bounded_batches_without_holding_stale_requests() {
        let returning = settled().await;
        let tenant = Uuid::new_v4();
        let last = Uuid::from_u128(HISTORY_BATCH as u128);
        for index in 0..=HISTORY_BATCH {
            returning.left(tenant, Uuid::from_u128(index as u128));
        }
        seconds(5).await;
        let other = Uuid::from_u128(u128::MAX);
        returning.came(tenant, other);
        assert_eq!(returning.sizes().3, 1);
        assert!(returning.state.borrow().left.contains_key(&(tenant, last)));
        assert!(returning.wait_for(tenant, last).is_none());
        returning.came(tenant, other);
        assert_eq!(returning.sizes().3, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_and_tenant_removal_win_a_simultaneous_arrival() {
        for stop_relay in [false, true] {
            let returning = settled().await;
            let (tenant, device) = (Uuid::new_v4(), Uuid::new_v4());
            returning.left(tenant, device);
            let wait = returning.wait_for(tenant, device).unwrap();
            let stopping = CancellationToken::new();
            let streams = CancellationToken::new();
            let mut answer = Box::pin(wait.outcome(&stopping, &streams, std::future::pending()));
            assert!(futures_util::poll!(&mut answer).is_pending());
            returning.came(tenant, device);
            if stop_relay {
                stopping.cancel();
            } else {
                streams.cancel();
            }
            assert!(matches!(answer.await, Err(TunnelError::Down)));
            drop(wait);
            assert_eq!(returning.sizes(), (0, 0, 0, 0));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_local_or_remote_arrival_does_not_count_as_a_return() {
        let returning = settled().await;
        let (tenant, device) = (Uuid::new_v4(), Uuid::new_v4());
        returning.left(tenant, device);
        let wait = returning.wait_for(tenant, device).unwrap();
        seconds(6).await;
        returning.came(tenant, device);
        let live = CancellationToken::new();
        assert!(!wait.outcome(&live, &live, async {}).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn owner_lookup_is_shared_and_survives_a_cancelled_waiter() {
        let returning = settled().await;
        let (tenant, device) = (Uuid::new_v4(), Uuid::new_v4());
        returning.left(tenant, device);
        let first = returning.wait_for(tenant, device).unwrap();
        let second = returning.wait_for(tenant, device).unwrap();
        let third = returning.wait_for(tenant, device).unwrap();
        let live = CancellationToken::new();
        let mut caller = Box::pin(first.outcome(&live, &live, std::future::pending()));
        assert!(futures_util::poll!(&mut caller).is_pending());
        let mut successor = Box::pin(second.outcome(&live, &live, async {}));
        assert!(futures_util::poll!(&mut successor).is_pending());
        drop(caller);
        drop(first);
        assert_eq!(returning.sizes(), (2, 1, 1, 1));
        assert!(successor.await.unwrap());
        // A third caller observes that result without another lookup.
        assert!(
            third
                .outcome(&live, &live, std::future::pending())
                .await
                .unwrap()
        );
        drop((second, third));
        assert_eq!(returning.sizes(), (0, 0, 0, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn neither_a_device_nor_a_tenant_takes_every_place() {
        let returning = settled().await;
        let tenants: Vec<_> = (0..3).map(|_| Uuid::new_v4()).collect();
        let devices: Vec<_> = (0..64).map(|_| Uuid::new_v4()).collect();
        let mut waits = Vec::new();
        let mut of = Vec::new();
        for tenant in &tenants {
            let before = waits.len();
            for device in &devices {
                returning.left(*tenant, *device);
                let here = std::iter::from_fn(|| returning.wait_for(*tenant, *device));
                let here: Vec<_> = here.collect();
                assert!(here.len() <= PER_DEVICE);
                waits.extend(here);
            }
            of.push(waits.len() - before);
        }
        assert_eq!(of, [PER_TENANT, PER_TENANT, 0]);
        // Whoever leaves makes room at once.
        waits.truncate(PER_TENANT);
        assert!(returning.wait_for(tenants[2], devices[0]).is_some());
        waits.clear();
        assert_eq!(returning.sizes(), (0, 0, 0, 3 * 64));
        seconds(6).await;
        returning.came(tenants[0], devices[0]);
        assert_eq!(returning.sizes(), (0, 0, 0, 0));
        assert_eq!(returning.state.borrow().left.capacity(), 0);
    }
}
