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
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// A quarter of the listener's connections.
const WAITING: usize = 1_024;
const PER_TENANT: usize = 512;
const PER_DEVICE: usize = 16;

/// A device of a tenant's.
type Device = (Uuid, Uuid);

/// Which devices this relay lost a moment ago, and who waits for them.
#[derive(Debug)]
pub struct Returning {
    limit: Duration,
    started: Instant,
    state: watch::Sender<State>,
}

#[derive(Debug, Default)]
struct State {
    /// Every device that has been here, while the relay is new.
    seen: HashSet<Device>,
    left: HashMap<Device, Instant>,
    /// The same in the order of time.  A device that came back since is in
    /// here still.
    order: VecDeque<(Instant, Device)>,
    waiting: HashMap<Device, (usize, CancellationToken)>,
    of_tenant: HashMap<Uuid, usize>,
    all: usize,
}

impl State {
    fn forget_older(&mut self, than: Option<Instant>) {
        while let Some(&(at, device)) = self.order.front()
            && than.is_some_and(|than| at < than)
        {
            self.order.pop_front();
            if self.left.get(&device) == Some(&at) {
                self.left.remove(&device);
            }
        }
        if self.left.is_empty() {
            // Room for as many as a relay has, which it needs once in a while.
            self.left = HashMap::new();
            self.order = VecDeque::new();
        }
    }
}

impl Returning {
    /// `None` when nothing is to wait.
    pub(crate) fn new(limit: Duration) -> Option<Arc<Self>> {
        (!limit.is_zero()).then(|| {
            Arc::new(Self {
                limit,
                started: Instant::now(),
                state: watch::Sender::default(),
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
        let (now, device) = (Instant::now(), (tenant, device));
        self.change(|state| {
            state.forget_older(now.checked_sub(self.limit));
            state.left.insert(device, now);
            state.order.push_back((now, device));
        });
    }

    /// A device can be called here.
    pub fn came(&self, tenant: Uuid, device: Uuid) {
        let (now, device) = (Instant::now(), (tenant, device));
        let waited = self.change(|state| {
            state.left.remove(&device);
            state.forget_older(now.checked_sub(self.limit));
            if self.is_new() {
                state.seen.insert(device);
            } else if state.seen.capacity() > 0 {
                state.seen = HashSet::new();
            }
            // Whoever comes after it left again waits for the next time.
            let waiting = state.waiting.get_mut(&device);
            waiting.map(|(_, came)| std::mem::take(came))
        });
        if let Some(came) = waited.flatten() {
            came.cancel();
        }
    }

    /// A place to wait for a device, if it may be back in a moment.
    pub(crate) fn wait_for(self: &Arc<Self>, tenant: Uuid, device: Uuid) -> Option<Wait> {
        let (now, device) = (Instant::now(), (tenant, device));
        let is_new = self.is_new();
        self.change(|state| {
            let since = match state.left.get(&device) {
                Some(left) => *left,
                None if is_new && !state.seen.contains(&device) => self.started,
                None => return None,
            };
            let until = since + self.limit;
            let here = state.waiting.get(&device).map_or(0, |(count, _)| *count);
            let of_tenant = state.of_tenant.get(&tenant).copied().unwrap_or(0);
            if until <= now || here >= PER_DEVICE || of_tenant >= PER_TENANT || state.all >= WAITING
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
    came: CancellationToken,
    until: Instant,
}

impl Wait {
    /// Whether the device came here before its time was over.
    pub(crate) async fn is_back(&self) -> bool {
        tokio::time::timeout_at(self.until, self.came.cancelled())
            .await
            .is_ok()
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
        let returning = Returning::new(LIMIT).unwrap();
        seconds(60).await;
        returning
    }

    #[test]
    fn nothing_waits_without_the_setting() {
        assert!(Returning::new(Duration::ZERO).is_none());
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
        let returning = Returning::new(LIMIT).unwrap();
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
