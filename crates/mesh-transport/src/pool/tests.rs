//! The life of links in a pool whose transport is a fake: a link is a task,
//! a permit and two flags. The clock is paused, so nothing here waits.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::Notify;

use super::*;

const IDLE: Duration = Duration::from_secs(60);
const DRAIN: Duration = Duration::from_secs(5);
const DIAL: Duration = Duration::from_secs(10);
/// What the task of a closed link still takes to end.
const END: Duration = Duration::from_millis(10);
const LINKS: usize = 4;

pub(super) type Key = LinkKey<(u16, String), u8>;

/// The first link to the peer called `name` on `port`, under policy 0.
pub(super) fn key(port: u16, name: &str) -> Key {
    LinkKey::first((port, name.to_owned()), 0)
}

pub(super) fn limits() -> PoolLimits {
    PoolLimits {
        max_destinations: 32,
        max_links: 16,
        reserved_links: 0,
        max_streams_per_link: 128,
        max_waiters: 1024,
        max_draining: 4,
        spread: false,
        permit_grace: Duration::from_millis(250),
        drain_timeout: DRAIN,
    }
}

/// What a caller trusts: links of `min_epoch` and later.
#[derive(Clone, Copy, Default)]
pub(super) struct Fake {
    epoch: u64,
    min_epoch: u64,
}

impl Admission<FakeLink> for Fake {
    fn admits(&self, link: &FakeLink) -> bool {
        link.epoch >= self.min_epoch
    }

    fn epoch(&self) -> u64 {
        self.epoch
    }
}

#[derive(Default)]
pub(super) struct FakeAdapter {
    connected: Arc<AtomicUsize>,
}

impl PoolAdapter for FakeAdapter {
    type Destination = (u16, String);
    type Policy = u8;
    type Link = FakeLink;
    type Admission = Fake;

    fn connected(&mut self, _: &Key, link: &FakeLink) {
        assert!(!link.is_closed(), "a closed link was pooled");
        self.connected.fetch_add(1, Ordering::SeqCst);
    }

    fn try_better(&mut self, _: &Key, link: &FakeLink, room: bool) -> bool {
        link.rank > 0 && room
    }
}

pub(super) struct FakeLink {
    usage: LinkUsage,
    cancel: CancellationToken,
    closed: Arc<AtomicBool>,
    silent: AtomicBool,
    refuses: AtomicBool,
    install_allowed: AtomicBool,
    epoch: u64,
    rank: usize,
    /// Becomes true when the link's task has ended.
    ended: tokio::sync::watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
}

impl FakeLink {
    /// A link whose task runs until it is cancelled or unused for [`IDLE`].
    fn new(dial: Dial<FakeAdapter>, cancel: CancellationToken, rank: usize) -> Arc<Self> {
        Self::with_streams(dial, cancel, rank, limits().max_streams_per_link)
    }

    fn with_streams(
        dial: Dial<FakeAdapter>,
        cancel: CancellationToken,
        rank: usize,
        max_streams: usize,
    ) -> Arc<Self> {
        let usage = LinkUsage::new(max_streams);
        let closed = Arc::new(AtomicBool::new(false));
        let (end, ended) = tokio::sync::watch::channel(false);
        let unused = IdleEviction::new(usage.clone(), IDLE).claimed();
        let (stop, flag) = (cancel.clone(), closed.clone());
        tokio::spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = unused => stop.cancel(),
            }
            flag.store(true, Ordering::SeqCst);
            tokio::time::sleep(END).await;
            end.send_replace(true);
        });
        Arc::new(Self {
            usage,
            cancel,
            closed,
            silent: AtomicBool::new(false),
            refuses: AtomicBool::new(false),
            install_allowed: AtomicBool::new(true),
            epoch: dial.epoch,
            rank,
            ended,
            _permit: dial.permit,
        })
    }
}

impl PoolLink for FakeLink {
    type Error = PoolError;

    fn usage(&self) -> &LinkUsage {
        &self.usage
    }

    fn cancelled(&self) -> &CancellationToken {
        &self.cancel
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn permits_installation(&self) -> bool {
        self.install_allowed.load(Ordering::SeqCst)
    }

    fn close(&self) {
        self.cancel.cancel();
        self.closed.store(true, Ordering::SeqCst);
    }

    async fn shutdown(&self, deadline: Instant) -> Result<(), PoolError> {
        self.close();
        let mut ended = self.ended.clone();
        match timeout_at(deadline, ended.wait_for(|ended| *ended)).await {
            Ok(_) => Ok(()),
            Err(_) => Err(PoolError::Timeout),
        }
    }

    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn rank(&self) -> usize {
        self.rank
    }

    fn is_silent(&self) -> bool {
        self.silent.load(Ordering::SeqCst)
    }

    fn refuses_requests(&self) -> bool {
        self.refuses.load(Ordering::SeqCst)
    }
}

impl Drop for FakeLink {
    fn drop(&mut self) {
        self.close();
    }
}

/// How a dial of the fake transport goes.
#[derive(Clone, Copy, PartialEq)]
enum Plan {
    /// A link after a second, or `Cancelled` as soon as the pool shuts down.
    Connect,
    /// A link once the test allows it, pool or no pool.
    WhenReleased,
    /// A refusal after a second.
    Fail,
    /// A link that ends before the pool sees it.
    EndAtOnce,
}

#[derive(Clone)]
struct Net {
    pool: Pool<FakeAdapter>,
    permits: Arc<Semaphore>,
    cancel: CancellationToken,
    dials: Arc<AtomicUsize>,
    dialing: Arc<AtomicUsize>,
    most_dialing: Arc<AtomicUsize>,
    connected: Arc<AtomicUsize>,
    release: Arc<Notify>,
}

impl Net {
    fn new(limits: PoolLimits) -> Self {
        let permits = Arc::new(Semaphore::new(limits.max_links));
        let cancel = CancellationToken::new();
        let adapter = FakeAdapter::default();
        let connected = adapter.connected.clone();
        Self {
            pool: Pool::start(limits, permits.clone(), cancel.clone(), adapter).unwrap(),
            permits,
            cancel,
            connected,
            dials: Arc::default(),
            dialing: Arc::default(),
            most_dialing: Arc::default(),
            release: Arc::default(),
        }
    }

    async fn checkout(&self, key: Key, plan: Plan) -> Result<Handle<FakeLink>, PoolError> {
        self.checkout_as(key, plan, Fake::default()).await
    }

    async fn checkout_as(
        &self,
        key: Key,
        plan: Plan,
        admission: Fake,
    ) -> Result<Handle<FakeLink>, PoolError> {
        let request = Request {
            key,
            any_link: false,
            admission,
            deadline: Instant::now() + DIAL,
        };
        let checkout = self.pool.checkout(request, |dial| self.dial(dial, plan));
        checkout.await.map(|checkout| checkout.handle)
    }

    async fn dial(&self, dial: Dial<FakeAdapter>, plan: Plan) -> Result<Arc<FakeLink>, PoolError> {
        struct Ended<'a>(&'a AtomicUsize);
        impl Drop for Ended<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.dials.fetch_add(1, Ordering::SeqCst);
        let now = self.dialing.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_dialing.fetch_max(now, Ordering::SeqCst);
        let _ended = Ended(&self.dialing);
        let handshake = tokio::time::sleep(Duration::from_secs(1));
        match plan {
            Plan::WhenReleased => self.release.notified().await,
            _ => within_deadline(&self.cancel, dial.deadline, handshake).await?,
        }
        if plan == Plan::Fail {
            return Err(PoolError::Timeout);
        }
        let link = FakeLink::new(dial, self.cancel.child_token(), 0);
        if plan == Plan::EndAtOnce {
            link.close();
        }
        Ok(link)
    }

    fn spawn(
        &self,
        key: Key,
        plan: Plan,
    ) -> tokio::task::JoinHandle<Result<Handle<FakeLink>, PoolError>> {
        let net = self.clone();
        tokio::spawn(async move { net.checkout(key, plan).await })
    }

    fn dials(&self) -> usize {
        self.dials.load(Ordering::SeqCst)
    }

    /// Every permit is back and, with the pool gone, every task has ended.
    async fn assert_reclaimed(self) {
        let (permits, max) = (self.permits.clone(), self.pool.links().await.len());
        assert_eq!(max, 0, "a link is still pooled");
        drop(self);
        tokio::time::sleep(END * 2).await;
        assert_eq!(permits.available_permits(), LINKS, "a permit is missing");
        assert_eq!(alive_tasks(), 0, "a task is left");
    }
}

#[tokio::test(start_paused = true)]
async fn prepared_admission_cannot_hide_an_exhausted_local_pool() {
    // Both budgets are full. Preparing a dial must still let the caller
    // distinguish local capacity from a remote handshake timeout. A delayed
    // external reservation must not start a second local grace interval.
    for delay in [DIAL, Duration::from_millis(200)] {
        let mut limits = limits();
        limits.max_links = 1;
        let grace = limits.permit_grace;
        let net = Net::new(limits);
        let held = Arc::clone(&net.permits).try_acquire_owned().unwrap();
        let start = Instant::now();
        let request = Request {
            key: key(81, "peer-a"),
            any_link: false,
            admission: Fake::default(),
            deadline: start + DIAL,
        };
        let result = net
            .pool
            .checkout_prepared(
                request,
                |_| async {
                    tokio::time::sleep(delay).await;
                    Ok::<_, PoolError>(())
                },
                |dial, ()| net.dial(dial, Plan::Connect),
            )
            .await;
        assert!(matches!(result, Err(PoolError::Capacity)));
        assert_eq!(start.elapsed(), grace);
        assert_eq!(net.dials.load(Ordering::Relaxed), 0);
        drop(held);
        net.pool.shutdown().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn prepared_admission_can_outlast_grace_after_local_capacity_returns() {
    let mut limits = limits();
    limits.max_links = 1;
    let grace = limits.permit_grace;
    let net = Net::new(limits);
    let held = Arc::clone(&net.permits).try_acquire_owned().unwrap();
    let request = Request {
        key: key(81, "peer-a"),
        any_link: false,
        admission: Fake::default(),
        deadline: Instant::now() + DIAL,
    };
    let checkout = net
        .pool
        .checkout_prepared(
            request,
            |_| async {
                tokio::time::sleep(grace / 2).await;
                drop(held);
                tokio::time::sleep(grace).await;
                assert_eq!(net.permits.available_permits(), 1);
                Ok::<_, PoolError>(())
            },
            |dial, ()| net.dial(dial, Plan::Connect),
        )
        .await
        .unwrap();
    drop(checkout);
    net.pool.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn prepared_admission_runs_before_waiting_for_the_pool_link_permit() {
    let mut pool_limits = limits();
    pool_limits.max_links = 1;
    pool_limits.max_destinations = 1;
    let net = Net::new(pool_limits);
    let held = Arc::clone(&net.permits).try_acquire_owned().unwrap();
    let request = Request {
        key: key(81, "peer-a"),
        any_link: false,
        admission: Fake::default(),
        deadline: Instant::now() + DIAL,
    };
    let (prepared_send, prepared_receive) = tokio::sync::oneshot::channel();
    let (dial_send, mut dial_receive) = tokio::sync::oneshot::channel();
    let pool = net.pool.clone();
    let dial_net = net.clone();
    let checkout = tokio::spawn(async move {
        pool.checkout_prepared(
            request,
            move |_| async move {
                prepared_send.send(()).unwrap();
                Ok::<(), PoolError>(())
            },
            move |dial, ()| {
                dial_send.send(()).unwrap();
                async move { dial_net.dial(dial, Plan::Connect).await }
            },
        )
        .await
    });

    prepared_receive.await.unwrap();
    assert_eq!(
        dial_receive.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    );
    drop(held);
    dial_receive.await.unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    let checkout = checkout.await.unwrap().unwrap();
    drop(checkout);
    net.pool.shutdown().await.unwrap();
}

fn alive_tasks() -> usize {
    let runtime = tokio::runtime::Handle::current();
    runtime.metrics().num_alive_tasks()
}

fn small() -> PoolLimits {
    PoolLimits {
        max_links: LINKS,
        ..limits()
    }
}

/// Let every task that can run do so, without moving the clock.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FakeOpenError {
    Capacity,
    Retired,
}

/// Follow the production open ordering: wait for one stream place, then
/// linearize admission before any dispatch can happen.
async fn fake_open(handle: Handle<FakeLink>) -> Result<OwnedSemaphorePermit, FakeOpenError> {
    let usage = handle.link().usage().clone();
    let waiting_usage = usage.clone();
    let permit = crate::flow::acquire_stream_before(
        usage.streams(),
        Instant::now() + DIAL,
        || async move {
            waiting_usage.wait_retired().await;
            FakeOpenError::Retired
        },
        || FakeOpenError::Capacity,
    )
    .await?;
    if usage.try_admit_open() {
        Ok(permit)
    } else {
        Err(FakeOpenError::Retired)
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_cold_checkouts_share_one_dial_and_warm_ones_need_none() {
    let net = Net::new(small());
    let callers: Vec<_> = (0..100)
        .map(|_| net.spawn(key(1, "peer.test"), Plan::Connect))
        .collect();
    let mut handles = Vec::new();
    for caller in callers {
        handles.push(caller.await.unwrap().unwrap());
    }
    assert_eq!(net.dials(), 1);
    let first = handles[0].link().clone();
    assert!(handles.iter().all(|it| Arc::ptr_eq(it.link(), &first)));
    assert_eq!(first.usage().handles(), 100);
    drop(handles);
    let started = Instant::now();
    for _ in 0..100 {
        let warm = net.checkout(key(1, "peer.test"), Plan::Fail).await.unwrap();
        assert!(Arc::ptr_eq(warm.link(), &first));
    }
    assert_eq!(started.elapsed(), Duration::ZERO, "a warm checkout waited");
    assert_eq!(net.dials(), 1);
    assert_eq!(net.permits.available_permits(), LINKS - 1);
    drop(first);
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

/// One address is not one peer: the name to prove and the terms count too.
#[tokio::test(start_paused = true)]
async fn links_are_not_shared_between_names_or_policies() {
    let net = Net::new(small());
    let base = key(1, "peer.test");
    let other_name = key(1, "other.test");
    let other_policy = Key {
        policy: 1,
        ..base.clone()
    };
    let mut handles = Vec::new();
    for wanted in [&base, &other_name, &other_policy] {
        handles.push(net.checkout(wanted.clone(), Plan::Connect).await.unwrap());
    }
    assert_eq!(net.dials(), 3);
    for (wanted, held) in [&base, &other_name, &other_policy]
        .into_iter()
        .zip(&handles)
    {
        let again = net.checkout(wanted.clone(), Plan::Fail).await.unwrap();
        assert!(Arc::ptr_eq(again.link(), held.link()));
    }
    // Epochs of one policy say nothing about links of another.
    let retired = net.pool.take_epochs_before(1, 1).await;
    assert_eq!(retired.len(), 1);
    assert!(Arc::ptr_eq(&retired[0], handles[2].link()));
    assert_eq!(net.pool.links().await.len(), 2);
    drop((retired, handles));
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

#[tokio::test(start_paused = true)]
async fn an_unused_link_is_evicted_and_the_next_checkout_dials() {
    let net = Net::new(small());
    let held = net
        .checkout(key(1, "peer.test"), Plan::Connect)
        .await
        .unwrap();
    tokio::time::sleep(IDLE * 3).await;
    assert!(!held.link().is_closed(), "a held link was evicted");
    let first = Arc::downgrade(held.link());
    drop(held);
    tokio::time::sleep(IDLE * 2).await;
    assert!(first.upgrade().unwrap().is_closed());
    let next = net
        .checkout(key(1, "peer.test"), Plan::Connect)
        .await
        .unwrap();
    assert!(first.upgrade().is_none(), "the evicted link is still held");
    assert_eq!(net.dials(), 2);
    assert_eq!(net.permits.available_permits(), LINKS - 1);
    drop(next);
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_dial_fails_its_caller_and_the_next_one_dials() {
    let net = Net::new(small());
    let failing = net.spawn(key(1, "peer.test"), Plan::Fail);
    settle().await;
    let next = net.spawn(key(1, "peer.test"), Plan::Connect);
    let last = net.spawn(key(1, "peer.test"), Plan::Fail);
    assert_eq!(failing.await.unwrap().unwrap_err(), PoolError::Timeout);
    let next = next.await.unwrap().unwrap();
    let last = last.await.unwrap().unwrap();
    assert!(Arc::ptr_eq(next.link(), last.link()));
    assert_eq!(net.dials(), 2);
    drop((next, last));
    net.pool.close(key(1, "peer.test")).await.unwrap();
    // With nobody waiting, a failure leaves nothing behind.
    let failed = net.checkout(key(2, "peer.test"), Plan::Fail).await;
    assert_eq!(failed.unwrap_err(), PoolError::Timeout);
    net.assert_reclaimed().await;
}

/// The first caller dials for all of them. When it goes away its dial goes
/// with it, and the others don't notice more than that.
#[tokio::test(start_paused = true)]
async fn cancelled_callers_strand_neither_the_dial_nor_the_line() {
    let net = Net::new(small());
    let first = net.spawn(key(1, "peer.test"), Plan::WhenReleased);
    settle().await;
    let second = net.spawn(key(1, "peer.test"), Plan::Connect);
    let third = net.spawn(key(1, "peer.test"), Plan::Connect);
    settle().await;
    assert_eq!(net.dials(), 1);
    // One that waits leaves the dial alone.
    second.abort();
    settle().await;
    assert_eq!(net.dialing.load(Ordering::SeqCst), 1);
    first.abort();
    let third = third.await.unwrap().unwrap();
    assert_eq!(net.dials(), 2);
    assert_eq!(net.permits.available_permits(), LINKS - 1);
    drop(third);
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_a_dial_ends_it_and_everyone_who_waits() {
    let net = Net::new(small());
    let callers: Vec<_> = (0..3)
        .map(|_| net.spawn(key(1, "peer.test"), Plan::Connect))
        .collect();
    settle().await;
    assert_eq!(net.dialing.load(Ordering::SeqCst), 1);
    net.pool.shutdown().await.unwrap();
    for caller in callers {
        assert_eq!(caller.await.unwrap().unwrap_err(), PoolError::Cancelled);
    }
    assert_eq!(net.dials(), 1);
    let late = net.checkout(key(1, "peer.test"), Plan::Connect).await;
    assert_eq!(late.unwrap_err(), PoolError::Cancelled);
    net.assert_reclaimed().await;
}

/// A dial that does not notice the shutdown and succeeds after it.
#[tokio::test(start_paused = true)]
async fn a_late_success_is_closed_joined_and_not_pooled() {
    let net = Net::new(small());
    let caller = net.spawn(key(1, "peer.test"), Plan::WhenReleased);
    settle().await;
    net.pool.shutdown().await.unwrap();
    assert_eq!(net.permits.available_permits(), LINKS - 1);
    net.release.notify_one();
    assert_eq!(caller.await.unwrap().unwrap_err(), PoolError::Cancelled);
    assert_eq!(alive_tasks(), 1, "only the pool's own task may be left");
    assert_eq!(net.connected.load(Ordering::SeqCst), 0);
    net.assert_reclaimed().await;
}

#[tokio::test(start_paused = true)]
async fn a_link_that_ended_before_its_dial_did_is_not_pooled() {
    let net = Net::new(small());
    let ended = net.checkout(key(1, "peer.test"), Plan::EndAtOnce).await;
    assert_eq!(ended.unwrap_err(), PoolError::LinkClosed);
    assert_eq!(net.connected.load(Ordering::SeqCst), 0);
    net.assert_reclaimed().await;
}

/// Eviction claimed the link but the transport task has yet to close it.
async fn claim_before_close(link: &FakeLink) {
    IdleEviction::new(link.usage.clone(), Duration::from_millis(100))
        .claimed()
        .await;
    assert!(!link.is_closed());
}

#[tokio::test(start_paused = true)]
async fn a_dial_claimed_before_installation_releases_the_turn_and_permit() {
    let net = Net::new(small());
    let to = key(1, "peer.test");
    let request = Request {
        key: to.clone(),
        any_link: false,
        admission: Fake::default(),
        deadline: Instant::now() + DIAL,
    };
    let result = net
        .pool
        .checkout(request, |dial| async {
            let link = FakeLink::new(dial, net.cancel.child_token(), 0);
            claim_before_close(&link).await;
            Ok::<_, PoolError>(link)
        })
        .await;
    assert_eq!(result.unwrap_err(), PoolError::LinkClosed);
    assert_eq!(net.connected.load(Ordering::SeqCst), 0);
    let next = net.checkout(to, Plan::Connect).await.unwrap();
    assert_eq!(net.connected.load(Ordering::SeqCst), 1);
    drop(next);
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

/// A caller that still holds a link says nothing about whether it works.
#[tokio::test(start_paused = true)]
async fn a_held_link_that_ended_is_not_handed_out_again() {
    let net = Net::new(small());
    let to = key(1, "peer.test");
    // Its transport ended, or this side closed it and it has yet to end.
    let ends: [fn(&FakeLink); 2] = [
        |link| link.closed.store(true, Ordering::SeqCst),
        |link| link.cancel.cancel(),
    ];
    for end in ends {
        let held = net.checkout(to.clone(), Plan::Connect).await.unwrap();
        end(held.link());
        let next = net.checkout(to.clone(), Plan::Connect).await.unwrap();
        assert!(!Arc::ptr_eq(next.link(), held.link()));
        drop((held, next));
        net.pool.close(to.clone()).await.unwrap();
    }
    assert_eq!(net.dials(), 4);
    net.assert_reclaimed().await;
}

/// When requests are spread and identities change, what happens under one
/// policy leaves the links of another to the same address alone.
#[tokio::test(start_paused = true)]
async fn policies_spread_drain_and_retire_by_themselves() {
    let net = Net::new(PoolLimits {
        spread: true,
        ..limits()
    });
    let at = |policy| Key {
        policy,
        ..key(1, "peer.test")
    };
    let numbers = Arc::new(AtomicUsize::new(0));
    let any = |policy| {
        let (net, numbers) = (net.clone(), numbers.clone());
        async move {
            let request = Request {
                key: at(policy),
                any_link: true,
                admission: Fake::default(),
                deadline: Instant::now() + DIAL,
            };
            let dial = |dial: Dial<FakeAdapter>| {
                numbers.store(dial.key.link, Ordering::SeqCst);
                net.dial(dial, Plan::Connect)
            };
            net.pool.checkout(request, dial).await.unwrap().handle
        }
    };
    let fill = |link: &Handle<FakeLink>| {
        let streams = Arc::clone(link.link().usage().streams());
        let all = u32::try_from(limits().max_streams_per_link).unwrap();
        streams.try_acquire_many_owned(all).unwrap()
    };
    // Policy 0 has two full links. Those of policy 1 are counted from the
    // start, and have nothing to do with them.
    let zero = [any(0).await];
    let mut requests = vec![fill(&zero[0])];
    let zero = [zero[0].clone(), any(0).await];
    requests.push(fill(&zero[1]));
    assert_eq!(numbers.load(Ordering::SeqCst), 1);
    let one = [any(1).await];
    assert_eq!(numbers.load(Ordering::SeqCst), 0);
    requests.push(fill(&one[0]));
    let one = [one[0].clone(), any(1).await];
    assert_eq!(numbers.load(Ordering::SeqCst), 1);
    assert_eq!(net.dials(), 4);

    // A newer identity of policy 1 drains its own links only.
    let newer = Fake {
        epoch: 1,
        min_epoch: 0,
    };
    let successor = net.checkout_as(at(1), Plan::Connect, newer).await.unwrap();
    assert_eq!(successor.link().epoch, 1);
    settle().await;
    assert!(one[1].link().is_closed() && !one[0].link().is_closed());
    assert!(zero.iter().all(|it| !it.link().is_closed()));
    let kept = net.checkout(at(0), Plan::Fail).await.unwrap();
    assert!(Arc::ptr_eq(kept.link(), zero[0].link()));

    // Nor does retiring the identities of policy 0 end what policy 1 drains.
    let retired = net.pool.take_epochs_before(0, 1).await;
    assert_eq!(retired.len(), 2);
    assert!(retired.iter().all(|it| !Arc::ptr_eq(it, one[0].link())));
    drop((requests, retired, zero, one, successor, kept));
    net.pool.shutdown().await.unwrap();
    drop(net);
    tokio::time::sleep(END * 2).await;
    assert_eq!(alive_tasks(), 0);
}

/// Neither a link made beside the pooled one can bring a closed one in.
#[tokio::test(start_paused = true)]
async fn a_link_made_beside_the_pooled_one_replaces_it_only_while_it_is_open() {
    let net = Net::new(small());
    let to = key(1, "peer.test");
    let pooled = net.checkout(to.clone(), Plan::Connect).await.unwrap();
    pooled.link().silent.store(true, Ordering::SeqCst);
    let beside = |permit| Dial {
        key: to.clone(),
        epoch: 0,
        begin_with: 0,
        peer_closes: false,
        deadline: Instant::now() + DIAL,
        permit,
    };
    let make = |permit| FakeLink::new(beside(permit), net.cancel.child_token(), 0);
    let claimed = make(net.pool.spare_permit().unwrap());
    claim_before_close(&claimed).await;
    assert!(
        net.pool
            .replace_silent(to.clone(), claimed.clone())
            .await
            .is_none()
    );
    assert!(claimed.is_closed());
    assert_eq!(claimed.usage.handles(), 0);
    assert!(!pooled.link().usage.is_retired());
    drop(claimed);
    let closed = make(net.pool.spare_permit().unwrap());
    closed.close();
    assert!(net.pool.replace_silent(to.clone(), closed).await.is_none());
    let revoked = make(net.pool.spare_permit().unwrap());
    revoked.install_allowed.store(false, Ordering::SeqCst);
    assert!(
        net.pool
            .replace_silent(to.clone(), revoked.clone())
            .await
            .is_none()
    );
    assert!(revoked.is_closed());
    drop(revoked);
    assert!(!pooled.link().is_closed());
    let open = make(net.pool.spare_permit().unwrap());
    let taken = net.pool.replace_silent(to.clone(), open).await.unwrap();
    let next = net.checkout(to.clone(), Plan::Fail).await.unwrap();
    assert!(Arc::ptr_eq(next.link(), taken.link()));
    assert_eq!(net.pool.draining(), 1);
    // What the silent link carried ends there, and then so does the link.
    // Its permit comes back with the last handle to it.
    settle().await;
    assert!(pooled.link().is_closed());
    assert_eq!(net.permits.available_permits(), LINKS - 2);
    drop((pooled, taken, next));
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

#[tokio::test(start_paused = true)]
async fn the_line_behind_a_dial_is_bounded_and_gives_places_back() {
    let net = Net::new(PoolLimits {
        max_waiters: 2,
        ..small()
    });
    let to = || key(1, "peer.test");
    let dialer = net.spawn(to(), Plan::WhenReleased);
    settle().await;
    let mut line = Vec::new();
    for _ in 0..2 {
        line.push(net.spawn(to(), Plan::Connect));
        settle().await;
    }
    for _ in 0..3 {
        let refused = net.checkout(to(), Plan::Connect).await;
        assert_eq!(refused.unwrap_err(), PoolError::Capacity);
    }
    line.remove(0).abort();
    settle().await;
    line.push(net.spawn(to(), Plan::Connect));
    settle().await;
    let refused = net.checkout(to(), Plan::Connect).await;
    assert_eq!(refused.unwrap_err(), PoolError::Capacity);
    net.release.notify_one();
    let first = dialer.await.unwrap().unwrap();
    for caller in line {
        let handle = caller.await.unwrap().unwrap();
        assert!(Arc::ptr_eq(handle.link(), first.link()));
    }
    assert_eq!(net.dials(), 1);
    drop(first);
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

/// A dial holds the permit of the link it makes, so both share one bound.
#[tokio::test(start_paused = true)]
async fn destinations_dials_and_live_links_are_bounded() {
    let net = Net::new(small());
    let callers: Vec<_> = (0..10)
        .map(|port| net.spawn(key(port, "peer.test"), Plan::Connect))
        .collect();
    let mut handles = Vec::new();
    let mut refused = 0;
    for caller in callers {
        match caller.await.unwrap() {
            Ok(handle) => handles.push(handle),
            Err(error) => {
                assert_eq!(error, PoolError::Capacity);
                refused += 1;
            }
        }
    }
    assert_eq!((handles.len(), refused), (LINKS, 10 - LINKS));
    assert_eq!(net.most_dialing.load(Ordering::SeqCst), LINKS);
    drop(handles);
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;

    let net = Net::new(PoolLimits {
        max_destinations: 1,
        ..small()
    });
    let only = net
        .checkout(key(1, "peer.test"), Plan::Connect)
        .await
        .unwrap();
    let started = Instant::now();
    let refused = net.checkout(key(2, "peer.test"), Plan::Connect).await;
    assert_eq!(refused.unwrap_err(), PoolError::Capacity);
    assert_eq!(started.elapsed(), Duration::ZERO);
    drop(only);
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

#[tokio::test(start_paused = true)]
async fn a_newer_identity_drains_the_link_and_a_refused_one_is_replaced() {
    let net = Net::new(PoolLimits {
        max_draining: 1,
        ..small()
    });
    let newer = Fake {
        epoch: 1,
        min_epoch: 0,
    };
    let old = net
        .checkout(key(1, "peer.test"), Plan::Connect)
        .await
        .unwrap();
    let request = Arc::clone(old.link().usage().streams());
    let request = request.try_acquire_owned().unwrap();
    let other = net
        .checkout(key(2, "peer.test"), Plan::Connect)
        .await
        .unwrap();
    let new = net
        .checkout_as(key(1, "peer.test"), Plan::Connect, newer)
        .await
        .unwrap();
    assert_eq!((old.link().epoch, new.link().epoch), (0, 1));
    assert_eq!(net.pool.draining(), 1);
    assert!(!old.link().is_closed(), "its request was cut off");
    // No more may drain now, so the other peer's link stays in use.
    let kept = net
        .checkout_as(key(2, "peer.test"), Plan::Fail, newer)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(kept.link(), other.link()));

    // One that is no longer trusted is not handed out, bound or no bound.
    let strict = Fake {
        epoch: 1,
        min_epoch: 1,
    };
    let trusted = net
        .checkout_as(key(2, "peer.test"), Plan::Connect, strict)
        .await
        .unwrap();
    assert_eq!(trusted.link().epoch, 1);
    assert!(other.link().is_closed());
    assert_eq!(net.pool.draining(), 1);
    assert!(!other.link().usage().drained_by_pool());
    assert!(!old.link().usage().drained_by_pool());
    drop(request);
    settle().await;
    assert!(old.link().is_closed(), "a drained link stayed open");
    assert!(old.link().usage().drained_by_pool());
    let nothing = Fake {
        epoch: 1,
        min_epoch: 2,
    };
    assert_eq!(net.pool.close_refused(nothing).await, Ok(2));
    assert!(new.link().is_closed() && trusted.link().is_closed());
    drop((old, other, new, kept, trusted));
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

#[tokio::test(start_paused = true)]
async fn a_replacement_drains_slow_work_while_cancelled_waiter_and_shutdown_dial_are_bounded() {
    let max_links = 3;
    let net = Net::new(PoolLimits {
        max_links,
        max_draining: 1,
        ..limits()
    });
    let to = key(1, "peer.test");
    let old = net.checkout(to.clone(), Plan::Connect).await.unwrap();

    let stream = old
        .link()
        .usage()
        .streams()
        .clone()
        .try_acquire_owned()
        .unwrap();
    let (finish_stream, wait_for_finish) = oneshot::channel();
    let completions = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::clone(&completions);
    let admitted = tokio::spawn(async move {
        let _stream = stream;
        wait_for_finish
            .await
            .expect("test releases the admitted stream");
        recorded.fetch_add(1, Ordering::SeqCst);
    });

    let newer = Fake {
        epoch: 1,
        min_epoch: 0,
    };
    let replacing_net = net.clone();
    let replacing_key = to.clone();
    let replacing = tokio::spawn(async move {
        replacing_net
            .checkout_as(replacing_key, Plan::WhenReleased, newer)
            .await
    });
    settle().await;
    assert_eq!(net.dials(), 2);
    assert_eq!(net.pool.draining(), 1);
    assert!(!old.link().is_closed(), "the admitted stream was cut off");

    let cancelled_net = net.clone();
    let cancelled_key = to.clone();
    let cancelled = tokio::spawn(async move {
        cancelled_net
            .checkout_as(cancelled_key, Plan::Connect, newer)
            .await
    });
    settle().await;
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());

    let waiting_net = net.clone();
    let waiting_key = to.clone();
    let waiting = tokio::spawn(async move {
        waiting_net
            .checkout_as(waiting_key, Plan::Connect, newer)
            .await
    });
    settle().await;
    assert_eq!(net.dials(), 2, "waiters share the outstanding replacement");

    net.release.notify_one();
    let replacement = replacing.await.unwrap().unwrap();
    let waiting = waiting.await.unwrap().unwrap();
    assert!(Arc::ptr_eq(replacement.link(), waiting.link()));
    assert_eq!(replacement.link().epoch, 1);
    assert_eq!(net.pool.draining(), 1);
    assert!(!old.link().is_closed(), "the admitted stream was cut off");
    assert_eq!(completions.load(Ordering::SeqCst), 0);

    // The retiring link, its replacement and one unrelated in-flight dial
    // fill the configured bound. No fourth link permit can be issued.
    let late = net.spawn(key(2, "late.test"), Plan::WhenReleased);
    settle().await;
    assert_eq!(net.dials(), 3);
    assert_eq!(net.dialing.load(Ordering::SeqCst), 1);
    assert_eq!(net.permits.available_permits(), 0);
    assert_eq!(
        net.pool
            .link_permit(Instant::now() + DIAL)
            .await
            .unwrap_err(),
        PoolError::Capacity
    );
    assert_eq!(net.dials(), 3);

    finish_stream
        .send(())
        .expect("admitted stream is still held");
    admitted.await.unwrap();
    assert_eq!(completions.load(Ordering::SeqCst), 1);
    settle().await;
    tokio::time::advance(END * 2).await;
    settle().await;
    assert!(old.link().is_closed(), "the drained link stayed open");
    drop(old);
    assert_eq!(net.permits.available_permits(), 1);

    // This dialer deliberately ignores cancellation. Its late success must
    // be closed and joined, without being recorded as a pooled connection.
    net.pool.shutdown().await.unwrap();
    assert!(replacement.link().is_closed());
    assert!(net.pool.links().await.is_empty());
    net.release.notify_one();
    assert_eq!(late.await.unwrap().unwrap_err(), PoolError::Cancelled);
    assert_eq!(net.connected.load(Ordering::SeqCst), 2);
    assert!(net.pool.links().await.is_empty());
    assert_eq!(completions.load(Ordering::SeqCst), 1);

    drop((replacement, waiting));
    let permits = Arc::clone(&net.permits);
    drop(net);
    tokio::time::sleep(END * 2).await;
    assert_eq!(permits.available_permits(), max_links);
    assert_eq!(alive_tasks(), 0, "a link or pool task is left");
}

/// A peer that takes no more requests on a link gets another one, while the
/// link finishes what it has. The dialer is told, so it can say why it failed.
#[tokio::test(start_paused = true)]
async fn a_link_whose_peer_refuses_requests_gets_a_successor() {
    let net = Net::new(small());
    let to = key(1, "peer.test");
    let old = net.checkout(to.clone(), Plan::Connect).await.unwrap();
    let request = Arc::clone(old.link().usage().streams());
    let request = request.try_acquire_owned().unwrap();
    old.link().refuses.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        let wanted = Request {
            key: to.clone(),
            any_link: false,
            admission: Fake::default(),
            deadline: Instant::now() + DIAL,
        };
        let told = net.pool.checkout(wanted, |dial| async move {
            assert!(dial.peer_closes);
            Err(PoolError::Timeout)
        });
        assert_eq!(told.await.unwrap_err(), PoolError::Timeout);
    }
    let new = net.checkout(to, Plan::Connect).await.unwrap();
    assert!(!Arc::ptr_eq(new.link(), old.link()));
    assert!(!old.link().is_closed());
    drop((request, old, new));
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

#[tokio::test(start_paused = true)]
async fn a_better_carrier_takes_new_requests_and_leaves_the_old_ones_alone() {
    let net = Net::new(small());
    let to = key(1, "peer.test");
    let request = |any_link| Request {
        key: to.clone(),
        any_link,
        admission: Fake::default(),
        deadline: Instant::now() + DIAL,
    };
    let link = |dial, rank| FakeLink::new(dial, net.cancel.child_token(), rank);
    let dial = |dial| {
        let link = link(dial, 1);
        async move { Ok::<_, PoolError>(link) }
    };
    let worse = net.pool.checkout(request(false), dial).await.unwrap();
    assert!(!worse.try_better, "only a reused link is worth it");
    let again = net.pool.checkout(request(true), dial).await.unwrap();
    assert!(again.try_better);
    let made = |permit, rank| {
        let dial = Dial {
            key: to.clone(),
            epoch: 0,
            begin_with: 0,
            peer_closes: false,
            deadline: Instant::now() + DIAL,
            permit,
        };
        link(dial, rank)
    };
    let claimed = made(net.pool.spare_permit().unwrap(), 0);
    claim_before_close(&claimed).await;
    assert!(!net.pool.prefer(to.clone(), claimed.clone()).await);
    assert!(claimed.is_closed());
    assert_eq!(claimed.usage.handles(), 0);
    assert!(!worse.handle.link().usage.is_retired());
    drop(claimed);
    let same = made(net.pool.spare_permit().unwrap(), 1);
    assert!(!net.pool.prefer(to.clone(), same).await);
    let revoked = made(net.pool.spare_permit().unwrap(), 0);
    revoked.install_allowed.store(false, Ordering::SeqCst);
    assert!(!net.pool.prefer(to.clone(), revoked.clone()).await);
    assert!(revoked.is_closed());
    drop(revoked);
    let better = made(net.pool.spare_permit().unwrap(), 0);
    assert!(net.pool.prefer(to.clone(), better.clone()).await);
    let next = net.pool.checkout(request(false), dial).await.unwrap();
    assert!(Arc::ptr_eq(next.handle.link(), &better));
    settle().await;
    assert!(worse.handle.link().is_closed());
    // A completed drain remains known until the caller retires its epoch.
    assert_eq!(net.pool.take_epochs_before(0, 1).await.len(), 2);
    drop((worse, again, better, next));
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

/// A preferred successor retires stale handles, wakes queued opens with a
/// pre-dispatch refusal, and lets one admitted stream drain without exceeding
/// the pool's replacement overlap bound.
#[tokio::test(start_paused = true)]
async fn preferred_carrier_retires_old_handles_and_drains_admitted_streams() {
    let net = Net::new(PoolLimits {
        max_streams_per_link: 1,
        max_draining: 1,
        ..small()
    });
    let to = key(1, "peer.test");
    let request = || Request {
        key: to.clone(),
        any_link: false,
        admission: Fake::default(),
        deadline: Instant::now() + DIAL,
    };
    let old = net
        .pool
        .checkout(request(), |dial| {
            let old = FakeLink::with_streams(dial, net.cancel.child_token(), 2, 1);
            async move { Ok::<_, PoolError>(old) }
        })
        .await
        .unwrap()
        .handle;
    let old_link = Arc::clone(old.link());

    // This open won admission before retirement and holds the only stream
    // permit while representing a slow in-flight request.
    let slow = fake_open(old.clone()).await.unwrap();
    let retained_open = tokio::spawn(fake_open(old.clone()));
    let queued_open = tokio::spawn(fake_open(old.clone()));
    settle().await;
    assert!(!retained_open.is_finished());
    assert!(!queued_open.is_finished());

    let make = |rank| {
        let dial = Dial {
            key: to.clone(),
            epoch: 0,
            begin_with: 0,
            peer_closes: false,
            deadline: Instant::now() + DIAL,
            permit: net.pool.spare_permit().unwrap(),
        };
        FakeLink::with_streams(dial, net.cancel.child_token(), rank, 1)
    };
    let successor = make(1);
    let drain_deadline = Instant::now() + DRAIN;
    assert!(net.pool.prefer(to.clone(), Arc::clone(&successor)).await);
    assert!(old_link.usage().is_retired());
    assert_eq!(net.pool.draining(), 1);
    assert!(
        !old_link.is_closed(),
        "the admitted slow stream was cut off"
    );
    assert!(matches!(
        retained_open.await.unwrap(),
        Err(FakeOpenError::Retired)
    ));
    assert!(matches!(
        queued_open.await.unwrap(),
        Err(FakeOpenError::Retired)
    ));

    // The drain slot is occupied until the predecessor ends. A still better
    // offer is closed, and the installed successor remains available.
    let refused = make(0);
    assert!(!net.pool.prefer(to.clone(), Arc::clone(&refused)).await);
    assert!(refused.is_closed());
    let next = net
        .pool
        .checkout(request(), |_| async {
            Err::<Arc<FakeLink>, _>(PoolError::Timeout)
        })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(next.handle.link(), &successor));

    let until_deadline = drain_deadline.duration_since(Instant::now());
    assert!(until_deadline > Duration::from_millis(1));
    tokio::time::advance(until_deadline - Duration::from_millis(1)).await;
    settle().await;
    assert!(!old_link.is_closed(), "the admitted stream ended early");
    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert!(
        old_link.is_closed(),
        "the stalled predecessor outlived its deadline"
    );
    assert!(!old_link.usage().drained_by_pool());
    drop(slow);
    drop((old, old_link, next, successor, refused));
    net.pool.shutdown().await.unwrap();
    net.assert_reclaimed().await;
}

#[test]
fn limits_that_hand_out_nothing_are_refused() {
    assert_eq!(limits().validate(), Ok(()));
    let wrong = [
        PoolLimits {
            max_destinations: 0,
            ..limits()
        },
        PoolLimits {
            max_links: 0,
            ..limits()
        },
        PoolLimits {
            reserved_links: 16,
            ..limits()
        },
        PoolLimits {
            max_streams_per_link: 0,
            ..limits()
        },
        PoolLimits {
            max_streams_per_link: 1,
            spread: true,
            ..limits()
        },
        PoolLimits {
            drain_timeout: Duration::ZERO,
            ..limits()
        },
    ];
    for limits in wrong {
        assert_eq!(limits.validate(), Err(PoolError::InvalidLimits));
    }
}
