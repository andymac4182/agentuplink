//! A port for sealed connections that is closed until an app asks for it.
//!
//! At a café strangers find a port that is always open, and can keep the
//! machine busy there.  So an app comes in by the relay first and asks in its
//! hello, which nobody else can read.  The machine then listens where that app
//! may be, at a port that the system picks, and closes it when nobody uses it.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};

use futures_util::future::{BoxFuture, join_all, select_all};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    time::{Instant, Interval, MissedTickBehavior, interval, timeout_at},
};
use tunnel_sealed::{Asked, DirectActivity, Machine, PortRequest};

use super::direct::{From, accept, is_shared, own_addresses};

/// For an app to come once it was told where.
const FOR_ONE_THAT_ASKED: Duration = Duration::from_secs(30);
/// After the last one left, for when it comes back.
const AFTER_THE_LAST: Duration = Duration::from_secs(300);
const LOOK: Duration = Duration::from_secs(1);
/// The computer slept, and may be anywhere now.
const SLEPT: Duration = Duration::from_secs(10);
/// Bound outstanding receipts separately from the machine's input queue.
const MAX_PENDING: usize = 16;

struct Port {
    at: SocketAddr,
    // Start polling a new socket for accepts only after a valid receipt.
    // An existing socket keeps its original deadline meanwhile.
    until: Option<Instant>,
    pending: usize,
    activity: Arc<DirectActivity>,
    // Dropping the port must close the socket before the owner returns.
    // A spawned task could retain it until cancellation was polled.
    accepting: BoxFuture<'static, ()>,
}

impl Port {
    fn keep(&mut self, now: Instant) -> bool {
        let Some(until) = &mut self.until else {
            return self.pending != 0;
        };
        if self.activity.used_since_last_check() {
            *until = now + AFTER_THE_LAST;
        }
        *until > now || !self.activity.close_if_idle()
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        // Stop further admissions before the accept loop aborts its tasks.
        self.activity.close();
    }
}

struct Delivery {
    // Identity, not address. The system can reuse a port after network loss.
    listeners: Vec<Arc<DirectActivity>>,
    flushed: Option<Instant>,
}

impl Delivery {
    fn settle(self, ports: &mut Vec<Port>) {
        ports.retain_mut(|port| {
            if !self
                .listeners
                .iter()
                .any(|id| Arc::ptr_eq(id, &port.activity))
            {
                return true;
            }
            port.pending -= 1;
            if let Some(at) = self.flushed
                && port.until.is_none_or(|until| at < until)
            {
                port.until = port.until.max(Some(at + FOR_ONE_THAT_ASKED));
            }
            // Drop the last unconfirmed binding immediately. Expire a
            // committed port only after settling the batch, so a cancellation
            // cannot discard a successful renewal collected with it.
            port.until.is_some() || port.pending != 0
        });
    }
}

struct Receipt {
    listeners: Vec<Arc<DirectActivity>>,
    flushed: oneshot::Receiver<Instant>,
    deadline: Instant,
}

impl Receipt {
    fn finish(self, flushed: Option<Instant>) -> Delivery {
        Delivery {
            listeners: self.listeners,
            flushed: flushed.filter(|at| *at < self.deadline),
        }
    }
}

/// Keep the receivers directly accessible. A wakeup may still be queued
/// when the owner has already selected another event.
#[derive(Default)]
struct Pending {
    receipts: Vec<Receipt>,
    // Simulate a preemption between two receiver reads in the real scan.
    #[cfg(test)]
    after_empty: Option<Box<dyn FnOnce(usize) + Send>>,
}

impl Pending {
    async fn next(&mut self) -> Option<Delivery> {
        let (first, deadline) = self
            .receipts
            .iter()
            .enumerate()
            .map(|(index, receipt)| (index, receipt.deadline))
            .min_by_key(|&(_, deadline)| deadline)?;
        let waiting = select_all(self.receipts.iter_mut().map(|receipt| &mut receipt.flushed));
        let ready = timeout_at(deadline, waiting)
            .await
            .ok()
            .map(|(result, index, _)| (index, result.ok()));
        let (index, flushed) =
            ready.unwrap_or_else(|| (first, self.receipts[first].flushed.try_recv().ok()));
        Some(self.receipts.swap_remove(index).finish(flushed))
    }

    /// If B is ready, A might have published before B but after we checked
    /// A. Rescan before settling either. Each extra pass has fewer slots
    /// and uses the original cutoff. With 16 slots this takes at most 136
    /// nonblocking reads, even if a writer stalls.
    fn reconcile(&mut self, ports: &mut Vec<Port>, cutoff: Instant, selected: Option<Delivery>) {
        let mut ready = Vec::new();
        ready.extend(selected);
        while !self.receipts.is_empty() {
            let before = self.receipts.len();
            for index in (0..before).rev() {
                let receipt = &mut self.receipts[index];
                let flushed = match receipt.flushed.try_recv() {
                    Ok(at) => Some(at),
                    Err(oneshot::error::TryRecvError::Empty) if cutoff < receipt.deadline => {
                        #[cfg(test)]
                        if let Some(resume) = self.after_empty.take() {
                            resume(index);
                        }
                        continue;
                    }
                    Err(_) => None,
                };
                ready.push(self.receipts.swap_remove(index).finish(flushed));
            }
            if self.receipts.len() == before {
                break;
            }
        }
        // Order only the receipts collected in this batch. A timestamp
        // sampled by a preempted writer cannot reserve a place in it.
        ready.sort_unstable_by_key(|delivery| delivery.flushed);
        for delivery in ready {
            delivery.settle(ports);
        }
    }
}

enum Event {
    Check,
    Offer(PortRequest),
    Delivered(Delivery),
}

impl Event {
    async fn select(
        ports: &mut [Port],
        pending: &mut Pending,
        look: &mut Interval,
        asked: &mut mpsc::Receiver<PortRequest>,
    ) -> Option<Self> {
        let ready = ports.iter().any(|port| port.until.is_some());
        let accepting = ports.iter_mut().filter(|port| port.until.is_some());
        tokio::select! {
            biased;
            Some(delivery) = pending.next() => Some(Self::Delivered(delivery)),
            _ = look.tick() => Some(Self::Check),
            _ = join_all(accepting.map(|port| &mut port.accepting)), if ready => None,
            next = asked.recv() => next.map(Self::Offer),
        }
    }

    async fn apply(
        self,
        ports: &mut Vec<Port>,
        pending: &mut Pending,
        machine: &Arc<Machine>,
        own_addresses: impl Fn() -> Vec<IpAddr>,
    ) {
        if let Self::Delivered(delivery) = self {
            pending.reconcile(ports, Instant::now(), Some(delivery));
            return;
        }
        let own = (matches!(self, Self::Check) && !ports.is_empty()).then(&own_addresses);
        // A tick and a fresh ask both freeze expiry before the scan.
        // A writer that has only sampled its clock cannot delay expiry.
        let now = Instant::now();
        pending.reconcile(ports, now, None);
        ports.retain_mut(|port| {
            own.as_ref().is_none_or(|ips| ips.contains(&port.at.ip())) && port.keep(now)
        });
        if let Self::Offer(request) = self {
            offer(ports, pending, request, machine, own_addresses).await;
        }
    }
}

/// Open ports as apps ask for them, and close them, until it is dropped.
pub(super) async fn serve(machine: &Arc<Machine>) {
    serve_at(machine, || own_addresses(true)).await;
}

pub(super) async fn serve_at(machine: &Arc<Machine>, own_addresses: impl Fn() -> Vec<IpAddr>) {
    serve_requests(machine, own_addresses, machine.requested_ports()).await;
}

async fn serve_requests(
    machine: &Arc<Machine>,
    own_addresses: impl Fn() -> Vec<IpAddr>,
    mut asked: mpsc::Receiver<PortRequest>,
) {
    let mut ports: Vec<Port> = Vec::new();
    let mut pending = Pending::default();
    let mut look = interval(LOOK);
    look.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut looked = SystemTime::now();
    while let Some(event) = Event::select(&mut ports, &mut pending, &mut look, &mut asked).await {
        // A relay request can arrive before the first timer tick after sleep.
        let now = SystemTime::now();
        if now.duration_since(looked).map_or(true, |gap| gap > SLEPT) {
            ports.clear();
            pending.receipts.clear();
        }
        looked = now;
        event
            .apply(&mut ports, &mut pending, machine, &own_addresses)
            .await;
    }
}

/// The channel only hands addresses to the writer. Until its receipt
/// arrives, a request earns no time on either new or existing listeners.
async fn offer(
    ports: &mut Vec<Port>,
    pending: &mut Pending,
    request: PortRequest,
    machine: &Arc<Machine>,
    own_addresses: impl FnOnce() -> Vec<IpAddr>,
) {
    let PortRequest {
        asked: Asked { here, answer },
        flushed,
        deadline,
    } = request;
    if answer.is_closed() || pending.receipts.len() >= MAX_PENDING || Instant::now() >= deadline {
        return;
    }
    let before = ports.len();
    let mut at = Vec::new();
    for own in own_addresses() {
        if !here.iter().any(|app| may_be_near(*app, own)) {
            continue;
        }
        if let Some(port) = ports.iter().find(|port| port.at.ip() == own) {
            at.push(port.at);
        } else if let Some(port) = open(own, machine).await {
            at.push(port.at);
            ports.push(port);
        }
    }
    if Instant::now() >= deadline
        || answer
            .send(at.iter().map(ToString::to_string).collect())
            .is_err()
    {
        ports.truncate(before);
        return;
    }
    if at.is_empty() {
        return;
    }
    let mut listeners = Vec::new();
    for port in ports.iter_mut().filter(|port| at.contains(&port.at)) {
        port.pending += 1;
        listeners.push(port.activity.clone());
    }
    pending.receipts.push(Receipt {
        listeners,
        flushed,
        deadline,
    });
}

async fn open(own: IpAddr, machine: &Arc<Machine>) -> Option<Port> {
    // One that cannot be opened is none: the app goes on by the relay.
    let listener = TcpListener::bind((own, 0)).await.ok()?;
    let at = listener.local_addr().ok()?;
    let machine = machine.clone();
    let activity = Arc::new(DirectActivity::default());
    let visits = activity.clone();
    let accepting = async move { accept(&listener, From::Near, &machine, Some(&visits)).await };
    Some(Port {
        at,
        until: None,
        pending: 0,
        activity,
        accepting: Box::pin(accepting),
    })
}

/// Whether an app at `app` may be on a network where this machine has `own`.
/// Neither says how large its network is, so this is a guess, and a wrong one
/// opens a port for half a minute or leaves the app on the relay's way.  Never
/// at an address that the internet knows.
fn may_be_near(app: IpAddr, own: IpAddr) -> bool {
    match (app.to_canonical(), own.to_canonical()) {
        // Only the loopback fixtures supply these addresses. Discovery
        // excludes both families on a real machine.
        #[cfg(any(test, feature = "test-hooks"))]
        (app, own) if own.is_loopback() => app == own,
        (IpAddr::V4(app), IpAddr::V4(own)) => {
            (is_shared(app) && is_shared(own))
                || (own.is_private() || own.is_link_local())
                    && app.octets()[..2] == own.octets()[..2]
        }
        (IpAddr::V6(app), IpAddr::V6(own)) => {
            let network = |ip: Ipv6Addr, bits: u32| ip.to_bits() >> (128 - bits);
            // Tailscale's own has one for each computer.
            let tailscale = |ip| network(ip, 48) == 0xfd7a_115c_a1e0;
            own.is_unique_local()
                && ((tailscale(app) && tailscale(own)) || network(app, 64) == network(own, 64))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::Barrier,
    };
    use tokio_util::task::AbortOnDropHandle;
    use tunnel_connector::LoopbackOrigin;
    use tunnel_sealed::{
        Store,
        app::{AppKey, Connection, connect_and_ask, connect_websocket, empty},
    };

    use super::*;

    const HOST: &str = "desk--home.example.test";
    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const SOON: Duration = Duration::from_secs(20);

    async fn service() -> LoopbackOrigin {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(socket.read_u8().await?);
                    }
                    let answer =
                        b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    socket.write_all(answer).await
                });
            }
        });
        LoopbackOrigin::new("127.0.0.1", port).unwrap()
    }

    struct Desk {
        machine: Arc<Machine>,
        key: AppKey,
        addresses: tokio::sync::watch::Sender<Vec<IpAddr>>,
        checks: tokio::sync::watch::Receiver<u64>,
        _open: Option<AbortOnDropHandle<()>>,
        _home: tempfile::TempDir,
    }

    impl Desk {
        /// With an app that was let in.
        async fn new(opens: bool) -> Self {
            let home = tempfile::tempdir().unwrap();
            let store = Store::in_state(home.path());
            let machine = Machine::open(store.clone(), service().await, |_| {}).unwrap();
            machine.at(HOST).await.unwrap();
            let machine = Arc::new(machine);
            let key = AppKey::generate().unwrap();
            let (addresses, own) = tokio::sync::watch::channel(vec![HERE]);
            let (checked, checks) = tokio::sync::watch::channel(0);
            let open = opens.then(|| {
                let machine = machine.clone();
                AbortOnDropHandle::new(tokio::spawn(async move {
                    // Not every computer that runs this is on a network.
                    serve_at(&machine, || {
                        checked.send_modify(|tick| *tick += 1);
                        own.borrow().clone()
                    })
                    .await;
                }))
            });
            let desk = Self {
                machine,
                key,
                addresses,
                checks,
                _open: open,
                _home: home,
            };
            let invite = store.invite(SOON).unwrap().unwrap();
            assert!(invite.direct.is_empty());
            let (near, far) = tokio::io::duplex(1 << 16);
            desk.carry(far);
            let machine = desk.machine.fingerprint();
            let invite = Some((&invite, "Phone"));
            let app = connect_websocket(near, HOST, machine, &desk.key, invite, None).await;
            ask(&mut app.unwrap()).await.unwrap();
            desk
        }

        /// As a relay does.
        fn carry(&self, far: tokio::io::DuplexStream) {
            let machine = self.machine.clone();
            tokio::spawn(async move { machine.serve_websocket(far, HOST).await });
        }

        /// By the relay, asking for the direct way.
        async fn asks(&self, here: &[IpAddr]) -> Connection {
            let (near, far) = tokio::io::duplex(1 << 16);
            self.carry(far);
            let machine = self.machine.fingerprint();
            let app = connect_and_ask(near, HOST, machine, &self.key, here).await;
            let mut app = app.unwrap();
            ask(&mut app).await.unwrap();
            app
        }

        async fn comes(&self, at: &str) -> std::io::Result<Connection> {
            let machine = self.machine.fingerprint();
            let socket = TcpStream::connect(at).await?;
            let mut app = connect_websocket(socket, at, machine, &self.key, None, None).await?;
            ask(&mut app).await?;
            Ok(app)
        }

        /// Advance the production timers between real connections. Wait
        /// until the owner actually checks its addresses on the next tick.
        async fn after(&self, by: Duration) {
            let mut checks = self.checks.clone();
            checks.borrow_and_update();
            tokio::time::pause();
            tokio::time::advance(by).await;
            tokio::time::resume();
            tokio::time::timeout(LOOK * 2, checks.changed())
                .await
                .unwrap()
                .unwrap();
        }
    }

    async fn ask(app: &mut Connection) -> std::io::Result<()> {
        let request = http::Request::get("http://127.0.0.1/")
            .body(empty())
            .unwrap();
        app.send(request).await.map(|_| ())
    }

    async fn closed(at: &str) {
        let error = TcpStream::connect(at)
            .await
            .expect_err("listener stayed open");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn a_port_opens_for_an_app_that_asks_and_closes_after_it() {
        let (desk, own) = (Desk::new(true).await, HERE);
        // Asked for by an app on another network, or by none, it stays shut.
        for here in [&["203.0.113.9".parse().unwrap()][..], &[]] {
            let app = desk.asks(here).await;
            assert_eq!(
                (app.direct(), app.direct_is_passing()),
                (Some(&[][..]), false)
            );
        }
        let by_relay = desk.asks(&[own]).await;
        assert!(by_relay.direct_is_passing());
        let [at] = by_relay.direct().unwrap() else {
            panic!("{:?}", by_relay.direct());
        };
        assert_eq!(at.parse::<SocketAddr>().unwrap().ip(), own);
        // Whoever asks meanwhile is told of the same one.
        assert_eq!(desk.asks(&[own]).await.direct(), by_relay.direct());

        let app = desk.comes(at).await.unwrap();
        assert_eq!(desk.machine.inside_directly(), 1);
        // For as long as somebody is there, and a while after.
        desk.after(Duration::from_secs(31)).await;
        let second = desk.comes(at).await.unwrap();
        // An app that came directly has no need to ask, and is told of none.
        assert_eq!(second.direct(), Some(&[][..]));
        drop((app, second));
        tokio::time::timeout(SOON, async {
            while desk.machine.inside_directly() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        desk.after(LOOK).await;
        desk.after(Duration::from_secs(297)).await;
        drop(TcpStream::connect(at).await.unwrap());
        desk.after(LOOK * 4).await;
        closed(at).await;
        // The next one that asks has another.
        let again = desk.asks(&[own]).await;
        let at = &again.direct().unwrap()[0];
        // A further offer renews it. Merely establishing TCP does not.
        desk.after(Duration::from_secs(28)).await;
        assert_eq!(desk.asks(&[own]).await.direct(), again.direct());
        desk.after(Duration::from_secs(28)).await;
        drop(TcpStream::connect(at).await.unwrap());
        desk.after(LOOK * 3).await;
        closed(at).await;
    }

    /// Started without it, the machine says nothing of other ways.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_app_that_asks_in_vain_goes_on_by_the_relay() {
        let desk = Desk::new(false).await;
        let app = desk.asks(&[HERE]).await;
        assert_eq!(
            (app.direct(), app.direct_is_passing()),
            (Some(&[][..]), false)
        );
    }

    #[tokio::test]
    async fn a_busy_port_does_not_keep_an_unused_offer_open() {
        let desk = Desk::new(true).await;
        let both = [HERE, Ipv6Addr::LOCALHOST.into()];
        desk.addresses.send_replace(both.to_vec());
        let by_relay = desk.asks(&both).await;
        let offers = by_relay.direct().unwrap();
        let unused = &offers[0];
        let (busy, _extra) = match offers {
            // Both sockets belong to the same owner and offer.
            [_, second] => (second.clone(), None),
            // IPv4-only machines can still exercise the per-listener count.
            [_] => {
                assert!(TcpListener::bind((both[1], 0)).await.is_err());
                let mut other = open(HERE, &desk.machine).await.unwrap();
                let at = other.at.to_string();
                let extra = AbortOnDropHandle::new(tokio::spawn(async move {
                    (&mut other.accepting).await;
                }));
                (at, Some(extra))
            }
            _ => panic!("expected one port per loopback interface"),
        };
        assert_ne!(busy, *unused);
        let mut app = desk.comes(&busy).await.unwrap();
        desk.after(Duration::from_secs(31)).await;
        ask(&mut app).await.unwrap();
        closed(unused).await;
    }

    #[tokio::test]
    async fn losing_an_address_closes_even_a_busy_listener() {
        let desk = Desk::new(true).await;
        let by_relay = desk.asks(&[HERE]).await;
        let at = &by_relay.direct().unwrap()[0];
        let _app = desk.comes(at).await.unwrap();
        desk.addresses.send_replace(Vec::new());
        desk.after(LOOK * 2).await;
        closed(at).await;
        assert!(!desk.asks(&[HERE]).await.direct_is_passing());
    }

    fn request() -> (
        PortRequest,
        oneshot::Receiver<Vec<String>>,
        oneshot::Sender<Instant>,
    ) {
        let (answer, addresses) = oneshot::channel();
        let (receipt, flushed) = oneshot::channel();
        let asked = Asked {
            here: vec![HERE],
            answer,
        };
        let request = PortRequest {
            asked,
            flushed,
            deadline: Instant::now() + SOON,
        };
        (request, addresses, receipt)
    }

    async fn offered(
        ports: &mut Vec<Port>,
        pending: &mut Pending,
        machine: &Arc<Machine>,
    ) -> oneshot::Sender<Instant> {
        let (request, addresses, receipt) = request();
        offer(ports, pending, request, machine, || vec![HERE]).await;
        assert_eq!(addresses.await.unwrap(), [ports[0].at.to_string()]);
        receipt
    }

    #[tokio::test]
    async fn a_cancelled_request_neither_opens_nor_extends_a_port() {
        let desk = Desk::new(false).await;
        let (mut ports, mut pending) = (Vec::new(), Pending::default());
        let (asked, receiver, _receipt) = request();
        drop(receiver);
        offer(&mut ports, &mut pending, asked, &desk.machine, || {
            panic!("already gone")
        })
        .await;
        let (asked, receiver, _receipt) = request();
        offer(&mut ports, &mut pending, asked, &desk.machine, || {
            drop(receiver);
            vec![HERE]
        })
        .await;
        assert!(ports.is_empty() && pending.receipts.is_empty());
        let receipt = offered(&mut ports, &mut pending, &desk.machine).await;
        let now = Instant::now();
        receipt.send(now).unwrap();
        pending.next().await.unwrap().settle(&mut ports);
        let (asked, receiver, _receipt) = request();
        offer(&mut ports, &mut pending, asked, &desk.machine, || {
            drop(receiver);
            vec![HERE]
        })
        .await;
        assert_eq!(ports[0].until, Some(now + FOR_ONE_THAT_ASKED));
        assert!(pending.receipts.is_empty());
    }

    #[tokio::test]
    async fn a_disconnect_after_channel_delivery_does_not_create_or_renew_a_lease() {
        let desk = Desk::new(false).await;
        let (mut ports, mut pending) = (Vec::new(), Pending::default());
        let receipt = offered(&mut ports, &mut pending, &desk.machine).await;
        let at = ports[0].at.to_string();
        assert_eq!(ports[0].until, None);
        drop(receipt);
        pending.next().await.unwrap().settle(&mut ports);
        assert!(ports.is_empty());
        closed(&at).await;

        let receipt = offered(&mut ports, &mut pending, &desk.machine).await;
        let flushed = Instant::now();
        let expires = flushed + FOR_ONE_THAT_ASKED;
        receipt.send(flushed).unwrap();
        // Owner scheduling delay must not buy any extra time.
        tokio::time::pause();
        tokio::time::advance(LOOK).await;
        tokio::time::resume();
        pending.next().await.unwrap().settle(&mut ports);
        assert_eq!(ports[0].until, Some(expires));
        let at = ports[0].at.to_string();
        let renewal = offered(&mut ports, &mut pending, &desk.machine).await;
        assert_eq!(ports[0].until, Some(expires));
        drop(renewal);
        pending.next().await.unwrap().settle(&mut ports);
        assert_eq!(ports[0].until, Some(expires));
        ports.retain_mut(|port| port.keep(expires));
        assert!(ports.is_empty());
        closed(&at).await;
    }

    #[tokio::test]
    async fn overlapping_offers_keep_only_the_longest_committed_deadline() {
        let desk = Desk::new(false).await;
        for success_first in [true, false] {
            let (mut ports, mut pending) = (Vec::new(), Pending::default());
            let success = offered(&mut ports, &mut pending, &desk.machine).await;
            let failure = offered(&mut ports, &mut pending, &desk.machine).await;
            assert_eq!((ports.len(), ports[0].pending), (1, 2));
            let now = Instant::now();
            if success_first {
                success.send(now).unwrap();
                pending.next().await.unwrap().settle(&mut ports);
                drop(failure);
            } else {
                drop(failure);
                pending.next().await.unwrap().settle(&mut ports);
                assert_eq!(ports[0].until, None);
                success.send(now).unwrap();
            }
            pending.next().await.unwrap().settle(&mut ports);
            assert_eq!(
                (ports[0].pending, ports[0].until),
                (0, Some(now + FOR_ONE_THAT_ASKED))
            );

            let renewal = offered(&mut ports, &mut pending, &desk.machine).await;
            renewal.send(now + LOOK).unwrap();
            pending.next().await.unwrap().settle(&mut ports);
            assert_eq!(ports[0].until, Some(now + LOOK + FOR_ONE_THAT_ASKED));

            ports[0].until = Some(now + AFTER_THE_LAST);
            let renewal = offered(&mut ports, &mut pending, &desk.machine).await;
            renewal.send(now + LOOK * 2).unwrap();
            pending.next().await.unwrap().settle(&mut ports);
            assert_eq!(ports[0].until, Some(now + AFTER_THE_LAST));
        }
    }

    #[tokio::test]
    async fn outstanding_welcomes_are_bounded_and_a_full_queue_offers_no_port() {
        let desk = Desk::new(false).await;
        let (mut ports, mut pending) = (Vec::new(), Pending::default());
        let mut receipts = Vec::new();
        for _ in 0..MAX_PENDING {
            receipts.push(offered(&mut ports, &mut pending, &desk.machine).await);
        }
        let (extra, addresses, receipt) = request();
        offer(&mut ports, &mut pending, extra, &desk.machine, || {
            panic!("full")
        })
        .await;
        assert!(addresses.await.is_err() && receipt.is_closed());
        assert_eq!((ports.len(), pending.receipts.len()), (1, MAX_PENDING));
        drop(receipts);
        while let Some(delivery) = pending.next().await {
            delivery.settle(&mut ports);
        }
        assert!(ports.is_empty());
    }

    #[tokio::test]
    async fn renewal_uses_the_flush_time_even_when_the_owner_runs_at_expiry() {
        let desk = Desk::new(false).await;
        tokio::time::pause();
        for flush_first in [true, false] {
            let (mut ports, mut pending) = (Vec::new(), Pending::default());
            let first = offered(&mut ports, &mut pending, &desk.machine).await;
            let expires = Instant::now() + FOR_ONE_THAT_ASKED;
            first.send(Instant::now()).unwrap();
            pending.next().await.unwrap().settle(&mut ports);
            tokio::time::advance(FOR_ONE_THAT_ASKED - LOOK).await;
            let renewal = offered(&mut ports, &mut pending, &desk.machine).await;
            if !flush_first {
                tokio::time::advance(LOOK).await;
            }
            let flushed = Instant::now();
            renewal.send(flushed).unwrap();
            if flush_first {
                tokio::time::advance(LOOK).await;
            }
            // Both receipts are handled at the old deadline. Only the
            // one flushed strictly before it earned a renewal.
            assert_eq!(Instant::now(), expires);
            pending.next().await.unwrap().settle(&mut ports);
            ports.retain_mut(|port| port.keep(expires));
            if flush_first {
                assert_eq!(ports[0].until, Some(flushed + FOR_ONE_THAT_ASKED));
            } else {
                assert!(ports.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn tick_reconciles_a_renewal_after_selection() {
        renewal_after_selection(true).await;
    }

    #[tokio::test]
    async fn request_reconciles_a_renewal_after_selection() {
        renewal_after_selection(false).await;
    }

    async fn renewal_after_selection(tick: bool) {
        // Cross expiry within the machine's 500 ms address wait.
        const GAP: Duration = Duration::from_millis(100);
        let desk = Desk::new(false).await;
        tokio::time::pause();
        for timely in [true, false] {
            let (mut ports, mut pending) = (Vec::new(), Pending::default());
            let first = offered(&mut ports, &mut pending, &desk.machine).await;
            first.send(Instant::now()).unwrap();
            pending.next().await.unwrap().settle(&mut ports);
            let original = ports[0].activity.clone();
            let expires = ports[0].until.unwrap();
            tokio::time::advance(FOR_ONE_THAT_ASKED - GAP).await;

            // Leave another writer stalled throughout. It must neither
            // prevent reconciliation nor buy the old port more time.
            let stalled = offered(&mut ports, &mut pending, &desk.machine).await;
            let renewal = offered(&mut ports, &mut pending, &desk.machine).await;
            let (send, mut asked) = mpsc::channel(1);
            let mut look = interval(LOOK);
            let mut followup = None;
            if !tick {
                look.tick().await;
                let (ask, addresses, receipt) = request();
                send.try_send(ask).unwrap();
                followup = Some((addresses, receipt));
            }

            let selected = Barrier::new(2);
            let resume = Barrier::new(2);
            let owner = async {
                let event = Event::select(&mut ports, &mut pending, &mut look, &mut asked)
                    .await
                    .unwrap();
                assert!(matches!(
                    (&event, tick),
                    (Event::Check, true) | (Event::Offer(_), false)
                ));
                assert!(Instant::now() < expires);
                selected.wait().await;
                resume.wait().await;
                assert!(Instant::now() > expires);
                event
                    .apply(&mut ports, &mut pending, &desk.machine, || vec![HERE])
                    .await;
            };
            let writer = async {
                selected.wait().await;
                if !timely {
                    tokio::time::advance(GAP * 2).await;
                }
                let flushed = Instant::now();
                assert_eq!(flushed < expires, timely);
                renewal.send(flushed).unwrap();
                if timely {
                    tokio::time::advance(GAP * 2).await;
                }
                resume.wait().await;
                flushed
            };
            let ((), flushed) =
                tokio::time::timeout(LOOK * 5, async { tokio::join!(owner, writer) })
                    .await
                    .unwrap();

            if timely {
                assert_eq!(ports.len(), 1);
                assert!(!stalled.is_closed());
                assert!(Arc::ptr_eq(&original, &ports[0].activity));
                assert_eq!(ports[0].until, Some(flushed + FOR_ONE_THAT_ASKED));
            } else if tick {
                assert!(ports.is_empty());
            } else {
                // The new request gets a fresh provisional binding, even
                // if the system happens to reuse the same port number.
                assert_eq!(ports.len(), 1);
                assert!(!Arc::ptr_eq(&original, &ports[0].activity));
                assert_eq!(ports[0].until, None);
            }
            if let Some((mut addresses, _receipt)) = followup {
                assert_eq!(addresses.try_recv().unwrap(), [ports[0].at.to_string()]);
            }
            drop(pending);
            assert!(stalled.is_closed());
        }
    }

    #[tokio::test]
    async fn queued_renewals_follow_flush_order_across_the_old_deadline() {
        let desk = Desk::new(false).await;
        tokio::time::pause();
        let (mut ports, mut pending) = (Vec::new(), Pending::default());
        let first = offered(&mut ports, &mut pending, &desk.machine).await;
        first.send(Instant::now()).unwrap();
        pending.next().await.unwrap().settle(&mut ports);
        tokio::time::advance(FOR_ONE_THAT_ASKED - LOOK).await;
        // The first writer in the queue is the last to flush. Its offer
        // qualifies only because the other writer renewed the port first.
        let later = offered(&mut ports, &mut pending, &desk.machine).await;
        let earlier = offered(&mut ports, &mut pending, &desk.machine).await;
        earlier.send(Instant::now()).unwrap();
        tokio::time::advance(LOOK * 2).await;
        let flushed = Instant::now();
        later.send(flushed).unwrap();
        let event = Event::Delivered(pending.next().await.unwrap());
        event
            .apply(&mut ports, &mut pending, &desk.machine, || vec![HERE])
            .await;
        assert_eq!(ports[0].until, Some(flushed + FOR_ONE_THAT_ASKED));
        assert_eq!(ports[0].pending, 0);
    }

    #[tokio::test]
    async fn renewals_published_between_receiver_reads_extend_the_same_offer() {
        let desk = Desk::new(false).await;
        tokio::time::pause();
        let (mut ports, mut pending) = (Vec::new(), Pending::default());
        let first = offered(&mut ports, &mut pending, &desk.machine).await;
        let start = Instant::now();
        first.send(start).unwrap();
        pending.next().await.unwrap().settle(&mut ports);
        let original = ports[0].activity.clone();

        tokio::time::advance(Duration::from_millis(29_900)).await;
        // The scan runs backwards. Pause it after the empty read of A,
        // before it checks B. Model the writers' clocks during the pause.
        let b = offered(&mut ports, &mut pending, &desk.machine).await;
        let a = offered(&mut ports, &mut pending, &desk.machine).await;
        pending.after_empty = Some(Box::new(move |index| {
            assert_eq!(index, 1);
            a.send(start + Duration::from_millis(29_950)).unwrap();
            b.send(start + Duration::from_secs(32)).unwrap();
        }));
        Event::Check
            .apply(&mut ports, &mut pending, &desk.machine, || vec![HERE])
            .await;
        assert!(pending.after_empty.is_none());
        assert!(pending.receipts.is_empty());
        assert!(Arc::ptr_eq(&original, &ports[0].activity));
        assert_eq!(ports[0].pending, 0);
        assert_eq!(ports[0].until, Some(start + Duration::from_secs(62)));
    }

    #[tokio::test]
    async fn an_unpublished_sample_cannot_reserve_a_place_in_a_renewal_batch() {
        let desk = Desk::new(false).await;
        tokio::time::pause();
        for expire_first in [false, true] {
            let (mut ports, mut pending) = (Vec::new(), Pending::default());
            let first = offered(&mut ports, &mut pending, &desk.machine).await;
            let start = Instant::now();
            first.send(start).unwrap();
            pending.next().await.unwrap().settle(&mut ports);
            tokio::time::advance(Duration::from_millis(29_900)).await;
            let b = offered(&mut ports, &mut pending, &desk.machine).await;
            let a = offered(&mut ports, &mut pending, &desk.machine).await;
            // This request times out during the pause. Even the second
            // pass must use the cutoff from before the pause.
            let stalled = offered(&mut ports, &mut pending, &desk.machine).await;
            let cutoff = Instant::now();
            pending.receipts.last_mut().unwrap().deadline = cutoff + LOOK;
            tokio::time::advance(Duration::from_millis(50)).await;
            let sampled = Instant::now();
            // A stalls between sampling and sending. Only B is visible
            // when the owner resumes, so B misses the 30-second deadline.
            tokio::time::advance(Duration::from_millis(2_050)).await;
            b.send(Instant::now()).unwrap();
            pending.reconcile(&mut ports, cutoff, None);
            ports.retain_mut(|port| port.keep(cutoff));
            assert_eq!(ports[0].until, Some(start + FOR_ONE_THAT_ASKED));
            assert_eq!(ports[0].pending, 2);
            assert!(!stalled.is_closed());

            if expire_first {
                Event::Check
                    .apply(&mut ports, &mut pending, &desk.machine, || vec![HERE])
                    .await;
                assert!(ports.is_empty());
            }
            a.send(sampled).unwrap();
            Event::Check
                .apply(&mut ports, &mut pending, &desk.machine, || vec![HERE])
                .await;
            assert!(stalled.is_closed());
            assert!(pending.receipts.is_empty());
            if expire_first {
                assert!(ports.is_empty());
            } else {
                // A can still renew the live port. B is never reconsidered.
                assert_eq!(ports[0].until, Some(sampled + FOR_ONE_THAT_ASKED));
                assert_eq!(ports[0].pending, 0);
            }
        }
    }

    #[tokio::test]
    async fn a_pending_welcome_cannot_outlive_its_deadline_or_revive_an_expired_port() {
        let desk = Desk::new(false).await;
        let (mut ports, mut pending) = (Vec::new(), Pending::default());
        tokio::time::pause();
        let receipt = offered(&mut ports, &mut pending, &desk.machine).await;
        tokio::time::advance(SOON).await;
        pending.next().await.unwrap().settle(&mut ports);
        assert!(receipt.is_closed() && ports.is_empty());

        let receipt = offered(&mut ports, &mut pending, &desk.machine).await;
        receipt.send(Instant::now()).unwrap();
        pending.next().await.unwrap().settle(&mut ports);
        tokio::time::advance(FOR_ONE_THAT_ASKED - LOOK).await;
        let late = offered(&mut ports, &mut pending, &desk.machine).await;
        tokio::time::advance(LOOK).await;
        let now = Instant::now();
        ports.retain_mut(|port| port.keep(now));
        assert!(ports.is_empty());
        let replacement = offered(&mut ports, &mut pending, &desk.machine).await;
        late.send(now).unwrap();
        pending.next().await.unwrap().settle(&mut ports);
        assert_eq!((ports[0].pending, ports[0].until), (1, None));
        drop(replacement);
        pending.next().await.unwrap().settle(&mut ports);
        assert!(ports.is_empty());
    }

    #[tokio::test]
    async fn shutdown_closes_provisional_and_renewing_sockets_before_returning() {
        let desk = Desk::new(false).await;
        for renewing in [false, true] {
            let (send, requests) = mpsc::channel(1);
            let mut owner = Box::pin(serve_requests(&desk.machine, || vec![HERE], requests));
            let mut deliver = async || {
                let (asked, addresses, receipt) = request();
                send.try_send(asked).unwrap();
                let addresses = tokio::select! {
                    _ = &mut owner => panic!("owner stopped early"),
                    addresses = addresses => addresses.unwrap(),
                    _ = tokio::time::sleep(LOOK * 2) => panic!("no addresses"),
                };
                (addresses[0].clone(), receipt)
            };
            let (at, mut receipt) = deliver().await;
            if renewing {
                receipt.send(Instant::now()).unwrap();
                let (again, renewal) = deliver().await;
                assert_eq!(at, again);
                receipt = renewal;
            }
            drop(owner);
            assert!(receipt.is_closed());
            closed(&at).await;
        }
    }

    #[test]
    fn a_port_opens_only_where_the_app_may_be() {
        for (app, own, near) in [
            ("192.168.1.9", "192.168.1.5", true),
            ("192.168.0.9", "192.168.1.5", true),
            ("10.1.2.3", "10.1.9.9", true),
            ("169.254.3.4", "169.254.1.1", true),
            ("100.101.2.3", "100.64.0.1", true),
            ("::ffff:192.168.1.9", "192.168.1.5", true),
            ("fd00:1:2:3::9", "fd00:1:2:3::5", true),
            ("fd7a:115c:a1e0:1::9", "fd7a:115c:a1e0:2::5", true),
            // A phone on mobile data, whose provider shares one address.
            ("100.101.2.3", "192.168.1.5", false),
            ("10.1.2.3", "192.168.1.5", false),
            ("10.2.2.3", "10.1.9.9", false),
            ("203.0.113.9", "192.168.1.5", false),
            ("fd00:1:2:4::9", "fd00:1:2:3::5", false),
            // The internet knows these addresses of the machine.
            ("203.0.113.9", "203.0.113.5", false),
            ("2001:db8:1:2::9", "2001:db8:1:2::5", false),
            ("192.168.1.9", "fd00:1:2:3::5", false),
        ] {
            let ip = |text: &str| text.parse().unwrap();
            assert_eq!(may_be_near(ip(app), ip(own)), near, "{app} at {own}");
        }
    }
}
