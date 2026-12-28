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

use futures_util::future::{BoxFuture, join_all};
use tokio::{
    net::TcpListener,
    time::{Instant, MissedTickBehavior, interval},
};
use tunnel_sealed::{Asked, DirectActivity, Machine};

use super::direct::{From, accept, is_shared, own_addresses};

/// For an app to come once it was told where.
const FOR_ONE_THAT_ASKED: Duration = Duration::from_secs(30);
/// After the last one left, for when it comes back.
const AFTER_THE_LAST: Duration = Duration::from_secs(300);
const LOOK: Duration = Duration::from_secs(1);
/// The computer slept, and may be anywhere now.
const SLEPT: Duration = Duration::from_secs(10);

struct Port {
    at: SocketAddr,
    until: Instant,
    activity: Arc<DirectActivity>,
    // Dropping the port must close the socket before the owner returns.
    // A spawned task could retain it until cancellation was polled.
    accepting: BoxFuture<'static, ()>,
}

impl Port {
    fn keep(&mut self, now: Instant) -> bool {
        if self.activity.used_since_last_check() {
            self.until = now + AFTER_THE_LAST;
        }
        self.until > now || !self.activity.close_if_idle()
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        // Stop further admissions before the accept loop aborts its tasks.
        self.activity.close();
    }
}

/// Open ports as apps ask for them, and close them, until it is dropped.
pub(super) async fn serve(machine: &Arc<Machine>) {
    serve_at(machine, || own_addresses(true)).await;
}

pub(super) async fn serve_at(machine: &Arc<Machine>, own_addresses: impl Fn() -> Vec<IpAddr>) {
    let mut asked = machine.asked();
    let mut ports: Vec<Port> = Vec::new();
    let mut look = interval(LOOK);
    look.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut looked = SystemTime::now();
    loop {
        let request = tokio::select! {
            biased;
            _ = look.tick() => None,
            _ = join_all(ports.iter_mut().map(|port| &mut port.accepting)), if !ports.is_empty() => return,
            next = asked.recv() => match next {
                Some(request) => Some(request),
                None => return,
            },
        };
        // A relay request can arrive before the first timer tick after sleep.
        let now = SystemTime::now();
        if now.duration_since(looked).map_or(true, |gap| gap > SLEPT) {
            ports.clear();
        }
        looked = now;
        if let Some(request) = request {
            offer(&mut ports, request, machine, &own_addresses).await;
        } else if !ports.is_empty() {
            let (now, own) = (Instant::now(), own_addresses());
            ports.retain_mut(|port| own.contains(&port.at.ip()) && port.keep(now));
        }
    }
}

/// A relay connection can stop waiting while a port is being opened.
/// Only keep or renew listeners if the answer was delivered.
async fn offer(
    ports: &mut Vec<Port>,
    Asked { here, answer }: Asked,
    machine: &Arc<Machine>,
    own_addresses: impl FnOnce() -> Vec<IpAddr>,
) {
    if answer.is_closed() {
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
    if answer
        .send(at.iter().map(ToString::to_string).collect())
        .is_err()
    {
        ports.truncate(before);
        return;
    }
    let until = Instant::now() + FOR_ONE_THAT_ASKED;
    for port in ports {
        if at.contains(&port.at) {
            port.until = port.until.max(until);
        }
    }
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
        until: Instant::now() + FOR_ONE_THAT_ASKED,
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

    #[tokio::test]
    async fn a_cancelled_request_neither_opens_nor_extends_a_port() {
        let desk = Desk::new(false).await;
        let mut ports = Vec::new();
        let request = || {
            let (answer, receiver) = tokio::sync::oneshot::channel();
            (
                Asked {
                    here: vec![HERE],
                    answer,
                },
                receiver,
            )
        };
        let (asked, receiver) = request();
        drop(receiver);
        offer(&mut ports, asked, &desk.machine, || panic!("already gone")).await;
        let (asked, receiver) = request();
        offer(&mut ports, asked, &desk.machine, || {
            drop(receiver);
            vec![HERE]
        })
        .await;
        assert!(ports.is_empty());
        let (asked, receiver) = request();
        offer(&mut ports, asked, &desk.machine, || vec![HERE]).await;
        assert_eq!(receiver.await.unwrap(), [ports[0].at.to_string()]);
        let until = Instant::now() + LOOK;
        ports[0].until = until;
        let (asked, receiver) = request();
        offer(&mut ports, asked, &desk.machine, || {
            drop(receiver);
            vec![HERE]
        })
        .await;
        assert_eq!(ports[0].until, until);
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
