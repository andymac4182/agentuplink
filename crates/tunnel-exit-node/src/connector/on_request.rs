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

use tokio::{
    net::TcpListener,
    time::{Instant, MissedTickBehavior, interval},
};
use tokio_util::task::AbortOnDropHandle;
use tunnel_sealed::{Asked, DirectActivity, Machine};

use super::direct::{From, accept, is_shared, own_addresses};

/// For an app to come once it was told where.
const FOR_ONE_THAT_ASKED: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 30 });
/// After the last one left, for when it comes back.
const AFTER_THE_LAST: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 300 });
const LOOK: Duration = Duration::from_secs(1);
/// The computer slept, and may be anywhere now.
const SLEPT: Duration = Duration::from_secs(10);

struct Port {
    at: SocketAddr,
    until: Instant,
    activity: Arc<DirectActivity>,
    _open: AbortOnDropHandle<()>,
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
        tokio::select! {
            Some(Asked { here, answer }) = asked.recv() => {
                let mut at = Vec::new();
                for own in own_addresses() {
                    if here.iter().any(|app| may_be_near(*app, own))
                        && let Some(port) = open(&mut ports, own, machine).await
                    {
                        at.push(port.to_string());
                    }
                }
                let _ = answer.send(at);
            }
            _ = look.tick() => {
                let slept = looked.elapsed().map_or(true, |since| since > SLEPT);
                looked = SystemTime::now();
                if slept {
                    ports.clear();
                }
                if ports.is_empty() {
                    continue;
                }
                let (now, own) = (Instant::now(), own_addresses());
                ports.retain_mut(|port| {
                    if port.activity.used_since_last_check() {
                        port.until = now + AFTER_THE_LAST;
                    }
                    port.until > now && own.contains(&port.at.ip())
                });
            }
        }
    }
}

/// The port at `own`, which stays open for a while from now on.
async fn open(ports: &mut Vec<Port>, own: IpAddr, machine: &Arc<Machine>) -> Option<SocketAddr> {
    let until = Instant::now() + FOR_ONE_THAT_ASKED;
    if let Some(port) = ports.iter_mut().find(|port| port.at.ip() == own) {
        port.until = port.until.max(until);
        return Some(port.at);
    }
    // One that cannot be opened is none: the app goes on by the relay.
    let listener = TcpListener::bind((own, 0)).await.ok()?;
    let at = listener.local_addr().ok()?;
    let machine = machine.clone();
    let activity = Arc::new(DirectActivity::default());
    let visits = activity.clone();
    let accepting = async move { accept(&listener, From::Near, &machine, Some(&visits)).await };
    ports.push(Port {
        at,
        until,
        activity,
        _open: AbortOnDropHandle::new(tokio::spawn(accepting)),
    });
    Some(at)
}

/// Whether an app at `app` may be on a network where this machine has `own`.
/// Neither says how large its network is, so this is a guess, and a wrong one
/// opens a port for half a minute or leaves the app on the relay's way.  Never
/// at an address that the internet knows.
fn may_be_near(app: IpAddr, own: IpAddr) -> bool {
    match (app.to_canonical(), own.to_canonical()) {
        (IpAddr::V4(app), IpAddr::V4(own)) => {
            (is_shared(app) && is_shared(own))
                || (own.is_private() || own.is_link_local() || own.is_loopback())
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
            let open = opens.then(|| {
                let machine = machine.clone();
                AbortOnDropHandle::new(tokio::spawn(async move {
                    // Not every computer that runs this is on a network.
                    serve_at(&machine, || vec![HERE]).await;
                }))
            });
            let desk = Self {
                machine,
                key,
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
    }

    async fn ask(app: &mut Connection) -> std::io::Result<()> {
        let request = http::Request::get("http://127.0.0.1/")
            .body(empty())
            .unwrap();
        app.send(request).await.map(|_| ())
    }

    async fn closes(at: &str) -> Duration {
        let began = Instant::now();
        let closed = async {
            while TcpStream::connect(at).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(SOON, closed).await.expect("it closes");
        began.elapsed()
    }

    #[tokio::test(flavor = "multi_thread")]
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
        tokio::time::sleep(FOR_ONE_THAT_ASKED + LOOK * 2).await;
        let second = desk.comes(at).await.unwrap();
        // An app that came directly has no need to ask, and is told of none.
        assert_eq!(second.direct(), Some(&[][..]));
        drop((app, second));
        let took = closes(at).await;
        assert!(took > AFTER_THE_LAST - LOOK * 2, "{took:?}");
        // The next one that asks has another.
        let again = desk.asks(&[own]).await;
        let at = &again.direct().unwrap()[0];
        // Nobody comes, though strangers knock.
        let took = closes(at).await;
        assert!(took <= FOR_ONE_THAT_ASKED + LOOK * 2, "{took:?}");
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
        // Two independent listeners on the same loopback address stand in
        // for two networks. Only the first has an app using it.
        let mut other = Vec::new();
        let busy = open(&mut other, HERE, &desk.machine).await.unwrap();
        let mut app = desk.comes(&busy.to_string()).await.unwrap();
        let by_relay = desk.asks(&[HERE]).await;
        let unused = &by_relay.direct().unwrap()[0];
        assert_ne!(busy.to_string(), *unused);
        tokio::time::sleep(FOR_ONE_THAT_ASKED + LOOK * 2).await;
        ask(&mut app).await.unwrap();
        assert!(
            TcpStream::connect(unused).await.is_err(),
            "unused port stayed open"
        );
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
