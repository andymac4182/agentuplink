//! Sealed connections that come to this machine itself, with no relay between
//! (docs/end-to-end-encryption.md, "Without the relay").  Off unless asked
//! for.
//!
//! The way in is the one that the relay carries, over plain TCP: a request for
//! the WebSocket, and TLS inside that.  An app shows with its request that the
//! machine knows it, so strangers here push it out as little as there.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, task::JoinSet};
use tunnel_sealed::{Machine, is_direct};

use super::{Event, Observer};

/// A machine that changes networks has another address then.
const LOOK_AGAIN: Duration = Duration::from_secs(5);
/// After an address that cannot be listened at, such as one of a network that
/// is not there yet.
const TRY_AGAIN: Duration = Duration::from_secs(5);
/// After a connection that could not be taken.
const PAUSE: Duration = Duration::from_millis(100);
/// As long as the app lets a request last.
const ASKED: Duration = Duration::from_secs(30);
/// As many addresses as an invite may name.
const MOST_DIRECT: usize = 8;

/// Who may connect at all.  Whoever does still has to be let in.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum From {
    /// Private addresses, and with IPv6 also the same network.  A port that a
    /// router opens to the internet by mistake stays shut to it.  It is no
    /// proof of who somebody is: at a café everybody has such an address.
    #[default]
    Near,
    Anywhere,
}

/// Where this machine takes sealed connections itself.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Direct {
    pub listen: SocketAddr,
    #[serde(default)]
    pub from: From,
    /// What apps are told besides the addresses this machine finds, such as
    /// the name of a router that leads here.
    #[serde(default)]
    pub at: Vec<String>,
}

impl Direct {
    /// From what a person writes: an address and a port, `near` or `anywhere`,
    /// and addresses with commas between.
    #[must_use]
    pub fn parse(listen: &str, from: Option<&str>, at: Option<&str>) -> Option<Self> {
        let listen: SocketAddr = listen.parse().ok()?;
        let from = match from {
            None | Some("near") => From::Near,
            Some("anywhere") => From::Anywhere,
            Some(_) => return None,
        };
        let at: Vec<_> = at
            .map(|at| at.split(',').map(str::to_owned).collect())
            .unwrap_or_default();
        (listen.port() > 0 && at.iter().all(|it| is_direct(it))).then_some(Self {
            listen,
            from,
            at,
        })
    }

    /// What apps are told now.
    fn addresses(&self) -> Vec<String> {
        let mut all = self.at.clone();
        let own = if self.listen.ip().is_unspecified() {
            own_addresses(self.listen.is_ipv6())
        } else {
            vec![self.listen.ip()]
        };
        for ip in own {
            let address = SocketAddr::new(ip, self.listen.port()).to_string();
            if !all.contains(&address) {
                all.push(address);
            }
        }
        all
    }
}

/// The addresses this machine would use on its networks.  Nothing is sent for
/// it: the system only says where it would send from.
fn own_addresses(ipv6: bool) -> Vec<IpAddr> {
    // Addresses for documentation, for wherever most of its traffic goes, and
    // Tailscale's own, for its network beside that.
    let everywhere = [
        "192.0.2.1:9",
        "100.100.100.100:9",
        "[2001:db8::1]:9",
        "[fd7a:115c:a1e0::53]:9",
    ];
    let mut own = Vec::new();
    for there in everywhere {
        let here = if there.starts_with('[') {
            if !ipv6 {
                continue;
            }
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let found = UdpSocket::bind(here).and_then(|socket| {
            socket.connect(there)?;
            socket.local_addr()
        });
        if let Ok(found) = found
            && !found.ip().is_loopback()
            && !found.ip().is_unspecified()
            && !own.contains(&found.ip())
        {
            own.push(found.ip());
        }
    }
    own
}

/// 100.64.0.0/10 is Tailscale's, and that of providers who share one address
/// among customers.
const fn is_shared(ip: Ipv4Addr) -> bool {
    let [first, second, ..] = ip.octets();
    first == 100 && second & 0xc0 == 64
}

/// Whether `peer` is on one of the networks of the machine that it reached at
/// `here`.
fn is_near(peer: IpAddr, here: IpAddr) -> bool {
    let (peer, here) = (peer.to_canonical(), here.to_canonical());
    let network = |ip: Ipv6Addr| ip.to_bits() >> 64;
    match (peer, here) {
        (IpAddr::V4(ip), here) => {
            // Without Tailscale these are strangers at the same provider, whom
            // a router can let through to the machine's own address.
            let shared = is_shared(ip) && matches!(here, IpAddr::V4(here) if is_shared(here));
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || shared
        }
        (IpAddr::V6(ip), IpAddr::V6(here)) => {
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || network(ip) == network(here)
        }
        (IpAddr::V6(_), IpAddr::V4(_)) => false,
    }
}

/// Take connections until it is dropped, and tell `machine` where.
pub(super) async fn serve(direct: &Direct, machine: &Arc<Machine>, observer: &dyn Observer) {
    let mut said = String::new();
    let listener = loop {
        match TcpListener::bind(direct.listen).await {
            Ok(listener) => break listener,
            Err(error) => {
                let error = format!("sealed connections at {}: {error}", direct.listen);
                if said != error {
                    observer.note(&error);
                    said = error;
                }
                tokio::time::sleep(TRY_AGAIN).await;
            }
        }
    };
    let telling = async {
        let mut told = None;
        loop {
            let find = direct.clone();
            let at = tokio::task::spawn_blocking(move || find.addresses()).await;
            if let Ok(at) = at
                && told.as_ref() != Some(&at)
                && machine.at_directly(at.clone()).await.is_ok()
            {
                observer.event(&Event::Direct { at: at.clone() });
                told = Some(at);
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    };
    tokio::join!(accept(&listener, direct.from, machine), telling);
}

async fn accept(listener: &TcpListener, from: From, machine: &Arc<Machine>) {
    let mut open = JoinSet::new();
    loop {
        // Whoever comes while there is none waits with the system, and costs
        // this program nothing.
        let place = machine.place().await;
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = open.join_next() => continue,
        };
        let Ok((socket, peer)) = accepted else {
            // As when this program has no file left.
            tokio::time::sleep(PAUSE).await;
            continue;
        };
        let Ok(here) = socket.local_addr() else {
            continue;
        };
        if from == From::Near && !is_near(peer.ip(), here.ip()) {
            continue;
        }
        let _ = socket.set_nodelay(true);
        let serving = machine.serve_directly(place, socket, here.to_string());
        // How it ended is the app's to tell.  A line here for each would let a
        // stranger fill a disk.
        open.spawn(async move { drop(serving.await) });
    }
}

/// Take connections for a while when an app asks, and nowhere until then.
pub(super) async fn serve_asked(machine: &Arc<Machine>, observer: &dyn Observer) {
    let Some(mut asks) = machine.asks() else {
        return std::future::pending().await;
    };
    let mut listener: Option<TcpListener> = None;
    let mut until = Instant::now();
    let mut open = JoinSet::new();
    let mut said = Vec::new();
    loop {
        let wait = until.saturating_duration_since(Instant::now());
        tokio::select! {
            asked = asks.recv() => {
                let Some(asked) = asked else {
                    return;
                };
                if listener.is_none() {
                    match TcpListener::bind("0.0.0.0:0").await {
                        Ok(bound) => listener = Some(bound),
                        Err(error) => {
                            observer.note(&format!("sealed connections on request: {error}"));
                            let _ = asked.reply.send(Vec::new());
                            continue;
                        }
                    }
                }
                until = Instant::now() + ASKED;
                let port = listener
                    .as_ref()
                    .and_then(|listener| listener.local_addr().ok())
                    .map(|at| at.port())
                    .unwrap_or(0);
                let at = addresses_on(port);
                machine.at_passing(at.clone());
                if said != at {
                    observer.event(&Event::Direct { at: at.clone() });
                    said = at.clone();
                }
                let _ = asked.reply.send(at);
            }
            accepted = async {
                match &listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let Ok((socket, peer)) = accepted else {
                    tokio::time::sleep(PAUSE).await;
                    continue;
                };
                let Ok(here) = socket.local_addr() else {
                    continue;
                };
                if !is_near(peer.ip(), here.ip()) {
                    continue;
                }
                let _ = socket.set_nodelay(true);
                let place = machine.place().await;
                let serving = machine.serve_directly(place, socket, here.to_string());
                open.spawn(async move { drop(serving.await) });
            }
            Some(_) = open.join_next() => {}
            () = tokio::time::sleep(wait), if listener.is_some() => {
                listener = None;
                said.clear();
                machine.at_passing(Vec::new());
            }
        }
    }
}

/// Where this machine would be reached on `port`.
fn addresses_on(port: u16) -> Vec<String> {
    let mut all = Vec::new();
    for ip in own_addresses(false) {
        let address = SocketAddr::new(ip, port).to_string();
        if !all.contains(&address) {
            all.push(address);
        }
    }
    if all.is_empty() && port > 0 {
        all.push(SocketAddr::from((Ipv4Addr::LOCALHOST, port)).to_string());
    }
    all.truncate(MOST_DIRECT);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn near_is_this_machines_own_networks() {
        for (peer, here, near) in [
            ("192.168.1.9", "192.168.1.5", true),
            ("10.1.2.3", "192.168.1.5", true),
            ("100.101.2.3", "100.64.0.1", true),
            ("127.0.0.1", "127.0.0.1", true),
            // Containers, and whatever Docker passes on under its own name.
            ("172.17.0.1", "172.17.0.2", true),
            ("172.32.0.1", "192.168.1.5", false),
            ("100.127.255.254", "100.64.0.1", true),
            ("100.101.2.3", "192.168.1.5", false),
            ("169.254.3.4", "169.254.1.1", true),
            ("::ffff:192.168.1.9", "::ffff:192.168.1.5", true),
            ("203.0.113.9", "192.168.1.5", false),
            ("203.0.113.9", "203.0.113.10", false),
            ("100.128.0.1", "192.168.1.5", false),
            ("::ffff:203.0.113.9", "::ffff:192.168.1.5", false),
            ("2001:db8:1:2::9", "2001:db8:1:2::5", true),
            ("2001:db8:1:3::9", "2001:db8:1:2::5", false),
            ("fe80::1", "fe80::2", true),
            ("fd00::1", "2001:db8:1:2::5", true),
            ("2001:db8::1", "192.168.1.5", false),
        ] {
            let ip = |text: &str| text.parse().unwrap();
            assert_eq!(is_near(ip(peer), ip(here)), near, "{peer} to {here}");
        }
    }

    #[test]
    fn what_a_person_writes_is_taken_whole_or_not_at_all() {
        let near = Direct::parse("0.0.0.0:7443", None, None).unwrap();
        assert_eq!((near.from, near.at.len()), (From::Near, 0));
        let named = Direct::parse(
            "192.168.1.5:7443",
            Some("anywhere"),
            Some("home.example.com:7443,203.0.113.9:7443"),
        )
        .unwrap();
        assert_eq!(named.from, From::Anywhere);
        assert_eq!(
            named.addresses(),
            [
                "home.example.com:7443",
                "203.0.113.9:7443",
                "192.168.1.5:7443"
            ]
        );
        for (listen, from, at) in [
            ("7443", None, None),
            ("0.0.0.0:0", None, None),
            ("localhost:7443", None, None),
            ("0.0.0.0:7443", Some("all"), None),
            ("0.0.0.0:7443", None, Some("")),
            ("0.0.0.0:7443", None, Some("https://a.test")),
        ] {
            assert_eq!(Direct::parse(listen, from, at), None, "{listen} {at:?}");
        }
    }
}
