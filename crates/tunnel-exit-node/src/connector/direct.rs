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
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, task::JoinSet};
use tunnel_sealed::{DirectActivity, Machine, is_direct};

use super::{Event, Observer, on_request};

/// A machine that changes networks has another address then.
const LOOK_AGAIN: Duration = Duration::from_secs(5);
/// After an address that cannot be listened at, such as one of a network that
/// is not there yet.
const TRY_AGAIN: Duration = Duration::from_secs(5);
/// After a connection that could not be taken.
const PAUSE: Duration = Duration::from_millis(100);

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
    /// `None` opens a port only when an app asks for it that is in by the
    /// relay ([`on_request`]).
    // A saved ask mode explicitly writes null. A missing field in a
    // damaged entry must not enable a listener.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub from: From,
    /// What apps are told besides the addresses this machine finds, such as
    /// the name of a router that leads here.
    #[serde(default)]
    pub at: Vec<String>,
    /// For the paired test only. Never discover or bind a real interface.
    #[cfg(feature = "test-hooks")]
    #[serde(skip)]
    pub ask_on_loopback: bool,
}

impl Direct {
    /// From what a person writes: an address and a port, `near` or `anywhere`,
    /// and addresses with commas between.  Or `ask` alone.
    #[must_use]
    pub fn parse(listen: &str, from: Option<&str>, at: Option<&str>) -> Option<Self> {
        if listen == "ask" {
            return from.or(at).is_none().then_some(Self {
                listen: None,
                from: From::Near,
                at: Vec::new(),
                #[cfg(feature = "test-hooks")]
                ask_on_loopback: false,
            });
        }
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
            listen: Some(listen),
            from,
            at,
            #[cfg(feature = "test-hooks")]
            ask_on_loopback: false,
        })
    }

    /// What apps are told now.
    fn addresses(&self, listen: SocketAddr) -> Vec<String> {
        let mut all = self.at.clone();
        let own = if listen.ip().is_unspecified() {
            own_addresses(listen.is_ipv6())
        } else {
            vec![listen.ip()]
        };
        for ip in own {
            let address = SocketAddr::new(ip, listen.port()).to_string();
            if !all.contains(&address) {
                all.push(address);
            }
        }
        all
    }
}

/// The addresses this machine would use on its networks.  Nothing is sent for
/// it: the system only says where it would send from.
pub(super) fn own_addresses(ipv6: bool) -> Vec<IpAddr> {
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
pub(super) const fn is_shared(ip: Ipv4Addr) -> bool {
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
    let Some(listen) = direct.listen else {
        // Invites are not to name an address that an earlier run had.
        let _ = machine.at_directly(Vec::new()).await;
        #[cfg(feature = "test-hooks")]
        if direct.ask_on_loopback {
            return on_request::serve_at(machine, || vec![Ipv4Addr::LOCALHOST.into()]).await;
        }
        return on_request::serve(machine).await;
    };
    let mut said = String::new();
    let listener = loop {
        match TcpListener::bind(listen).await {
            Ok(listener) => break listener,
            Err(error) => {
                let error = format!("sealed connections at {listen}: {error}");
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
            let at = tokio::task::spawn_blocking(move || find.addresses(listen)).await;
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
    tokio::join!(accept(&listener, direct.from, machine, None), telling);
}

pub(super) async fn accept(
    listener: &TcpListener,
    from: From,
    machine: &Arc<Machine>,
    activity: Option<&Arc<DirectActivity>>,
) {
    let mut open = JoinSet::new();
    loop {
        // Whoever comes while there is none waits with the system, and costs
        // this program nothing.
        let mut place = machine.place().await;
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
        if let Some(activity) = activity {
            place.track(activity);
        }
        let serving = machine.serve_directly(place, socket, here.to_string());
        // How it ended is the app's to tell.  A line here for each would let a
        // stranger fill a disk.
        open.spawn(async move { drop(serving.await) });
    }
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
            named.addresses(named.listen.unwrap()),
            [
                "home.example.com:7443",
                "203.0.113.9:7443",
                "192.168.1.5:7443"
            ]
        );
        let asked = Direct::parse("ask", None, None).unwrap();
        assert_eq!(asked.listen, None);
        for (listen, from, at) in [
            ("ask", Some("anywhere"), None),
            ("ask", None, Some("home.example.com:7443")),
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
