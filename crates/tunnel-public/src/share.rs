//! How much one client, account or host may hold at once.
//!
//! The edge carries a fixed number of streams for everyone, and anyone who
//! knows a host name can open one.  Each holder counts against every share
//! it is part of, so no single one can use up what the others need.
//!
//! Tenants share one pool, and each has a few places in it that no other
//! tenant can take.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{body::Body, response::Response};
use http_body_util::BodyExt;
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Streams for clients of the edge, of the 512 its routes admit.  The rest is for
/// idle connections and for the server's own requests to hosts.
const PUBLIC: usize = 384;
/// The most of them that are kept for tenants that hold none.
const RESERVED: usize = PUBLIC / 2;
const RESERVED_PER_TENANT: usize = 32;
const PER_ACCOUNT: usize = 128;
/// Of the 64 streams a host takes.
const PER_TUNNEL: usize = 48;
const PER_CLIENT: usize = 96;
/// One client leaves a host's other clients some room.
const PER_CLIENT_AND_TUNNEL: usize = 32;
const CONNECTIONS_PER_CLIENT: usize = 256;
/// Of these, what CONNECT may hold.  Such a connection can last a day, and a
/// host's service needs streams too.
const CONNECTS_PER_ACCOUNT: usize = 64;
const CONNECTS_PER_TUNNEL: usize = 24;

/// Sockets that have not proved a key yet, of the relay's 32: a network a
/// connector enrolled from, and every other network together.
const SOCKETS_PER_KNOWN: usize = 16;
const SOCKETS_OF_OTHERS: usize = 8;
/// One for control and one for data.
const SOCKETS_PER_CONNECTOR: usize = 2;
/// A connector has a second data socket for a moment when it changes them.
const SOCKETS_TO_SPARE: usize = 16;
/// The relay closes a socket that takes longer to prove its key.
const PROOF_TIME: Duration = Duration::from_secs(10);
/// Longer than any session goes without a new data socket.
const KNOWN_FOR: Duration = Duration::from_secs(60 * 60);

/// One IPv4 address or one IPv6 /64: what one sender has.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Network(IpAddr);

impl Network {
    pub fn of(client: IpAddr) -> Self {
        Self(match client.to_canonical() {
            IpAddr::V6(address) => {
                let [a, b, c, d, ..] = address.segments();
                Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
            }
            address @ IpAddr::V4(_) => address,
        })
    }
}

impl fmt::Display for Network {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Share {
    /// A place that only this tenant can have.
    Reserved(Uuid),
    /// A place that any tenant can have.
    Common,
    Account(Uuid, Arc<str>),
    Tunnel(Uuid),
    Client(Network),
    ClientOfTunnel(Network, Uuid),
    Connections(Network),
    ConnectsOfAccount(Uuid, Arc<str>),
    ConnectsOfTunnel(Uuid),
    /// `None` is every network no connector enrolled from.
    Sockets(Option<Network>),
    /// A connector's socket for as long as it lasts.
    Connectors,
}

#[derive(Debug)]
struct Counts(watch::Sender<HashMap<Share, usize>>);

/// Given back when dropped.
#[derive(Debug)]
pub struct Held {
    counts: Arc<Counts>,
    shares: Vec<Share>,
    returned: AtomicBool,
}

impl Held {
    /// Give it back before it is dropped.
    fn give_back(&self) {
        if self.returned.swap(true, Ordering::Relaxed) {
            return;
        }
        self.counts.0.send_modify(|counts| {
            for share in &self.shares {
                if let Some(count) = counts.get_mut(share) {
                    *count -= 1;
                    if *count == 0 {
                        counts.remove(share);
                    }
                }
            }
        });
    }

    /// Hold on until a response's body has ended.
    pub fn until_sent(self, response: Response) -> Response {
        response.map(|body| {
            Body::new(body.map_frame(move |frame| {
                let _held = &self;
                frame
            }))
        })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.give_back();
    }
}

/// Goes with a connector's socket to the relay, which tells it when the socket
/// has proved its key.
#[derive(Clone, Debug)]
pub struct KeyProved(pub CancellationToken);

pub struct Shares {
    counts: Arc<Counts>,
    tenants: watch::Sender<usize>,
    /// Networks with a connector, and when it was last heard of.
    known: watch::Sender<HashMap<Network, Instant>>,
    connectors: usize,
}

impl Shares {
    /// With room for the sockets of this many connectors.
    pub fn new(connectors: usize) -> Self {
        Self {
            connectors: connectors * SOCKETS_PER_CONNECTOR + SOCKETS_TO_SPARE,
            counts: Arc::new(Counts(watch::Sender::new(HashMap::new()))),
            tenants: watch::Sender::new(1),
            known: watch::Sender::new(HashMap::new()),
        }
    }

    /// How many tenants there are to keep places for.
    pub fn divide_between(&self, tenants: usize) {
        self.tenants.send_replace(tenants.max(1));
    }

    /// Take one of each, or nothing.
    fn take(&self, wanted: Vec<(Share, usize)>) -> Option<Held> {
        let taken = self.counts.0.send_if_modified(|counts| {
            let fits = wanted
                .iter()
                .all(|(share, most)| counts.get(share).is_none_or(|count| count < most));
            if fits {
                for (share, _) in &wanted {
                    *counts.entry(share.clone()).or_default() += 1;
                }
            }
            fits
        });
        taken.then(|| Held {
            counts: self.counts.clone(),
            shares: wanted.into_iter().map(|(share, _)| share).collect(),
            returned: AtomicBool::new(false),
        })
    }

    /// One request of a client to a host, WebSockets included.
    pub fn stream(
        &self,
        client: IpAddr,
        tenant: Uuid,
        account: &str,
        tunnel: Uuid,
    ) -> Option<Held> {
        self.stream_and(client, tenant, account, tunnel, &[])
    }

    /// One connection that an account makes through a host of its own.
    pub fn connect(
        &self,
        client: IpAddr,
        tenant: Uuid,
        account: &str,
        tunnel: Uuid,
    ) -> Option<Held> {
        let more = [
            (
                Share::ConnectsOfAccount(tenant, account.into()),
                CONNECTS_PER_ACCOUNT,
            ),
            (Share::ConnectsOfTunnel(tunnel), CONNECTS_PER_TUNNEL),
        ];
        self.stream_and(client, tenant, account, tunnel, &more)
    }

    fn stream_and(
        &self,
        client: IpAddr,
        tenant: Uuid,
        account: &str,
        tunnel: Uuid,
        more: &[(Share, usize)],
    ) -> Option<Held> {
        let client = Network::of(client);
        let tenants = *self.tenants.borrow();
        let reserved = (RESERVED / tenants).min(RESERVED_PER_TENANT);
        let common = PUBLIC - reserved * tenants;
        let place = |place| {
            let mut wanted = vec![
                place,
                (Share::Account(tenant, account.into()), PER_ACCOUNT),
                (Share::Tunnel(tunnel), PER_TUNNEL),
                (Share::Client(client), PER_CLIENT),
                (Share::ClientOfTunnel(client, tunnel), PER_CLIENT_AND_TUNNEL),
            ];
            wanted.extend_from_slice(more);
            self.take(wanted)
        };
        place((Share::Reserved(tenant), reserved)).or_else(|| place((Share::Common, common)))
    }

    pub fn connection(&self, peer: IpAddr) -> Option<Held> {
        self.take(vec![(
            Share::Connections(Network::of(peer)),
            CONNECTIONS_PER_CLIENT,
        )])
    }

    /// A connector proved its secret from this address.
    pub fn enrolled(&self, client: IpAddr) {
        self.known.send_modify(|known| {
            known.retain(|_, heard| heard.elapsed() < KNOWN_FOR);
            known.insert(Network::of(client), Instant::now());
        });
    }

    /// How many sockets the connectors may have.
    pub fn connector_sockets(&self) -> usize {
        self.connectors
    }

    /// A place for a connector's socket that may start to prove its key, and
    /// what to tell once it has.  From then on it counts as a connector's and
    /// no longer as one of its network's connections: many machines of a cloud
    /// can share one address.
    pub fn device_socket(
        &self,
        client: IpAddr,
        connection: Option<Arc<Held>>,
    ) -> Option<(Held, KeyProved)> {
        let network = Network::of(client);
        let known = self.known.send_if_modified(|known| {
            known
                .get_mut(&network)
                .filter(|heard| heard.elapsed() < KNOWN_FOR)
                .map(|heard| *heard = Instant::now())
                .is_some()
        });
        let share = if known {
            (Share::Sockets(Some(network)), SOCKETS_PER_KNOWN)
        } else {
            (Share::Sockets(None), SOCKETS_OF_OTHERS)
        };
        let socket = self.take(vec![(Share::Connectors, self.connectors)])?;
        let unproven = self.take(vec![share])?;
        let proved = CancellationToken::new();
        let told = proved.clone();
        tokio::spawn(async move {
            // A socket that failed keeps its place, so failing is not faster.
            if tokio::time::timeout(PROOF_TIME, told.cancelled())
                .await
                .is_ok()
                && let Some(connection) = connection
            {
                connection.give_back();
            }
            drop(unproven);
        });
        Some((socket, KeyProved(proved)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn one_household_is_one_network() {
        let network = |text| Network::of(ip(text));
        assert_eq!(network("::ffff:203.0.113.9"), network("203.0.113.9"));
        assert_eq!(network("2001:db8:1:2::1"), network("2001:db8:1:2:ffff::9"));
        assert_ne!(network("2001:db8:1:2::1"), network("2001:db8:1:3::1"));
    }

    #[test]
    fn one_client_leaves_a_host_and_the_server_room() {
        let shares = Shares::new(100);
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        let tenant = Uuid::new_v4();
        let take = |client, account, tunnel| shares.stream(ip(client), tenant, account, tunnel);
        let mut held: Vec<_> = (0..PER_CLIENT_AND_TUNNEL)
            .map(|_| take("203.0.113.9", "ann", one).unwrap())
            .collect();
        assert!(take("203.0.113.9", "ann", one).is_none());
        // Another client of the same host, up to what the host has.
        held.extend(
            (PER_CLIENT_AND_TUNNEL..PER_TUNNEL).map(|_| take("203.0.113.8", "ann", one).unwrap()),
        );
        assert!(take("203.0.113.8", "ann", one).is_none());
        assert!(take("203.0.113.8", "bob", two).is_some());
        // A refusal takes nothing, and what is dropped is free again.
        drop(held);
        assert!(shares.counts.0.borrow().is_empty());
        assert!(take("203.0.113.9", "ann", one).is_some());
    }

    #[test]
    fn connections_leave_a_hosts_service_room() {
        let shares = Shares::new(100);
        let (tenant, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
        let client = ip("203.0.113.9");
        let held: Vec<_> = (0..PER_TUNNEL)
            .filter_map(|_| shares.connect(client, tenant, "ann", tunnel))
            .collect();
        assert_eq!(held.len(), CONNECTS_PER_TUNNEL);
        assert!(shares.stream(client, tenant, "ann", tunnel).is_some());
        drop(held);
        assert!(shares.connect(client, tenant, "ann", tunnel).is_some());
    }

    #[test]
    fn a_greedy_tenant_leaves_every_other_one_its_places() {
        let shares = Shares::new(100);
        shares.divide_between(3);
        let (greedy, modest) = (Uuid::new_v4(), Uuid::new_v4());
        let client = |n: usize| IpAddr::from([10, 0, u8::try_from(n % 250).unwrap(), 1]);
        let open = |tenant, n: usize| {
            shares.stream(
                client(n),
                tenant,
                &format!("account {}", n / 40),
                Uuid::new_v4(),
            )
        };
        let held: Vec<_> = (0..PUBLIC * 2).filter_map(|n| open(greedy, n)).collect();
        assert_eq!(held.len(), PUBLIC - 2 * RESERVED_PER_TENANT);
        let kept: Vec<_> = (0..PUBLIC).filter_map(|n| open(modest, n)).collect();
        assert_eq!(kept.len(), RESERVED_PER_TENANT);
    }

    #[tokio::test(start_paused = true)]
    async fn strangers_cannot_take_the_sockets_of_connectors() {
        let shares = Shares::new(100);
        let open = |client| shares.device_socket(ip(client), None).is_some();
        for _ in 0..SOCKETS_OF_OTHERS {
            assert!(open("203.0.113.1"));
        }
        assert!(!open("203.0.113.2"));
        shares.enrolled(ip("203.0.113.3"));
        assert!(open("203.0.113.3"));
        tokio::time::sleep(PROOF_TIME * 2).await;
        assert!(open("203.0.113.2"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_proved_socket_makes_room_for_the_next() {
        let shares = Shares::new(1000);
        let client = ip("203.0.113.3");
        shares.enrolled(client);
        let mut open = Vec::new();
        for _ in 0..CONNECTIONS_PER_CLIENT * 2 {
            let connection = Arc::new(shares.connection(client).unwrap());
            let (held, KeyProved(proved)) = shares
                .device_socket(client, Some(connection.clone()))
                .unwrap();
            open.push((connection, held));
            proved.cancel();
            tokio::task::yield_now().await;
        }
        // One that is silent keeps its place for as long as it may take.
        let silent: Vec<_> = (0..SOCKETS_PER_KNOWN)
            .map(|_| shares.device_socket(client, None).unwrap())
            .collect();
        assert!(shares.device_socket(client, None).is_none());
        tokio::time::sleep(PROOF_TIME * 2).await;
        assert!(shares.device_socket(client, None).is_some());
        drop((silent, open));
        tokio::time::sleep(PROOF_TIME * 2).await;
        assert!(shares.counts.0.borrow().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn connectors_leave_the_relay_room_for_other_devices() {
        let shares = Shares::new(1);
        shares.enrolled(ip("203.0.113.3"));
        let mut open = Vec::new();
        while let Some(held) = shares.device_socket(ip("203.0.113.3"), None) {
            open.push(held);
            tokio::time::sleep(PROOF_TIME * 2).await;
        }
        assert_eq!(open.len(), SOCKETS_PER_CONNECTOR + SOCKETS_TO_SPARE);
        open.pop();
        assert!(shares.device_socket(ip("203.0.113.3"), None).is_some());
    }
}
