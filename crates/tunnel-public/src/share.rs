//! How much one client, account or host may hold at once.
//!
//! The edge carries a fixed number of streams for everyone, and anyone who
//! knows a host name can open one.  Each holder counts against every share
//! it is part of, so no single one can use up what the others need.
//!
//! Tenants share one pool, and each has a few places in it that no other
//! tenant can take.
//!
//! A request that finds no place waits for one for a moment.  Calls come in
//! bursts, and a pause of the network or the host makes them pile up: at 2,000
//! calls a second to 20 hosts, 936 of 60,000 were refused though the places
//! were free again a moment later (M6-C896).

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use axum::{body::Body, response::Response};
use http_body_util::BodyExt;
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;

/// The streams the edge's routes admit unless `[public]` says otherwise.
pub const DEFAULT_STREAMS: usize = 512;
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

/// How long a request may wait for a place, which is less than a client
/// notices, and how many may at once.  They hold no more than their head.
const WAIT: Duration = Duration::from_secs(1);
const WAITING: usize = 256;
const WAITING_PER_ACCOUNT: usize = 64;
const WAITING_PER_CLIENT: usize = 32;

/// Sockets that have not proved a key yet, of the relay's 32 or more: a
/// network a connector enrolled from, and every other network together.
const SOCKETS_PER_KNOWN: usize = 16;
const SOCKETS_OF_OTHERS: usize = 8;
/// One for control and one for data.
const SOCKETS_PER_CONNECTOR: usize = 2;
/// A connector has a second data socket for a moment when it changes them.
/// One more socket for each this many connectors, and never fewer than 16.
const CONNECTORS_PER_SPARE: usize = 32;
const LEAST_TO_SPARE: usize = 16;
/// The relay closes a socket that takes longer to prove its key.
pub const PROOF_TIME: Duration = Duration::from_secs(10);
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
    Waiting,
    WaitingOfAccount(Uuid, Arc<str>),
    WaitingOfClient(Network),
}

/// The counts, and a signal for every place that is given back.
#[derive(Debug)]
struct Counts(watch::Sender<HashMap<Share, usize>>, watch::Sender<()>);

/// Given back when dropped.
#[derive(Debug)]
pub struct Held {
    counts: Arc<Counts>,
    shares: Vec<Share>,
}

impl Held {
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
        self.counts.1.send_replace(());
    }
}

pub struct Shares {
    counts: Arc<Counts>,
    tenants: watch::Sender<usize>,
    /// Networks with a connector, and when it was last heard of.
    known: watch::Sender<HashMap<Network, Instant>>,
    connectors: usize,
    /// Streams for clients.  The rest is for idle connections and for the
    /// server's own requests to hosts.
    public: usize,
}

/// A connector's socket: its place for as long as it lasts, and one among
/// those that have not proved a key.
#[derive(Debug)]
pub struct DeviceSocket {
    pub place: Held,
    pub unproven: Held,
}

impl Shares {
    /// With room for the sockets of this many connectors, and for clients in
    /// three quarters of `streams`.
    pub fn new(connectors: usize, streams: usize) -> Self {
        let spare = (connectors / CONNECTORS_PER_SPARE).max(LEAST_TO_SPARE);
        Self {
            public: streams - streams / 4,
            connectors: connectors * SOCKETS_PER_CONNECTOR + spare,
            counts: Arc::new(Counts(
                watch::Sender::new(HashMap::new()),
                watch::Sender::new(()),
            )),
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

    /// As [`Self::stream`], after a wait for a place if there is none.
    pub async fn stream_soon(
        &self,
        client: IpAddr,
        tenant: Uuid,
        account: &str,
        tunnel: Uuid,
    ) -> Option<Held> {
        if let Some(held) = self.stream(client, tenant, account, tunnel) {
            return Some(held);
        }
        let _waiting = self.take(vec![
            (Share::Waiting, WAITING),
            (
                Share::WaitingOfAccount(tenant, account.into()),
                WAITING_PER_ACCOUNT,
            ),
            (
                Share::WaitingOfClient(Network::of(client)),
                WAITING_PER_CLIENT,
            ),
        ])?;
        let until = Instant::now() + WAIT;
        let mut freed = self.counts.1.subscribe();
        loop {
            // Before the look, so that no place given back in between is missed.
            freed.mark_unchanged();
            if let Some(held) = self.stream(client, tenant, account, tunnel) {
                return Some(held);
            }
            tokio::time::timeout_at(until, freed.changed())
                .await
                .ok()?
                .ok()?;
        }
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
        let reserved = (self.public / 2 / tenants).min(RESERVED_PER_TENANT);
        let common = self.public - reserved * tenants;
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

    /// A place for a connector's socket that may start to prove its key.
    /// Drop `unproven` once it has, or after [`PROOF_TIME`].
    pub fn device_socket(&self, client: IpAddr) -> Option<DeviceSocket> {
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
        Some(DeviceSocket {
            place: self.take(vec![(Share::Connectors, self.connectors)])?,
            unproven: self.take(vec![share])?,
        })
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
        let shares = Shares::new(100, DEFAULT_STREAMS);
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

    /// A burst waits, in time takes the places that come back, and is refused
    /// when none does.  Those that wait are few, and leave nothing behind.
    #[tokio::test(start_paused = true)]
    async fn a_request_waits_a_moment_for_a_place() {
        let shares = Arc::new(Shares::new(100, DEFAULT_STREAMS));
        let (tenant, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
        let client = ip("203.0.113.9");
        let soon = |shares: &Arc<Shares>| {
            let shares = shares.clone();
            tokio::spawn(async move { shares.stream_soon(client, tenant, "ann", tunnel).await })
        };
        let mut held = Vec::new();
        for _ in 0..PER_CLIENT_AND_TUNNEL {
            held.push(shares.stream_soon(client, tenant, "ann", tunnel).await);
        }
        assert!(held.iter().all(Option::is_some));
        let started = Instant::now();
        let waiting: Vec<_> = (0..=WAITING_PER_CLIENT).map(|_| soon(&shares)).collect();
        tokio::time::sleep(WAIT / 2).await;
        held.truncate(PER_CLIENT_AND_TUNNEL - 10);
        let mut got = Vec::new();
        for waiting in waiting {
            got.extend(waiting.await.unwrap());
        }
        assert_eq!(got.len(), 10, "each place that came back was taken");
        assert_eq!(started.elapsed(), WAIT, "the rest hear of it in time");
        // One that gives up while it waits leaves its place in the line.
        let gone = soon(&shares);
        tokio::time::sleep(WAIT / 2).await;
        gone.abort();
        assert!(gone.await.unwrap_err().is_cancelled());
        drop((held, got));
        assert!(shares.counts.0.borrow().is_empty());
    }

    #[test]
    fn connections_leave_a_hosts_service_room() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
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
        let shares = Shares::new(100, DEFAULT_STREAMS);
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
        let held: Vec<_> = (0..shares.public * 2)
            .filter_map(|n| open(greedy, n))
            .collect();
        assert_eq!(held.len(), shares.public - 2 * RESERVED_PER_TENANT);
        let kept: Vec<_> = (0..shares.public).filter_map(|n| open(modest, n)).collect();
        assert_eq!(kept.len(), RESERVED_PER_TENANT);
    }

    #[test]
    fn more_streams_do_not_give_one_client_more() {
        let shares = Shares::new(20_000, 40_000);
        let (tenant, client) = (Uuid::new_v4(), ip("203.0.113.9"));
        let open =
            |n: usize| shares.stream(client, tenant, &format!("account {n}"), Uuid::new_v4());
        let held: Vec<_> = (0..1_000).filter_map(open).collect();
        assert_eq!(held.len(), PER_CLIENT);
        let others: Vec<_> = (0..30_000_u32)
            .filter_map(|n| {
                let client = IpAddr::from(n.to_be_bytes());
                shares.stream(client, tenant, &format!("account {n}"), Uuid::new_v4())
            })
            .collect();
        assert_eq!(others.len(), 30_000 - PER_CLIENT);
    }

    #[test]
    fn strangers_cannot_take_the_sockets_of_connectors() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let open = |client| shares.device_socket(ip(client));
        let mut strangers: Vec<_> = (0..SOCKETS_OF_OTHERS)
            .map(|_| open("203.0.113.1").unwrap())
            .collect();
        assert!(open("203.0.113.2").is_none());
        shares.enrolled(ip("203.0.113.3"));
        assert!(open("203.0.113.3").is_some());
        // One of them proved its key, and goes on.
        let DeviceSocket { place, unproven } = strangers.pop().unwrap();
        drop(unproven);
        assert!(open("203.0.113.2").is_some());
        drop(place);
    }

    #[test]
    fn a_fleet_behind_one_address_waits_only_for_its_proofs() {
        let shares = Shares::new(1_000, DEFAULT_STREAMS);
        shares.enrolled(ip("203.0.113.3"));
        let places: Vec<_> = (0..2_000)
            .map(|_| shares.device_socket(ip("203.0.113.3")).unwrap().place)
            .collect();
        let unproven: Vec<_> = std::iter::from_fn(|| shares.device_socket(ip("203.0.113.3")))
            .take(100)
            .collect();
        assert_eq!(unproven.len(), SOCKETS_PER_KNOWN);
        drop(places);
    }

    #[test]
    fn connectors_leave_the_relay_room_for_other_devices() {
        let shares = Shares::new(1, DEFAULT_STREAMS);
        shares.enrolled(ip("203.0.113.3"));
        let mut open = Vec::new();
        while let Some(socket) = shares.device_socket(ip("203.0.113.3")) {
            open.push(socket.place);
        }
        assert_eq!(open.len(), SOCKETS_PER_CONNECTOR + LEAST_TO_SPARE);
        open.pop();
        assert!(shares.device_socket(ip("203.0.113.3")).is_some());
    }
}
