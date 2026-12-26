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
//! were free again a moment later (M6-C896).  Those that wait stand in one
//! line, and a place that comes back goes to the first of them that it fits.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use axum::{body::Body, response::Response};
use http_body_util::BodyExt;
use tokio::{
    sync::{oneshot, watch},
    time::Instant,
};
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
/// Of these, what no other tenant can take, or as much as half of them allows.
const WAITING_RESERVED_PER_TENANT: usize = 16;
const WAITING_PER_ACCOUNT: usize = 64;
const WAITING_PER_CLIENT: usize = 32;

/// The relay lets one socket in 64 devices prove its key at once, and 32 at
/// least.  Of those a network that a connector proved itself from may hold
/// half, and every other network together a quarter.
const DEVICES_PER_PROOF: usize = 64;
const LEAST_PROOFS: usize = 32;
const MOST_PROOFS: usize = 512;
/// How long a connection waits for a place, and then a connector's socket for
/// its turn to prove its key.  A connector gives up after ten seconds, and the
/// proof has to fit in too.
const TURN: Duration = Duration::from_secs(3);
/// As many connections wait for a place, and of one network.  They have not
/// been answered at all yet.
const CONNECTIONS_WAITING: usize = 1_024;
/// As many sockets wait to prove their key, and of one network.
const PROOFS_WAITING: usize = 512;
const PROOFS_WAITING_PER_NETWORK: usize = 128;
/// One for control and one for data.
const SOCKETS_PER_CONNECTOR: usize = 2;
/// A connector has a second data socket for a moment when it changes them.
/// One more socket for each this many connectors, and never fewer than 16.
const CONNECTORS_PER_SPARE: usize = 32;
const LEAST_TO_SPARE: usize = 16;
/// The relay closes a socket that takes longer to prove its key.
pub const PROOF_TIME: Duration = Duration::from_secs(10);
const LEAST_TO_PRUNE: usize = 1_024;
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
    /// Every place that a client's stream has, whichever kind it is.  What is
    /// kept for each tenant changes with their number, and those who came
    /// before keep what they have.
    Streams,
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
    ConnectionsWaiting,
    ConnectionsWaitingOf(Network),
    ProofsWaiting,
    ProofsWaitingOf(Network),
    /// A connector's socket for as long as it lasts.
    Connectors,
    /// As `Streams`, for those that wait.
    Waiting,
    WaitingReserved(Uuid),
    WaitingCommon,
    WaitingOfTenant(Uuid),
    WaitingOfAccount(Uuid, Arc<str>),
    WaitingOfClient(Network),
}

/// One of each, up to so many.
type Wanted = Vec<(Share, usize)>;

#[derive(Debug)]
enum Asked {
    Stream(Request),
    Connection(Network),
    /// A connector's socket, whose network is known or not.
    Proof {
        network: Network,
        known: bool,
    },
}

/// Who asks for a stream, and what limits it beside the usual shares.
#[derive(Debug)]
struct Request {
    client: Network,
    tenant: Uuid,
    account: Arc<str>,
    tunnel: Uuid,
    more: Wanted,
}

#[derive(Debug)]
struct State {
    /// Streams for clients.  The rest is for idle connections and for the
    /// server's own requests to hosts.
    public: usize,
    /// How many tenants there are to keep places for.
    tenants: usize,
    /// How many sockets may prove their key at once.
    proofs: usize,
    taken: HashMap<Share, usize>,
    /// First come, first served.  None of them fits in what is free: whoever
    /// gives a place back hands it on, so a request that finds one free takes
    /// it from nobody.
    line: VecDeque<Waiter>,
    waiters: u64,
}

#[derive(Debug)]
struct Waiter {
    number: u64,
    asked: Asked,
    grant: oneshot::Sender<Held>,
}

impl State {
    /// Take the first of these that fits.
    fn take(&mut self, wanted: &[Wanted]) -> Option<Vec<Share>> {
        let fits = wanted.iter().find(|wanted| {
            wanted
                .iter()
                .all(|(share, most)| self.taken.get(share).copied().unwrap_or(0) < *most)
        })?;
        for (share, _) in fits {
            *self.taken.entry(share.clone()).or_default() += 1;
        }
        Some(fits.iter().map(|(share, _)| share.clone()).collect())
    }

    /// The tenant's own place, or one that any tenant can have.  The limits
    /// are those of this moment, also for one that has waited.
    fn places(&self, asked: &Asked) -> Vec<Wanted> {
        let Request {
            client,
            tenant,
            ref account,
            tunnel,
            ref more,
        } = *match *asked {
            Asked::Stream(ref request) => request,
            Asked::Connection(network) => {
                return vec![vec![(Share::Connections(network), CONNECTIONS_PER_CLIENT)]];
            }
            Asked::Proof { network, known } => {
                let of_network = if known {
                    (Share::Sockets(Some(network)), self.proofs / 2)
                } else {
                    (Share::Sockets(None), self.proofs / 4)
                };
                return vec![vec![of_network]];
            }
        };
        let reserved = (self.public / 2 / self.tenants).min(RESERVED_PER_TENANT);
        let common = self.public - reserved * self.tenants;
        [(Share::Reserved(tenant), reserved), (Share::Common, common)]
            .map(|place| {
                let mut wanted = vec![
                    place,
                    (Share::Streams, self.public),
                    (Share::Account(tenant, account.clone()), PER_ACCOUNT),
                    (Share::Tunnel(tunnel), PER_TUNNEL),
                    (Share::Client(client), PER_CLIENT),
                    (Share::ClientOfTunnel(client, tunnel), PER_CLIENT_AND_TUNNEL),
                ];
                wanted.extend_from_slice(more);
                wanted
            })
            .into()
    }

    /// The same for a place in the line.
    fn room(&self, asked: &Asked) -> Vec<Wanted> {
        let request = match *asked {
            Asked::Stream(ref request) => request,
            Asked::Connection(network) => {
                return vec![vec![
                    (Share::ConnectionsWaiting, CONNECTIONS_WAITING),
                    (Share::ConnectionsWaitingOf(network), CONNECTIONS_PER_CLIENT),
                ]];
            }
            Asked::Proof { network, .. } => {
                return vec![vec![
                    (Share::ProofsWaiting, PROOFS_WAITING),
                    (Share::ProofsWaitingOf(network), PROOFS_WAITING_PER_NETWORK),
                ]];
            }
        };
        let tenant = request.tenant;
        let reserved = (WAITING / 2 / self.tenants).min(WAITING_RESERVED_PER_TENANT);
        // With many tenants little is kept for each, so none has it all.
        let of_tenant = if self.tenants == 1 {
            WAITING
        } else {
            WAITING / 2
        };
        [
            (Share::WaitingReserved(tenant), reserved),
            (Share::WaitingCommon, WAITING - reserved * self.tenants),
        ]
        .map(|room| {
            vec![
                room,
                (Share::Waiting, WAITING),
                (Share::WaitingOfTenant(tenant), of_tenant),
                (
                    Share::WaitingOfAccount(tenant, request.account.clone()),
                    WAITING_PER_ACCOUNT,
                ),
                (Share::WaitingOfClient(request.client), WAITING_PER_CLIENT),
            ]
        })
        .into()
    }

    fn give_back(&mut self, shares: &[Share]) {
        for share in shares {
            if let Some(count) = self.taken.get_mut(share) {
                *count -= 1;
                if *count == 0 {
                    self.taken.remove(share);
                }
            }
        }
    }

    /// Those in the line that have a place now.
    fn grant(&mut self) -> Vec<(oneshot::Sender<Held>, Vec<Share>)> {
        let mut granted = Vec::new();
        let mut left = VecDeque::with_capacity(self.line.len());
        for waiter in std::mem::take(&mut self.line) {
            match self.take(&self.places(&waiter.asked)) {
                Some(shares) => granted.push((waiter.grant, shares)),
                None => left.push_back(waiter),
            }
        }
        self.line = left;
        granted
    }
}

#[derive(Debug)]
struct Counts(watch::Sender<State>);

impl Counts {
    /// Make a change that may free places, and hand those on.
    fn change(self: &Arc<Self>, change: impl FnOnce(&mut State)) {
        let mut granted = Vec::new();
        self.0.send_modify(|state| {
            change(state);
            granted = state.grant();
        });
        // Outside, because one that has just left gives its place back here.
        for (grant, shares) in granted {
            let _ = grant.send(Held {
                counts: self.clone(),
                shares,
            });
        }
    }
}

/// One place in the line, left when dropped.  Nobody is woken for that.
struct InLine<'a> {
    counts: &'a Counts,
    number: u64,
    shares: Vec<Share>,
}

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        self.counts.0.send_modify(|state| {
            state.line.retain(|waiter| waiter.number != self.number);
            state.give_back(&self.shares);
        });
    }
}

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
        self.counts.change(|state| state.give_back(&self.shares));
    }
}

pub struct Shares {
    counts: Arc<Counts>,
    /// Networks with a connector, and when it was last heard of.
    known: watch::Sender<Known>,
    connectors: usize,
}

#[derive(Debug, Default)]
struct Known {
    heard: HashMap<Network, Instant>,
    prune_at: usize,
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
            connectors: connectors * SOCKETS_PER_CONNECTOR + spare,
            counts: Arc::new(Counts(watch::Sender::new(State {
                public: streams - streams / 4,
                tenants: 1,
                proofs: (connectors / DEVICES_PER_PROOF).clamp(LEAST_PROOFS, MOST_PROOFS),
                taken: HashMap::new(),
                line: VecDeque::new(),
                waiters: 0,
            }))),
            known: watch::Sender::default(),
        }
    }

    /// How many tenants there are to keep places for.
    pub fn divide_between(&self, tenants: usize) {
        self.counts.change(|state| state.tenants = tenants.max(1));
    }

    /// Take one of each, of the first of these that fits, or nothing.
    fn take(&self, wanted: impl FnOnce(&State) -> Vec<Wanted>) -> Option<Held> {
        let mut shares = None;
        self.counts.0.send_if_modified(|state| {
            shares = state.take(&wanted(state));
            shares.is_some()
        });
        shares.map(|shares| Held {
            counts: self.counts.clone(),
            shares,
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
        let request = Request {
            client: Network::of(client),
            tenant,
            account: account.into(),
            tunnel,
            more: Vec::new(),
        };
        self.soon(Asked::Stream(request), WAIT).await
    }

    /// A place now, or the first one that comes back for it while it waits.
    async fn soon(&self, asked: Asked, wait: Duration) -> Option<Held> {
        let (grant, granted) = oneshot::channel();
        let (mut place, mut line) = (None, None);
        // One step, so that no place comes back between the look and the line.
        self.counts.0.send_modify(|state| {
            place = state.take(&state.places(&asked));
            if place.is_none()
                && let Some(shares) = state.take(&state.room(&asked))
            {
                state.waiters += 1;
                let number = state.waiters;
                state.line.push_back(Waiter {
                    number,
                    asked,
                    grant,
                });
                line = Some(InLine {
                    counts: &self.counts,
                    number,
                    shares,
                });
            }
        });
        if let Some(shares) = place {
            return Some(Held {
                counts: self.counts.clone(),
                shares,
            });
        }
        let _line = line?;
        tokio::time::timeout(wait, granted).await.ok()?.ok()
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
        let asked = Asked::Stream(Request {
            client: Network::of(client),
            tenant,
            account: account.into(),
            tunnel,
            more: more.to_vec(),
        });
        self.take(|state| state.places(&asked))
    }

    /// A connection of this address, when there is a place for it.
    pub async fn connection(&self, peer: IpAddr) -> Option<Held> {
        self.soon(Asked::Connection(Network::of(peer)), TURN).await
    }

    /// A connector proved its secret or its key from this address.
    pub fn enrolled(&self, client: IpAddr) {
        let network = Network::of(client);
        self.known.send_modify(|known| {
            known.heard.insert(network, Instant::now());
            // Not for each proof: a fleet that comes back brings thousands.
            if known.heard.len() > known.prune_at {
                known.heard.retain(|_, heard| heard.elapsed() < KNOWN_FOR);
                known.prune_at = (2 * known.heard.len()).max(LEAST_TO_PRUNE);
            }
        });
    }

    /// A place for a connector's socket that may start to prove its key, when
    /// it is its turn.  Drop `unproven` once it has, or after [`PROOF_TIME`].
    pub async fn device_socket(&self, client: IpAddr) -> Option<DeviceSocket> {
        let network = Network::of(client);
        let known = self.known.send_if_modified(|known| {
            known
                .heard
                .get_mut(&network)
                .filter(|heard| heard.elapsed() < KNOWN_FOR)
                .map(|heard| *heard = Instant::now())
                .is_some()
        });
        Some(DeviceSocket {
            place: self.take(|_| vec![vec![(Share::Connectors, self.connectors)]])?,
            unproven: self.soon(Asked::Proof { network, known }, TURN).await?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a wait.
    fn device_socket(shares: &Shares, client: &str) -> Option<DeviceSocket> {
        use futures_util::FutureExt as _;
        shares.device_socket(ip(client)).now_or_never().flatten()
    }

    fn public(shares: &Shares) -> usize {
        shares.counts.0.borrow().public
    }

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
        assert!(shares.counts.0.borrow().taken.is_empty());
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
        assert!(shares.counts.0.borrow().taken.is_empty());
    }

    /// Polled once, so that it stands in the line.
    fn waits<'a>(
        shares: &'a Shares,
        client: IpAddr,
        tenant: Uuid,
        account: &'a str,
        tunnel: Uuid,
    ) -> Option<impl Future<Output = Option<Held>> + 'a> {
        let mut soon = Box::pin(shares.stream_soon(client, tenant, account, tunnel));
        let line = shares.counts.0.borrow().line.len();
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        if let std::task::Poll::Ready(place) = soon.as_mut().poll(&mut context) {
            assert!(place.is_none(), "no place is free");
        }
        (shares.counts.0.borrow().line.len() > line).then_some(soon)
    }

    /// A place that comes back is the first one's, and nobody who comes later
    /// takes it first.  Those that leave the line change nothing for the rest.
    #[tokio::test(start_paused = true)]
    async fn the_line_is_served_in_order() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let (tenant, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
        let client = "203.0.113.9";
        let mut held: Vec<_> = (0..PER_CLIENT_AND_TUNNEL)
            .map(|_| shares.stream(ip(client), tenant, "ann", tunnel).unwrap())
            .collect();
        let mut line: Vec<_> = (0..WAITING_PER_CLIENT)
            .map(|_| waits(&shares, ip(client), tenant, "ann", tunnel).unwrap())
            .collect();
        // All but the first and the last leave.
        let last = line.pop().unwrap();
        let first = line.swap_remove(0);
        drop(line);
        assert_eq!(shares.counts.0.borrow().line.len(), 2);
        drop(held.pop());
        // It is handed on already, before the first one runs again.
        assert!(shares.stream(ip(client), tenant, "ann", tunnel).is_none());
        let first = first.await.expect("the first in the line");
        assert_eq!(shares.counts.0.borrow().line.len(), 1);
        drop(first);
        let last = last.await.expect("then the last");
        drop((held, last));
        assert!(shares.counts.0.borrow().taken.is_empty());
    }

    /// One tenant's callers, from many networks and accounts, fill all of the
    /// line that they can.  Another tenant's still have a place in it, however
    /// many tenants there are.
    #[tokio::test(start_paused = true)]
    async fn one_tenant_leaves_the_others_room_to_wait() {
        for tenants in [2, 1_000] {
            let shares = Shares::new(100, DEFAULT_STREAMS);
            shares.divide_between(tenants);
            let accounts: Vec<_> = (0..32).map(|it| format!("account-{it}")).collect();
            let mut held = Vec::new();
            let mut line = Vec::new();
            // As much as the tenant can take, from many networks.
            let mut fill = |tenant, net: &str| {
                let before = line.len();
                for (index, account) in accounts.iter().enumerate() {
                    let tunnel = Uuid::new_v4();
                    let client = format!("{net}.{index}");
                    while let Some(place) = shares.stream(ip(&client), tenant, account, tunnel) {
                        held.push(place);
                    }
                    while let Some(soon) = waits(&shares, ip(&client), tenant, account, tunnel) {
                        line.push(soon);
                    }
                }
                line.len() - before
            };
            assert_eq!(fill(Uuid::new_v4(), "203.0.113"), WAITING / 2);
            // The other tenant's own host is busy for a moment.
            let (other, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
            let client = "198.51.100.7";
            let mut own = Vec::new();
            while let Some(place) = shares.stream(ip(client), other, "bob", tunnel) {
                own.push(place);
            }
            let waiting = waits(&shares, ip(client), other, "bob", tunnel).expect("room to wait");
            if let Some(place) = own.pop() {
                drop(place);
                assert!(waiting.await.is_some());
            }
        }
    }

    /// Another tenant comes while the first one holds and waits for all there
    /// is.  Neither total grows, and the next place is the new one's.
    #[tokio::test(start_paused = true)]
    async fn the_line_follows_the_number_of_tenants() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        let accounts: Vec<_> = (0..32).map(|it| format!("account-{it}")).collect();
        let mut held = Vec::new();
        let mut line = Vec::new();
        for (index, account) in accounts.iter().enumerate() {
            let tunnel = Uuid::new_v4();
            let client = ip(&format!("203.0.113.{index}"));
            while let Some(place) = shares.stream(client, first, account, tunnel) {
                held.push(place);
            }
            while let Some(soon) = waits(&shares, client, first, account, tunnel) {
                line.push(soon);
            }
        }
        assert_eq!((held.len(), line.len()), (public(&shares), WAITING));

        shares.divide_between(2);
        let client = ip("198.51.100.7");
        let wait = |tenant| waits(&shares, client, tenant, "bob", Uuid::new_v4());
        assert!(wait(second).is_none(), "the line is full");
        drop(line.pop());
        assert!(wait(first).is_none(), "more than its half");
        let mut new = Box::pin(wait(second).expect("a place in the line"));

        // Those who came before it wait by the limits of now, not of then.
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        // It is one that any tenant can have, and an account that waits had it.
        drop(held.swap_remove(40));
        assert_eq!(shares.counts.0.borrow().line.len(), WAITING - 1);
        let std::task::Poll::Ready(Some(place)) = new.as_mut().poll(&mut context) else {
            panic!("the place is the new tenant's");
        };

        // The number changes again while one that has a place does not know it.
        let next = Box::pin(wait(second).expect("a place in the line"));
        drop(place);
        shares.divide_between(1_000);
        drop(next);
        shares.divide_between(1);
        let taken = |share| shares.counts.0.borrow().taken.get(&share).copied();
        assert_eq!(taken(Share::Streams), Some(public(&shares)));
        drop((line, held));
        assert!(shares.counts.0.borrow().taken.is_empty());
        assert!(shares.counts.0.borrow().line.is_empty());
    }

    /// Several tenants together leave each other one what is kept for it.
    #[tokio::test(start_paused = true)]
    async fn many_tenants_leave_another_its_share_of_the_line() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        shares.divide_between(4);
        let mut held = Vec::new();
        let mut line = Vec::new();
        for (net, tenant) in [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()]
            .into_iter()
            .enumerate()
        {
            for index in 0..16 {
                let tunnel = Uuid::new_v4();
                let client = format!("10.{net}.{index}.1");
                let account: &'static str = ["a", "b", "c", "d"][index % 4];
                while let Some(place) = shares.stream(ip(&client), tenant, account, tunnel) {
                    held.push(place);
                }
                while let Some(soon) = waits(&shares, ip(&client), tenant, account, tunnel) {
                    line.push(soon);
                }
            }
        }
        assert_eq!(line.len(), WAITING - WAITING_RESERVED_PER_TENANT);
        let (last, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
        let own: Vec<_> =
            std::iter::from_fn(|| shares.stream(ip("198.51.100.7"), last, "bob", tunnel)).collect();
        assert!(!own.is_empty());
        assert!(waits(&shares, ip("198.51.100.7"), last, "bob", tunnel).is_some());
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
        let held: Vec<_> = (0..public(&shares) * 2)
            .filter_map(|n| open(greedy, n))
            .collect();
        assert_eq!(held.len(), public(&shares) - 2 * RESERVED_PER_TENANT);
        let kept: Vec<_> = (0..public(&shares))
            .filter_map(|n| open(modest, n))
            .collect();
        assert_eq!(kept.len(), RESERVED_PER_TENANT);
    }

    /// With so many tenants nothing is kept for each, and a limit of nothing
    /// had let one through for each of them.
    #[test]
    fn more_tenants_than_places_get_no_place_each() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        shares.divide_between(public(&shares));
        let open = |n: usize| {
            let client = IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
            shares.stream(client, Uuid::new_v4(), "ann", Uuid::new_v4())
        };
        let held: Vec<_> = (0..public(&shares) * 2).filter_map(open).collect();
        assert_eq!(held.len(), public(&shares));
    }

    /// What is kept for a tenant that has just come may be in use still.
    #[test]
    fn another_tenant_does_not_add_places() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let open = |tenant, n: usize| {
            let client = IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
            shares.stream(client, tenant, &format!("account {n}"), Uuid::new_v4())
        };
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        let mut held: Vec<_> = (0..public(&shares) * 2)
            .filter_map(|n| open(first, n))
            .collect();
        assert_eq!(held.len(), public(&shares));
        shares.divide_between(2);
        assert!(open(second, 0).is_none());
        // The first places that come back are the second tenant's.
        held.truncate(public(&shares) - 5);
        assert!(open(first, 0).is_none());
        let kept: Vec<_> = (0..10).filter_map(|n| open(second, n)).collect();
        assert_eq!(kept.len(), 5);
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

    #[tokio::test]
    async fn strangers_cannot_take_the_sockets_of_connectors() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let open = |client| device_socket(&shares, client);
        let mut strangers: Vec<_> = (0..LEAST_PROOFS / 4)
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

    #[tokio::test]
    async fn a_fleet_behind_one_address_waits_only_for_its_proofs() {
        let shares = Shares::new(1_000, DEFAULT_STREAMS);
        shares.enrolled(ip("203.0.113.3"));
        let places: Vec<_> = (0..2_000)
            .map(|_| device_socket(&shares, "203.0.113.3").unwrap().place)
            .collect();
        let unproven: Vec<_> = std::iter::from_fn(|| device_socket(&shares, "203.0.113.3"))
            .take(100)
            .collect();
        assert_eq!(unproven.len(), LEAST_PROOFS / 2);
        drop(places);
    }

    #[tokio::test]
    async fn connectors_leave_the_relay_room_for_other_devices() {
        let shares = Shares::new(1, DEFAULT_STREAMS);
        shares.enrolled(ip("203.0.113.3"));
        let mut open = Vec::new();
        while let Some(socket) = device_socket(&shares, "203.0.113.3") {
            open.push(socket.place);
        }
        assert_eq!(open.len(), SOCKETS_PER_CONNECTOR + LEAST_TO_SPARE);
        open.pop();
        assert!(device_socket(&shares, "203.0.113.3").is_some());
    }

    /// More machines than can prove their key at once come from one address.
    /// They take turns, and are not turned away.  One network's cannot fill
    /// the line of the others.
    #[tokio::test(start_paused = true)]
    async fn a_fleet_that_comes_back_takes_turns() {
        let shares = Shares::new(20_000, DEFAULT_STREAMS);
        let client = ip("203.0.113.3");
        shares.enrolled(client);
        let fleet = async {
            let proofs = (0..PROOFS_WAITING_PER_NETWORK * 3 / 2).map(async |_| {
                let socket = shares.device_socket(client).await.expect("its turn");
                tokio::time::sleep(Duration::from_millis(200)).await;
                drop(socket.unproven);
                socket.place
            });
            futures_util::future::join_all(proofs).await
        };
        let started = Instant::now();
        assert_eq!(fleet.await.len(), PROOFS_WAITING_PER_NETWORK * 3 / 2);
        assert_eq!(started.elapsed(), Duration::from_millis(400));

        // Machines that never prove a key, as many as get in.
        let stuck: Vec<_> = std::iter::from_fn(|| device_socket(&shares, "203.0.113.3")).collect();
        let mut waiting = futures_util::stream::FuturesUnordered::new();
        for _ in 0..PROOFS_WAITING_PER_NETWORK + 10 {
            waiting.push(shares.device_socket(client));
        }
        let turned_away = async {
            use futures_util::StreamExt as _;
            let mut count = 0;
            while let Ok(Some(None)) =
                tokio::time::timeout(Duration::from_millis(1), waiting.next()).await
            {
                count += 1;
            }
            count
        };
        assert_eq!(turned_away.await, 10);
        assert!(device_socket(&shares, "198.51.100.7").is_some());
        drop(stuck);
    }
}
