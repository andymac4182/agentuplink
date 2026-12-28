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
//!
//! Someone who starts an upload and leaves it there, or who does not read what
//! they asked for, holds a place as well as anybody.  While there are others
//! that is nobody's loss.  Once there are none, such a place goes to the next
//! who comes from a site that has fewer ([`State::in_the_way`]).
//!
//! An app that a machine let in before can show that ([`Ticket`]).  Up to 16
//! of a machine's places are for such apps.  They are lent to everyone else
//! until one comes, and then somebody else's exchange ends, so that a crowd of
//! strangers cannot keep it out ([`State::take_back`]).
//!
//! [`Ticket`]: tunnel_connector::Ticket

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use axum::{
    body::{Body, HttpBody},
    response::Response,
};
use http_body_util::BodyExt;
use tokio::{
    sync::{oneshot, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use tunnel_connector::Ticket;
use uuid::Uuid;

use crate::exchange::{Exchange, Sent, Upload, Why};

/// The streams the edge's routes admit unless `[public]` says otherwise.
pub const DEFAULT_STREAMS: usize = 512;
const RESERVED_PER_TENANT: usize = 32;
const PER_ACCOUNT: usize = 128;
/// Of the 64 streams a host takes.
const PER_TUNNEL: usize = 48;
/// Of these, for apps that show a ticket of the host's.
const KNOWN_PER_TUNNEL: usize = 16;
/// Of these, for those that show the same ticket.  An app shows each once, and
/// a link's again after a broken connection that the relay may still count.
const PLACES_PER_TICKET: usize = 2;
const PER_CLIENT: usize = 96;
/// One client leaves a host's other clients some room.
const PER_CLIENT_AND_TUNNEL: usize = 32;
const CONNECTIONS_PER_CLIENT: usize = 256;
/// One more for each connector's socket that the address has, up to this many:
/// a fleet behind one address comes back faster the more of it is back, and a
/// stranger has no connector.
const CONNECTIONS_PER_FLEET: usize = 2_048;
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
/// As many connections wait for a place, and of one network: an office whose
/// machines all come back at once.  They have not been answered at all yet,
/// and cost a file and a few KiB each.  Half of what the listener holds, so
/// that they never take it all.
const CONNECTIONS_WAITING: usize = 2_048;
const CONNECTIONS_WAITING_PER_CLIENT: usize = 1_024;
/// As many sockets wait to prove their key, and of one network.
const PROOFS_WAITING: usize = 1_024;
const PROOFS_WAITING_PER_NETWORK: usize = 512;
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

impl Network {
    /// What one customer of a provider has, which can be 65,536 IPv6 networks.
    fn site(self) -> Self {
        Self(match self.0 {
            IpAddr::V6(address) => {
                let [a, b, c, ..] = address.segments();
                Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0).into()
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
    /// The same, and only lent unless it is for an app with a ticket.
    Lent(Uuid),
    /// A place that any tenant can have.
    Common,
    Account(Uuid, Arc<str>),
    Tunnel(Uuid),
    /// Apps with a ticket.  Nobody takes their places back.
    KnownOfTunnel(Uuid),
    /// Those of them that show the same one.
    Ticket(Uuid, Ticket),
    Client(Network),
    ClientOfTunnel(Network, Uuid),
    /// Only counted, for [`State::in_the_way`].
    SiteOfTunnel(Network, Uuid),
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
    /// Upgraded sockets of one network. Only counted.
    ConnectorsOf(Network),
    /// As `Streams`, for those that wait.
    Waiting,
    WaitingReserved(Uuid),
    WaitingCommon,
    WaitingOfTenant(Uuid),
    WaitingOfAccount(Uuid, Arc<str>),
    WaitingOfClient(Network),
}

/// One of each in `all`, and the first of `either` that fits.  They are named
/// once, and counted against the limits of the moment.
#[derive(Debug)]
struct Wanted {
    either: Vec<Share>,
    all: Vec<Share>,
}

impl Wanted {
    fn one(share: Share) -> Self {
        Self {
            either: vec![share],
            all: Vec::new(),
        }
    }
}

/// With this many of a machine's places, a site gets nobody else's.
const ENOUGH: usize = 8;
/// With this many, it can lose one that is not slow either.
const SEVERAL: usize = 4;

/// Who asks for a stream.
struct Request<'a> {
    client: IpAddr,
    tenant: Uuid,
    account: &'a str,
    tunnel: Uuid,
}

impl Request<'_> {
    /// For an app with a ticket, whichever address it comes from.
    fn known_place(&self, ticket: Ticket) -> Wanted {
        let site = Network::of(self.client).site();
        Wanted {
            either: vec![
                Share::Reserved(self.tenant),
                Share::Common,
                Share::Lent(self.tenant),
            ],
            all: vec![
                Share::Streams,
                Share::KnownOfTunnel(self.tunnel),
                Share::Ticket(self.tunnel, ticket),
                Share::SiteOfTunnel(site, self.tunnel),
                Share::Tunnel(self.tunnel),
                Share::Account(self.tenant, self.account.into()),
            ],
        }
    }

    /// The tenant's own place, or one that any tenant can have.
    fn place(&self) -> Wanted {
        let client = Network::of(self.client);
        Wanted {
            either: vec![
                Share::Reserved(self.tenant),
                Share::Lent(self.tenant),
                Share::Common,
            ],
            all: vec![
                Share::Streams,
                Share::ClientOfTunnel(client, self.tunnel),
                Share::SiteOfTunnel(client.site(), self.tunnel),
                Share::Tunnel(self.tunnel),
                Share::Client(client),
                Share::Account(self.tenant, self.account.into()),
            ],
        }
    }

    /// The same for a place in the line.
    fn room(&self) -> Wanted {
        Wanted {
            either: vec![Share::WaitingReserved(self.tenant), Share::WaitingCommon],
            all: vec![
                Share::Waiting,
                Share::WaitingOfTenant(self.tenant),
                Share::WaitingOfAccount(self.tenant, self.account.into()),
                Share::WaitingOfClient(Network::of(self.client)),
            ],
        }
    }
}

#[derive(Debug)]
struct State {
    /// Streams for clients.  The rest is for idle connections and for the
    /// server's own requests to hosts.
    public: usize,
    /// How many tenants there are to keep places for.
    tenants: usize,
    connectors: usize,
    /// How many sockets may prove their key at once.
    proofs: usize,
    taken: HashMap<Share, usize>,
    /// First come, first served.  None of them fits in what is free: whoever
    /// gives a place back hands it on, so a request that finds one free takes
    /// it from nobody.
    line: VecDeque<Waiter>,
    /// The same for those that wait for one share alone, a line for each.
    turns: HashMap<Share, VecDeque<Waiter>>,
    waiters: u64,
    /// Those with a place whose client may keep the service waiting.
    exchanges: HashMap<u64, (Vec<Share>, Arc<Exchange>)>,
    exchanged: u64,
    /// Those whose places were given on before they had left them.
    taken_back: HashSet<u64>,
}

#[derive(Debug)]
struct Waiter {
    number: u64,
    wanted: Wanted,
    grant: oneshot::Sender<Held>,
}

impl State {
    /// How many there may be of it now.
    fn limit(&self, share: &Share) -> usize {
        let reserved = (self.public / 2 / self.tenants).min(RESERVED_PER_TENANT);
        let waiting = (WAITING / 2 / self.tenants).min(WAITING_RESERVED_PER_TENANT);
        match share {
            Share::Streams => self.public,
            Share::Reserved(_) => reserved - reserved / 4,
            Share::Lent(_) => reserved / 4,
            Share::Common => self.public - reserved * self.tenants,
            Share::Account(..) => PER_ACCOUNT,
            Share::Tunnel(_) => PER_TUNNEL,
            Share::KnownOfTunnel(_) => KNOWN_PER_TUNNEL,
            Share::Ticket(..) => PLACES_PER_TICKET,
            Share::SiteOfTunnel(..) => usize::MAX,
            Share::Client(_) => PER_CLIENT,
            Share::ClientOfTunnel(..) => PER_CLIENT_AND_TUNNEL,
            Share::Connections(network) => {
                let fleet = self.taken.get(&Share::ConnectorsOf(*network));
                let more = fleet.copied().unwrap_or(0);
                (CONNECTIONS_PER_CLIENT + more).min(CONNECTIONS_PER_FLEET)
            }
            Share::ConnectsOfAccount(..) => CONNECTS_PER_ACCOUNT,
            Share::ConnectsOfTunnel(_) => CONNECTS_PER_TUNNEL,
            Share::Sockets(Some(_)) => self.proofs / 2,
            Share::Sockets(None) => self.proofs / 4,
            Share::ConnectionsWaiting => CONNECTIONS_WAITING,
            Share::ConnectionsWaitingOf(_) => CONNECTIONS_WAITING_PER_CLIENT,
            Share::ProofsWaiting => PROOFS_WAITING,
            Share::ProofsWaitingOf(_) => PROOFS_WAITING_PER_NETWORK,
            Share::Connectors | Share::ConnectorsOf(_) => self.connectors,
            Share::Waiting => WAITING,
            Share::WaitingReserved(_) => waiting,
            Share::WaitingCommon => WAITING - waiting * self.tenants,
            // With many tenants little is kept for each, so none has it all.
            Share::WaitingOfTenant(_) if self.tenants > 1 => WAITING / 2,
            Share::WaitingOfTenant(_) => WAITING,
            Share::WaitingOfAccount(..) => WAITING_PER_ACCOUNT,
            Share::WaitingOfClient(_) => WAITING_PER_CLIENT,
        }
    }

    fn is_free(&self, share: &Share) -> bool {
        self.taken.get(share).copied().unwrap_or(0) < self.limit(share)
    }

    /// What of this could be taken now.
    fn fitting(&self, wanted: &Wanted) -> Option<Vec<Share>> {
        if !wanted.all.iter().all(|share| self.is_free(share)) {
            return None;
        }
        let one = wanted.either.iter().find(|share| self.is_free(share))?;
        Some([one].into_iter().chain(&wanted.all).cloned().collect())
    }

    fn take(&mut self, wanted: &Wanted) -> Option<Vec<Share>> {
        let shares = self.fitting(wanted)?;
        self.add(&shares);
        Some(shares)
    }

    /// How many of its machine's places this one's site has.
    fn of_its_site(&self, shares: &[Share]) -> usize {
        let count = |share: &&Share| matches!(share, Share::SiteOfTunnel(..));
        let own = shares.iter().find(count);
        own.map_or(0, |own| self.taken.get(own).copied().unwrap_or(0))
    }

    /// Whose place there would be for `wanted`, because its client keeps the
    /// service waiting.  That is one of a slow client, or else of a site that
    /// has several and would still have as many as the one that asks.  The
    /// slow go first, and then those from the site that has the most.
    fn in_the_way(&mut self, wanted: &Wanted) -> Option<Arc<Exchange>> {
        let own = self.of_its_site(&wanted.all);
        if own >= ENOUGH {
            return None;
        }
        let missing: Vec<_> = wanted.all.iter().filter(|it| !self.is_free(it)).collect();
        let either = !wanted.either.iter().any(|share| self.is_free(share));
        let fits = |held: &[Share]| {
            missing.iter().all(|share| held.contains(share))
                && (!either || wanted.either.iter().any(|share| held.contains(share)))
        };
        let (_, goes) = self
            .exchanges
            .iter()
            .filter_map(|(number, (held, exchange))| {
                let slow = exchange.waits_for_client()?;
                let theirs = self.of_its_site(held);
                let goes = slow || theirs >= SEVERAL.max(own + 1);
                (goes && fits(held)).then_some(((slow, theirs), *number))
            })
            .max()?;
        // Nobody else gets the same one.
        self.exchanges.remove(&goes).map(|(_, exchange)| exchange)
    }

    /// Whose place could be taken back next, to make room for `wanted`: that of
    /// a stranger who holds what is missing at the same machine or account, or
    /// one that was only lent.  First whoever is slow, then those of a site
    /// that has several, then who came last.
    fn lent(&self, wanted: &Wanted) -> Option<u64> {
        // Every stream of the relay's has one of `Streams`, whoever's it is.
        let own = |share: &&Share| matches!(share, Share::Tunnel(_) | Share::Account(..));
        let own = wanted.all.iter().filter(own);
        let missing: Vec<_> = own.filter(|share| !self.is_free(share)).collect();
        let no_pool = !wanted.either.iter().any(|share| self.is_free(share));
        let of_the_tenant = |share: &Share| matches!(share, Share::Lent(_));
        let lent = wanted.either.iter().find(|share| of_the_tenant(share));
        let candidates = self.exchanges.iter().filter_map(|(number, it)| {
            let (held, exchange) = it;
            let known = |share: &Share| matches!(share, Share::KnownOfTunnel(_));
            if held.iter().any(known) {
                return None;
            }
            let gives = missing.iter().filter(|share| held.contains(share)).count();
            let from_lent = no_pool && lent.is_some_and(|lent| held.contains(lent));
            if gives == 0 && !from_lent {
                return None;
            }
            let pool = no_pool && wanted.either.iter().any(|share| held.contains(share));
            let slow = exchange.waits_for_client() == Some(true);
            let several = Some(self.of_its_site(held)).filter(|theirs| *theirs >= SEVERAL);
            Some((gives + usize::from(pool), slow, several, *number))
        });
        candidates.max().map(|(.., number)| number)
    }

    /// A place for an app with a ticket, and whose exchanges have to end for
    /// it.  It has the place at once, and does not wait for them to leave.
    fn take_back(&mut self, wanted: &Wanted) -> Option<(Vec<Share>, Vec<Arc<Exchange>>)> {
        // No stranger's place would help with these.
        let of_known = |it: &&Share| matches!(it, Share::KnownOfTunnel(_) | Share::Ticket(..));
        if !wanted
            .all
            .iter()
            .filter(of_known)
            .all(|it| self.is_free(it))
        {
            return None;
        }
        let mut gone = Vec::new();
        let taken = loop {
            if let Some(shares) = self.take(wanted) {
                break Some(shares);
            }
            // One for each limit at most, and not many for one app.
            let next = (gone.len() < wanted.all.len()).then(|| self.lent(wanted));
            let Some(number) = next.flatten() else {
                break None;
            };
            let Some((held, exchange)) = self.exchanges.remove(&number) else {
                break None;
            };
            self.give_back(&held);
            gone.push((number, held, exchange));
        };
        if let Some(shares) = taken {
            self.taken_back
                .extend(gone.iter().map(|(number, ..)| number));
            let gone = gone.into_iter().map(|(.., exchange)| exchange);
            return Some((shares, gone.collect()));
        }
        // It was not enough, so nobody has to go.
        for (number, held, exchange) in gone {
            self.add(&held);
            self.exchanges.insert(number, (held, exchange));
        }
        None
    }

    fn add(&mut self, shares: &[Share]) {
        for share in shares {
            *self.taken.entry(share.clone()).or_default() += 1;
        }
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

    /// The line for what a waiter wants: its own if that is one share alone.
    fn line_of(&mut self, turn: Option<&Share>) -> &mut VecDeque<Waiter> {
        match turn {
            Some(share) => self.turns.entry(share.clone()).or_default(),
            None => &mut self.line,
        }
    }

    /// Those that have a place now that there is more of these.
    fn grant(&mut self, freed: &[Share]) -> Vec<(oneshot::Sender<Held>, Vec<Share>)> {
        let mut granted = Vec::new();
        for share in freed {
            // The first one is the only one to look at.
            while self.is_free(share)
                && let Some(line) = self.turns.get_mut(share)
                && let Some(waiter) = line.pop_front()
            {
                let shares = vec![share.clone()];
                self.add(&shares);
                granted.push((waiter.grant, shares));
            }
        }
        if freed.contains(&Share::Streams) {
            self.grant_streams(&mut granted);
        }
        granted
    }

    /// Once every stream is taken again nobody after them has one, and one
    /// freed place ends it so.
    fn grant_streams(&mut self, granted: &mut Vec<(oneshot::Sender<Held>, Vec<Share>)>) {
        let mut blocked = Vec::new();
        while self.is_free(&Share::Streams)
            && let Some(waiter) = self.line.pop_front()
        {
            if let Some(shares) = self.fitting(&waiter.wanted) {
                self.add(&shares);
                granted.push((waiter.grant, shares));
            } else {
                blocked.push(waiter);
            }
        }
        // They keep their places at the front, and nobody behind them moved.
        for waiter in blocked.into_iter().rev() {
            self.line.push_front(waiter);
        }
    }
}

#[derive(Debug)]
struct Counts(watch::Sender<State>);

impl Counts {
    /// Make a change that frees some of these, and hand them on.
    fn free(self: &Arc<Self>, freed: &[Share], change: impl FnOnce(&mut State)) {
        let mut granted = Vec::new();
        self.0.send_modify(|state| {
            change(state);
            granted = state.grant(freed);
        });
        // Outside, because one that has just left gives its place back here.
        for (grant, shares) in granted {
            let _ = grant.send(Held::new(self, shares));
        }
    }
}

/// One place in the line, left when dropped.  Nobody is woken for that.
struct InLine<'a> {
    counts: &'a Counts,
    number: u64,
    turn: Option<Share>,
    shares: Vec<Share>,
}

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        self.counts.0.send_modify(|state| {
            let line = state.line_of(self.turn.as_ref());
            line.retain(|waiter| waiter.number != self.number);
            if let Some(turn) = &self.turn
                && line.is_empty()
            {
                state.turns.remove(turn);
            }
            state.give_back(&self.shares);
        });
    }
}

/// Given back when dropped.
#[derive(Debug)]
pub struct Held {
    counts: Arc<Counts>,
    shares: Vec<Share>,
    exchange: Option<(u64, Arc<Exchange>)>,
}

impl Held {
    fn new(counts: &Arc<Counts>, shares: Vec<Share>) -> Self {
        Self {
            counts: counts.clone(),
            shares,
            exchange: None,
        }
    }

    /// From here on this place can go to somebody else while it is the
    /// client's turn to send or to read.
    pub(crate) fn exchange(&mut self, request: &mut http::Request<Body>) -> Arc<Exchange> {
        let exchange = Arc::new(Exchange::new());
        let body = request.body_mut();
        if !body.is_end_stream() {
            let upload = Upload::new(std::mem::take(body), exchange.clone());
            *body = Body::new(upload);
        }
        self.counts.0.send_modify(|state| {
            state.exchanged += 1;
            let known = (self.shares.clone(), exchange.clone());
            state.exchanges.insert(state.exchanged, known);
            self.exchange = Some((state.exchanged, exchange.clone()));
        });
        exchange
    }

    /// When somebody else needs this place more.
    pub(crate) async fn has_to_leave(&self) {
        match &self.exchange {
            Some((_, exchange)) => exchange.has_to_leave().await,
            None => std::future::pending().await,
        }
    }

    /// Cancel `carried` too when it has to leave.
    pub(crate) fn ends(&self, carried: CancellationToken) {
        if let Some((_, exchange)) = &self.exchange {
            exchange.ends(carried);
        }
    }

    /// Hold on until a response's body has ended.
    pub fn until_sent(self, response: Response) -> Response {
        if let Some((_, exchange)) = &self.exchange {
            let exchange = exchange.clone();
            return response.map(|body| Body::new(Sent::new(exchange, body, self)));
        }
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
        if let Some((_, exchange)) = &self.exchange {
            exchange.finish();
        }
        self.counts.free(&self.shares, |state| {
            if let Some((number, _)) = &self.exchange {
                state.exchanges.remove(number);
                if state.taken_back.remove(number) {
                    return;
                }
            }
            state.give_back(&self.shares);
        });
    }
}

pub struct Shares {
    counts: Arc<Counts>,
    /// Networks with a connector, and when it was last heard of.
    known: watch::Sender<Known>,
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

/// Global socket and proof slots held while the HTTP handler decides.
/// A refusal or a cancelled handler drops both without changing the network.
pub(crate) struct PendingDeviceSocket {
    network: Network,
    place: Held,
    unproven: Held,
}

impl PendingDeviceSocket {
    pub(crate) fn upgrade(self) -> DeviceSocket {
        let Self {
            network,
            mut place,
            unproven,
        } = self;
        // Count the socket and grant the oldest waiter its connection in
        // one step so a newcomer cannot get ahead of the line.
        let socket = Share::ConnectorsOf(network);
        place.shares.push(socket.clone());
        place.counts.free(&[Share::Connections(network)], |state| {
            state.add(&[socket]);
        });
        DeviceSocket { place, unproven }
    }
}

impl Shares {
    /// With room for the sockets of this many connectors, and for clients in
    /// three quarters of `streams`.
    pub fn new(connectors: usize, streams: usize) -> Self {
        let spare = (connectors / CONNECTORS_PER_SPARE).max(LEAST_TO_SPARE);
        Self {
            counts: Arc::new(Counts(watch::Sender::new(State {
                public: streams - streams / 4,
                tenants: 1,
                connectors: connectors * SOCKETS_PER_CONNECTOR + spare,
                proofs: (connectors / DEVICES_PER_PROOF).clamp(LEAST_PROOFS, MOST_PROOFS),
                taken: HashMap::new(),
                line: VecDeque::new(),
                turns: HashMap::new(),
                waiters: 0,
                exchanges: HashMap::new(),
                exchanged: 0,
                taken_back: HashSet::new(),
            }))),
            known: watch::Sender::default(),
        }
    }

    /// How many tenants there are to keep places for.
    pub fn divide_between(&self, tenants: usize) {
        self.counts
            .free(&[Share::Streams], |state| state.tenants = tenants.max(1));
    }

    fn take(&self, wanted: &Wanted) -> Option<Held> {
        let mut shares = None;
        self.counts.0.send_if_modified(|state| {
            shares = state.take(wanted);
            shares.is_some()
        });
        shares.map(|shares| Held::new(&self.counts, shares))
    }

    fn take_back(&self, wanted: &Wanted) -> Option<Held> {
        let mut taken = None;
        self.counts
            .0
            .send_modify(|state| taken = state.take_back(wanted));
        let (shares, gone) = taken?;
        for exchange in gone {
            exchange.end(Why::TakenBack);
        }
        Some(Held::new(&self.counts, shares))
    }

    /// One request of a client to a host, WebSockets included.
    pub fn stream(
        &self,
        client: IpAddr,
        tenant: Uuid,
        account: &str,
        tunnel: Uuid,
    ) -> Option<Held> {
        let request = Request {
            client,
            tenant,
            account,
            tunnel,
        };
        self.take(&request.place())
    }

    /// As [`Self::stream`], after a wait for a place if there is none.  An app
    /// that the machine knows does not wait for strangers.
    pub async fn stream_soon(
        &self,
        client: IpAddr,
        tenant: Uuid,
        account: &str,
        tunnel: Uuid,
        known: Option<Ticket>,
    ) -> Option<Held> {
        let request = Request {
            client,
            tenant,
            account,
            tunnel,
        };
        if let Some(ticket) = known
            && let Some(place) = self.take_back(&request.known_place(ticket))
        {
            return Some(place);
        }
        // Named before the steps that everyone else has to wait for.
        let wanted = request.place();
        if let Some(place) = self.take(&wanted) {
            return Some(place);
        }
        self.soon(wanted, request.room(), WAIT).await
    }

    /// A place now, or the first one that comes back for it while it waits.
    async fn soon(&self, wanted: Wanted, room: Wanted, wait: Duration) -> Option<Held> {
        let turn = wanted.all.is_empty().then(|| wanted.either[0].clone());
        let (grant, granted) = oneshot::channel();
        let (mut place, mut line, mut leaves) = (None, None, None);
        // One step, so that no place comes back between the look and the line.
        self.counts.0.send_modify(|state| {
            place = state.take(&wanted);
            if place.is_some() {
                return;
            }
            // Only a stream can take another exchange's place. Connections
            // and proofs have their own lines and no use for that scan.
            if turn.is_none() {
                leaves = state.in_the_way(&wanted);
            }
            // There are never more of these than there are places.
            let shares = if leaves.is_some() {
                Some(Vec::new())
            } else {
                state.take(&room)
            };
            if let Some(shares) = shares {
                state.waiters += 1;
                let number = state.waiters;
                let waiter = Waiter {
                    number,
                    wanted,
                    grant,
                };
                let line_of = state.line_of(turn.as_ref());
                if leaves.is_some() {
                    // The place is for this one, and not for the next.
                    line_of.push_front(waiter);
                } else {
                    line_of.push_back(waiter);
                }
                line = Some(InLine {
                    counts: &self.counts,
                    number,
                    turn,
                    shares,
                });
            }
        });
        if let Some(shares) = place {
            return Some(Held::new(&self.counts, shares));
        }
        let _line = line?;
        if let Some(exchange) = leaves {
            exchange.end(Why::Stalled);
        }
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
        let request = Request {
            client,
            tenant,
            account,
            tunnel,
        };
        let mut wanted = request.place();
        wanted.all.extend([
            Share::ConnectsOfAccount(tenant, account.into()),
            Share::ConnectsOfTunnel(tunnel),
        ]);
        self.take(&wanted)
    }

    /// A connection of this address, when there is a place for it.
    pub async fn connection(&self, peer: IpAddr) -> Option<Held> {
        let network = Network::of(peer);
        let room = Wanted {
            either: vec![Share::ConnectionsWaiting],
            all: vec![Share::ConnectionsWaitingOf(network)],
        };
        self.soon(Wanted::one(Share::Connections(network)), room, TURN)
            .await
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
        Some(self.reserve_device_socket(client).await?.upgrade())
    }

    pub(crate) async fn reserve_device_socket(
        &self,
        client: IpAddr,
    ) -> Option<PendingDeviceSocket> {
        let network = Network::of(client);
        let known = self.known.send_if_modified(|known| {
            known
                .heard
                .get_mut(&network)
                .filter(|heard| heard.elapsed() < KNOWN_FOR)
                .map(|heard| *heard = Instant::now())
                .is_some()
        });
        let room = Wanted {
            either: vec![Share::ProofsWaiting],
            all: vec![Share::ProofsWaitingOf(network)],
        };
        let proof = Wanted::one(Share::Sockets(known.then_some(network)));
        // Reserve the global slot while waiting. A refusal, timeout or
        // cancellation before we collect the proof slot adds no capacity.
        let place = self.take(&Wanted::one(Share::Connectors))?;
        let unproven = self.soon(proof, room, TURN).await?;
        Some(PendingDeviceSocket {
            network,
            place,
            unproven,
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
            tokio::spawn(async move {
                shares
                    .stream_soon(client, tenant, "ann", tunnel, None)
                    .await
            })
        };
        let mut held = Vec::new();
        for _ in 0..PER_CLIENT_AND_TUNNEL {
            held.push(
                shares
                    .stream_soon(client, tenant, "ann", tunnel, None)
                    .await,
            );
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

    /// An exchange whose client has sent some and not all.
    struct Uploading {
        held: Held,
        body: Body,
        _more: tokio::sync::mpsc::Sender<bytes::Bytes>,
    }

    async fn upload(held: Option<Held>) -> Option<Uploading> {
        let mut held = held?;
        let (more, mut sent) = tokio::sync::mpsc::channel(1);
        let body = futures_util::stream::poll_fn(move |context| {
            sent.poll_recv(context)
                .map(|piece| piece.map(Ok::<_, std::io::Error>))
        });
        let mut request = http::Request::new(Body::from_stream(body));
        held.exchange(&mut request);
        let mut body = request.into_body();
        assert!(futures_util::poll!(body.frame()).is_pending());
        Some(Uploading {
            held,
            body,
            _more: more,
        })
    }

    /// As a service whose client is gone: it hears of it and gives up.
    fn until_told(uploading: Uploading) -> tokio::task::JoinHandle<()> {
        let Uploading {
            held,
            mut body,
            _more,
        } = uploading;
        tokio::spawn(async move {
            let _more = _more;
            assert!(body.frame().await.expect("an end").is_err());
            drop(held);
        })
    }

    /// One place goes to each who asks, before those who have waited longer
    /// and have many already.
    #[tokio::test(start_paused = true)]
    async fn who_has_few_gets_a_place_of_who_has_many() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let (tenant, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
        // One customer with a network for each upload.
        let network = |number: usize| ip(&format!("2001:db8:1:{number:x}::1"));
        let mut going = Vec::new();
        for number in 0..PER_TUNNEL {
            let held = shares.stream(network(number), tenant, "ann", tunnel);
            going.push(until_told(upload(held).await.expect("a place")));
        }
        let line: Vec<_> = (0..10)
            .map(|number| waits(&shares, network(1_000 + number), tenant, "ann", tunnel).unwrap())
            .collect();
        let new = ["198.51.100.7", "2001:db8:2::1"];
        let new = new.map(|client| shares.stream_soon(ip(client), tenant, "ann", tunnel, None));
        let new = futures_util::future::join_all(new).await;
        assert!(new.iter().all(Option::is_some));
        assert_eq!(going.iter().filter(|it| it.is_finished()).count(), 2);
        drop(line);
        for going in going {
            going.abort();
            let _ = going.await;
        }
        drop(new);
        let state = shares.counts.0.borrow();
        assert!(state.taken.is_empty() && state.exchanges.is_empty());
    }

    /// One that nobody has shown yet.
    fn ticket() -> Ticket {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let door = tunnel_connector::DoorKey::generate().unwrap();
        let ticket = door.ticket(1, &door).unwrap();
        Ticket::read(URL_SAFE_NO_PAD.encode(ticket).as_bytes()).unwrap()
    }

    /// A crowd from many addresses has all of a machine's places, and what a
    /// ticket is good for: the first 16, at once, each from a stranger.
    #[tokio::test(start_paused = true)]
    async fn an_app_with_a_ticket_takes_a_lent_place_back() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let (tenant, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
        let client = |n: usize| ip(&format!("198.51.100.{n}"));
        let mut crowd = Vec::new();
        for n in 0..PER_TUNNEL {
            let mut held = shares.stream(client(n), tenant, "ann", tunnel).unwrap();
            let exchange = held.exchange(&mut http::Request::new(Body::empty()));
            crowd.push((held, exchange));
        }
        let ended = |crowd: &[(Held, Arc<Exchange>)]| {
            let ended = crowd.iter().filter(|(_, it)| it.told().is_some());
            ended.count()
        };
        let app = |known| shares.stream_soon(ip("203.0.113.1"), tenant, "ann", tunnel, known);
        assert!(app(None).await.is_none());
        let one = ticket();
        let mut apps = Vec::new();
        for n in 1..=PLACES_PER_TICKET {
            apps.push(app(Some(one)).await.expect("a place"));
            assert_eq!(ended(&crowd), n);
        }
        // The same one again is no better than none, and costs nobody a place.
        for _ in 0..KNOWN_PER_TUNNEL {
            assert!(app(Some(one)).await.is_none());
        }
        assert_eq!(ended(&crowd), PLACES_PER_TICKET);
        for n in PLACES_PER_TICKET + 1..=KNOWN_PER_TUNNEL {
            let started = Instant::now();
            let mut held = app(Some(ticket())).await.expect("a place");
            assert_eq!(started.elapsed(), Duration::ZERO);
            held.exchange(&mut http::Request::new(Body::empty()));
            apps.push(held);
            assert_eq!(ended(&crowd), n);
        }
        // Not one more, and no app for another.
        assert!(app(Some(ticket())).await.is_none());
        assert_eq!(ended(&crowd), KNOWN_PER_TUNNEL);
        // Those that came last had to go.
        assert!(crowd[0].1.told().is_none() && crowd[PER_TUNNEL - 1].1.told().is_some());
        // They leave late, and give nothing back twice.
        crowd.retain(|(_, exchange)| exchange.told().is_none());
        assert!(app(None).await.is_none());
        drop(apps.pop());
        assert!(app(None).await.is_some());
        drop((crowd, apps));
        let state = shares.counts.0.borrow();
        assert!(state.taken.is_empty() && state.taken_back.is_empty());
        assert!(state.exchanges.is_empty());
    }

    /// Strangers at an account's other machines, and at a tenant's others,
    /// leave room too.  Nobody loses a place to an app of another account, but
    /// for the few that were only lent.
    #[tokio::test(start_paused = true)]
    async fn a_ticket_is_worth_a_place_when_the_rest_is_full_too() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let (tenant, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
        let open = |n: usize, account: &str, tunnel| {
            let client = IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
            let mut held = shares.stream(client, tenant, account, tunnel)?;
            let exchange = held.exchange(&mut http::Request::new(Body::empty()));
            Some((held, exchange))
        };
        let machines = [tunnel, Uuid::new_v4(), Uuid::new_v4()];
        let fill = |account: &str| -> Vec<_> {
            let places = 0..PER_TUNNEL * machines.len();
            places
                .filter_map(|n| open(n, account, machines[n % machines.len()]))
                .collect()
        };
        let app = |account| {
            let machine = Uuid::new_v4();
            shares.stream_soon(ip("203.0.113.1"), tenant, account, machine, Some(ticket()))
        };
        // The account has as many as it may, and room in the pool.
        let of_ann = fill("ann");
        assert_eq!(of_ann.len(), PER_ACCOUNT);
        let ended = |all: &[(Held, Arc<Exchange>)]| {
            let ended = all.iter().filter(|(_, it)| it.told().is_some());
            ended.count()
        };
        let own = app("ann").await.expect("a place");
        assert_eq!(ended(&of_ann), 1);
        // Now nothing is left for anyone.
        let mut others = Vec::new();
        for n in 0..public(&shares) {
            others.extend(open(n, &format!("account {n}"), Uuid::new_v4()));
        }
        let lent = shares.counts.0.borrow().limit(&Share::Lent(tenant));
        let mut apps = Vec::new();
        for n in 0..lent {
            apps.push(app("bob").await.unwrap_or_else(|| panic!("number {n}")));
        }
        assert!(app("bob").await.is_none());
        assert_eq!(ended(&of_ann) + ended(&others), 1 + lent);
        drop((of_ann, own, others, apps));
        let state = shares.counts.0.borrow();
        assert!(state.taken.is_empty() && state.taken_back.is_empty());
    }

    /// Few uploads that move are nobody's to end, and nor is a request that
    /// waits for the service.
    #[tokio::test(start_paused = true)]
    async fn nobody_loses_a_place_that_is_put_to_use() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let (tenant, tunnel) = (Uuid::new_v4(), Uuid::new_v4());
        let mut all = Vec::new();
        for _ in 0..SEVERAL - 1 {
            let held = shares.stream(ip("203.0.113.1"), tenant, "ann", tunnel);
            all.push(upload(held).await.expect("a place"));
        }
        let mut waiting = Vec::new();
        for number in SEVERAL - 1..PER_TUNNEL {
            let client = ip(&format!("203.0.113.{}", 2 + number % 2));
            let mut held = shares.stream(client, tenant, "ann", tunnel).unwrap();
            held.exchange(&mut http::Request::new(Body::empty()));
            waiting.push(held);
        }
        let new = || shares.stream_soon(ip("198.51.100.7"), tenant, "ann", tunnel, None);
        assert!(new().await.is_none());
        // Until one of them has stood still for too long.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let told = until_told(all.pop().unwrap());
        for one in all.drain(..) {
            drop(one);
        }
        let _more: Vec<_> = (0..SEVERAL - 2)
            .map(|_| shares.stream(ip("203.0.113.9"), tenant, "ann", tunnel))
            .collect();
        assert!(new().await.is_some());
        told.await.unwrap();
    }

    /// Polled once, so that it stands in the line.
    fn waits<'a>(
        shares: &'a Shares,
        client: IpAddr,
        tenant: Uuid,
        account: &'a str,
        tunnel: Uuid,
    ) -> Option<impl Future<Output = Option<Held>> + 'a> {
        let mut soon = Box::pin(shares.stream_soon(client, tenant, account, tunnel, None));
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

    type Soon<'a> = std::pin::Pin<Box<dyn Future<Output = Option<Held>> + 'a>>;

    /// `hosts` hosts with every stream of their own taken and one more call
    /// each in the line, all other streams taken too, and behind them `hosts`
    /// calls of others that only wait for any stream.
    fn blocked_before_fitting(
        shares: &Shares,
        hosts: u8,
    ) -> (Vec<Held>, Vec<Soon<'_>>, Vec<Soon<'_>>) {
        let tenant = Uuid::from_u128(1);
        let of = |net: u8, host: u8| {
            let account: &'static str = format!("{net}-{host}").leak();
            (IpAddr::from([10, net, host, 1]), account)
        };
        let tunnel = |net: u8, host: u8| Uuid::from_u128(u128::from(net) << 8 | u128::from(host));
        let (mut blocked, mut others) = (Vec::new(), Vec::new());
        for host in 0..hosts {
            let (client, account) = of(0, host);
            while let Some(place) = shares.stream(client, tenant, account, tunnel(0, host)) {
                blocked.push(place);
            }
        }
        for host in 0..=255 {
            let (client, account) = of(1, host);
            while let Some(place) = shares.stream(client, tenant, account, tunnel(1, host)) {
                others.push(place);
            }
        }
        // The first held are the blocked hosts' own.
        blocked.append(&mut others);
        let wait = |net| {
            (0..hosts)
                .map(|host| -> Soon<'_> {
                    let (client, account) = of(net, host);
                    Box::pin(
                        waits(shares, client, tenant, account, tunnel(net, host)).expect("room"),
                    )
                })
                .collect::<Vec<_>>()
        };
        let ahead = wait(0);
        (blocked, ahead, wait(2))
    }

    #[tokio::test]
    async fn blocked_calls_ahead_let_one_that_fits_go_and_keep_their_places() {
        let shares = Shares::new(100, DEFAULT_STREAMS);
        let (mut held, mut blocked, mut fit) = blocked_before_fitting(&shares, 3);
        let order = |shares: &Shares| -> Vec<u64> {
            let state = shares.counts.0.borrow();
            state.line.iter().map(|waiter| waiter.number).collect()
        };
        let before = order(&shares);
        assert_eq!(before.len(), 6);

        // One place that belongs to none of those ahead.
        drop(held.pop());
        let first = fit.remove(0).await.expect("the first that fits");
        assert_eq!(order(&shares), [&before[..3], &before[4..]].concat());
        assert!(futures_util::FutureExt::now_or_never(&mut fit[0]).is_none());

        // One of the first host's own: its call goes, before those behind.
        drop(held.remove(0));
        let own = blocked.remove(0).await.expect("its own place");
        assert_eq!(order(&shares), [&before[1..3], &before[4..]].concat());
        drop((first, own));
    }

    /// Everyone waits for this one step.  Run it with `--release --ignored
    /// --nocapture` for the numbers of M6-C896.
    #[tokio::test]
    #[ignore = "a measurement"]
    async fn how_long_a_place_takes_to_change_hands() {
        for (name, tenants, spread) in [("one busy host", 1, false), ("many accounts", 4, true)] {
            let shares = Shares::new(20_000, 40_000);
            shares.divide_between(tenants);
            let tenant: Vec<_> = (0..tenants).map(|_| Uuid::new_v4()).collect();
            let accounts: Vec<_> = (0..64).map(|it| format!("account-{it}")).collect();
            let mut held = Vec::new();
            let mut line = Vec::new();
            for (index, account) in accounts.iter().enumerate() {
                let tunnel = Uuid::new_v4();
                let tenant = tenant[index % tenants];
                for host in 0..if spread { 8 } else { 1 } {
                    let client = IpAddr::from([10, 0, u8::try_from(index).unwrap(), host]);
                    while let Some(place) = shares.stream(client, tenant, account, tunnel) {
                        held.push(place);
                    }
                    while let Some(soon) = waits(&shares, client, tenant, account, tunnel) {
                        line.push(soon);
                    }
                }
            }
            // A stream of someone that nobody in the line waits for.
            let other = || {
                let client = "198.51.100.7".parse().unwrap();
                shares.stream(client, tenant[0], "bob", Uuid::from_u128(7))
            };
            let mut times: Vec<_> = (0..10_000)
                .map(|_| {
                    let place = other().unwrap();
                    let started = std::time::Instant::now();
                    drop(place);
                    started.elapsed()
                })
                .collect();
            times.sort();
            // One that the last in the line gets.
            let handed: Vec<_> = (0..64)
                .filter_map(|_| {
                    let place = held.pop()?;
                    let started = std::time::Instant::now();
                    drop(place);
                    Some(started.elapsed())
                })
                .collect();
            println!(
                "{name}: {} wait; give back p50 {:?} p99 {:?} max {:?}; hand on max {:?}",
                line.len(),
                times[5_000],
                times[9_900],
                times[9_999],
                handed.iter().max().unwrap()
            );
        }
        let shares = Shares::new(20_000, 8_192);
        let (mut held, blocked, fit) = blocked_before_fitting(&shares, 128);
        let steps: Vec<_> = (0..128)
            .map(|_| {
                let place = held.pop();
                let started = std::time::Instant::now();
                drop(place);
                started.elapsed()
            })
            .collect();
        println!(
            "{} blocked before {} that fit: each hand on max {:?}, all {:?}",
            blocked.len(),
            fit.len(),
            steps.iter().max().unwrap(),
            steps.iter().sum::<Duration>()
        );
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

    fn full_connections(shares: &Shares, client: IpAddr) -> Vec<Held> {
        use futures_util::FutureExt as _;

        (0..CONNECTIONS_PER_CLIENT)
            .map(|_| shares.connection(client).now_or_never().unwrap().unwrap())
            .collect()
    }

    fn full_proofs(shares: &Shares) -> Vec<DeviceSocket> {
        (0..LEAST_PROOFS / 4)
            .map(|_| device_socket(shares, "192.0.2.1").unwrap())
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_connector_cannot_grant_an_extra_connection() {
        use futures_util::FutureExt as _;

        let shares = Shares::new(1_024, DEFAULT_STREAMS);
        let _proofs = full_proofs(&shares);
        let mut waiting = Vec::new();
        for network in ["192.0.2.1", "198.51.100.1"] {
            for _ in 0..PROOFS_WAITING_PER_NETWORK {
                let mut proof = Box::pin(shares.device_socket(ip(network)));
                assert!(proof.as_mut().now_or_never().is_none());
                waiting.push(proof);
            }
        }
        assert_eq!(waiting.len(), PROOFS_WAITING);

        let client = ip("203.0.113.3");
        let mut full = full_connections(&shares, client);
        let mut next = std::pin::pin!(shares.connection(client));
        assert!(next.as_mut().now_or_never().is_none());
        assert!(
            shares
                .device_socket(client)
                .now_or_never()
                .unwrap()
                .is_none()
        );
        assert!(
            next.as_mut().now_or_never().is_none(),
            "a refusal added capacity"
        );

        drop(full.pop());
        assert!(next.as_mut().now_or_never().unwrap().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_connector_before_it_collects_its_proof_adds_no_capacity() {
        use futures_util::FutureExt as _;

        let shares = Shares::new(1_024, DEFAULT_STREAMS);
        let mut proofs = full_proofs(&shares);
        let client = ip("203.0.113.3");
        let _full = full_connections(&shares, client);
        let mut next = std::pin::pin!(shares.connection(client));
        assert!(next.as_mut().now_or_never().is_none());

        // Leave first while in line, then after a proof was handed over
        // but before the connector got to run again.
        for granted in [false, true] {
            let mut proof = Box::pin(shares.device_socket(client));
            assert!(proof.as_mut().now_or_never().is_none());
            if granted {
                drop(proofs.pop());
            }
            drop(proof);
            assert!(next.as_mut().now_or_never().is_none());
        }
        let socket = shares
            .device_socket(client)
            .now_or_never()
            .unwrap()
            .unwrap();
        let granted = next.as_mut().now_or_never().unwrap().unwrap();
        drop((socket, granted));
        assert!(shares.connection(client).now_or_never().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_connector_wakes_the_first_waiting_connection_without_a_drop() {
        use futures_util::FutureExt as _;

        let shares = Shares::new(100, DEFAULT_STREAMS);
        let client = ip("203.0.113.3");
        let _full = full_connections(&shares, client);
        let mut first = Box::pin(shares.connection(client));
        let mut second = std::pin::pin!(shares.connection(client));
        assert!(first.as_mut().now_or_never().is_none());
        assert!(second.as_mut().now_or_never().is_none());

        let _socket = shares.device_socket(client).await.unwrap();
        assert!(
            shares.connection(client).now_or_never().is_none(),
            "no queue jumping"
        );
        assert!(second.as_mut().now_or_never().is_none());
        // Cancel the first waiter after the grant, before it polled again.
        drop(first);
        assert!(second.as_mut().now_or_never().unwrap().is_some());
    }

    /// A stranger's address has a fixed number of connections.  That of a
    /// fleet has more with each machine that is back.
    #[tokio::test(start_paused = true)]
    async fn an_address_with_a_fleet_has_more_connections() {
        use futures_util::FutureExt as _;
        let shares = Shares::new(20_000, DEFAULT_STREAMS);
        let fill = |client| {
            let client = ip(client);
            std::iter::from_fn(|| shares.connection(client).now_or_never()?).collect::<Vec<_>>()
        };
        let held = fill("203.0.113.3");
        assert_eq!(held.len(), CONNECTIONS_PER_CLIENT);
        // One that waits gets the place that a machine brings.
        let waits = shares.connection(ip("203.0.113.3"));
        let machine = async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let machines: Vec<_> = (0..100)
                .map(|_| device_socket(&shares, "203.0.113.3").unwrap().place)
                .collect();
            drop(held);
            machines
        };
        let (waited, machines) = tokio::join!(waits, machine);
        assert!(waited.is_some());
        assert_eq!(fill("203.0.113.3").len(), CONNECTIONS_PER_CLIENT + 99);
        assert_eq!(fill("198.51.100.7").len(), CONNECTIONS_PER_CLIENT);
        drop(machines);
        assert_eq!(fill("203.0.113.3").len(), CONNECTIONS_PER_CLIENT - 1);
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
            let proofs = (0..192).map(async |_| {
                let socket = shares.device_socket(client).await.expect("its turn");
                tokio::time::sleep(Duration::from_millis(200)).await;
                drop(socket.unproven);
                socket.place
            });
            futures_util::future::join_all(proofs).await
        };
        let started = Instant::now();
        assert_eq!(fleet.await.len(), 192);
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
