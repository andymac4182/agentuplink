//! Which HTTP version this relay's calls to each other relay take, when that
//! is left to the relay (`cluster.peer_transport = "auto"`).
//!
//! Every link has its HTTP/3 connections, as without this. A call moves to
//! HTTP/2 beside them only while the link is short and loses nothing, where
//! that takes less work. One lost packet holds up everything on an HTTP/2
//! connection, so a link that begins to lose any is left at once, and its
//! calls go back to HTTP/3. The page behind the numbers is
//! `docs/relay-mesh-http.md`.
//!
//! [`Judge`] decides for one link and makes no call to anything, so every rule
//! can be tested with chosen times and counts.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::SocketAddr,
    time::Duration,
};

use axum::http::{HeaderMap, HeaderValue};
use futures_util::{StreamExt as _, stream};
use tokio::time::{Instant, timeout_at};
use tunnel_transport::{PeerCarrier, PeerDestination, PeerPath};

use super::{
    PEER_PATH_HEADER, PeerRuntime,
    peer_readiness::{MAX_CONCURRENT_PEER_PROBES, PeerRouteTarget},
};

/// How often each link is looked at.
pub(crate) const LOOK_EVERY: Duration = Duration::from_secs(1);

/// The round trip of a link that counts as short.
const NEAR: Duration = Duration::from_millis(3);
/// A link in use as a short one may take this long before it is left.
const NOT_NEAR: Duration = Duration::from_millis(6);
/// How many looks the shortest round trip is taken from. One look can meet a
/// full queue, which says nothing of the distance.
const ROUND_TRIPS: usize = 5;

/// A link loses packets when it lost some in this many looks ...
const LOSING_LOOKS: usize = 3;
/// ... and since the first of them at least one packet in this many. That is
/// a count and not a time: a quiet link that loses one now and then takes
/// longer to be left, and one burst of a connection that speeds up is not
/// enough.
const LOSES: u64 = 10_000;

/// A link is clean once it has carried this many packets, ten times what it
/// can take to find that it loses some ...
const PACKETS: u64 = 10 * LOSING_LOOKS as u64 * LOSES;
/// ... for this long ...
const CLEAN_FOR: Duration = Duration::from_secs(60);
/// ... and lost less than one in this many.
const CLEAN: u64 = 50_000;

/// How many looks in a row may find nothing before the link is left.
const BLIND: u32 = 2;

/// How long a link that was left waits for its next turn. Doubled each time ...
const FIRST_WAIT: Duration = Duration::from_secs(60);
/// ... up to this. A turn that held for as long starts over.
const LONGEST_WAIT: Duration = Duration::from_secs(1_800);

/// Why a link's calls take the version they take.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Why {
    /// Too little is known of the link yet, or it carries little.
    NotKnown,
    NearAndClean,
    Far,
    LosesPackets,
    /// The other relay does not say what it sees, or stopped answering.
    NoAnswer,
    /// It is near and clean, but HTTP/2 does not get through.
    Refused,
    /// It was near and clean before, and that did not last.
    Waits,
    /// HTTP/3 does not get through, so everything takes the next in the list.
    NoHttp3,
}

impl Why {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotKnown => "not_known",
            Self::NearAndClean => "near_and_clean",
            Self::Far => "far",
            Self::LosesPackets => "loses_packets",
            Self::NoAnswer => "no_answer",
            Self::Refused => "refused",
            Self::Waits => "waits",
            Self::NoHttp3 => "no_http3",
        }
    }
}

impl fmt::Display for Why {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What to do after a look.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Verdict {
    Stay,
    /// Send calls over HTTP/2, if that connects ([`Judge::refused`]).
    GoNear,
    /// Send them over HTTP/3 again.
    GoBack,
}

/// What both relays saw of a link since the look before.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Traffic {
    sent: u64,
    lost: u64,
}

impl Traffic {
    /// Whether one in `many` packets was lost, or more.
    const fn loses_one_in(self, many: u64) -> bool {
        self.lost.saturating_mul(many) >= self.sent
    }
}

/// The judgement of one link.
pub(crate) struct Judge {
    near_since: Option<Instant>,
    why: Why,
    /// The last totals of this relay and of the other.
    totals: Option<[PeerPath; 2]>,
    last_seen: Instant,
    round_trips: VecDeque<Duration>,
    /// The last looks that lost something: how much, and what the link has
    /// carried since, with that look.
    losses: VecDeque<Traffic>,
    /// Looks in a row that found nothing.
    blind: u32,
    /// What the link carried since it was last seen to lose too much.
    clean: Traffic,
    clean_since: Instant,
    /// No turn on HTTP/2 before this.
    not_before: Instant,
    wait: Duration,
}

impl Judge {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            near_since: None,
            why: Why::NotKnown,
            totals: None,
            last_seen: now,
            round_trips: VecDeque::with_capacity(ROUND_TRIPS),
            losses: VecDeque::with_capacity(LOSING_LOOKS),
            blind: 0,
            clean: Traffic::default(),
            clean_since: now,
            not_before: now,
            wait: FIRST_WAIT,
        }
    }

    pub(crate) const fn is_near(&self) -> bool {
        self.near_since.is_some()
    }

    pub(crate) const fn why(&self) -> Why {
        self.why
    }

    /// The round trip that is judged by.
    pub(crate) fn round_trip(&self) -> Option<Duration> {
        self.round_trips.iter().min().copied()
    }

    /// Judge again. `seen` is what this relay and the other have counted, or
    /// `None` when either does not say.
    pub(crate) fn look(&mut self, seen: Option<[PeerPath; 2]>, now: Instant) -> Verdict {
        let Some(totals) = seen else {
            return self.saw_nothing(now);
        };
        self.blind = 0;
        // Losing a counter means a different set of connections. A long
        // gap also says nothing about the traffic or distance in between.
        // Keep the cooldown, but earn a new clean interval on this path.
        let regressed = self.totals.is_some_and(|before| {
            totals
                .iter()
                .zip(before)
                .any(|(after, prior)| after.sent < prior.sent || after.lost < prior.lost)
        });
        if regressed || now.duration_since(self.last_seen) > LOOK_EVERY * 3 {
            self.reset_evidence(now);
        }
        self.last_seen = now;
        push(
            &mut self.round_trips,
            totals[0].round_trip.min(totals[1].round_trip),
            ROUND_TRIPS,
        );
        // The first look, or the first after a connection closed, tells only
        // where the counts are.
        let traffic = self.totals.replace(totals).and_then(|before| {
            let more = |side: usize| {
                Some(Traffic {
                    sent: totals[side].sent.checked_sub(before[side].sent)?,
                    lost: totals[side].lost.checked_sub(before[side].lost)?,
                })
            };
            let (here, there) = (more(0)?, more(1)?);
            Some(Traffic {
                sent: here.sent.saturating_add(there.sent),
                lost: here.lost.saturating_add(there.lost),
            })
        });
        let traffic = traffic.unwrap_or_default();
        let loses = self.loses(traffic);
        self.clean.sent = self.clean.sent.saturating_add(traffic.sent);
        self.clean.lost = self.clean.lost.saturating_add(traffic.lost);
        if loses || (self.clean.lost >= 3 && self.clean.loses_one_in(CLEAN)) {
            self.clean = Traffic::default();
            self.clean_since = now;
        }
        let round_trip = self.round_trip().unwrap_or(Duration::MAX);
        if self.is_near() {
            if loses {
                return self.go_back(Why::LosesPackets, now);
            }
            if round_trip > NOT_NEAR {
                return self.go_back(Why::Far, now);
            }
            return Verdict::Stay;
        }
        let known = self.clean.sent >= PACKETS && now - self.clean_since >= CLEAN_FOR;
        if loses {
            self.why = Why::LosesPackets;
        } else if round_trip >= NEAR {
            self.why = Why::Far;
        } else if known {
            if now < self.not_before {
                self.why = Why::Waits;
            } else {
                self.near_since = Some(now);
                self.why = Why::NearAndClean;
                self.losses.clear();
                return Verdict::GoNear;
            }
        } else if self.why != Why::LosesPackets {
            self.why = Why::NotKnown;
        }
        Verdict::Stay
    }

    fn loses(&mut self, look: Traffic) -> bool {
        for loss in &mut self.losses {
            loss.sent = loss.sent.saturating_add(look.sent);
        }
        if look.lost == 0 {
            return false;
        }
        push(&mut self.losses, look, LOSING_LOOKS);
        let together = Traffic {
            sent: self.losses[0].sent,
            lost: self
                .losses
                .iter()
                .map(|loss| loss.lost)
                .fold(0, u64::saturating_add),
        };
        self.losses.len() == LOSING_LOOKS && together.loses_one_in(LOSES)
    }

    /// HTTP/2 did not connect.
    pub(crate) fn refused(&mut self, now: Instant) {
        self.go_back(Why::Refused, now);
    }

    fn reset_evidence(&mut self, now: Instant) {
        self.totals = None;
        self.clean = Traffic::default();
        self.clean_since = now;
        self.round_trips.clear();
        self.losses.clear();
    }

    fn saw_nothing(&mut self, now: Instant) -> Verdict {
        self.blind = self.blind.saturating_add(1);
        self.totals = None;
        if !self.is_near() {
            self.reset_evidence(now);
        }
        if self.blind < BLIND {
            return Verdict::Stay;
        }
        if self.is_near() {
            return self.go_back(Why::NoAnswer, now);
        }
        self.why = Why::NoAnswer;
        Verdict::Stay
    }

    fn go_back(&mut self, why: Why, now: Instant) -> Verdict {
        if let Some(since) = self.near_since.take()
            && now - since >= LONGEST_WAIT
        {
            self.wait = FIRST_WAIT;
        }
        self.why = why;
        self.not_before = now + self.wait;
        self.wait = (self.wait * 2).min(LONGEST_WAIT);
        self.reset_evidence(now);
        Verdict::GoBack
    }
}

/// Which HTTP version the calls to one relay take, and why.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LinkChoice {
    pub(crate) node_id: String,
    pub(crate) transport: PeerCarrier,
    pub(crate) why: Why,
}

/// The value of [`PEER_PATH_HEADER`] in an answer.
pub(super) fn path_header(path: PeerPath) -> HeaderValue {
    let round_trip = path.round_trip.as_micros();
    HeaderValue::try_from(format!("{round_trip},{},{}", path.sent, path.lost))
        .unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub(super) fn path_in(headers: &HeaderMap) -> Option<PeerPath> {
    let mut fields = headers.get_all(PEER_PATH_HEADER).iter();
    let mut numbers = fields.next()?.to_str().ok()?.split(',');
    if fields.next().is_some() {
        return None;
    }
    let mut next = || numbers.next()?.parse::<u64>().ok();
    let path = PeerPath {
        round_trip: Duration::from_micros(next()?),
        sent: next()?,
        lost: next()?,
    };
    numbers.next().is_none().then_some(path)
}

/// The links to all other relays, by their node's name.
pub(crate) struct Links {
    judged: HashMap<String, Link>,
}

struct Link {
    target: PeerRouteTarget,
    destination: PeerDestination,
    judge: Judge,
    /// What this relay had sent when it last asked the other one.
    asked_at: u64,
    /// What carries everything that does not go over the nearby connection.
    stands_over: PeerCarrier,
}

/// A link that carried fewer packets than this since the last look is not
/// looked at: there is nothing to learn, and nothing to gain.
const WORTH_A_LOOK: u64 = 100;
/// How long the other relay may take to answer.
pub(super) const ANSWER: Duration = Duration::from_millis(900);
/// How long HTTP/2 may take to connect. A short link needs a few round trips.
const CONNECT: Duration = Duration::from_secs(2);

/// Bound background traffic independently of the readiness pass. A peer
/// that stops answering cannot occupy a probe for every other destination.
async fn measure(looks: impl IntoIterator<Item = impl Future<Output = ()>>) {
    let mut pending = stream::iter(looks).buffer_unordered(MAX_CONCURRENT_PEER_PROBES);
    while pending.next().await.is_some() {}
}

impl Links {
    pub(crate) fn new() -> Self {
        Self {
            judged: HashMap::new(),
        }
    }

    /// Look at the links to `targets`, which are all there are, and act on it.
    pub(crate) async fn look(&mut self, peer: &PeerRuntime, targets: Vec<PeerRouteTarget>) {
        let now = Instant::now();
        let mut before = std::mem::take(&mut self.judged);
        for target in targets {
            let Some(destination) = destination(&target) else {
                continue;
            };
            let link = match before.remove(target.node_id()) {
                // A new membership key set must qualify again, even if
                // the address did not change.
                Some(link) if link.target == target => link,
                moved => {
                    if let Some(link) = moved {
                        peer.client.leave_nearby(&link.destination);
                    }
                    Link {
                        target,
                        destination,
                        judge: Judge::new(now),
                        asked_at: 0,
                        stands_over: PeerCarrier::Http3,
                    }
                }
            };
            self.judged.insert(link.target.node_id().to_owned(), link);
        }
        for gone in before.values() {
            peer.client.leave_nearby(&gone.destination);
        }
        let mut links: Vec<_> = self.judged.values_mut().collect();
        links.sort_unstable_by_key(|link| !link.judge.is_near());
        let looks: Vec<_> = links.into_iter().map(|link| link.look(peer)).collect();
        measure(looks).await;
        let mut choices: Vec<_> = self.judged.values().map(Link::choice).collect();
        choices.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        peer.choices.send_if_modified(|published| {
            let changed = *published != choices;
            *published = choices;
            changed
        });
    }
}

impl Link {
    fn choice(&self) -> LinkChoice {
        LinkChoice {
            node_id: self.target.node_id().to_owned(),
            transport: if self.judge.is_near() {
                PeerCarrier::Http2
            } else {
                self.stands_over
            },
            why: if self.stands_over == PeerCarrier::Http3 {
                self.judge.why()
            } else {
                Why::NoHttp3
            },
        }
    }

    /// Whether there is a choice to make. Everything is on HTTP/2 already
    /// where HTTP/3 does not get through.
    async fn stands_over_http3(&mut self, peer: &PeerRuntime) -> bool {
        if let Some(now) = peer.client.stands_over(&self.destination).await
            && now != self.stands_over
        {
            peer.client.leave_nearby(&self.destination);
            self.judge = Judge::new(Instant::now());
            self.stands_over = now;
            self.asked_at = 0;
            self.tell();
        }
        self.stands_over == PeerCarrier::Http3
    }

    async fn look(&mut self, peer: &PeerRuntime) {
        let until = Instant::now() + ANSWER;
        if matches!(
            timeout_at(until, self.stands_over_http3(peer)).await,
            Ok(false)
        ) {
            return;
        }
        let local = peer.client.path_to(&self.destination);
        let here = timeout_at(until, local).await.ok().flatten();
        self.assess(peer, here, until).await;
    }

    /// Combine this side's counts with a bounded request over the call path.
    async fn assess(&mut self, peer: &PeerRuntime, here: Option<PeerPath>, until: Instant) {
        let sent = here.map_or(0, |path| path.sent);
        if !self.judge.is_near() && sent.saturating_sub(self.asked_at) < WORTH_A_LOOK {
            // A quiet sample can still prove that the path changed. Do
            // not carry the old evidence until a busy replacement happens
            // to exceed the totals of its predecessor.
            if sent < self.asked_at
                || self
                    .judge
                    .totals
                    .is_some_and(|prior| here.is_none_or(|local| local.lost < prior[0].lost))
            {
                self.judge.reset_evidence(Instant::now());
                self.judge.why = Why::NotKnown;
            }
            self.asked_at = self.asked_at.min(sent);
            return;
        }
        self.asked_at = sent;
        let selected = if self.judge.is_near() {
            let Some(connection) = peer.client.selected_probe_connection(&self.destination) else {
                // Only this loop may qualify a replacement. An answer over
                // the primary cannot keep a dead secondary selected.
                peer.client.leave_nearby(&self.destination);
                self.judge.refused(Instant::now());
                self.tell();
                return;
            };
            Some(connection)
        } else {
            None
        };
        let there = async {
            let connection = match selected {
                Some(connection) => connection,
                None => peer
                    .client
                    .connect_for_request(self.destination.clone())
                    .await
                    .ok()?,
            };
            PeerRuntime::probe_identity(&connection, &self.target)?;
            let mut opening = false;
            let answer = peer.ask_health(&connection, &self.target, until, &mut opening, true);
            answer.await.ok().flatten()
        };
        let there = timeout_at(until, there).await.ok().flatten();
        let seen = here.zip(there).map(|(here, there)| [here, there]);
        match self.judge.look(seen, Instant::now()) {
            Verdict::Stay => return,
            Verdict::GoNear => {
                // The primary's report qualifies a *trial*. The candidate
                // must independently prove the target and answer health.
                let target = &self.target;
                let until = Instant::now() + CONNECT;
                let candidate = peer
                    .client
                    .go_nearby(&self.destination, |connection| async move {
                        peer.probe_connection(&connection, target, until, &mut false)
                            .await
                            .is_ok()
                    });
                if !matches!(timeout_at(until, candidate).await, Ok(Ok(()))) {
                    self.judge.refused(Instant::now());
                }
            }
            Verdict::GoBack => peer.client.leave_nearby(&self.destination),
        }
        self.tell();
    }

    fn tell(&self) {
        let choice = self.choice();
        tracing::info!(
            peer_node_id = choice.node_id,
            peer_transport = choice.transport.as_str(),
            why = choice.why.as_str(),
            round_trip_us = self.judge.round_trip().map(|it| it.as_micros() as u64),
            "chose what the calls to a relay peer take"
        );
    }
}

fn destination(target: &PeerRouteTarget) -> Option<PeerDestination> {
    let address: SocketAddr = target.peer_endpoint().parse().ok()?;
    Some(PeerDestination::new(address, target.server_name()))
}

impl PeerRuntime {
    /// Which version the calls to each relay take, where this relay chooses.
    pub(crate) fn link_choices(&self) -> Vec<LinkChoice> {
        self.choices.borrow().clone()
    }
}

fn push<T>(queue: &mut VecDeque<T>, value: T, most: usize) {
    if queue.len() == most {
        queue.pop_front();
    }
    queue.push_back(value);
}

#[cfg(test)]
#[path = "peer_choice_tests.rs"]
mod tests;
