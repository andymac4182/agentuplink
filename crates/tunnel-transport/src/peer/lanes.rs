//! Several connections to one peer.
//!
//! A connection takes a fixed number of requests at a time, is carried by one
//! flow and is encrypted by one processor. So a client can keep several to
//! each peer, its lanes: as many as its requests need, up to a maximum. The
//! pool treats a lane like a destination of its own. It has its own dial turn,
//! and changes keys and carriers by itself.
//!
//! A request takes a lane that is quiet and has a place, or else the least
//! busy one. Requests are spread over the first few lanes. Beyond those they
//! fill one lane after the other, so that lanes no longer needed become unused
//! and close. So a small call does not wait behind a transfer that fills a
//! connection. A stream stays on the connection it was opened on.
//!
//! Requests that find no place dial new lanes side by side, as many as they
//! need. When all lanes are full they wait in the order they came.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

use super::{ClientConnection, PeerDestination, PeerTransportLimits};

/// The most connections a client can keep to one peer.
pub const MAX_PEER_LANES: usize = 512;

/// The most lanes to one peer that are dialed side by side.
const DIALS_AT_ONCE: usize = 16;

/// Bytes are counted over this long, and the period before it.
const PERIOD: Duration = Duration::from_millis(250);

/// A connection that carried this much in a period is busy: about what a TCP
/// connection has under way before its window has grown.
const BUSY: u64 = 256 * 1024;

/// Requests are spread over this many lanes, so that several processors share
/// the work and a lost packet holds up fewer of them. Later lanes are filled
/// one after the other.
const SPREAD: usize = 4;

/// So many requests on each of the first lanes are worth another one.
const IN_USE: usize = 8;

/// With no more places than this left, a further lane is dialed for the
/// requests that come next.
const SPARE: usize = 32;

/// How long a peer that refused a further lane is not asked again.
const REFUSED: Duration = Duration::from_secs(1);

/// What a connection carries: requests now, and bytes lately, both ways.
pub(super) struct Load {
    /// Only a client with several lanes ever asks.
    counting: bool,
    began: Instant,
    period: AtomicU64,
    now: AtomicU64,
    before: AtomicU64,
    /// Places kept for requests that are about to be opened.
    kept: AtomicUsize,
    permits: Arc<Semaphore>,
}

impl Load {
    pub(super) fn new(counting: bool, permits: Arc<Semaphore>) -> Arc<Self> {
        Arc::new(Self {
            counting,
            began: Instant::now(),
            period: AtomicU64::new(0),
            now: AtomicU64::new(0),
            before: AtomicU64::new(0),
            kept: AtomicUsize::new(0),
            permits,
        })
    }

    fn period(&self, at: Instant) -> u64 {
        let passed = at.saturating_duration_since(self.began);
        (passed.as_millis() / PERIOD.as_millis()) as u64
    }

    /// Count `bytes`. Two callers that meet at the end of a period can count
    /// a few bytes in the wrong one, which changes nothing that matters.
    pub(super) fn moved(&self, bytes: usize) {
        if !self.counting {
            return;
        }
        let period = self.period(Instant::now());
        let last = self.period.load(Ordering::Acquire);
        if period != last
            && self
                .period
                .compare_exchange(last, period, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let carried = self.now.swap(0, Ordering::AcqRel);
            let before = if period == last + 1 { carried } else { 0 };
            self.before.store(before, Ordering::Release);
        }
        self.now.fetch_add(bytes as u64, Ordering::AcqRel);
    }

    /// Bytes in the period of `at` and the one before.
    fn recent(&self, at: Instant) -> u64 {
        let now = self.now.load(Ordering::Acquire);
        // The counted period may be newer than the one just read.
        let counted = self.period.load(Ordering::Acquire);
        match self.period(at).saturating_sub(counted) {
            0 => now + self.before.load(Ordering::Acquire),
            1 => now,
            _ => 0,
        }
    }

    fn free(&self) -> usize {
        let kept = self.kept.load(Ordering::Acquire);
        self.permits.available_permits().saturating_sub(kept)
    }
}

/// A place on a connection, kept from choosing the connection until its
/// request is opened. Without it, requests that come at once would all wait
/// for the last place, with room on the next connection.
pub(super) struct Place {
    load: Arc<Load>,
    used: AtomicBool,
    /// One of the places on all lanes together. The stream keeps it.
    _of_all: OwnedSemaphorePermit,
}

impl Place {
    /// Only the pool's task keeps places, so what it saw free is still free.
    pub(super) fn keep(load: &Arc<Load>, of_all: OwnedSemaphorePermit) -> Arc<Self> {
        load.kept.fetch_add(1, Ordering::AcqRel);
        Arc::new(Self {
            load: load.clone(),
            used: AtomicBool::new(false),
            _of_all: of_all,
        })
    }

    /// The request has the connection's own permit now.
    pub(super) fn used(&self) {
        if !self.used.swap(true, Ordering::AcqRel) {
            self.load.kept.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.used();
    }
}

impl ClientConnection {
    /// How many more requests can go here without waiting.
    pub(super) fn free(&self) -> usize {
        let open = !self.connection.is_closed()
            && !self.cancel.is_cancelled()
            && !self.phase().remote_goaway();
        if open { self.load.free() } else { 0 }
    }
}

/// Where the pool sends a request that may go on any lane.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Lane {
    /// This one, which has a place. The number is of a further lane to dial
    /// for the requests that come next.
    Use(u16, Option<u16>),
    /// A lane that is being dialed, or that this request has to dial.
    Dial(u16),
    /// None has a place and none can be added. This one is the least used.
    Wait(u16),
}

/// The lanes to one peer, as the pool's task sees them.
struct Group {
    open: Vec<Arc<ClientConnection>>,
    /// Lanes that are being dialed, and how many requests wait for each.
    dialing: HashMap<u16, usize>,
    /// The peer refused a further lane, or it could not be reached.
    refused_until: Option<Instant>,
    /// A permit for each place on all the lanes there may be.
    places: Arc<Semaphore>,
}

/// The lanes to all peers.
pub(super) struct Groups {
    most: usize,
    places_each: usize,
    groups: HashMap<PeerDestination, Group>,
}

impl Groups {
    pub(super) fn new(most: usize, limits: &PeerTransportLimits) -> Self {
        Self {
            most,
            places_each: limits.max_streams_per_connection,
            groups: HashMap::new(),
        }
    }

    pub(super) const fn most(&self) -> usize {
        self.most
    }

    fn group(&mut self, destination: &PeerDestination) -> &mut Group {
        let places = self.most * self.places_each;
        self.groups
            .entry(destination.on_lane(0))
            .or_insert_with(|| Group {
                open: Vec::new(),
                dialing: HashMap::new(),
                refused_until: None,
                places: Arc::new(Semaphore::new(places)),
            })
    }

    /// All the places there may be to `destination`.
    pub(super) fn places(&mut self, destination: &PeerDestination) -> Arc<Semaphore> {
        self.group(destination).places.clone()
    }

    pub(super) fn opened(&mut self, connection: &Arc<ClientConnection>) {
        if self.most == 1 {
            return;
        }
        let lane = connection.destination.lane;
        let group = self.group(&connection.destination);
        group.open.retain(|open| open.destination.lane != lane);
        let before = |open: &Arc<ClientConnection>| open.destination.lane < lane;
        let place = group.open.partition_point(before);
        group.open.insert(place, connection.clone());
    }

    pub(super) fn closed(&mut self, connection: &Arc<ClientConnection>) {
        if let Some(group) = self.groups.get_mut(&connection.destination.on_lane(0)) {
            group.open.retain(|open| !Arc::ptr_eq(open, connection));
        }
    }

    /// `waiting` requests wait for this lane's dial now, or it has ended.
    pub(super) fn dialing(&mut self, destination: &PeerDestination, waiting: Option<usize>) {
        if self.most == 1 {
            return;
        }
        let group = self.group(destination);
        match waiting {
            Some(waiting) => group.dialing.insert(destination.lane, waiting),
            None => group.dialing.remove(&destination.lane),
        };
    }

    /// A lane could not be added. Whoever needs one tries it all the same
    /// while there is no connection at all.
    pub(super) fn refused(&mut self, destination: &PeerDestination) {
        if self.most > 1 {
            self.group(destination).refused_until = Some(Instant::now() + REFUSED);
        }
    }

    pub(super) fn reaches(&mut self, destination: &PeerDestination) -> bool {
        let group = self.group(destination);
        !group.dialing.is_empty() || group.open.iter().any(|open| !open.cancel.is_cancelled())
    }

    /// The lane for a new request.
    pub(super) fn choose(&mut self, destination: &PeerDestination) -> Lane {
        let (most, places_each) = (self.most, self.places_each);
        let group = self.group(destination);
        let at = Instant::now();
        let (mut free, mut spread_over, mut spread) = (0, 0, 0);
        // Of each kind the best so far, with what makes it better.
        let mut few: Option<(usize, u16)> = None;
        let mut quiet = None;
        let mut least: Option<(u64, u16)> = None;
        let mut emptiest: Option<(usize, u16)> = None;
        for connection in &group.open {
            let room = connection.free();
            let lane = connection.destination.lane;
            let first = usize::from(lane) < SPREAD;
            if first {
                spread_over += 1;
                spread += places_each.saturating_sub(room);
            }
            if emptiest.is_none_or(|(most, _)| room > most) {
                emptiest = Some((room, lane));
            }
            if room == 0 {
                continue;
            }
            free += room;
            let recent = connection.load.recent(at);
            if recent >= BUSY {
                if least.is_none_or(|(least, _)| recent < least) {
                    least = Some((recent, lane));
                }
            } else if first {
                let used = places_each.saturating_sub(room);
                if few.is_none_or(|(few, _)| used < few) {
                    few = Some((used, lane));
                }
            } else if quiet.is_none() {
                quiet = Some(lane);
            }
            if !first && free > SPARE && (few.is_some() || quiet.is_some()) {
                break;
            }
        }
        let quiet = few.map(|(_, lane)| lane).or(quiet);
        let may_dial = group.refused_until.is_none_or(|until| until <= at);
        let new = || {
            let used = |lane: &u16| {
                group
                    .open
                    .binary_search_by_key(lane, |open| open.destination.lane)
                    .is_ok()
                    || group.dialing.contains_key(lane)
            };
            (0..most as u16)
                .find(|lane| !used(lane))
                .filter(|_| may_dial || (group.open.is_empty() && group.dialing.is_empty()))
        };
        if let Some(lane) = quiet.or(least.map(|(_, lane)| lane)) {
            let wanted = quiet.is_none()
                || free <= SPARE.min(places_each / 4)
                || (spread_over < SPREAD.min(most) && spread >= IN_USE * spread_over);
            let further = (wanted && group.dialing.is_empty()).then(new).flatten();
            return Lane::Use(lane, further);
        }
        // Those that wait for one dial share its places.
        let shared = group.dialing.iter().min_by_key(|(_, waiting)| **waiting);
        let shared = shared.map(|(lane, waiting)| (*lane, *waiting));
        if let Some((lane, waiting)) = shared
            && (waiting + 1 < places_each || group.dialing.len() >= DIALS_AT_ONCE)
        {
            return Lane::Dial(lane);
        }
        match (new(), shared, emptiest) {
            (Some(lane), _, _) => Lane::Dial(lane),
            (None, Some((lane, _)), _) => Lane::Dial(lane),
            (None, None, Some((_, lane))) => Lane::Wait(lane),
            // Nothing is open or being dialed, so `new` has the first lane.
            (None, None, None) => Lane::Dial(0),
        }
    }
}
