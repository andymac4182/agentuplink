//! Room for a new connection on a full listener (task row M6-C946).
//!
//! A listener learns who is behind a connection only from a client certificate
//! or from the requests on it. Until then the connection is a *stranger's*. When
//! the listener is full and another connection arrives, a stranger's gives its
//! place up: one of the address that has the most of them, the oldest first.
//! It is closed at once, whatever it was doing, but each has [`TIME_TO_SHOW`].
//!
//! Until then the new one waits, before any TLS work. A place that comes free
//! goes to the one whose address has the fewest strangers here and waiting.
//! So an address with many connections waits for its own, and one connection of
//! another address passes them.
//!
//! At most [`MAX_WAITING`] wait here, and more in the system's own queue, where
//! no one can be passed. While the line moves that is right for a burst of
//! callers. Once the oldest has waited for [`STUCK`], further ones are let in all
//! the same, and for each the newest of the address with the most is closed.
//!
//! A connection that showed who it is never gives way here, but still has to
//! have work, see [`crate::fairness`]. The accept loop alone owns the lists,
//! so nothing locks.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::{HANDOFF_WAIT, fairness::ListenerPressure};

/// How long a connection keeps its place without having shown who it is. The
/// handshake and the request take about two and a half ways there and back, so
/// it is enough for a phone with 0.7 s each.
const TIME_TO_SHOW: Duration = Duration::from_secs(2);

/// The same while [`MAX_WAITING`] wait. The most that a listener then takes in
/// is all its places in this time.
const SHORT_TIME_TO_SHOW: Duration = Duration::from_millis(500);

/// How many connections wait for a place at one time. Each is an open socket
/// and nothing else.
pub const MAX_WAITING: usize = 256;

/// How long a connection waits at most. Clients give up at about this time.
const LONGEST_WAIT: Duration = Duration::from_secs(10);

/// One that finds only callers here is refused sooner, unless others have got
/// places so lately.
const LINE_MOVES: Duration = Duration::from_secs(1);

/// When the oldest has waited for this long, the line is no burst.
const STUCK: Duration = Duration::from_secs(5);

/// How often to look for strangers whose handshakes have begun.
const LOOK_AGAIN: Duration = Duration::from_millis(100);

/// The least time between two connections that are accepted while
/// [`MAX_WAITING`] wait.
const CROWDED_PACE: Duration = Duration::from_millis(1);

/// Nothing on it has shown who it is from.
const STRANGER: u8 = 0;
/// One has.
const KNOWN: u8 = 1;
/// Told to give its place up.
const LEAVING: u8 = 2;
/// Its place is free.
const GONE: u8 = 3;

/// What the listener knows of the connection a request came on. It is among
/// the extensions of each request on a listener that makes room.
#[derive(Clone, Debug)]
pub struct ConnectionStanding(Arc<Standing>);

#[derive(Debug)]
struct Standing {
    state: AtomicU8,
    /// Since when it can show who it is: its handshake has begun.
    since: OnceLock<Instant>,
    leave: CancellationToken,
}

impl ConnectionStanding {
    /// Say that this connection has proved who it is from. From then
    /// on the connection keeps its place. `false` if it has just been told to
    /// leave: nothing should be started for it any more.
    #[must_use]
    pub fn has_shown_who_it_is(&self) -> bool {
        self.turns(STRANGER, KNOWN) || self.is_known()
    }

    /// Its handshake begins now. Before that it isn't told to leave: it waits
    /// for the relay, a few seconds at most.
    pub(crate) fn starts(&self) {
        let _ = self.0.since.set(Instant::now());
    }

    fn has_had(&self, time: Duration, now: Instant) -> bool {
        let since = self.0.since.get();
        since.is_some_and(|&since| now.duration_since(since) >= time)
    }

    pub(crate) fn is_known(&self) -> bool {
        self.state() == KNOWN
    }

    /// Resolves when the connection has to give its place up.
    pub(crate) async fn told_to_leave(&self) {
        self.0.leave.cancelled().await;
    }

    fn state(&self) -> u8 {
        self.0.state.load(Ordering::Acquire)
    }

    fn turns(&self, from: u8, to: u8) -> bool {
        self.0
            .state
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// A place that a connection has, until this is dropped.
pub(crate) struct Placed(pub(crate) ConnectionStanding);

impl Drop for Placed {
    fn drop(&mut self) {
        self.0.0.state.store(GONE, Ordering::Release);
    }
}

struct Stranger {
    standing: ConnectionStanding,
    address: IpAddr,
}

struct Waiting<Connection> {
    connection: Connection,
    address: IpAddr,
    since: Instant,
}

/// Who has a place on one listener and is a stranger, and who waits for one,
/// both oldest first.
pub(crate) struct Room<Connection> {
    strangers: VecDeque<Stranger>,
    waiting: VecDeque<Waiting<Connection>>,
    places: usize,
    /// When one that waited last got a place.
    moved: Option<Instant>,
    /// The least time between two refusals, as if each refusal slot had held
    /// one for [`HANDOFF_WAIT`] first, and when the next may be.
    pace: Duration,
    may_refuse: Option<Instant>,
}

impl<Connection> Room<Connection> {
    pub(crate) fn new(places: usize, refusal_slots: usize) -> Self {
        let slots = u32::try_from(refusal_slots.max(1)).unwrap_or(u32::MAX);
        Self {
            strangers: VecDeque::new(),
            waiting: VecDeque::new(),
            places,
            moved: None,
            pace: HANDOFF_WAIT / slots,
            may_refuse: None,
        }
    }

    /// Whether a place that comes free is for one that waits.
    pub(crate) fn is_wanted(&self) -> bool {
        !self.waiting.is_empty()
    }

    fn time_to_show(&self) -> Duration {
        if self.waiting.len() < MAX_WAITING {
            TIME_TO_SHOW
        } else {
            SHORT_TIME_TO_SHOW
        }
    }

    /// Resolves when the next connection may be accepted.
    pub(crate) async fn may_accept(&self) {
        if self.waiting.len() < MAX_WAITING {
            return;
        }
        if let Some(oldest) = self.waiting.front() {
            let stuck = oldest.since + STUCK;
            tokio::time::sleep_until(stuck.max(Instant::now() + CROWDED_PACE)).await;
        }
    }

    /// A connection of `address` has got a place.
    pub(crate) fn placed(&mut self, address: IpAddr) -> Placed {
        if self.strangers.len() > 2 * self.places + 256 {
            self.forget_others();
        }
        let standing = ConnectionStanding(Arc::new(Standing {
            state: AtomicU8::new(STRANGER),
            since: OnceLock::new(),
            leave: CancellationToken::new(),
        }));
        self.strangers.push_back(Stranger {
            standing: standing.clone(),
            address: sender(address),
        });
        Placed(standing)
    }

    /// A connection found no place, and waits for one. Returns one that is
    /// turned away for it, if too many wait: it can be the same.
    pub(crate) fn waits(
        &mut self,
        connection: Connection,
        address: IpAddr,
        pressure: &ListenerPressure,
    ) -> Option<Connection> {
        self.forget_others();
        self.waiting.push_back(Waiting {
            connection,
            address: sender(address),
            since: Instant::now(),
        });
        let turned_away = if self.waiting.len() > MAX_WAITING {
            self.newest_of_the_most(Duration::ZERO)
        } else {
            None
        };
        self.make_room(pressure);
        turned_away
    }

    /// The newest of the address with the most, among those that have waited for
    /// `long`.
    fn newest_of_the_most(&mut self, long: Duration) -> Option<Connection> {
        let now = Instant::now();
        let waited = |one: &&Waiting<Connection>| now.duration_since(one.since) >= long;
        let waiting = count(self.waiting.iter().filter(waited).map(|one| one.address));
        let most = *waiting.values().max()?;
        let newest = self
            .waiting
            .iter()
            .rposition(|one| waited(&one) && waiting[&one.address] == most)?;
        Some(self.waiting.remove(newest)?.connection)
    }

    /// Who gets a place that is free: the oldest one of the address with the
    /// fewest strangers.
    pub(crate) fn next(&mut self) -> Option<(Connection, Placed)> {
        self.forget_others();
        let here = self.strangers.iter().map(|one| one.address);
        let held = count(here.chain(self.waiting.iter().map(|one| one.address)));
        let next = (0..self.waiting.len()).min_by_key(|&at| held[&self.waiting[at].address])?;
        let next = self.waiting.remove(next)?;
        let placed = self.placed(next.address);
        self.moved = Some(Instant::now());
        Some((next.connection, placed))
    }

    /// When one is refused. It can be told why only if there is a slot for the
    /// answer.
    fn refuses(&self, can_answer: bool) -> Option<Instant> {
        let since = self.waiting.front()?.since;
        let latest = since + LONGEST_WAIT;
        let of_strangers = |one: &Stranger| matches!(one.standing.state(), STRANGER | LEAVING);
        if !can_answer || self.strangers.iter().any(of_strangers) {
            return Some(latest);
        }
        let mut at = since + HANDOFF_WAIT;
        if let Some(moved) = self.moved {
            at = at.max(moved + LINE_MOVES);
        }
        if let Some(next) = self.may_refuse {
            at = at.max(next);
        }
        Some(at.min(latest))
    }

    /// When to call [`Self::due`] next. Never while no one waits.
    pub(crate) fn next_due(&self, can_answer: bool) -> Option<Instant> {
        let refuses = self.refuses(can_answer)?;
        if self.leaving() >= self.waiting.len() {
            return Some(refuses);
        }
        let room = self
            .strangers
            .iter()
            .filter(|one| one.standing.state() == STRANGER)
            // One that has not begun yet is looked at again in a moment.
            .map(|one| match one.standing.0.since.get() {
                Some(&since) => since + self.time_to_show(),
                None => Instant::now() + LOOK_AGAIN,
            })
            .min();
        Some(room.map_or(refuses, |room| room.min(refuses)))
    }

    /// Make room as far as strangers have had their time. Returns one that is
    /// refused: one that has waited for the longest time, or the newest of the
    /// address with the most.
    pub(crate) fn due(
        &mut self,
        pressure: &ListenerPressure,
        can_answer: bool,
    ) -> Option<Connection> {
        self.make_room(pressure);
        let now = Instant::now();
        if self.refuses(can_answer)? > now {
            return None;
        }
        self.may_refuse = Some(now + self.pace);
        if self.waiting.front()?.since + LONGEST_WAIT <= now {
            return Some(self.waiting.pop_front()?.connection);
        }
        self.newest_of_the_most(HANDOFF_WAIT)
    }

    /// Have a stranger's connection give its place up for each one that waits.
    fn make_room(&mut self, pressure: &ListenerPressure) {
        self.forget_others();
        for _ in self.leaving()..self.waiting.len() {
            if !self.one_leaves() {
                return;
            }
            pressure.record_made_room();
        }
    }

    /// Those that are about to free their places.
    fn leaving(&self) -> usize {
        self.strangers
            .iter()
            .filter(|one| one.standing.state() == LEAVING)
            .count()
    }

    fn forget_others(&mut self) {
        self.strangers
            .retain(|one| matches!(one.standing.state(), STRANGER | LEAVING));
    }

    /// `false` if there is no stranger that has had its time.
    fn one_leaves(&self) -> bool {
        let is_stranger = |one: &&Stranger| one.standing.state() == STRANGER;
        let held = count(
            self.strangers
                .iter()
                .filter(is_stranger)
                .map(|one| one.address),
        );
        let (now, time) = (Instant::now(), self.time_to_show());
        let mut had_their_time: Vec<_> = self
            .strangers
            .iter()
            .filter(is_stranger)
            .filter(|one| one.standing.has_had(time, now))
            .collect();
        // Stable, so the oldest stays first among equals.
        had_their_time.sort_by_key(|one| std::cmp::Reverse(held.get(&one.address).copied()));
        for one in had_their_time {
            // It can have shown who it is since it was looked at.
            if one.standing.turns(STRANGER, LEAVING) {
                one.standing.0.leave.cancel();
                return true;
            }
        }
        false
    }
}

fn count(addresses: impl Iterator<Item = IpAddr>) -> HashMap<IpAddr, usize> {
    let mut counts = HashMap::new();
    for address in addresses {
        *counts.entry(address).or_default() += 1;
    }
    counts
}

/// An IPv6 sender has a whole /64.
fn sender(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => IpAddr::V6((u128::from(address) >> 64 << 64).into()),
        address @ IpAddr::V4(_) => address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Fixture = (Room<u32>, Arc<ListenerPressure>);

    fn fixture(places: usize) -> Fixture {
        (
            Room::new(places, 2),
            ListenerPressure::new("room-unit", None),
        )
    }

    fn address(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    /// A connection whose handshake has begun.
    fn begun(room: &mut Room<u32>, address: IpAddr) -> Placed {
        let placed = room.placed(address);
        placed.0.starts();
        placed
    }

    fn leaves(placed: &Placed) -> bool {
        placed.0.0.leave.is_cancelled()
    }

    #[tokio::test(start_paused = true)]
    async fn the_address_with_the_most_gives_way_oldest_first() {
        let (mut room, _) = fixture(8);
        let lone = begun(&mut room, address(1));
        tokio::time::advance(Duration::from_millis(10)).await;
        let many: Vec<_> = (0..4).map(|_| begun(&mut room, address(2))).collect();
        assert!(!room.one_leaves(), "all have time to show who they are");
        tokio::time::advance(TIME_TO_SHOW).await;
        for gone in 1..=3 {
            assert!(room.one_leaves());
            assert_eq!(many.iter().filter(|one| leaves(one)).count(), gone);
            assert!(many[..gone].iter().all(leaves), "the oldest first");
            assert!(!leaves(&lone));
        }
        // One each now: the older one goes, then the other.
        assert!(room.one_leaves() && leaves(&lone) && !leaves(&many[3]));
        assert!(room.one_leaves() && leaves(&many[3]));
        assert!(!room.one_leaves());
        assert!(!lone.0.has_shown_who_it_is(), "too late");
    }

    /// A young connection of a crowded address is spared, and what is known or
    /// has ended neither gives way nor counts for its address.
    #[tokio::test(start_paused = true)]
    async fn only_strangers_that_are_here_give_way_and_count() {
        let (mut room, _) = fixture(8);
        let callers: Vec<_> = (0..5).map(|_| begun(&mut room, address(1))).collect();
        for caller in &callers[1..] {
            assert!(caller.0.has_shown_who_it_is() && caller.0.has_shown_who_it_is());
        }
        for _ in 0..5 {
            // A request can outlive its connection.
            let request = begun(&mut room, address(1)).0.clone();
            assert!(!request.has_shown_who_it_is(), "its connection has ended");
        }
        let two: Vec<_> = (0..2).map(|_| begun(&mut room, address(2))).collect();
        tokio::time::advance(TIME_TO_SHOW).await;
        let young: Vec<_> = (0..3).map(|_| begun(&mut room, address(3))).collect();
        assert!(room.one_leaves() && leaves(&two[0]));
        assert!(!callers.iter().chain(&young).any(leaves));
        assert!(room.one_leaves() && room.one_leaves() && !room.one_leaves());
        assert!(!callers[1..].iter().chain(&young).any(leaves));
    }

    /// One place is made for each that waits, as soon as a stranger has had
    /// its time. No timer runs for anything else.
    #[tokio::test(start_paused = true)]
    async fn one_place_is_made_for_each_that_waits() {
        let (mut room, pressure) = fixture(3);
        let three: Vec<_> = (0..3).map(|_| begun(&mut room, address(1))).collect();
        assert_eq!(room.next_due(true), None, "no one waits");
        tokio::time::advance(TIME_TO_SHOW / 2).await;
        assert_eq!(room.waits(1, address(2), &pressure), None);
        assert_eq!(room.waits(2, address(2), &pressure), None);
        let due = Instant::now() + TIME_TO_SHOW / 2;
        assert_eq!(room.next_due(true), Some(due));
        tokio::time::sleep_until(due).await;
        assert_eq!(room.due(&pressure, true), None);
        assert!(leaves(&three[0]) && leaves(&three[1]) && !leaves(&three[2]));
        drop(three);
        let (first, placed) = room.next().unwrap();
        placed.0.starts();
        assert_eq!(first, 1);
        // The place of the second does not come, and the first shows who it is.
        assert!(placed.0.has_shown_who_it_is());
        let gives_up = due + LINE_MOVES;
        assert_eq!(room.next_due(true), Some(gives_up));
        tokio::time::sleep_until(gives_up).await;
        assert_eq!(room.due(&pressure, true), Some(2));
        assert_eq!(
            (room.due(&pressure, true), room.next_due(true)),
            (None, None)
        );
    }

    /// A connection that waits for the relay is not told to leave. While the
    /// line is full, the others have less time.
    #[tokio::test(start_paused = true)]
    async fn the_time_to_show_begins_with_the_handshake() {
        let (mut room, pressure) = fixture(2);
        let waits = room.placed(address(1));
        let begun = begun(&mut room, address(2));
        tokio::time::advance(SHORT_TIME_TO_SHOW).await;
        assert!(!room.one_leaves());
        for n in 0..u32::try_from(MAX_WAITING).unwrap() {
            let from = IpAddr::from([198, 51, 100, n as u8]);
            assert_eq!(room.waits(n, from, &pressure), None);
        }
        assert!(leaves(&begun) && !leaves(&waits));
        assert_eq!(room.next_due(true), Some(Instant::now() + LOOK_AGAIN));
        waits.0.starts();
        tokio::time::advance(SHORT_TIME_TO_SHOW).await;
        assert_eq!(room.due(&pressure, true), None);
        assert!(leaves(&waits));
    }

    /// Where callers hold all places and none comes free, a new one hears so
    /// soon. It waits for longer while strangers are here, and while there is
    /// no slot for the answer.
    #[tokio::test(start_paused = true)]
    async fn the_wait_is_short_only_when_there_is_nothing_to_wait_for() {
        let (mut room, pressure) = fixture(2);
        let two = [begun(&mut room, address(1)), begun(&mut room, address(1))];
        let now = Instant::now();
        assert!(two[0].0.has_shown_who_it_is());
        assert_eq!(room.waits(1, address(2), &pressure), None);
        assert_eq!(room.refuses(true), Some(now + LONGEST_WAIT));
        assert!(two[1].0.has_shown_who_it_is());
        assert_eq!(room.refuses(true), Some(now + HANDOFF_WAIT));
        assert_eq!(room.refuses(false), Some(now + LONGEST_WAIT));
        tokio::time::advance(HANDOFF_WAIT).await;
        assert_eq!(room.due(&pressure, false), None);
        // No faster than two slots that each hold one for half a second first.
        for n in 2..=4 {
            assert_eq!(room.waits(n, address(9), &pressure), None);
        }
        assert_eq!(room.due(&pressure, true), Some(1), "the others are new");
        assert_eq!(room.due(&pressure, true), None);
        tokio::time::advance(HANDOFF_WAIT).await;
        assert_eq!(room.due(&pressure, true), Some(4));
        assert_eq!(room.due(&pressure, true), None);
        tokio::time::advance(HANDOFF_WAIT / 2).await;
        assert_eq!(room.due(&pressure, true), Some(3));
    }

    /// However many wait from one address, one from another is next, and is
    /// not the one that is turned away.
    #[tokio::test(start_paused = true)]
    async fn a_place_goes_to_the_address_with_the_fewest() {
        let (mut room, pressure) = fixture(2);
        let _here = (begun(&mut room, address(1)), begun(&mut room, address(3)));
        for n in 0..u32::try_from(MAX_WAITING).unwrap() - 2 {
            assert_eq!(room.waits(n, address(1), &pressure), None);
        }
        assert_eq!(room.waits(1_000, address(3), &pressure), None);
        room.may_accept().await;
        let began = Instant::now();
        assert_eq!(room.waits(1_001, address(2), &pressure), None);
        // The line may still move for a while, and is slow after that.
        for expected in [STUCK, STUCK + CROWDED_PACE] {
            room.may_accept().await;
            assert_eq!(began.elapsed(), expected);
        }
        assert_eq!(room.waits(1_002, address(1), &pressure), Some(1_002));
        let newest = u32::try_from(MAX_WAITING).unwrap() - 3;
        assert_eq!(room.waits(1_003, address(4), &pressure), Some(newest));
        let mut placed = Vec::new();
        for expected in [1_001, 1_003, 1_000, 0, 1] {
            let (next, place) = room.next().unwrap();
            assert_eq!(next, expected);
            placed.push(place);
        }
    }

    #[tokio::test]
    async fn the_list_stays_short_and_a_network_is_one_sender() {
        let (mut room, _) = fixture(8);
        for _ in 0..10_000 {
            drop(begun(&mut room, address(1)));
        }
        assert!(room.strangers.len() <= 2 * 8 + 257);
        let v6 = |text: &str| sender(text.parse().unwrap());
        assert_eq!(v6("2001:db8::1"), v6("2001:db8::ffff:1"));
        assert_ne!(v6("2001:db8::1"), v6("2001:db8:0:1::1"));
        assert_eq!(v6("::ffff:192.0.2.1"), address(1));
    }
}
