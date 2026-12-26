//! Credit that grows with a transfer's speed and distance.
//!
//! One transfer keeps as many bytes on the way as its window. Over 80 ms a
//! 128 KiB window allows 1.6 MB/s, whatever the link can carry. Two peers
//! that both offer [`flow_feature`] let the receiver raise that window while
//! a transfer uses it. Nothing changes on the wire: a WINDOW_UPDATE has
//! always carried an absolute limit that only rises.
//!
//! The receiver decides. [`FlowMeter`] measures how much its reader took in
//! one round trip, and asks for a window of two to four times that. Every
//! byte above the ordinary window comes out of one [`FlowBudget`] for the
//! whole process.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;

/// The largest window either peer may name, in MiB.
pub const MAX_FLOW_MIB: u64 = 1_024;

/// Retained frames allowed for each MiB of window above the ordinary 128. At
/// 16 KiB a frame, a window is bounded by its bytes.
const FRAMES_PER_MIB: usize = 64;

const PREFIX: &str = "flow-max-";
const SUFFIX: &str = "m-v1";

/// A window a transfer may take once it has shown that it is not short.
const SECOND_WINDOW: u64 = MIB;

/// One part in this many of the budget is what a customer's transfers may hold
/// together before their readers have taken as much. A reader that stops after
/// a few bytes then keeps little.
const EARLY_PART: u64 = 8;

/// The same for all customers together. However many of them have readers that
/// stop, a transfer whose reader goes on still finds most of the budget.
const EARLY_PART_OF_ALL: u64 = 4;

/// A nearer peer than this gains nothing from a finer measurement.
const SHORTEST_ROUND_TRIP: Duration = Duration::from_millis(1);

/// The name that offers windows of up to `mib` MiB.
#[must_use]
pub fn flow_feature(mib: u64) -> String {
    format!("{PREFIX}{mib}{SUFFIX}")
}

fn parse(feature: &str) -> Option<u64> {
    let digits = feature.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    if digits.starts_with('0') || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits
        .parse()
        .ok()
        .filter(|mib| (1..=MAX_FLOW_MIB).contains(mib))
}

/// The largest window, in MiB, that both sides offer. `None` when either
/// side offers none, or when the peer's offer is malformed or repeated.
#[must_use]
pub fn negotiated_flow(own_mib: u64, peer: &[String]) -> Option<u64> {
    if own_mib == 0 {
        return None;
    }
    let mut offers = peer.iter().filter(|name| name.starts_with(PREFIX));
    let offer = parse(offers.next()?)?;
    offers
        .next()
        .is_none()
        .then(|| offer.min(own_mib.min(MAX_FLOW_MIB)))
}

/// The retained frames that belong to a window of this many bytes.
#[must_use]
pub fn flow_frames(bytes: u64) -> usize {
    let mib = usize::try_from(bytes.div_ceil(MIB)).unwrap_or(usize::MAX);
    crate::sequence::MAX_REPLAY_FRAMES.saturating_add(mib.saturating_mul(FRAMES_PER_MIB))
}

/// What a process may promise all its transfers above their first windows.
#[derive(Clone, Debug)]
pub struct FlowBudget(Arc<Pool>);

#[derive(Debug)]
struct Pool {
    limit: u64,
    used: AtomicU64,
    /// The part granted to anyone before the readers had taken as much.
    early: AtomicU64,
    /// What the process has to keep room for besides.
    besides: Arc<AtomicU64>,
}

impl FlowBudget {
    #[must_use]
    pub fn new(limit: u64) -> Self {
        Self::beside(limit, Arc::default())
    }

    /// A budget that shares its limit with bytes counted elsewhere. Those are
    /// never refused here; growth stops when both together reach the limit.
    #[must_use]
    pub fn beside(limit: u64, besides: Arc<AtomicU64>) -> Self {
        Self(Arc::new(Pool {
            limit,
            used: AtomicU64::new(0),
            early: AtomicU64::new(0),
            besides,
        }))
    }

    #[must_use]
    pub fn limit(&self) -> u64 {
        self.0.limit
    }

    #[must_use]
    pub fn used(&self) -> u64 {
        self.0.used.load(Ordering::Acquire)
    }

    fn free(&self) -> u64 {
        self.room().saturating_sub(self.used())
    }

    fn room(&self) -> u64 {
        let besides = self.0.besides.load(Ordering::Acquire);
        self.0.limit.saturating_sub(besides)
    }

    fn take(&self, bytes: u64) -> bool {
        let room = self.room();
        self.0
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|next| *next <= room)
            })
            .is_ok()
    }

    /// An empty lease for one transfer. `holder` counts what one customer
    /// holds, and `scope` what the transfer's session holds.
    #[must_use]
    pub fn lease(&self, holder: FlowCount, scope: FlowCount) -> FlowLease {
        FlowLease {
            budget: self.clone(),
            holder,
            scope,
            bytes: 0,
        }
    }
}

/// Bytes that one customer, or one session, holds of a [`FlowBudget`].
#[derive(Clone, Debug, Default)]
pub struct FlowCount(Arc<Count>);

#[derive(Debug, Default)]
struct Count {
    bytes: AtomicU64,
    /// The part granted before its readers had taken as much.
    early: Arc<AtomicU64>,
}

impl FlowCount {
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.0.bytes.load(Ordering::Acquire)
    }

    /// A count of its own that shares this one's limit on early credit. For a
    /// process whose transfers all belong to one customer: none of them has
    /// to leave room for the others, but together they may not promise much
    /// before their readers have shown that they read.
    #[must_use]
    pub fn apart(&self) -> Self {
        Self(Arc::new(Count {
            bytes: AtomicU64::new(0),
            early: self.0.early.clone(),
        }))
    }

    /// Whether any lease still counts here.
    #[must_use]
    pub fn is_shared(&self) -> bool {
        Arc::strong_count(&self.0) > 1
    }
}

/// The counts of many customers. One is dropped some time after the last
/// lease on it, without looking through all of them for each new one.
#[derive(Debug)]
pub struct FlowHolders<K> {
    held: std::collections::HashMap<K, FlowCount>,
    sweep_at: usize,
}

const FIRST_SWEEP: usize = 1_024;

impl<K> Default for FlowHolders<K> {
    fn default() -> Self {
        Self {
            held: std::collections::HashMap::new(),
            sweep_at: FIRST_SWEEP,
        }
    }
}

impl<K: Eq + std::hash::Hash> FlowHolders<K> {
    pub fn get(&mut self, customer: K) -> FlowCount {
        if self.held.len() >= self.sweep_at {
            self.held.retain(|_, held| held.is_shared());
            self.sweep_at = (self.held.len() * 2).max(FIRST_SWEEP);
        }
        self.held.entry(customer).or_default().clone()
    }
}

/// One transfer's part of a [`FlowBudget`]. Dropping it returns the bytes.
#[derive(Debug)]
pub struct FlowLease {
    budget: FlowBudget,
    holder: FlowCount,
    scope: FlowCount,
    bytes: u64,
}

impl FlowLease {
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    fn count(&mut self, bytes: u64) {
        for count in [&self.holder, &self.scope] {
            count.0.bytes.fetch_add(bytes, Ordering::AcqRel);
        }
        self.bytes += bytes;
    }

    fn uncount(&mut self, bytes: u64) {
        for count in [&self.holder, &self.scope] {
            count.0.bytes.fetch_sub(bytes, Ordering::AcqRel);
        }
        self.bytes -= bytes;
    }

    /// Hold up to `target` bytes that this transfer's reader has not earned
    /// yet. They count against a small part of the budget until
    /// [`Self::earn`]. Returns how many count.
    fn grow_early(&mut self, target: u64) -> u64 {
        // Half of the room, so that the next transfer finds some too. Taken
        // before it is used, because others do the same at this moment.
        let take = |count: &AtomicU64, limit: u64, wanted: u64| {
            let more = |early: u64| wanted.min(limit.saturating_sub(early) / 2);
            more(count.update(Ordering::AcqRel, Ordering::Acquire, |early| {
                early + more(early)
            }))
        };
        let (limit, pool) = (self.budget.limit(), &self.budget.0);
        let wanted = target.saturating_sub(self.bytes);
        let of_all = take(&pool.early, limit / EARLY_PART_OF_ALL, wanted);
        let more = take(&self.holder.0.early, limit / EARLY_PART, of_all);
        pool.early.fetch_sub(of_all - more, Ordering::AcqRel);
        let before = self.bytes;
        let granted = self.grow_to(before + more) - before;
        self.earn(more - granted);
        granted
    }

    fn earn(&self, early: u64) {
        self.budget.0.early.fetch_sub(early, Ordering::AcqRel);
        self.holder.0.early.fetch_sub(early, Ordering::AcqRel);
    }

    /// Hold up to `target` bytes. A customer never holds more than the
    /// budget still has free after the grant, so one customer alone gets
    /// half of it and the next always finds room.
    pub fn grow_to(&mut self, target: u64) -> u64 {
        let wanted = target.saturating_sub(self.bytes);
        if wanted == 0 {
            return self.bytes;
        }
        // Counted before it is taken, so that two transfers of one customer
        // never both use the room that was there for one. What is counted and
        // not taken yet is not free either.
        let room = self.budget.room();
        let used = self.budget.used();
        let more = |held: u64| {
            let free = room.saturating_sub(used.max(held));
            wanted.min(free.saturating_sub(held) / 2)
        };
        let held = self
            .holder
            .0
            .bytes
            .update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held + more(held)
            });
        let more = more(held);
        if more > 0 {
            if self.budget.take(more) {
                self.scope.0.bytes.fetch_add(more, Ordering::AcqRel);
                self.bytes += more;
            } else {
                self.holder.0.bytes.fetch_sub(more, Ordering::AcqRel);
            }
        }
        self.bytes
    }

    /// Add another lease of the same budget to this one.
    pub fn merge(&mut self, mut other: Self) {
        let bytes = other.bytes;
        other.uncount(bytes);
        self.count(bytes);
    }

    /// Hold exactly `bytes` more, or nothing more, whoever else needs them.
    pub fn take_exactly(&mut self, bytes: u64) -> bool {
        let taken = self.budget.take(bytes);
        if taken {
            self.count(bytes);
        }
        taken
    }

    /// Give back up to `bytes`, and say how many.
    pub fn give_back(&mut self, bytes: u64) -> u64 {
        let bytes = bytes.min(self.bytes);
        self.budget.0.used.fetch_sub(bytes, Ordering::AcqRel);
        self.uncount(bytes);
        bytes
    }

    /// Whether this customer now holds more than the budget has free, because
    /// others arrived since it was granted.
    #[must_use]
    pub fn over_share(&self) -> bool {
        self.bytes > 0 && self.holder.bytes() > self.budget.free()
    }
}

impl Drop for FlowLease {
    fn drop(&mut self) {
        self.give_back(self.bytes);
    }
}

/// What one transfer learned about its path, for the next one on that path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowHint {
    pub round_trip: Duration,
    /// The most one transfer's reader took in a round trip.
    pub delivered: u64,
}

impl FlowHint {
    fn window(self) -> u64 {
        self.delivered.saturating_mul(2)
    }
}

/// Measures one transfer at its receiver.
///
/// The round trip is the least time between announcing credit and seeing the
/// first byte that needed it. It is exact while credit holds the sender back,
/// and never below the truth otherwise.
#[derive(Debug)]
struct FlowMeter {
    received: u64,
    limit: u64,
    probe: Option<(Instant, u64)>,
    round_trip: Option<Duration>,
    /// The round trip is what an earlier transfer found. The path may have
    /// changed since, so the first one measured here replaces it.
    assumed: bool,
    round: Option<Round>,
    previous: u64,
    most: u64,
    /// Round trips in a row that used less than a third of the window.
    roomy: u32,
    /// What a round trip delivered when the window was last lowered.
    settled: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
struct Round {
    started: Instant,
    last: Instant,
    taken: u64,
}

/// What a full round trip says about the window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    Keep,
    Raise(u64),
    /// Much of the window only makes a queue. Everything in it stands before
    /// the next small message of the same stream.
    Lower(u64),
}

/// Round trips with a window to spare before it is lowered.
const ROOMY_ROUND_TRIPS: u32 = 8;

impl FlowMeter {
    const fn new(window: u64, round_trip: Option<Duration>) -> Self {
        Self {
            received: 0,
            limit: window,
            probe: None,
            round_trip,
            assumed: true,
            round: None,
            previous: 0,
            most: 0,
            roomy: 0,
            settled: None,
        }
    }

    fn announced(&mut self, now: Instant, limit: u64) {
        if limit > self.limit {
            if self.probe.is_none() {
                self.probe = Some((now, self.limit));
            }
            self.limit = limit;
        }
    }

    fn arrived(&mut self, now: Instant, bytes: u64) {
        self.received = self.received.saturating_add(bytes);
        if let Some((sent, needed)) = self.probe
            && self.received > needed
        {
            let sample = now.saturating_duration_since(sent).max(SHORTEST_ROUND_TRIP);
            let least = self.round_trip.filter(|_| !self.assumed);
            self.round_trip = Some(least.map_or(sample, |least| least.min(sample)));
            self.assumed = false;
            self.probe = None;
        }
    }

    /// Judge `window` once in each round trip of steady reading.
    fn consumed(&mut self, now: Instant, bytes: u64, window: u64) -> Verdict {
        let begin = Round {
            started: now,
            last: now,
            taken: 0,
        };
        let mut round = self.round.unwrap_or(begin);
        // A pause says nothing about the path. Judge each burst by itself.
        if let Some(round_trip) = self.round_trip
            && now.saturating_duration_since(round.last) > round_trip * 2
        {
            round = begin;
        }
        round.last = now;
        round.taken = round.taken.saturating_add(bytes);
        self.round = Some(round);
        let Some(round_trip) = self.round_trip else {
            return Verdict::Keep;
        };
        let elapsed = now.saturating_duration_since(round.started);
        if elapsed < round_trip {
            return Verdict::Keep;
        }
        // A late look at the clock must not count as a faster reader.
        let taken = u64::try_from(
            u128::from(round.taken) * round_trip.as_nanos() / elapsed.as_nanos().max(1),
        )
        .unwrap_or(u64::MAX);
        self.round = Some(begin);
        let rising = taken > self.previous.saturating_add(self.previous / 4);
        self.previous = taken;
        self.most = self.most.max(taken);
        if taken < window / 3 {
            self.roomy += 1;
            if self.roomy >= ROOMY_ROUND_TRIPS {
                self.roomy = 0;
                self.settled = Some(taken);
                return Verdict::Lower(taken.saturating_mul(2));
            }
            return Verdict::Keep;
        }
        self.roomy = 0;
        if self.settled.is_some_and(|settled| taken > settled) {
            self.settled = None;
        }
        let target = taken.saturating_mul(if rising { 3 } else { 2 });
        // Less than half used in a round trip: something else is the limit.
        if taken < window / 2 || target <= window {
            Verdict::Keep
        } else {
            Verdict::Raise(target)
        }
    }
}

/// The receiving side of one transfer: its window, its measurement and its
/// part of the budget.
#[derive(Debug)]
pub struct ReceiveFlow {
    meter: FlowMeter,
    lease: FlowLease,
    first: u64,
    maximum: u64,
    consumed: u64,
    /// Taken once, when the transfer has shown that it is not a short one.
    second: Option<u64>,
    /// What of the second window the reader has not earned yet.
    early: u64,
    /// The window to come down to, by returning less credit than was used.
    lower: Option<u64>,
}

impl ReceiveFlow {
    /// `window` is what OPEN granted, and is not charged to the budget.
    #[must_use]
    pub fn new(window: u64, maximum: u64, lease: FlowLease, hint: Option<FlowHint>) -> Self {
        Self {
            meter: FlowMeter::new(window, hint.map(|hint| hint.round_trip)),
            lease,
            first: window,
            maximum,
            consumed: 0,
            second: Some(hint.map_or(0, FlowHint::window).max(SECOND_WINDOW)),
            early: 0,
            lower: None,
        }
    }

    #[must_use]
    pub const fn window(&self) -> u64 {
        self.first + self.lease.bytes()
    }

    /// Whether the budget holds anything for this transfer.
    #[must_use]
    pub const fn has_grown(&self) -> bool {
        self.lease.bytes() > 0
    }

    /// Nothing more will be kept for this transfer's reader: it was cancelled,
    /// or its end has been read. Its part of the budget is free for others
    /// now, however long the stream itself has to be remembered.
    pub fn finish(&mut self) {
        self.lease.earn(std::mem::take(&mut self.early));
        self.lease.give_back(self.lease.bytes());
        self.maximum = self.first;
        self.second = None;
    }

    /// The peer was told this absolute credit limit.
    pub fn announced(&mut self, now: Instant, limit: u64) {
        self.meter.announced(now, limit);
    }

    pub fn arrived(&mut self, now: Instant, bytes: usize) {
        self.meter.arrived(now, bytes as u64);
    }

    /// The transfer's length is known. Returns credit to announce at once.
    pub fn expect(&mut self, declared: u64) -> u64 {
        if declared <= self.window() {
            return 0;
        }
        match self.second.take() {
            Some(second) => self.raise_early(second.min(declared)),
            None => 0,
        }
    }

    /// The reader took these bytes. Returns the credit to give the sender
    /// for them: more when the window grows, less when it has to shrink.
    pub fn consumed(&mut self, now: Instant, bytes: usize) -> u64 {
        let bytes = bytes as u64;
        self.consumed = self.consumed.saturating_add(bytes);
        if self.early > 0 && self.consumed >= self.window() {
            self.lease.earn(std::mem::take(&mut self.early));
        }
        let mut target = 0;
        match self.meter.consumed(now, bytes, self.window()) {
            Verdict::Keep => {}
            Verdict::Raise(window) => {
                self.lower = None;
                target = window;
            }
            Verdict::Lower(window) => self.lower = Some(window),
        }
        if self.lease.over_share() {
            return bytes - self.lease.give_back(bytes);
        }
        if let Some(lower) = self.lower {
            let above = self.window().saturating_sub(lower.max(self.first));
            if above == 0 {
                self.lower = None;
            }
            return bytes - self.lease.give_back(bytes.min(above));
        }
        let mut credit = bytes;
        if self.consumed >= self.first / 4
            && let Some(second) = self.second.take()
        {
            credit += self.raise_early(second);
        }
        credit + self.raise(target)
    }

    fn raise_early(&mut self, target: u64) -> u64 {
        let target = target.min(self.maximum).saturating_sub(self.first);
        let granted = self.lease.grow_early(target);
        self.early += granted;
        granted
    }

    fn raise(&mut self, target: u64) -> u64 {
        let before = self.lease.bytes();
        self.lease
            .grow_to(target.min(self.maximum).saturating_sub(self.first))
            .saturating_sub(before)
    }

    /// What the next transfer on this path can start from, given what an
    /// earlier one found. A short transfer never sees all that a path can do,
    /// so only one that had window to spare for a while makes it less.
    #[must_use]
    pub fn learned(&self, earlier: Option<FlowHint>) -> Option<FlowHint> {
        if !self.has_grown() {
            return earlier;
        }
        let round_trip = self.meter.round_trip?;
        let delivered = match (self.meter.settled, earlier) {
            (Some(settled), _) => settled,
            (None, Some(earlier)) => self.meter.most.max(earlier.delivered),
            (None, None) => self.meter.most,
        };
        (delivered > 0).then_some(FlowHint {
            round_trip,
            delivered,
        })
    }
}

impl Drop for ReceiveFlow {
    fn drop(&mut self) {
        self.lease.earn(self.early);
    }
}

/// The sending side of one transfer: how much it may keep for a replay.
#[derive(Debug)]
pub struct SendFlow {
    lease: FlowLease,
    first: u64,
    maximum: u64,
}

impl SendFlow {
    #[must_use]
    pub const fn new(window: u64, maximum: u64, lease: FlowLease) -> Self {
        Self {
            lease,
            first: window,
            maximum,
        }
    }

    #[must_use]
    pub const fn window(&self) -> u64 {
        self.first + self.lease.bytes()
    }

    #[must_use]
    pub fn frames(&self) -> usize {
        flow_frames(self.lease.bytes())
    }

    /// Follow the receiver's window, as far as this process has room.
    /// Credit beyond acknowledged bytes is that window, and nothing beyond it
    /// has to be kept. So a receiver that has all it was promised and stops
    /// reading costs the sender nothing.
    pub fn follow(&mut self, credit: u64, acknowledged: u64) {
        let window = credit.saturating_sub(acknowledged).min(self.maximum);
        let needed = window.saturating_sub(self.first);
        let spare = self.lease.bytes().saturating_sub(needed);
        // Not for each acknowledgement of a transfer that goes on.
        if spare > needed {
            self.lease.give_back(spare);
        } else {
            self.lease.grow_to(needed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: u64 = 1024;

    fn budget(mib: u64) -> FlowBudget {
        FlowBudget::new(mib * MIB)
    }

    fn lease(budget: &FlowBudget) -> FlowLease {
        budget.lease(FlowCount::default(), FlowCount::default())
    }

    /// A sender that always has data, a link of `rate` bytes a second and a
    /// reader that takes everything at once.
    fn run(flow: &mut ReceiveFlow, rate: u64, round_trip: Duration, seconds: u64) -> u64 {
        run_for(flow, rate, round_trip, Duration::from_secs(seconds))
    }

    fn run_for(flow: &mut ReceiveFlow, rate: u64, round_trip: Duration, time: Duration) -> u64 {
        const PIECE: u64 = 16 * KIB;
        // Each run follows a long pause.
        let start = flow
            .meter
            .round
            .map_or_else(Instant::now, |round| round.last + Duration::from_secs(60));
        let base = flow.meter.received;
        flow.meter.probe = None;
        let mut limit = flow.window();
        // Credit on its way to the sender: when it lands, and the limit.
        let mut credits = std::collections::VecDeque::from([(start, limit)]);
        let mut known = 0;
        let (mut sent, mut link_free) = (0_u64, start);
        let end = start + time;
        loop {
            while sent + PIECE > known {
                let Some((at, next)) = credits.pop_front() else {
                    return sent;
                };
                link_free = link_free.max(at);
                known = next;
            }
            sent += PIECE;
            link_free += Duration::from_nanos(PIECE * 1_000_000_000 / rate);
            let now = link_free + round_trip / 2;
            if now > end {
                return sent;
            }
            flow.arrived(now, PIECE as usize);
            limit += flow.consumed(now, PIECE as usize);
            flow.announced(now, base + limit);
            credits.push_back((now + round_trip / 2, limit));
        }
    }

    #[test]
    fn offers_need_both_sides_and_one_plain_number() {
        let offer = |names: &[&str]| {
            let names: Vec<_> = names.iter().map(|name| (*name).to_owned()).collect();
            negotiated_flow(128, &names)
        };
        assert_eq!(flow_feature(128), "flow-max-128m-v1");
        assert_eq!(offer(&["echo", "flow-max-64m-v1"]), Some(64));
        assert_eq!(offer(&["flow-max-1024m-v1"]), Some(128));
        for bad in [
            &["echo"][..],
            &["flow-max-0m-v1"],
            &["flow-max-064m-v1"],
            &["flow-max-+64m-v1"],
            &["flow-max-1025m-v1"],
            &["flow-max-64m-v2"],
            &["flow-max-64m-v1", "flow-max-64m-v1"],
        ] {
            assert_eq!(offer(bad), None, "{bad:?}");
        }
        assert_eq!(negotiated_flow(0, &[flow_feature(64)]), None);
    }

    #[test]
    fn a_far_transfer_fills_the_link_and_stops_near_what_it_uses() {
        let budget = budget(1_024);
        // 10 Gbit/s over 80 ms keeps 100 MB on the way.
        let rate = 1_250_000_000;
        let round_trip = Duration::from_millis(80);
        let mut flow = ReceiveFlow::new(128 * KIB, 512 * MIB, lease(&budget), None);
        let moved = run(&mut flow, rate, round_trip, 10);
        assert!(moved > rate * 9, "{moved}");
        assert!(flow.window() >= 100_000_000, "{}", flow.window());
        assert!(flow.window() <= 420_000_000, "{}", flow.window());

        // The next one starts there.
        let hint = flow.learned(None).unwrap();
        assert!(hint.round_trip >= round_trip && hint.round_trip.as_millis() == 80);
        drop(flow);
        assert_eq!(budget.used(), 0);
        let mut next = ReceiveFlow::new(128 * KIB, 512 * MIB, lease(&budget), Some(hint));
        let first = run(&mut next, rate, round_trip, 1);
        // A short one in between takes nothing away from that.
        let mut short = ReceiveFlow::new(128 * KIB, 512 * MIB, lease(&budget), Some(hint));
        run_for(&mut short, rate, round_trip, Duration::from_millis(250));
        let after = short.learned(Some(hint)).unwrap();
        assert!(after.delivered >= hint.delivered);
        let mut cold = ReceiveFlow::new(128 * KIB, 512 * MIB, lease(&budget), None);
        let slow = run(&mut cold, rate, round_trip, 1);
        assert!(first > slow + slow / 2, "{first} after {slow}");
    }

    #[test]
    fn a_near_or_slow_transfer_takes_little() {
        let budget = budget(1_024);
        let near = Duration::from_micros(200);
        let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease(&budget), None);
        run(&mut flow, 1_250_000_000, near, 1);
        assert!(flow.window() <= 8 * MIB, "{}", flow.window());

        // 1 MB/s over 200 ms uses 200 KB.
        let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease(&budget), None);
        run(&mut flow, 1_000_000, Duration::from_millis(200), 20);
        assert!(flow.window() <= 2 * MIB, "{}", flow.window());
    }

    #[test]
    fn a_window_follows_bursts_and_a_slower_reader() {
        let budget = budget(1_024);
        let round_trip = Duration::from_millis(80);
        let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease(&budget), None);
        // Five bursts of a 4 MB screen at 1 Gbit/s, with a minute between.
        for _ in 0..5 {
            run_for(
                &mut flow,
                125_000_000,
                round_trip,
                Duration::from_millis(400),
            );
        }
        assert!(flow.window() >= 10_000_000, "{}", flow.window());
        // Then the link gives a tenth. Whatever is queued delays a keypress.
        run(&mut flow, 12_500_000, round_trip, 10);
        assert!(flow.window() <= 3 * MIB, "{}", flow.window());
        let settled = flow.learned(None).unwrap().delivered;
        assert!((900_000..1_200_000).contains(&settled), "{settled}");
        assert!(flow.window() >= 1_000_000, "{}", flow.window());
    }

    #[test]
    fn a_reader_that_stops_gets_no_more() {
        let budget = budget(1_024);
        let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease(&budget), None);
        let now = Instant::now();
        flow.arrived(now, 128 * 1024);
        assert_eq!(flow.window(), 128 * KIB);
        assert_eq!(budget.used(), 0);
        // A short body never asks for more either.
        assert_eq!(flow.expect(100 * KIB), 0);
        assert_eq!(flow.consumed(now, 8 * 1024), 8 * KIB);
        assert_eq!(budget.used(), 0);
        assert_eq!(flow.expect(600 * KIB), 472 * KIB);
        assert_eq!(flow.expect(10 * MIB), 0);
    }

    #[test]
    fn readers_that_stop_early_keep_little_between_them() {
        let budget = budget(1_024);
        let customer = FlowCount::default();
        let hint = Some(FlowHint {
            round_trip: Duration::from_millis(80),
            delivered: 20 * MIB,
        });
        let start = || {
            let lease = budget.lease(customer.clone(), FlowCount::default());
            ReceiveFlow::new(128 * KIB, 128 * MIB, lease, hint)
        };
        let mut stopped: Vec<_> = (0..100).map(|_| start()).collect();
        for flow in &mut stopped {
            flow.consumed(Instant::now(), 32 * 1024);
        }
        assert!(stopped[0].window() >= 32 * MIB, "{}", stopped[0].window());
        assert!(budget.used() <= 128 * MIB, "{}", budget.used());
        // One that goes on reading gets all it can use.
        let mut flow = start();
        run(&mut flow, 400_000_000, Duration::from_millis(80), 2);
        assert!(flow.window() >= 60_000_000, "{}", flow.window());
        // What readers have taken no longer counts as early.
        let early = customer.0.early.load(Ordering::Acquire);
        let window = stopped[0].window();
        stopped[0].consumed(Instant::now(), window as usize);
        assert!(customer.0.early.load(Ordering::Acquire) < early);
        drop((flow, stopped));
        assert_eq!(customer.0.early.load(Ordering::Acquire), 0);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn one_customer_leaves_room_and_gives_back_when_others_come() {
        let budget = budget(100);
        let (big, small) = (FlowCount::default(), FlowCount::default());
        let session = FlowCount::default();
        let mut first: Vec<_> = (0..20)
            .map(|_| budget.lease(big.clone(), session.clone()))
            .collect();
        for lease in &mut first {
            lease.grow_to(10 * MIB);
        }
        assert!(big.bytes() <= 50 * MIB);
        assert_eq!(big.bytes(), session.bytes());
        let mut other = budget.lease(small.clone(), session.clone());
        assert_eq!(other.grow_to(20 * MIB), 20 * MIB);
        assert!(!other.over_share());
        assert!(first[0].over_share());

        // The first customer's credit shrinks as its readers take bytes.
        let held = first.remove(0);
        let mut flow = ReceiveFlow::new(128 * KIB, 64 * MIB, held, None);
        let before = flow.window();
        assert_eq!(flow.consumed(Instant::now(), 64 * 1024), 0);
        assert_eq!(flow.window(), before - 64 * KIB);
        drop((flow, first, other));
        assert_eq!((budget.used(), session.bytes()), (0, 0));
        assert_eq!((big.bytes(), small.bytes()), (0, 0));
    }

    #[test]
    fn bytes_counted_elsewhere_leave_less_to_grow_by() {
        let besides = Arc::new(AtomicU64::new(60 * MIB));
        let budget = FlowBudget::beside(100 * MIB, besides.clone());
        let mut first = lease(&budget);
        assert_eq!(first.grow_to(100 * MIB), 20 * MIB);
        assert!(!lease(&budget).take_exactly(21 * MIB));
        // More of them than the limit stops growth, and nothing fails.
        besides.store(200 * MIB, Ordering::Release);
        assert_eq!(first.grow_to(100 * MIB), 20 * MIB);
        assert!(first.over_share());
        besides.store(0, Ordering::Release);
        assert!(!first.over_share());
        assert_eq!(first.grow_to(40 * MIB), 40 * MIB);
    }

    #[test]
    fn a_path_that_became_longer_is_measured_again() {
        let budget = budget(1_024);
        let near = FlowHint {
            round_trip: Duration::from_millis(1),
            delivered: 200 * KIB,
        };
        let far = Duration::from_millis(80);
        let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease(&budget), Some(near));
        let moved = run(&mut flow, 125_000_000, far, 4);
        assert!(moved > 300_000_000, "{moved}");
        let hint = flow.learned(Some(near)).unwrap();
        assert!(hint.round_trip >= far, "{hint:?}");
        // And back: what is left of the far window comes down.
        let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease(&budget), Some(hint));
        run(&mut flow, 125_000_000, near.round_trip, 2);
        assert!(flow.window() <= 3 * MIB, "{}", flow.window());
    }

    #[test]
    fn transfers_of_one_customer_that_start_together_share_its_part() {
        for _ in 0..200 {
            let budget = budget(512);
            let customer = FlowCount::default();
            let start = std::sync::Barrier::new(8);
            let leases: Vec<_> = std::thread::scope(|scope| {
                let grown: Vec<_> = (0..8)
                    .map(|n| {
                        let mut lease = budget.lease(customer.clone(), FlowCount::default());
                        let start = &start;
                        scope.spawn(move || {
                            start.wait();
                            if n % 2 == 0 {
                                lease.grow_early(32 * MIB);
                            } else {
                                lease.grow_to(128 * MIB);
                            }
                            lease
                        })
                    })
                    .collect();
                grown.into_iter().map(|one| one.join().unwrap()).collect()
            });
            let held: u64 = leases.iter().map(FlowLease::bytes).sum();
            assert_eq!((customer.bytes(), budget.used()), (held, held));
            assert!(held <= 256 * MIB, "{held}");
            assert!(customer.0.early.load(Ordering::Acquire) <= 64 * MIB);
        }
    }

    #[test]
    fn an_exit_promises_little_before_its_readers_have_read() {
        let budget = budget(512);
        let exit = FlowCount::default();
        let mut leases: Vec<_> = (0..4)
            .map(|_| budget.lease(exit.apart(), exit.clone()))
            .collect();
        for lease in &mut leases {
            lease.grow_early(32 * MIB);
        }
        assert!(exit.bytes() <= 64 * MIB, "{}", exit.bytes());
        // What they earned is theirs, and one of them may use most of it.
        for lease in &mut leases {
            lease.earn(lease.bytes());
        }
        assert!(leases[0].grow_to(200 * MIB) >= 200 * MIB);
    }

    #[test]
    fn stopped_readers_of_many_customers_leave_most_of_the_budget() {
        let budget = budget(2_048);
        let hint = Some(FlowHint {
            round_trip: Duration::from_millis(80),
            delivered: 30 * MIB,
        });
        let customers: Vec<_> = (0..20).map(|_| FlowCount::default()).collect();
        let stopped: Vec<_> = customers
            .iter()
            .cycle()
            .take(200)
            .map(|customer| {
                let lease = budget.lease(customer.clone(), FlowCount::default());
                let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease, hint);
                flow.expect(1_024 * MIB);
                flow
            })
            .collect();
        assert!(budget.used() <= 512 * MIB, "{}", budget.used());
        // One of these customers now has a reader that goes on.
        let lease = budget.lease(customers[0].clone(), FlowCount::default());
        let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease, hint);
        let moved = run(&mut flow, 400_000_000, Duration::from_millis(80), 3);
        assert!(moved > 800_000_000, "{moved}");
        drop((flow, stopped));
        assert_eq!(
            (budget.used(), budget.0.early.load(Ordering::Acquire)),
            (0, 0)
        );
    }

    #[test]
    fn a_sender_keeps_what_it_may_still_have_to_repeat() {
        let budget = budget(512);
        let first = 128 * KIB;
        let mut flow = SendFlow::new(first, 128 * MIB, lease(&budget));
        flow.follow(16 * MIB, 0);
        assert_eq!(flow.window(), 16 * MIB);
        // All sent, half acknowledged, no new credit: half may be repeated.
        flow.follow(16 * MIB, 8 * MIB);
        assert!(flow.window() >= 8 * MIB);
        // All acknowledged: nothing is left to send or to repeat.
        flow.follow(16 * MIB, 16 * MIB);
        assert_eq!((flow.window(), budget.used()), (first, 0));
        // The reader goes on, and so does the sender.
        flow.follow(32 * MIB, 16 * MIB);
        assert_eq!(flow.window(), 16 * MIB);
    }

    #[test]
    fn a_transfer_that_has_ended_holds_nothing_and_gets_nothing() {
        let budget = budget(64);
        let holder = FlowCount::default();
        let lease = budget.lease(holder.clone(), FlowCount::default());
        let mut flow = ReceiveFlow::new(128 * KIB, 128 * MIB, lease, None);
        run(&mut flow, 125_000_000, Duration::from_millis(80), 2);
        assert!(budget.used() > MIB);
        flow.finish();
        assert_eq!((budget.used(), holder.bytes()), (0, 0));
        assert_eq!(holder.0.early.load(Ordering::Acquire), 0);
        // What was on its way still arrives, and is only given back.
        let now = Instant::now() + Duration::from_secs(120);
        flow.arrived(now, 16 * 1024);
        assert_eq!(flow.consumed(now, 16 * 1024), 16 * KIB);
        assert_eq!((flow.expect(100 * MIB), budget.used()), (0, 0));
    }

    #[test]
    fn customers_that_left_are_forgotten_now_and_then() {
        let mut holders = FlowHolders::default();
        let kept: Vec<_> = (0..3_000).map(|n| holders.get(n)).collect();
        assert_eq!(holders.held.len(), 3_000);
        drop(kept);
        let one = holders.get(1);
        for n in 10_000..20_000 {
            holders.get(n);
        }
        assert!(
            holders.held.len() <= FIRST_SWEEP * 4,
            "{}",
            holders.held.len()
        );
        assert!(Arc::ptr_eq(&one.0, &holders.get(1).0));
    }

    #[test]
    fn a_stream_that_may_not_grow_keeps_its_first_window() {
        let budget = budget(1_024);
        let hint = Some(FlowHint {
            round_trip: Duration::from_millis(80),
            delivered: 20 * MIB,
        });
        let mut flow = ReceiveFlow::new(128 * KIB, 0, lease(&budget), hint);
        run(&mut flow, 125_000_000, Duration::from_millis(80), 2);
        assert_eq!(flow.expect(100 * MIB), 0);
        assert_eq!(flow.window(), 128 * KIB);
        let mut sender = SendFlow::new(128 * KIB, 0, lease(&budget));
        sender.follow(8 * MIB, 0);
        assert_eq!((sender.window(), budget.used()), (128 * KIB, 0));
    }

    #[test]
    fn a_window_never_shrinks_below_the_first() {
        let budget = budget(2);
        let holder = FlowCount::default();
        let mut hog = budget.lease(holder.clone(), FlowCount::default());
        let mut flow = ReceiveFlow::new(
            64 * KIB,
            64 * MIB,
            budget.lease(holder, FlowCount::default()),
            None,
        );
        assert_eq!(flow.lease.grow_to(32 * KIB), 32 * KIB);
        assert!(hog.take_exactly(MIB + 512 * KIB));
        assert_eq!(flow.consumed(Instant::now(), 48 * 1024), 16 * KIB);
        assert_eq!(flow.window(), 64 * KIB);
        assert_eq!(flow.consumed(Instant::now(), 16 * 1024), 16 * KIB);
        assert_eq!(flow.window(), 64 * KIB);
    }

    #[test]
    fn a_sender_follows_the_window_within_its_own_budget() {
        let budget = budget(8);
        let mut flow = SendFlow::new(128 * KIB, 64 * MIB, lease(&budget));
        flow.follow(3 * MIB, MIB);
        assert_eq!(flow.window(), 2 * MIB);
        flow.follow(200 * MIB, MIB);
        assert!(flow.window() <= 5 * MIB);
        // The receiver took it all and gives no more.
        flow.follow(200 * MIB, 199 * MIB);
        assert_eq!(flow.window(), MIB);
        flow.follow(200 * MIB, 200 * MIB);
        assert_eq!((flow.window(), budget.used()), (128 * KIB, 0));
        flow.follow(203 * MIB, 200 * MIB);
        assert_eq!(flow.window(), 3 * MIB);
        assert_eq!(flow_frames(0), 128);
        assert!(flow.frames() >= 128 + 64);
    }
}
