//! Letting a relay that holds far more exits than the others give some up
//! (task row M7-C269).
//!
//! A load balancer places an exit when it connects and never again, so the
//! relay that is updated last ends up empty and another one with up to three
//! quarters of all exits.  With `cluster.even_out_per_second` the relays tell
//! each other how many exits they hold, in the answer to the health request
//! they already send every few seconds, and one that holds more than a quarter
//! above the average lets quiet exits go, a few each second, until it is within
//! a tenth of it.  Such an exit comes back at once wherever the balancer puts
//! it (M7-C268).
//!
//! Nothing goes unless every other relay of the signed membership answered just
//! now, has been ready for [`SETTLED`], and said how many it holds: not while
//! one is away, is leaving, has just come back, or does not have the setting.

use std::time::{Duration, Instant};

use axum::http::HeaderValue;

use crate::PeerRouteTarget;

/// The header of the health answer between relays that carries a [`RelayLoad`].
pub(crate) const LOAD_HEADER: &str = "x-agent-tunnel-relay-load";

/// How often the relay looks, and lets some go.
pub(crate) const LOOK: Duration = Duration::from_secs(1);

/// How long every relay must have been ready before any lets exits go.
const SETTLED: Duration = Duration::from_secs(30);

/// How old another relay's answer may be: two rounds of health requests.
const FRESH: Duration = Duration::from_secs(12);

/// How long an exit has been here at least before it is let go, so none is
/// sent around again and again.
pub(crate) const STAYED: Duration = Duration::from_secs(60);

/// How long a relay waits after it found that its exits only come back to it.
const PAUSE: Duration = Duration::from_secs(3_600);

/// What a relay says about itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RelayLoad {
    /// How many exits it holds.
    pub(crate) held: u32,
    /// For how many seconds it has been ready.
    pub(crate) ready_for: u32,
}

impl RelayLoad {
    pub(crate) fn header(self) -> HeaderValue {
        let text = format!("{} {}", self.held, self.ready_for);
        HeaderValue::from_str(&text).unwrap_or(HeaderValue::from_static(""))
    }

    pub(crate) fn from_header(value: &HeaderValue) -> Option<Self> {
        let (held, ready_for) = value.to_str().ok()?.split_once(' ')?;
        let number = |text: &str| {
            let digits =
                (1..=10).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit());
            digits.then(|| text.parse().ok()).flatten()
        };
        Some(Self {
            held: number(held)?,
            ready_for: number(ready_for)?,
        })
    }
}

/// One load and the time it was observed. The route proof owns this
/// sample, so it cannot outlive the corresponding signed route.
pub(crate) type LoadSample = (RelayLoad, Instant);

/// Only a fresh count from a settled peer can continue a release round.
pub(crate) fn usable((load, at): LoadSample, now: Instant) -> bool {
    now.saturating_duration_since(at) <= FRESH && u64::from(load.ready_for) >= SETTLED.as_secs()
}

/// The actor calls this immediately before releasing each idle exit.
pub(crate) type ReleaseCheck = Box<dyn Fn() -> bool + Send + Sync>;

/// Limit a queued decision using the actor's live count, including exits
/// that have disconnected on their own since the last poll.
pub(crate) fn release_count(held: usize, most: usize, keep: usize) -> usize {
    most.min(held.saturating_sub(keep))
}

/// Each count belongs to one route in this exact signed target set.
#[derive(Default)]
pub(crate) struct PeerLoads {
    /// Changes when this relay loses readiness, even between two polls.
    pub(crate) ready_period: u64,
    /// Changes if a peer's count disappeared and returned between ticks.
    pub(crate) generation: u64,
    pub(crate) targets: Vec<PeerRouteTarget>,
    pub(crate) samples: Vec<Option<LoadSample>>,
}

/// One relay's share in it.
pub(crate) struct EvenOut {
    per_second: u32,
    /// Since when this relay has been ready without a break.
    ready_since: Option<Instant>,
    ready_period: u64,
    held: u32,
    generation: u64,
    targets: Vec<PeerRouteTarget>,
    /// How many may still go before the others are heard again.
    budget: u32,
    /// The youngest answer that the budget was worked out from.
    seen: Option<Instant>,
    /// While exits are being let go.
    round: Option<Round>,
    paused_until: Option<Instant>,
}

#[derive(Clone, Copy, Debug)]
struct Round {
    held_before: u32,
    surplus: u32,
    gone: u32,
}

impl EvenOut {
    pub(crate) fn new(per_second: u32) -> Self {
        Self {
            per_second,
            ready_since: None,
            ready_period: 0,
            held: 0,
            generation: 0,
            targets: Vec::new(),
            budget: 0,
            seen: None,
            round: None,
            paused_until: None,
        }
    }

    /// A change in the number or identity of peers invalidates the old
    /// average. Wait for every current peer to answer after the change.
    pub(crate) fn may_go_for(&mut self, now: Instant, ready: bool, peers: &PeerLoads) -> u32 {
        // Losing a count always invalidates the budget. Only an actual
        // readiness interruption restarts this relay's settling interval.
        if self.ready_period != peers.ready_period {
            self.ready_period = peers.ready_period;
            self.ready_since = None;
        }
        let changed = self.targets != peers.targets || self.generation != peers.generation;
        if changed && self.seen.is_some() {
            (self.budget, self.seen, self.round) = (0, Some(now), None);
        }
        if changed {
            self.generation = peers.generation;
            self.targets.clone_from(&peers.targets);
        }
        self.may_go(now, ready, &peers.samples)
    }

    /// How many exits may go now. `peers` has an entry for every other relay
    /// of the membership, empty where that one has not answered just now.
    fn may_go(&mut self, now: Instant, ready: bool, peers: &[Option<(RelayLoad, Instant)>]) -> u32 {
        if ready {
            self.ready_since.get_or_insert(now);
        } else {
            self.ready_since = None;
        }
        let since = |at: Instant| now.saturating_duration_since(at);
        let settled = self.ready_since.is_some_and(|at| since(at) >= SETTLED);
        let paused = self.paused_until.is_some_and(|until| now < until);
        let heard = peers
            .iter()
            .map(|peer| peer.filter(|sample| usable(*sample, now)))
            .collect::<Option<Vec<_>>>()
            .filter(|heard| !heard.is_empty() && settled && !paused);
        let Some(heard) = heard else {
            // If a round already had counts, require fresh answers from
            // everyone after a gap, even when only one peer went missing.
            (self.budget, self.seen, self.round) = (0, self.seen.map(|_| now), None);
            return 0;
        };
        // Only answers that came after the last look count what went then.
        let oldest = heard.iter().map(|(_, at)| *at).min();
        let surplus = self.surplus(&heard);
        if self.seen.is_none_or(|seen| oldest > Some(seen)) {
            self.seen = Some(now);
            self.budget = self.next_budget(now, surplus);
        } else {
            // A partial refresh can already put this relay below the
            // average. Only a complete set of answers can grant more.
            self.budget = self.budget.min(surplus);
        }
        self.budget.min(self.per_second)
    }

    /// How many this relay holds above the average, if that is worth it.
    fn surplus(&self, heard: &[LoadSample]) -> u32 {
        let held = u64::from(self.held);
        let relays = heard.len() as u64 + 1;
        let others = heard.iter().map(|(it, _)| u64::from(it.held)).sum::<u64>();
        let all = held + others;
        // More than a quarter above it to begin, a tenth to go on.
        let (over, whole) = if self.round.is_some() {
            (11, 10)
        } else {
            (5, 4)
        };
        if held * relays * whole <= all * over {
            return 0;
        }
        // With the same peer observations, a live count h may continue
        // only if 10 * relays * h > 11 * (others + h). Stop at the first
        // integer at or below that boundary, even within one actor batch.
        // We heard at least one other relay, so the divisor is positive.
        let stop = 11 * others / (10 * relays - 11);
        let keep = stop.max(all.div_ceil(relays));
        u32::try_from(held.saturating_sub(keep)).unwrap_or(0)
    }

    fn next_budget(&mut self, now: Instant, surplus: u32) -> u32 {
        if surplus == 0 {
            if let Some(round) = self.round.take() {
                tracing::info!(
                    held = self.held,
                    gone = round.gone,
                    phase = "exits_evened_out",
                    "relay holds about as many exits as the others again"
                );
            }
            return 0;
        }
        let round = *self.round.get_or_insert_with(|| {
            tracing::info!(
                held = self.held,
                surplus,
                phase = "exits_uneven",
                "relay holds far more exits than the others and lets some go"
            );
            Round {
                held_before: self.held,
                surplus,
                gone: 0,
            }
        });
        // A balancer that always sends an exit to the same relay brings them
        // all back. At random a quarter goes elsewhere for good at least.
        let fewer = round.held_before.saturating_sub(self.held);
        if round.gone >= round.surplus.max(20) && fewer < round.gone / 8 {
            tracing::warn!(
                gone = round.gone,
                phase = "exits_come_back",
                "exits this relay lets go come back to it; it stops for an hour"
            );
            self.paused_until = Some(now + PAUSE);
            self.round = None;
            return 0;
        }
        surplus
    }

    /// Keep this share even if some exits leave on their own between polls.
    pub(crate) fn keep(&self) -> usize {
        self.held.saturating_sub(self.budget) as usize
    }

    /// `gone` went, and this relay holds `held` now.
    pub(crate) fn went(&mut self, held: usize, gone: usize) {
        let gone = u32::try_from(gone).unwrap_or(u32::MAX);
        let keep = self.held.saturating_sub(self.budget);
        self.held = u32::try_from(held).unwrap_or(u32::MAX);
        self.budget = self
            .budget
            .saturating_sub(gone)
            .min(self.held.saturating_sub(keep));
        if let Some(round) = &mut self.round {
            round.gone = round.gone.saturating_add(gone);
        }
    }

    /// What this relay tells the others, or nothing while it is not ready.
    pub(crate) fn load(&self, now: Instant) -> Option<RelayLoad> {
        let ready_for = now.saturating_duration_since(self.ready_since?).as_secs();
        Some(RelayLoad {
            held: self.held,
            ready_for: u32::try_from(ready_for).unwrap_or(u32::MAX),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn load(held: u32) -> RelayLoad {
        RelayLoad {
            held,
            ready_for: 60,
        }
    }

    #[test]
    fn changed_peers_discard_the_previous_release_budget() {
        let start = Instant::now();
        let now = start + SETTLED;
        let target = |id: &str| PeerRouteTarget::for_test(id, "endpoint", "name", vec![]);
        let peers = |other: Option<(&str, u32)>, at| {
            let mut targets = vec![target("one")];
            let mut samples = vec![Some((load(100), at))];
            if let Some((id, held)) = other {
                targets.push(target(id));
                samples.push(Some((load(held), at)));
            }
            PeerLoads {
                ready_period: 1,
                generation: 1,
                targets,
                samples,
            }
        };
        for change in [None, Some(("three", 100))] {
            let mut even = EvenOut::new(10);
            even.went(100, 0);
            let initial = Some(("two", 0));
            assert_eq!(even.may_go_for(start, true, &peers(initial, start)), 0);
            assert_eq!(even.may_go_for(now, true, &peers(initial, now)), 10);
            even.went(90, 10);
            // The empty relay left or was replaced. This relay now holds
            // fewer than the new average, even before the next probe.
            assert_eq!(even.may_go_for(now + SECOND, true, &peers(change, now)), 0);
            assert_eq!(even.keep(), 90);
            let later = now + SECOND * 2;
            assert_eq!(even.may_go_for(later, true, &peers(change, later)), 0);
            let mut light = peers(change, later + SECOND);
            light.samples.fill(Some((load(0), later + SECOND)));
            assert_eq!(even.may_go_for(later + SECOND, true, &light), 10);
        }
    }

    #[test]
    fn a_missing_probe_requires_fresh_counts_from_every_peer() {
        let mut even = EvenOut::new(10);
        let start = Instant::now();
        let now = start + SETTLED;
        let empty = |at| Some((load(0), at));
        even.went(100, 0);
        assert_eq!(even.may_go(start, true, &[empty(start); 2]), 0);
        assert_eq!(even.may_go(now, true, &[empty(now); 2]), 10);
        even.went(90, 10);
        assert_eq!(even.may_go(now + SECOND, true, &[empty(now), None]), 0);
        let later = now + SECOND * 2;
        assert_eq!(even.may_go(later, true, &[empty(now), empty(later)]), 0);
        assert_eq!(even.keep(), 90);
        assert_eq!(even.may_go(later + SECOND, true, &[empty(later); 2]), 10);
    }

    #[test]
    fn a_partial_refresh_can_only_reduce_the_remaining_budget() {
        let start = Instant::now();
        let now = start + SETTLED;
        let mut even = EvenOut::new(10);
        even.went(100, 0);
        assert_eq!(even.may_go(start, true, &[]), 0);
        let first = Some((load(100), now));
        let peers = |at, second| [first, Some((load(second), at))];
        assert_eq!(even.may_go(now, true, &peers(now, 0)), 10);
        even.went(90, 10);
        // No failure or restart. One peer now holds 100 and this relay
        // is below the new average. Its old allowance cannot be spent.
        let later = now + SECOND;
        assert_eq!(even.may_go(later, true, &peers(later, 100)), 0);
        assert_eq!(even.keep(), 90);
        let later = later + SECOND;
        assert_eq!(even.may_go(later, true, &peers(later, 0)), 0);
        let fresh = [Some((load(100), later)), Some((load(0), later))];
        assert_eq!(even.may_go(later + SECOND, true, &fresh), 10);
    }

    #[test]
    fn the_actor_stops_at_110_percent_with_the_current_local_count() {
        let start = Instant::now();
        let now = start + SETTLED;
        let mut even = EvenOut::new(10);
        even.went(110, 0);
        assert_eq!(even.may_go(start, true, &[]), 0);
        assert_eq!(even.may_go(now, true, &[Some((load(0), now))]), 10);
        even.went(100, 10);

        // The round continues at [100, 81]. At [99, 81] this relay is
        // exactly 110% of the live average, even though the old mean was 90.5.
        let later = now + SECOND;
        let peer = Some((load(81), later));
        let most = even.may_go(later, true, &[peer]) as usize;
        assert_eq!(most, 1);
        let keep = even.keep();
        assert_eq!(keep, 99);
        assert_eq!(release_count(100, most, keep), 1);
        assert_eq!(release_count(99, most, keep), 0);
        assert_eq!(release_count(98, most, keep), 0);
        even.went(98, 0);
        assert_eq!(even.may_go(later + SECOND, true, &[peer]), 0);
    }

    #[test]
    fn other_departures_spend_the_same_budget() {
        let start = Instant::now();
        let mut even = EvenOut::new(10);
        even.went(100, 0);
        assert_eq!(even.may_go(start, true, &[Some((load(0), start))]), 0);
        let now = start + SETTLED;
        let peer = Some((load(0), now));
        assert_eq!(even.may_go(now, true, &[peer]), 10);
        assert_eq!(even.keep(), 50);
        // This relay let ten go while another 39 disconnected independently.
        even.went(51, 10);
        assert_eq!(even.may_go(now + SECOND, true, &[peer]), 1);
        even.went(50, 1);
        assert_eq!(even.may_go(now + SECOND * 2, true, &[peer]), 0);
    }

    /// Relays behind a balancer, asked by each other every five seconds.
    struct Relays {
        now: Instant,
        held: Vec<u32>,
        even: Vec<EvenOut>,
        said: Vec<(RelayLoad, Instant)>,
        /// The most that went from one relay in a second.
        most: u32,
        gone: u32,
    }

    impl Relays {
        fn new(per_second: u32, held: &[u32]) -> Self {
            let now = Instant::now();
            let even = held.iter().map(|held| {
                let mut even = EvenOut::new(per_second);
                even.ready_since = now.checked_sub(SECOND * 60);
                even.went(*held as usize, 0);
                even
            });
            Self {
                now,
                even: even.collect(),
                held: held.to_vec(),
                said: held.iter().map(|held| (load(*held), now)).collect(),
                most: 0,
                gone: 0,
            }
        }

        /// `to` says where the `n`th exit that relay `from` lets go turns up.
        fn run(&mut self, seconds: u64, to: impl Fn(usize, u32) -> usize) {
            for second in 0..seconds {
                self.now += SECOND;
                if second % 5 == 0 {
                    for (one, even) in self.even.iter().enumerate() {
                        self.said[one] = (even.load(self.now).expect("ready"), self.now);
                    }
                    self.now += Duration::from_millis(1);
                }
                for one in 0..self.even.len() {
                    let peers: Vec<_> = (0..self.said.len())
                        .filter(|other| *other != one)
                        .map(|other| Some(self.said[other]))
                        .collect();
                    let gone = self.even[one].may_go(self.now, true, &peers);
                    self.most = self.most.max(gone);
                    for _ in 0..gone {
                        self.held[one] -= 1;
                        self.held[to(one, self.gone)] += 1;
                        self.gone += 1;
                    }
                    self.even[one].went(self.held[one] as usize, gone as usize);
                }
            }
        }
    }

    /// After an update two relays hold 20,000 each and the third none, behind
    /// a balancer that spreads at random. They even out, never faster than
    /// asked, and then nothing goes any more.
    #[test]
    fn three_relays_even_out_after_an_update() {
        let mut relays = Relays::new(100, &[20_000, 20_000, 0]);
        relays.run(500, |_, n| n as usize % 3);
        assert_eq!(relays.most, 100);
        let average = 40_000 / 3;
        assert!(
            relays.held.iter().all(|held| *held <= average * 12 / 10),
            "{:?}",
            relays.held
        );
        let gone = relays.gone;
        relays.run(100, |_, n| n as usize % 3);
        assert_eq!(relays.gone, gone, "they are even and nothing goes");
    }

    /// Few exits and a high rate: it goes no further than the average, though
    /// what the others said is seconds old.
    #[test]
    fn it_does_not_overshoot() {
        let mut relays = Relays::new(200, &[30, 5, 5]);
        relays.run(5, |_, n| 1 + n as usize % 2);
        assert_eq!(relays.held[0], 14);
        relays.run(60, |_, n| n as usize % 3);
        assert_eq!(relays.gone, 16);
    }

    /// A quarter above the average is no reason to move anything.
    #[test]
    fn a_small_difference_moves_nothing() {
        let mut relays = Relays::new(100, &[1_250, 900, 850]);
        relays.run(100, |_, n| n as usize % 3);
        assert_eq!(relays.gone, 0);
    }

    /// A balancer that keeps each exit on its relay: it stops for an hour.
    #[test]
    fn exits_that_come_back_end_it() {
        let mut relays = Relays::new(100, &[3_000, 0, 0]);
        relays.run(300, |from, _| from);
        assert!(relays.gone < 3_000, "{}", relays.gone);
        let gone = relays.gone;
        relays.run(3_000, |from, _| from);
        assert_eq!(relays.gone, gone);
    }

    /// Nothing goes while another relay is away, has just come back, does not
    /// say what it holds or said it too long ago, nor before this one settled.
    #[test]
    fn nothing_goes_unless_every_relay_is_settled() {
        let start = Instant::now();
        let ready = || {
            let mut even = EvenOut::new(10);
            even.went(100, 0);
            assert_eq!(even.may_go(start, true, &[Some((load(0), start))]), 0);
            even
        };
        let now = start + SETTLED;
        let fresh = Some((load(0), now));
        assert_eq!(ready().may_go(now, true, &[fresh, fresh]), 10, "control");
        let young = RelayLoad {
            held: 0,
            ready_for: 29,
        };
        for other in [
            None,
            Some((young, now)),
            Some((load(0), now - FRESH - SECOND)),
        ] {
            assert_eq!(ready().may_go(now, true, &[fresh, other]), 0, "{other:?}");
        }
        assert_eq!(ready().may_go(now, true, &[]), 0, "a relay alone");
        assert_eq!(ready().may_go(now, false, &[fresh, fresh]), 0, "unready");
        let mut again = ready();
        again.may_go(now - SECOND, false, &[fresh, fresh]);
        assert_eq!(again.may_go(now, true, &[fresh, fresh]), 0, "just ready");
        assert_eq!(again.load(now).expect("ready").ready_for, 0);
        assert_eq!(EvenOut::new(10).load(now), None);
    }

    #[test]
    fn the_header_is_read_strictly() {
        let read = |text: &'static str| RelayLoad::from_header(&HeaderValue::from_static(text));
        let one = load(40_000);
        assert_eq!(RelayLoad::from_header(&one.header()), Some(one));
        for wrong in [
            "",
            "1",
            "1 ",
            " 1",
            "1 2 3",
            "-1 2",
            "+1 2",
            "1 4294967296",
            "00000000001 1",
            "a b",
        ] {
            assert_eq!(read(wrong), None, "{wrong:?}");
        }
    }
}
