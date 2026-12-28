//! One fresh actor snapshot per relay per slot. The relay publishes its
//! oldest confirmed lease age at the 500 ms policy tick. Separate the two
//! slots by more than a tick and require progress, even on an idle host.

use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

use super::accounting::{RELAYS, TOTAL, Traffic, Window};

pub const OFFSETS_MS: [u64; 2] = [0, 600];
pub const TIMEOUT_MS: u64 = 250;
pub(super) const ADMISSION_READY: &str = "tunnel_relay_shard_admission_ready_sessions";

// The serve fixture's 30 s owner lease less its 9 s dispatch safety margin
// (actor::OWNER_LEASE_SAFETY_MARGIN) and a full second for sampling lag.
// This is a conservative check of a relay gauge, not a Redis lease audit.
const LEASE_AGE_LIMIT_MS: u64 = 20_000;

#[derive(Clone, Copy)]
pub struct Reading {
    pub at_ms: u64,
    sessions: u64,
    ready: bool,
    ticks: u64,
}

impl Reading {
    pub fn parse(response: &str, due_ms: u64, at_ms: u64) -> Option<Self> {
        if !(due_ms..due_ms + TIMEOUT_MS).contains(&at_ms) {
            return None;
        }
        // The private Axum listener serves a single fixed-length String.
        let (head, body) = response.split_once("\r\n\r\n")?;
        let mut headers = head.lines();
        if !headers.next()?.starts_with("HTTP/1.1 200 ") {
            return None;
        }
        let mut lengths = headers.filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then_some(value.trim())
        });
        if lengths.next()?.parse::<usize>().ok()? != body.len() || lengths.next().is_some() {
            return None;
        }
        // These are unlabelled u64 series in tunnel-relay/src/metrics.rs.
        // Never sum labels or turn a missing/malformed reading into zero.
        let gauge = |name: &str| {
            let mut lines = body.lines().filter_map(|line| {
                let suffix = line.strip_prefix(name)?;
                (suffix.is_empty() || suffix.starts_with([' ', '\t', '{'])).then_some(suffix)
            });
            let value = lines.next()?.strip_prefix(' ')?.parse::<u64>().ok()?;
            lines.next().is_none().then_some(value)
        };
        let connected = gauge("tunnel_relay_device_sessions")?;
        // Require the opt-in actor observation from the same scrape.
        // A writer can be closing, stale, or blocked for an identity
        // recheck while both sockets remain attached. Never fall back to
        // subtracting controls. The socket count is only a consistency bound.
        let sessions = gauge(ADMISSION_READY)?;
        let attached = gauge("tunnel_relay_device_sockets")?.checked_sub(connected)?;
        if gauge("tunnel_relay_sessions_rotating")? != 0
            || attached > connected
            || sessions > attached
        {
            return None;
        }
        let ticks = gauge("tunnel_relay_actor_policy_ticks_total")?;
        let age = gauge("tunnel_relay_actor_maintenance_oldest_confirmed_lease_age_milliseconds")?;
        if ticks == 0
            || age >= LEASE_AGE_LIMIT_MS
            || gauge("tunnel_relay_sessions_owner_write_unknown")? != 0
        {
            return None;
        }
        let ready = match gauge("tunnel_relay_ready")? {
            0 => false,
            1 => {
                sessions == connected
                    && gauge("tunnel_relay_peer_routes_required")? == 2
                    && gauge("tunnel_relay_peer_routes_reachable")? == 2
            }
            _ => return None,
        };
        Some(Self {
            at_ms,
            sessions,
            ready,
            ticks,
        })
    }
}

#[derive(Clone, Copy, Default)]
pub struct Health {
    pub ready: bool,
    pub sessions_min: Option<u64>,
    pub samples: usize,
    pub observed_ms: [Option<u64>; 2],
}

pub type Round = [Option<Reading>; RELAYS];

#[derive(Default)]
pub struct Progress {
    last_tick: [u64; RELAYS],
}

impl Progress {
    /// A minimum needs both slots. A missing relay retains its index. Reject
    /// contradictory evidence instead of attributing one live exit twice.
    pub fn summarize(
        &mut self,
        mut rounds: [Round; 2],
        online: [usize; 2],
    ) -> [Health; RELAYS + 1] {
        for (round, up) in rounds.iter_mut().zip(online) {
            let owned = round
                .iter()
                .flatten()
                .try_fold(0_u64, |sum, r| sum.checked_add(r.sessions));
            if owned.is_none_or(|count| count > up as u64) {
                round.fill(None);
            }
        }
        let mut health = [Health::default(); RELAYS + 1];
        for relay in 0..RELAYS {
            // From slot 1 to the next slot 0 there are only 400 ms. They
            // may see the same tick, but a tick may never go backwards.
            let last = &mut self.last_tick[relay];
            if rounds[0][relay].is_some_and(|r| r.ticks < *last) {
                rounds[0][relay] = None;
            }
            if let Some(first) = rounds[0][relay] {
                *last = first.ticks;
            }
            if rounds[1][relay].is_some_and(|r| r.ticks <= *last) {
                rounds[1][relay] = None;
            }
            let [a, b] = rounds.map(|round| round[relay]);
            if let Some(second) = b {
                *last = second.ticks;
            }
            let pair = a.zip(b);
            health[relay] = Health {
                ready: pair.is_some_and(|(a, b)| a.ready && b.ready),
                sessions_min: pair.map(|(a, b)| a.sessions.min(b.sessions)),
                samples: usize::from(a.is_some()) + usize::from(b.is_some()),
                observed_ms: [a, b].map(|r| r.map(|r| r.at_ms)),
            };
        }
        // Min of aligned sums. Never replace a missing host with a zero.
        let sums = rounds.map(|round| {
            round
                .into_iter()
                .map(|r| r.map(|r| r.sessions))
                .sum::<Option<u64>>()
        });
        health[TOTAL] = Health {
            ready: health[..RELAYS].iter().all(|h| h.ready),
            sessions_min: sums[0].zip(sums[1]).map(|(a, b)| a.min(b)),
            samples: sums.iter().flatten().count(),
            observed_ms: rounds.map(|round| {
                round
                    .into_iter()
                    .try_fold(0, |at, r| Some(at.max(r?.at_ms)))
            }),
        };
        health
    }
}

/// The local controls cover every individual ingress and the pooled row.
/// An overperforming relay cannot make up for a shortfall on another one.
pub fn meets_targets(
    health: &[Health; RELAYS + 1],
    traffic: &[Traffic; RELAYS + 1],
    exits: usize,
    rps: usize,
) -> bool {
    health
        .iter()
        .zip(traffic)
        .enumerate()
        .all(|(index, (h, t))| {
            let hosts = if index == TOTAL { RELAYS } else { 1 };
            h.samples == OFFSETS_MS.len()
                && h.ready
                && h.sessions_min
                    .is_some_and(|n| n / hosts as u64 >= exits as u64)
                && t.micros.len() / hosts >= rps
        })
}

/// A sticky bit per exit, armed once before the first measured slot. Both
/// the local exit and the parent-side holder mirror report changes on the
/// trial clock. Later transitions (including teardown) can never erase one.
#[derive(Default)]
pub struct SessionChanges {
    window: OnceLock<Window>,
    seen: AtomicBool,
}

impl SessionChanges {
    pub(super) fn arm(&self, window: Window) -> bool {
        self.window.set(window).is_ok()
    }

    // A reconnect between two reports can leave ready unchanged. The
    // holder's existing cumulative session number still exposes it.
    pub fn observe_report(&self, at_ms: u64, previous: (bool, u64), current: (bool, u64)) {
        if previous != current {
            self.observe(at_ms);
        }
    }

    pub fn observe(&self, at_ms: u64) {
        if self
            .window
            .get()
            .is_some_and(|w| (w.start_ms..w.end_ms()).contains(&at_ms))
        {
            self.seen.store(true, Ordering::Release);
        }
    }

    pub(super) fn seen(&self) -> bool {
        self.seen.load(Ordering::Acquire)
    }
}

pub fn clean_drain(rows: &[[Traffic; RELAYS + 1]], joined: bool, errors: usize) -> bool {
    joined
        && errors == 0
        && rows
            .last()
            .is_some_and(|tail| tail.iter().all(|t| t.pending_end == 0))
        && rows
            .iter()
            .flatten()
            .all(|t| t.failed() == 0 && t.unverified_receipts == 0)
}
