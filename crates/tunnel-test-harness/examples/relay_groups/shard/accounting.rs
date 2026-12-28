//! No timers or I/O. A slot exists before admission, so even an abandoned
//! task has an offer. Warmup, measured seconds and drain share one ledger.

use std::sync::{
    OnceLock,
    atomic::{AtomicUsize, Ordering::Relaxed},
};

pub const RELAYS: usize = 3;
pub const TOTAL: usize = RELAYS;
pub const SECOND_US: u64 = 1_000_000;

#[derive(Clone, Copy)]
pub struct Window {
    pub start_ms: u64,
    pub seconds: usize,
}

impl Window {
    pub fn end_ms(self) -> u64 {
        self.start_ms + self.seconds as u64 * 1_000
    }

    // Slot 0 is warmup and the last slot is drain. Never round a timestamp.
    fn bucket(self, us: u64) -> usize {
        let Some(elapsed) = us.checked_sub(self.start_ms * 1_000) else {
            return 0;
        };
        1 + (elapsed / SECOND_US).min(self.seconds as u64) as usize
    }
}

struct Offer {
    relay: usize,
    seed: u64,
    us: u64,
}

#[derive(Clone, Copy)]
pub enum Answer {
    Echo(usize),
    Wrong,
    Refused,
    Full,
    NotConnected,
    Expired,
    Lost,
}

#[derive(Default)]
struct Call {
    offer: OnceLock<Offer>,
    answer: OnceLock<(u64, Answer)>,
    origin: OnceLock<usize>,
    duplicates: AtomicUsize,
}

/// Bounded upfront. No paths, request bodies or credentials retained.
pub struct Ledger {
    calls: Vec<Call>,
    next: AtomicUsize,
    pub errors: AtomicUsize,
}

impl Ledger {
    pub fn new(capacity: usize) -> Self {
        Self {
            calls: std::iter::repeat_with(Call::default)
                .take(capacity)
                .collect(),
            next: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
        }
    }

    pub fn offer(&self, relay: usize, seed: u64, us: u64) -> Option<u64> {
        let id = self.next.fetch_add(1, Relaxed);
        if let Some(call) = self.calls.get(id)
            && relay < RELAYS
            && call.offer.set(Offer { relay, seed, us }).is_ok()
        {
            return Some(id as u64);
        }
        self.errors.fetch_add(1, Relaxed);
        None
    }

    // The synthetic GET's existing /seed/number/relay/exit correlation.
    pub fn receipt(&self, path: &str) {
        let parse = || {
            let mut fields = path.strip_prefix('/')?.split('/');
            let seed = u64::from_str_radix(fields.next()?, 16).ok()?;
            let id = fields.next()?.parse::<usize>().ok()?;
            let relay = fields.next()?.parse::<usize>().ok()?;
            let exit = fields.next()?.parse::<usize>().ok()?;
            let call = self.calls.get(id)?;
            let offer = call.offer.get()?;
            (fields.next().is_none() && offer.seed == seed && offer.relay == relay)
                .then_some((call, exit))
        };
        if let Some((call, exit)) = parse() {
            if call.origin.set(exit).is_err() {
                call.duplicates.fetch_add(1, Relaxed);
            }
        } else {
            self.errors.fetch_add(1, Relaxed);
        }
    }

    pub fn finish(&self, id: u64, us: u64, answer: Answer) {
        if let Some(call) = self.calls.get(id as usize)
            && call.offer.get().is_some_and(|offer| offer.us <= us)
            && call.answer.set((us, answer)).is_ok()
        {
            return;
        }
        self.errors.fetch_add(1, Relaxed);
    }

    /// Account once per ingress, and once in the pooled distribution.
    /// A response timestamp, never its offer, decides the completion bucket.
    pub fn rows(&self, window: Window) -> Vec<[Traffic; RELAYS + 1]> {
        let mut rows: Vec<[Traffic; RELAYS + 1]> = (0..window.seconds + 2)
            .map(|_| Default::default())
            .collect();
        for call in self.calls.iter().take(self.next.load(Relaxed)) {
            let Some(offer) = call.offer.get() else {
                self.errors.fetch_add(1, Relaxed);
                continue;
            };
            let offered = window.bucket(offer.us);
            let origin = call.origin.get().copied();
            let duplicates = call.duplicates.load(Relaxed);
            let receipts = usize::from(origin.is_some()) + duplicates;
            let answer = call.answer.get().copied();
            let verified = matches!(answer, Some((_, Answer::Echo(exit)))
                if origin == Some(exit) && duplicates == 0);
            for index in [offer.relay, TOTAL] {
                let row = &mut rows[offered][index];
                row.offered += 1;
                row.receipts += receipts;
                row.unverified_receipts += receipts - usize::from(verified);
                row.duplicates += duplicates;
                let Some((us, answer)) = answer else {
                    continue;
                };
                let ended = window.bucket(us);
                let row = &mut rows[ended][index];
                row.late += usize::from(ended != offered);
                match answer {
                    Answer::Echo(_) if verified => {
                        row.micros.push(us - offer.us);
                    }
                    Answer::Echo(_) | Answer::Wrong => row.invalid += 1,
                    Answer::Refused => row.rejected += 1,
                    Answer::Full => {
                        row.rejected += 1;
                        row.not_sent += 1;
                    }
                    Answer::NotConnected => {
                        row.lost += 1;
                        row.not_sent += 1;
                    }
                    Answer::Expired => {
                        row.lost += 1;
                        row.expired += 1;
                    }
                    Answer::Lost => row.lost += 1,
                }
            }
        }
        let mut pending = [0; RELAYS + 1];
        for second in &mut rows {
            for (row, outstanding) in second.iter_mut().zip(&mut pending) {
                row.micros.sort_unstable();
                row.pending_start = *outstanding;
                // Both events come from the same slot, with finish >= offer.
                *outstanding = *outstanding + row.offered - row.micros.len() - row.failed();
                row.pending_end = *outstanding;
            }
        }
        rows
    }
}

#[derive(Default)]
pub struct Traffic {
    pub offered: usize,
    pub micros: Vec<u64>,
    pub lost: usize,
    pub expired: usize,
    pub rejected: usize,
    pub not_sent: usize,
    pub invalid: usize,
    pub late: usize,
    pub pending_start: usize,
    pub pending_end: usize,
    // By offer, including calls that finish in a later bucket.
    pub receipts: usize,
    pub unverified_receipts: usize,
    pub duplicates: usize,
}

impl Traffic {
    pub fn failed(&self) -> usize {
        self.lost + self.rejected + self.invalid
    }

    pub fn percentile(&self, percent: usize) -> Option<u64> {
        let rank = (self.micros.len() * percent).div_ceil(100);
        self.micros.get(rank.checked_sub(1)?).copied()
    }
}
