//! No timers or I/O. Offers, HTTP handoffs and outcomes have independent
//! timestamps. Warmup, measured seconds and drain share one bounded ledger.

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

// Each fixed holder starts at its own port zero. Rotate the plan, keeping
// the existing child input and local n % ports.len() assignment unchanged.
pub fn fixed_ports<T>(ports: &mut [T], first: usize) {
    ports.rotate_left(first % ports.len());
}

struct Offer {
    relay: usize,
    seed: u64,
    us: u64,
    admitted: bool,
}

struct Submission {
    us: u64,
    exit: usize,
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
    submitted: OnceLock<Submission>,
    answer: OnceLock<(u64, Answer)>,
    origin: OnceLock<bool>,
    duplicates: AtomicUsize,
    identity_mismatches: AtomicUsize,
}

/// The expected hosts come from registration, independently of the path.
/// Never retain a request, response, credential or received header.
pub struct Ledger {
    calls: Vec<Call>,
    hosts: Vec<String>,
    patience_us: u64,
    next: AtomicUsize,
    pub errors: AtomicUsize,
}

impl Ledger {
    pub fn new(capacity: usize, hosts: Vec<String>, patience_us: u64) -> Self {
        Self {
            calls: std::iter::repeat_with(Call::default)
                .take(capacity)
                .collect(),
            hosts,
            patience_us,
            next: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
        }
    }

    pub fn capacity(&self) -> usize {
        self.calls.len()
    }

    // Admission is synchronous. A full queue rejects at the offer timestamp.
    pub fn offer(&self, relay: usize, seed: u64, us: u64, admitted: bool) -> Option<u64> {
        let id = self.next.fetch_add(1, Relaxed);
        if let Some(call) = self.calls.get(id)
            && relay < RELAYS
            && call
                .offer
                .set(Offer {
                    relay,
                    seed,
                    us,
                    admitted,
                })
                .is_ok()
        {
            if !admitted {
                self.finish(id as u64, us, Answer::Full);
            }
            return Some(id as u64);
        }
        self.errors.fetch_add(1, Relaxed);
        None
    }

    pub fn expires_us(&self, id: u64) -> u64 {
        self.calls[id as usize]
            .offer
            .get()
            .expect("registered offer")
            .us
            + self.patience_us
    }

    // Called after sender readiness and request construction, immediately
    // before the one Hyper handoff. It says nothing about remote execution.
    pub fn submit(&self, id: u64, us: u64, exit: usize) -> bool {
        if let Some(call) = self.calls.get(id as usize)
            && call.offer.get().is_some_and(|offer| offer.us <= us)
            && call.answer.get().is_none()
            && exit < self.hosts.len()
        {
            if us >= self.expires_us(id) {
                return false;
            }
            if call.submitted.set(Submission { us, exit }).is_ok() {
                return true;
            }
        }
        self.errors.fetch_add(1, Relaxed);
        false
    }

    pub fn receipt(&self, path: &str, headers: &str) {
        let identify = || {
            let id = path.split('/').nth(2)?.parse::<usize>().ok()?;
            let call = self.calls.get(id)?;
            let offer = call.offer.get()?;
            let exit = call.submitted.get()?.exit;
            let expected = format!("/{:x}/{id}/{}/{exit}", offer.seed, offer.relay);
            Some((call, exit, path == expected))
        };
        let Some((call, exit, path_ok)) = identify() else {
            self.errors.fetch_add(1, Relaxed);
            return;
        };
        let mut hosts = headers.lines().filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("host").then(|| value.trim())
        });
        let identity_ok = hosts
            .next()
            .is_some_and(|host| host.eq_ignore_ascii_case(&self.hosts[exit]))
            && hosts.next().is_none();
        if !identity_ok {
            call.identity_mismatches.fetch_add(1, Relaxed);
        }
        let duplicate = call.origin.set(path_ok && identity_ok).is_err();
        if duplicate {
            call.duplicates.fetch_add(1, Relaxed);
        }
        // A single bad receipt can trip multiple diagnostic counters.
        if duplicate || !path_ok || !identity_ok {
            self.errors.fetch_add(1, Relaxed);
        }
    }

    pub fn finish(&self, id: u64, us: u64, answer: Answer) {
        if let Some(call) = self.calls.get(id as usize)
            && call.offer.get().is_some_and(|offer| offer.us <= us)
            && call
                .submitted
                .get()
                .is_none_or(|submission| submission.us <= us)
        {
            // A ready future can win the poll that notices its deadline.
            let answer = if us >= self.expires_us(id) {
                Answer::Expired
            } else if matches!(answer, Answer::Echo(_)) && call.origin.get().is_none() {
                // A later first receipt cannot authenticate an earlier echo.
                Answer::Wrong
            } else {
                answer
            };
            if call.answer.set((us, answer)).is_ok() {
                return;
            }
        }
        self.errors.fetch_add(1, Relaxed);
    }

    /// Exclusive access after joining all writers. A response timestamp,
    /// never its offer, decides the completion bucket.
    pub fn rows(&mut self, window: Window) -> Vec<[Traffic; RELAYS + 1]> {
        let mut rows: Vec<[Traffic; RELAYS + 1]> = (0..window.seconds + 2)
            .map(|_| Default::default())
            .collect();
        for call in self.calls.iter().take(self.next.load(Relaxed)) {
            let Some(offer) = call.offer.get() else {
                self.errors.fetch_add(1, Relaxed);
                continue;
            };
            let offered = window.bucket(offer.us);
            let submitted = call.submitted.get();
            let origin = call.origin.get().copied();
            let duplicates = call.duplicates.load(Relaxed);
            let receipts = usize::from(origin.is_some()) + duplicates;
            let answer = call.answer.get().copied();
            let verified = matches!(answer, Some((_, Answer::Echo(exit)))
                if submitted.is_some_and(|s| s.exit == exit) && origin == Some(true) && duplicates == 0);
            for index in [offer.relay, TOTAL] {
                let row = &mut rows[offered][index];
                row.offered += 1;
                row.admitted += usize::from(offer.admitted);
                row.receipts += receipts;
                row.unverified_receipts += receipts - usize::from(verified);
                row.duplicates += duplicates;
                row.identity_mismatches += call.identity_mismatches.load(Relaxed);
                if let Some(submission) = submitted {
                    rows[window.bucket(submission.us)][index].submitted += 1;
                }
                let Some((us, answer)) = answer else {
                    continue;
                };
                let ended = window.bucket(us);
                let row = &mut rows[ended][index];
                row.late += usize::from(ended != offered);
                row.not_sent += usize::from(submitted.is_none());
                match answer {
                    Answer::Echo(_) if verified => row.micros.push(us - offer.us),
                    Answer::Echo(_) | Answer::Wrong => row.invalid += 1,
                    Answer::Refused | Answer::Full => row.rejected += 1,
                    Answer::Expired | Answer::Lost | Answer::NotConnected => {
                        row.lost += 1;
                        row.expired += usize::from(matches!(answer, Answer::Expired));
                        row.uncertain += usize::from(submitted.is_some());
                    }
                }
            }
        }
        let mut pending = [0; RELAYS + 1];
        let mut in_flight = [0; RELAYS + 1];
        for second in &mut rows {
            for (index, row) in second.iter_mut().enumerate() {
                row.micros.sort_unstable();
                row.pending_start = pending[index];
                row.in_flight_start = in_flight[index];
                // Both steps use timestamps from the same call, in order.
                pending[index] += row.offered;
                pending[index] -= row.micros.len() + row.failed();
                in_flight[index] += row.submitted;
                in_flight[index] -= row.micros.len() + row.failed_after_submit();
                row.pending_end = pending[index];
                row.in_flight_end = in_flight[index];
            }
        }
        rows
    }
}

#[derive(Default)]
pub struct Traffic {
    pub offered: usize,
    pub admitted: usize,
    pub submitted: usize,
    pub micros: Vec<u64>,
    pub lost: usize,
    pub expired: usize,
    pub rejected: usize,
    pub not_sent: usize,
    pub uncertain: usize,
    pub invalid: usize,
    pub late: usize,
    pub pending_start: usize,
    pub pending_end: usize,
    pub in_flight_start: usize,
    pub in_flight_end: usize,
    // By offer, including calls that finish in a later bucket.
    pub receipts: usize,
    pub unverified_receipts: usize,
    pub duplicates: usize,
    pub identity_mismatches: usize,
}

impl Traffic {
    pub fn failed(&self) -> usize {
        self.lost + self.rejected + self.invalid
    }

    pub fn failed_after_submit(&self) -> usize {
        self.failed() - self.not_sent
    }

    pub fn percentile(&self, percent: usize) -> Option<u64> {
        let rank = (self.micros.len() * percent).div_ceil(100);
        self.micros.get(rank.checked_sub(1)?).copied()
    }
}
