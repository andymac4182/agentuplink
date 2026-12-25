//! Runs the state machine of one socket: when to look, and what to do.

use std::{
    io,
    sync::{Arc, atomic::Ordering::Relaxed},
};

use tokio::time::Instant;

use crate::{
    shared::{Active, Shared},
    state::{Action, Event, Refusal, SAMPLE_BYTES, SAMPLE_EVERY, Sample, State, refusal},
    wire::Request,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Algorithm {
    Cubic,
    Reno,
}

/// The three system calls on a connected socket. Tests replace them.
pub(crate) trait Link {
    fn is_cubic(&self) -> io::Result<bool>;
    fn set(&self, algorithm: Algorithm) -> io::Result<()>;
    /// `request` keeps the socket's identity after the first lookup.
    fn lookup(&self, request: &mut Option<Request>) -> io::Result<Sample>;
}

#[derive(Clone, Copy, Debug)]
struct Mark {
    at: Instant,
    written: u64,
}

#[derive(Debug)]
pub(crate) struct Control {
    shared: Arc<Shared>,
    state: State,
    active: Option<Active>,
    request: Option<Request>,
    /// The peer has sent something.
    pub heard: bool,
    /// Bytes that the socket has taken.
    pub written: u64,
    /// Lookups without a round-trip time, before Reno.
    tries: u8,
    /// Failed lookups in a row, on Reno.
    failures: u8,
    /// The last lookup, and the last one that worked.
    tried: Mark,
    good: Mark,
    last: Option<Sample>,
}

impl Control {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        let start = Mark {
            at: Instant::now(),
            written: 0,
        };
        Self {
            shared,
            state: State::Waiting,
            active: None,
            request: None,
            heard: false,
            written: 0,
            tries: 0,
            failures: 0,
            tried: start,
            good: start,
            last: None,
        }
    }

    /// Call this before each write. It does nothing for almost all of them.
    /// Returns false when the socket needs no more control.
    pub(crate) fn before_write(&mut self, link: &impl Link) -> bool {
        match self.state {
            State::Waiting => {
                // The first write after the first read has at most the first
                // window in flight. Later tries need new output.
                if self.heard && (self.tries == 0 || self.written > self.tried.written) {
                    self.check(link);
                }
            }
            State::Reno => {
                if self.written - self.tried.written >= SAMPLE_BYTES {
                    self.sample(link);
                }
            }
            State::LossSeen(_) => self.sample(link),
            State::HandoverFailed(..) => self.step(Event::Write, Instant::now(), link),
            State::Switching(_) | State::Cubic(_) | State::System(_) => {}
        }
        !self.state.is_final()
    }

    /// Decide whether a new socket may use Reno.
    fn check(&mut self, link: &impl Link) {
        let now = Instant::now();
        let event = if !self.shared.process.is_usable() {
            Event::Refused(Refusal::Unsupported)
        } else {
            match link.is_cubic() {
                Err(_) => Event::Refused(Refusal::Unsupported),
                Ok(false) => Event::Refused(Refusal::NotCubic),
                Ok(true) => self.check_cubic(link, now),
            }
        };
        self.step(event, now, link);
    }

    fn check_cubic(&mut self, link: &impl Link, now: Instant) -> Event {
        let Some(sample) = self.lookup(link, now) else {
            return Event::Refused(Refusal::LookupFailed);
        };
        match refusal(&sample, self.shared.long_link) {
            Some(Refusal::NoRtt) => {
                self.tries += 1;
                Event::NoRtt {
                    written: self.written,
                    tries: self.tries,
                }
            }
            Some(why) => Event::Refused(why),
            None if link.set(Algorithm::Reno).is_ok() => Event::Started,
            None => {
                self.shared.sets_failed.fetch_add(1, Relaxed);
                Event::Refused(Refusal::SetFailed)
            }
        }
    }

    /// Look at a socket on Reno, if it is time.
    fn sample(&mut self, link: &impl Link) {
        let now = Instant::now();
        if now.saturating_duration_since(self.tried.at) < SAMPLE_EVERY {
            return;
        }
        if self.shared.process.take_sample(now) {
            if let Some(sample) = self.lookup(link, now) {
                self.failures = 0;
                return self.step(Event::Sampled(sample), now, link);
            }
            self.failures += 1;
            self.step(Event::SampleFailed(self.failures), now, link);
        }
        let event = Event::NoSample {
            written: self.written - self.good.written,
            since: now.saturating_duration_since(self.good.at),
        };
        self.step(event, now, link);
    }

    fn lookup(&mut self, link: &impl Link, now: Instant) -> Option<Sample> {
        self.tried = Mark {
            at: now,
            written: self.written,
        };
        match link.lookup(&mut self.request) {
            Ok(sample) => {
                self.good = self.tried;
                self.last = Some(sample);
                Some(sample)
            }
            Err(error) => {
                self.shared.lookups_failed.fetch_add(1, Relaxed);
                tracing::debug!(%error, "TCP state lookup failed");
                None
            }
        }
    }

    fn step(&mut self, event: Event, now: Instant, link: &impl Link) {
        let before = self.state;
        let (state, action) = before.next(event, now);
        self.state = state;
        match action {
            Action::None => {}
            Action::CountUndo => {
                self.shared.undos.fetch_add(1, Relaxed);
            }
            Action::SetCubic => {
                let set = link.set(Algorithm::Cubic).is_ok();
                if !set {
                    self.shared.sets_failed.fetch_add(1, Relaxed);
                    if self.shared.process.stop() {
                        tracing::warn!(
                            "a device socket could not return to CUBIC; new sockets are left alone"
                        );
                    }
                }
                return self.step(Event::Set(set), now, link);
            }
        }
        if before == state {
            return;
        }
        match state {
            State::Reno if self.active.is_none() => {
                self.active = Some(Active::new(self.shared.clone()));
            }
            State::System(why) => self.shared.count_refusal(why),
            State::Cubic(reason) => {
                self.active = None;
                self.shared.count_handover(reason);
                let last = self.last;
                tracing::debug!(
                    reason = reason.name(),
                    rtt_us = last.map(|sample| sample.rtt.as_micros() as u64),
                    cwnd = last.map(|sample| sample.cwnd),
                    ssthresh = last.and_then(|sample| sample.ssthresh),
                    written = self.written,
                    "device socket returned to CUBIC"
                );
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
