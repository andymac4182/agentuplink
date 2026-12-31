//! The owner's side of warming a rotation candidate.
//!
//! A new data socket is slow at first. When a busy session's candidate
//! attaches, the owner may let both sides send filler on it for a moment
//! before it queues QUIESCE. The filler itself is
//! [`tunnel_protocol::warm`]; this module decides whether to warm, when to
//! stop waiting, and how many may warm at once.
//!
//! Warming can only delay QUIESCE, and only until its deadline. It never
//! aborts an attempt.
//!
//! The actor holds a [`WarmControl`] and the candidate's socket task holds
//! the matching [`WarmLink`]. Dropping the control cancels the task's
//! filler write, so every way a session can lose its candidate stops it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::Serialize;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::SessionKey;

/// Sessions that may warm at once, on this relay and for one tenant.
const MAX_WARMING: usize = 8;
const MAX_WARMING_PER_TENANT: usize = 2;
/// A shorter sample says too little about the rate.
const MIN_SAMPLE_MS: u64 = 50;
/// A session slower than this in both directions is not worth warming.
const MIN_BYTES_PER_SECOND: u64 = 1024 * 1024;
/// The longest that warming may hold QUIESCE back.
const MAX_WARM_MS: u64 = 4_000;
/// With less time than this there is no point in starting.
const MIN_WARM_MS: u64 = 200;

/// How a data socket reached the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DataPath {
    /// A WebSocket that ends in this process.
    WebSocket,
    /// A MASQUE stream that ends in this process.
    Masque,
    /// Another relay holds the device's socket.
    Forwarded,
}

/// Why a rotation candidate was not warmed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Skip {
    NotNegotiated,
    Forwarded,
    Carrier,
    /// The traffic sample is too short.
    Sample,
    Quiet,
    /// Too little of the candidate handshake time is left.
    Time,
    Permits,
    /// ROTATE_WARM did not fit in the control queue.
    ControlQueue,
}

impl Skip {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::NotNegotiated => "not_negotiated",
            Self::Forwarded => "forwarded",
            Self::Carrier => "carrier",
            Self::Sample => "sample",
            Self::Quiet => "quiet",
            Self::Time => "time",
            Self::Permits => "permits",
            Self::ControlQueue => "control_queue",
        }
    }
}

/// The session's data byte totals at one instant.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct ByteTotals {
    pub(super) at_ms: u64,
    /// Relay to connector.
    pub(super) outbound: u64,
    /// Connector to relay.
    pub(super) inbound: u64,
}

/// What [`plan`] reads.
#[derive(Clone, Copy, Debug)]
pub(super) struct PlanView {
    pub(super) negotiated: bool,
    pub(super) path: DataPath,
    /// The totals when the rotation started.
    pub(super) start: Option<ByteTotals>,
    pub(super) now: ByteTotals,
    pub(super) handshake_left_ms: u64,
}

/// Bytes per second to warm for, and for how long at most.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Plan {
    pub(super) outbound_rate: u64,
    pub(super) inbound_rate: u64,
    pub(super) bound_ms: u64,
}

/// Decide whether a candidate that has just attached is worth warming.
/// Permits are taken separately.
pub(super) fn plan(view: PlanView) -> Result<Plan, Skip> {
    if !view.negotiated {
        return Err(Skip::NotNegotiated);
    }
    match view.path {
        DataPath::WebSocket => {}
        DataPath::Masque => return Err(Skip::Carrier),
        DataPath::Forwarded => return Err(Skip::Forwarded),
    }
    let start = view.start.ok_or(Skip::Sample)?;
    let elapsed_ms = view.now.at_ms.saturating_sub(start.at_ms);
    if elapsed_ms < MIN_SAMPLE_MS {
        return Err(Skip::Sample);
    }
    let rate = |now: u64, then: u64| {
        let per_second =
            u128::from(now.saturating_sub(then)).saturating_mul(1_000) / u128::from(elapsed_ms);
        u64::try_from(per_second).unwrap_or(u64::MAX)
    };
    let outbound_rate = rate(view.now.outbound, start.outbound);
    let inbound_rate = rate(view.now.inbound, start.inbound);
    if outbound_rate.max(inbound_rate) < MIN_BYTES_PER_SECOND {
        return Err(Skip::Quiet);
    }
    let bound_ms = MAX_WARM_MS.min(view.handshake_left_ms / 2);
    if bound_ms < MIN_WARM_MS {
        return Err(Skip::Time);
    }
    Ok(Plan {
        outbound_rate,
        inbound_rate,
        bound_ms,
    })
}

/// Set by one side and read by the other. All flags only ever go up.
#[derive(Debug, Default)]
struct Shared {
    /// Start no more filler.
    stop: AtomicBool,
    /// Both ramps have finished.
    ready: AtomicBool,
    /// The candidate now carries the session's traffic.
    promoted: AtomicBool,
    /// Give up a write in progress, too.
    cancel: CancellationToken,
}

/// Relay-wide filler byte counts, added to by the socket tasks.
#[derive(Debug, Default)]
pub(crate) struct WarmTraffic {
    sent: AtomicU64,
    received: AtomicU64,
    slow_ramps: AtomicU64,
}

/// The actor's end for one candidate.
#[derive(Debug)]
pub(super) struct WarmControl(Arc<Shared>);

impl WarmControl {
    fn stop(&self) {
        self.0.stop.store(true, Ordering::Release);
    }
}

impl Drop for WarmControl {
    fn drop(&mut self) {
        self.stop();
        if !self.0.promoted.load(Ordering::Acquire) {
            self.0.cancel.cancel();
        }
    }
}

/// The socket task's end for one candidate.
#[derive(Clone, Debug)]
pub(crate) struct WarmLink {
    shared: Arc<Shared>,
    traffic: Arc<WarmTraffic>,
}

impl WarmLink {
    /// A link, and what cancels it.
    #[cfg(test)]
    pub(crate) fn for_test() -> (Self, impl FnOnce() + Send + 'static) {
        let (control, link) = link(&Arc::default());
        (link, move || drop(control))
    }

    pub(crate) fn stopped(&self) -> bool {
        self.shared.stop.load(Ordering::Acquire)
    }

    pub(crate) fn promoted(&self) -> bool {
        self.shared.promoted.load(Ordering::Acquire)
    }

    pub(crate) async fn cancelled(&self) {
        self.shared.cancel.cancelled().await;
    }

    /// Both ramps have finished. The caller also sends the actor a command,
    /// but a lost command does no harm: the actor's tick reads this.
    pub(crate) fn set_ready(&self) {
        self.shared.ready.store(true, Ordering::Release);
    }

    pub(crate) fn add_sent(&self, bytes: u64) {
        self.traffic.sent.fetch_add(bytes, Ordering::Relaxed);
    }

    /// This side's ramp stopped because the path was filling up.
    pub(crate) fn count_slow_ramp(&self) {
        self.traffic.slow_ramps.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn add_received(&self, bytes: u64) {
        self.traffic.received.fetch_add(bytes, Ordering::Relaxed);
    }
}

pub(super) fn link(traffic: &Arc<WarmTraffic>) -> (WarmControl, WarmLink) {
    let shared = Arc::new(Shared::default());
    (
        WarmControl(Arc::clone(&shared)),
        WarmLink {
            shared,
            traffic: Arc::clone(traffic),
        },
    )
}

/// Given to the socket task of a rotation candidate that is warmed. Any
/// other candidate refuses filler: its connector was never asked for it.
#[derive(Debug)]
pub(crate) struct WarmCandidate {
    /// The relay-to-connector rate.
    pub(crate) bytes_per_second: u64,
    pub(crate) link: WarmLink,
}

/// Why warming ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WarmEnd {
    BothDone,
    Bound,
    /// The attempt ended first, or QUIESCE was queued some other way.
    Early,
}

/// One session's warming. It is tied to the candidate's connection ID, so a
/// value left over from an earlier attempt means nothing to the next one.
///
/// | state | event | next |
/// |---|---|---|
/// | any | `Start` | `Warming` |
/// | `Warming` | `Poll`, both ramps finished | `Done(BothDone)` |
/// | `Warming` | `Poll` at or after the deadline | `Done(Bound)` |
/// | `Warming` | `Quiesced` | `Done(Early)` |
/// | `Warming`, `Done` | `Promoted` | `Off`, without a cancel |
/// | any | `End` | `Off`, with a cancel |
/// | any | anything else | unchanged |
///
/// Leaving `Warming` always stops this side's filler.
#[derive(Debug, Default)]
pub(super) enum OwnerWarm {
    #[default]
    Off,
    Warming {
        connection_id: String,
        deadline_ms: u64,
        control: WarmControl,
    },
    /// QUIESCE may be queued. The control stays, because a last filler write
    /// may still be in progress.
    Done { end: WarmEnd, control: WarmControl },
}

#[derive(Debug)]
pub(super) enum WarmEvent {
    Start {
        connection_id: String,
        deadline_ms: u64,
        control: WarmControl,
    },
    Poll {
        now_ms: u64,
    },
    Quiesced,
    Promoted,
    End,
}

impl OwnerWarm {
    /// The only place the state changes.
    fn transition(self, event: WarmEvent) -> Self {
        let done = |end, control: WarmControl| {
            control.stop();
            Self::Done { end, control }
        };
        match (self, event) {
            (
                _,
                WarmEvent::Start {
                    connection_id,
                    deadline_ms,
                    control,
                },
            ) => Self::Warming {
                connection_id,
                deadline_ms,
                control,
            },
            (
                Self::Warming {
                    connection_id,
                    deadline_ms,
                    control,
                },
                WarmEvent::Poll { now_ms },
            ) => {
                if control.0.ready.load(Ordering::Acquire) {
                    done(WarmEnd::BothDone, control)
                } else if now_ms >= deadline_ms {
                    done(WarmEnd::Bound, control)
                } else {
                    Self::Warming {
                        connection_id,
                        deadline_ms,
                        control,
                    }
                }
            }
            (Self::Warming { control, .. }, WarmEvent::Quiesced) => done(WarmEnd::Early, control),
            (Self::Warming { control, .. } | Self::Done { control, .. }, WarmEvent::Promoted) => {
                control.0.promoted.store(true, Ordering::Release);
                Self::Off
            }
            (_, WarmEvent::End) => Self::Off,
            (state @ Self::Done { .. }, WarmEvent::Poll { .. } | WarmEvent::Quiesced)
            | (
                state @ Self::Off,
                WarmEvent::Poll { .. } | WarmEvent::Quiesced | WarmEvent::Promoted,
            ) => state,
        }
    }
}

/// The per-session part. It costs an idle session nothing.
#[derive(Debug, Default)]
pub(super) struct SessionWarm {
    pub(super) negotiated: bool,
    /// The byte totals when the current rotation started.
    pub(super) start: Option<ByteTotals>,
    state: OwnerWarm,
}

impl SessionWarm {
    pub(super) fn new(negotiated: bool) -> Self {
        Self {
            negotiated,
            ..Self::default()
        }
    }

    /// Apply one event. Returns how warming ended, if this event ended it.
    pub(super) fn on_event(&mut self, event: WarmEvent) -> Option<WarmEnd> {
        let was_warming = matches!(self.state, OwnerWarm::Warming { .. });
        self.state = std::mem::take(&mut self.state).transition(event);
        match &self.state {
            OwnerWarm::Done { end, .. } if was_warming => Some(*end),
            OwnerWarm::Off if was_warming => Some(WarmEnd::Early),
            _ => None,
        }
    }

    /// The deadline, while this candidate is warming.
    pub(super) fn deadline_ms(&self, candidate: &str) -> Option<u64> {
        match &self.state {
            OwnerWarm::Warming {
                connection_id,
                deadline_ms,
                ..
            } if connection_id == candidate => Some(*deadline_ms),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Permit {
    key: SessionKey,
    until_ms: u64,
}

/// Who may warm now. A permit ends at its warm deadline whatever happens to
/// the session or its socket task, so it cannot leak.
#[derive(Debug, Default)]
pub(super) struct WarmPermits(Vec<Permit>);

impl WarmPermits {
    pub(super) fn try_take(&mut self, key: &SessionKey, now_ms: u64, until_ms: u64) -> bool {
        self.0
            .retain(|permit| permit.until_ms > now_ms && permit.key != *key);
        if self.0.len() >= MAX_WARMING || self.of_tenant(key.tenant_id) >= MAX_WARMING_PER_TENANT {
            return false;
        }
        self.0.push(Permit {
            key: key.clone(),
            until_ms,
        });
        true
    }

    pub(super) fn release(&mut self, key: &SessionKey) {
        self.0.retain(|permit| permit.key != *key);
    }

    fn of_tenant(&self, tenant_id: Uuid) -> usize {
        self.0
            .iter()
            .filter(|permit| permit.key.tenant_id == tenant_id)
            .count()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
}

/// What became of the rotation candidates this owner saw. No identities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct WarmCandidateCounters {
    pub started: u64,
    /// Both ramps finished before the deadline.
    pub both_done: u64,
    /// The deadline came first. The rotation went on without waiting.
    pub bound_expired: u64,
    /// The attempt ended while it was warming.
    pub ended_early: u64,
    pub skipped_not_negotiated: u64,
    pub skipped_forwarded: u64,
    pub skipped_carrier: u64,
    pub skipped_sample: u64,
    pub skipped_quiet: u64,
    pub skipped_time: u64,
    pub skipped_permits: u64,
    pub skipped_control_queue: u64,
    /// Relay-to-connector ramps that stopped short because rounds were slow.
    pub slow_ramps: u64,
    pub filler_bytes_sent: u64,
    pub filler_bytes_received: u64,
}

/// The relay-wide part, owned by the actor.
#[derive(Debug, Default)]
pub(super) struct WarmFleet {
    pub(super) permits: WarmPermits,
    pub(super) traffic: Arc<WarmTraffic>,
    counters: WarmCandidateCounters,
}

impl WarmFleet {
    pub(super) fn count_started(&mut self) {
        self.counters.started = self.counters.started.saturating_add(1);
    }

    pub(super) fn count_end(&mut self, end: WarmEnd) {
        let counter = match end {
            WarmEnd::BothDone => &mut self.counters.both_done,
            WarmEnd::Bound => &mut self.counters.bound_expired,
            WarmEnd::Early => &mut self.counters.ended_early,
        };
        *counter = counter.saturating_add(1);
    }

    pub(super) fn count_skip(&mut self, skip: Skip) {
        let counter = match skip {
            Skip::NotNegotiated => &mut self.counters.skipped_not_negotiated,
            Skip::Forwarded => &mut self.counters.skipped_forwarded,
            Skip::Carrier => &mut self.counters.skipped_carrier,
            Skip::Sample => &mut self.counters.skipped_sample,
            Skip::Quiet => &mut self.counters.skipped_quiet,
            Skip::Time => &mut self.counters.skipped_time,
            Skip::Permits => &mut self.counters.skipped_permits,
            Skip::ControlQueue => &mut self.counters.skipped_control_queue,
        };
        *counter = counter.saturating_add(1);
    }

    pub(super) fn counters(&self) -> WarmCandidateCounters {
        WarmCandidateCounters {
            slow_ramps: self.traffic.slow_ramps.load(Ordering::Relaxed),
            filler_bytes_sent: self.traffic.sent.load(Ordering::Relaxed),
            filler_bytes_received: self.traffic.received.load(Ordering::Relaxed),
            ..self.counters
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn view() -> PlanView {
        PlanView {
            negotiated: true,
            path: DataPath::WebSocket,
            start: Some(ByteTotals {
                at_ms: 1_000,
                outbound: 5,
                inbound: 7,
            }),
            now: ByteTotals {
                at_ms: 1_500,
                outbound: 5 + 10 * MIB,
                inbound: 7,
            },
            handshake_left_ms: 9_500,
        }
    }

    #[test]
    fn a_candidate_is_warmed_only_when_every_condition_holds() {
        let busy = Plan {
            outbound_rate: 20 * MIB,
            inbound_rate: 0,
            bound_ms: 4_000,
        };
        assert_eq!(plan(view()), Ok(busy));

        let inbound_only = PlanView {
            now: ByteTotals {
                at_ms: 1_500,
                outbound: 5,
                inbound: 7 + MIB / 2,
            },
            ..view()
        };
        assert_eq!(
            plan(inbound_only),
            Ok(Plan {
                outbound_rate: 0,
                inbound_rate: MIB,
                bound_ms: 4_000
            })
        );

        let after = |ms: u64| ByteTotals {
            at_ms: 1_000 + ms,
            ..view().now
        };
        let cases = [
            (
                PlanView {
                    negotiated: false,
                    ..view()
                },
                Err(Skip::NotNegotiated),
            ),
            (
                PlanView {
                    path: DataPath::Forwarded,
                    ..view()
                },
                Err(Skip::Forwarded),
            ),
            (
                PlanView {
                    path: DataPath::Masque,
                    ..view()
                },
                Err(Skip::Carrier),
            ),
            (
                PlanView {
                    start: None,
                    ..view()
                },
                Err(Skip::Sample),
            ),
            (
                PlanView {
                    now: after(49),
                    ..view()
                },
                Err(Skip::Sample),
            ),
            (
                PlanView {
                    now: ByteTotals {
                        outbound: 5 + MIB / 2 - 1,
                        inbound: 7 + MIB / 2 - 1,
                        ..view().now
                    },
                    ..view()
                },
                Err(Skip::Quiet),
            ),
            (
                PlanView {
                    handshake_left_ms: 399,
                    ..view()
                },
                Err(Skip::Time),
            ),
            (
                PlanView {
                    handshake_left_ms: 400,
                    ..view()
                },
                Ok(Plan {
                    bound_ms: 200,
                    ..busy
                }),
            ),
        ];
        for (case, expected) in cases {
            assert_eq!(plan(case), expected, "{case:?}");
        }
        assert!(
            plan(PlanView {
                now: after(50),
                ..view()
            })
            .is_ok()
        );
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Shape {
        Off,
        Warming,
        Done(WarmEnd),
    }

    fn shape(state: &OwnerWarm) -> Shape {
        match state {
            OwnerWarm::Off => Shape::Off,
            OwnerWarm::Warming { .. } => Shape::Warming,
            OwnerWarm::Done { end, .. } => Shape::Done(*end),
        }
    }

    fn state(shape: Shape) -> (OwnerWarm, WarmLink) {
        let (control, link) = link(&Arc::default());
        let state = match shape {
            Shape::Off => OwnerWarm::Off,
            Shape::Warming => OwnerWarm::Warming {
                connection_id: "new".to_owned(),
                deadline_ms: 100,
                control,
            },
            Shape::Done(end) => {
                control.stop();
                OwnerWarm::Done { end, control }
            }
        };
        (state, link)
    }

    #[test]
    fn the_transition_table() {
        use Shape::{Done, Off, Warming};
        let both = Done(WarmEnd::BothDone);
        type Case = (Shape, bool, fn() -> WarmEvent, Shape, bool);
        // From, both ramps finished, event, to, cancelled.
        let cases: &[Case] = &[
            (Off, false, || WarmEvent::Poll { now_ms: 500 }, Off, false),
            (Off, false, || WarmEvent::Quiesced, Off, false),
            (Off, false, || WarmEvent::Promoted, Off, false),
            (Off, false, || WarmEvent::End, Off, false),
            (
                Warming,
                false,
                || WarmEvent::Poll { now_ms: 99 },
                Warming,
                false,
            ),
            (
                Warming,
                false,
                || WarmEvent::Poll { now_ms: 100 },
                Done(WarmEnd::Bound),
                false,
            ),
            (Warming, true, || WarmEvent::Poll { now_ms: 1 }, both, false),
            (
                Warming,
                true,
                || WarmEvent::Poll { now_ms: 100 },
                both,
                false,
            ),
            (
                Warming,
                false,
                || WarmEvent::Quiesced,
                Done(WarmEnd::Early),
                false,
            ),
            (Warming, false, || WarmEvent::Promoted, Off, false),
            (Warming, false, || WarmEvent::End, Off, true),
            (both, false, || WarmEvent::Poll { now_ms: 500 }, both, false),
            (both, false, || WarmEvent::Quiesced, both, false),
            (both, false, || WarmEvent::Promoted, Off, false),
            (both, false, || WarmEvent::End, Off, true),
        ];
        for (index, (from, ready, event, to, cancelled)) in cases.iter().enumerate() {
            let (before, link) = state(*from);
            if *ready {
                link.set_ready();
            }
            let after = before.transition(event());
            assert_eq!(shape(&after), *to, "case {index}");
            if *from != Off {
                assert_eq!(link.shared.cancel.is_cancelled(), *cancelled, "{index}");
                assert_eq!(link.stopped(), *to != Warming, "case {index}");
            }
        }
        for from in [Off, Warming, both] {
            let (before, old) = state(from);
            let (control, new) = link(&Arc::default());
            let after = before.transition(WarmEvent::Start {
                connection_id: "next".to_owned(),
                deadline_ms: 900,
                control,
            });
            assert_eq!(shape(&after), Warming);
            assert!(!new.stopped());
            assert!(old.shared.cancel.is_cancelled(), "{from:?}");
        }
    }

    #[test]
    fn an_end_is_reported_once_and_only_for_its_own_candidate() {
        let mut session = SessionWarm::new(true);
        let (control, link) = link(&Arc::default());
        assert_eq!(
            session.on_event(WarmEvent::Start {
                connection_id: "new".to_owned(),
                deadline_ms: 100,
                control,
            }),
            None
        );
        assert_eq!(session.deadline_ms("new"), Some(100));
        assert_eq!(session.deadline_ms("another"), None);
        link.set_ready();
        assert_eq!(
            session.on_event(WarmEvent::Poll { now_ms: 5 }),
            Some(WarmEnd::BothDone)
        );
        assert_eq!(session.deadline_ms("new"), None);
        for event in [
            WarmEvent::Poll { now_ms: 500 },
            WarmEvent::Quiesced,
            WarmEvent::End,
            WarmEvent::End,
        ] {
            assert_eq!(session.on_event(event), None);
        }
    }

    fn key(tenant: u128, device: u128) -> SessionKey {
        SessionKey::new(crate::actor::SessionIdentity {
            tenant_id: Uuid::from_u128(tenant),
            device_id: Uuid::from_u128(device),
            session_id: "warm".to_owned(),
            epoch: 1,
        })
    }

    #[test]
    fn permits_are_bounded_and_end_at_their_deadline() {
        let mut permits = WarmPermits::default();
        assert!(permits.try_take(&key(1, 1), 0, 100));
        assert!(permits.try_take(&key(1, 2), 0, 200));
        assert!(!permits.try_take(&key(1, 3), 0, 200), "two for one tenant");
        assert!(
            permits.try_take(&key(1, 2), 0, 200),
            "taken again, not twice"
        );
        for tenant in 2..5 {
            for device in 1..3 {
                assert!(permits.try_take(&key(tenant, device), 0, 200));
            }
        }
        assert_eq!(permits.len(), 8);
        assert!(!permits.try_take(&key(9, 1), 99, 200), "eight on one relay");
        assert!(permits.try_take(&key(9, 1), 100, 200), "one has expired");
        assert!(!permits.try_take(&key(9, 2), 100, 200));
        permits.release(&key(2, 1));
        permits.release(&key(2, 1));
        assert!(permits.try_take(&key(9, 2), 100, 200));
    }
}
