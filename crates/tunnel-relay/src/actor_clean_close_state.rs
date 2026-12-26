//! Whether an authorization refresh is still evaluated for a record stream
//! the relay has already ended (task row E1-27).
//!
//! A connector re-challenges a long-lived stream's authorization and holds
//! every frame that arrives meanwhile behind the outstanding challenge.  When
//! the consumer writes and then closes inside that round trip, the records
//! and the relay's FIN are both held there.  Refusing the challenge only
//! because the relay's stream is terminal made the connector drop those
//! records undispatched, although its authorization was still valid.
//!
//! So a stream the relay ended **cleanly** -- with its own FIN, queued or
//! held behind a rotation freeze, after at least one confirmation and with no
//! authorization failure recorded -- keeps answering a refresh on its merits: the same catalog read and the
//! same checks as an open stream, confirmed only if all of them pass.  This
//! state records only *whether the question is still asked*; it never
//! decides the answer, so a revoked, expired or changed authorization is
//! refused exactly as on an open stream.
//!
//! The offer is bounded.  It ends at the first of: the connector's own
//! terminal frame for the stream (it has dispatched or discarded everything
//! it held), a refused refresh, the tombstone's STREAM_FORGET, or the end of
//! the session.  No state is retained beyond the stream's existing tombstone,
//! and at most one catalog read per stream is in flight, as for an open
//! stream.
//!
//! [`CleanCloseRefresh::on_event`] is the only place the state changes, and
//! [`CleanCloseFacts::event`] is the only place a close decides the offer.

use super::StreamTerminalCause;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum CleanCloseRefresh {
    /// The relay has not ended the stream, and neither has the connector.
    #[default]
    Open,
    /// The relay ended the stream with its own clean FIN and the connector
    /// has not yet ended its direction: a refresh is evaluated on its merits.
    Offered,
    /// No refresh is evaluated: the stream ended some other way (a RESET, an
    /// authorization failure, an unpublished FIN, a close before any
    /// confirmation, the connector ending first), the connector has answered
    /// the clean FIN, or a refresh was refused.  Final.
    Withdrawn,
}

/// What the closing handler knew, at its exit, about the peer membership
/// admission a forwarded stream was carried under.
///
/// A stream whose ingress has lost its admission -- for any reason: expired
/// trust, a revoked or changed membership, an unknown authority, failed
/// persistence, a cancelled runtime -- is never offered a refresh.  A record
/// that ingress forwarded gets the explicit RESET it got before E1-27 rather
/// than a new dispatch path: fail closed on lost cluster trust.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(crate) enum PeerAdmissionAtClose {
    /// The stream was not forwarded by a peer, or its admission was live.
    #[default]
    LiveOrLocal,
    /// The forwarding peer's admission was invalidated or cancelled.
    Cancelled,
}

/// Everything the close site knows that decides the offer.
#[derive(Clone, Copy, Debug)]
pub(super) struct CleanCloseFacts {
    /// The relay's terminal for the stream is a FIN, and it was queued to
    /// the carrier or is held behind a rotation freeze.
    pub(super) relay_fin_published: bool,
    /// A record (echo) stream: not `http-forward/1`, not a filesystem
    /// stream.
    pub(super) record_stream: bool,
    /// The stream's authorization was confirmed at least once, so the relay
    /// may have dispatched a record on it.
    pub(super) confirmed_once: bool,
    /// An authorization failure is recorded for the stream, including a
    /// consumer token that had expired by the close.
    pub(super) authorization_failed: bool,
    /// The typed first cause of the close: the calling handler's, else the
    /// close site's own.
    pub(super) cause: Option<StreamTerminalCause>,
    pub(super) peer_admission: PeerAdmissionAtClose,
}

/// Whether a close with this typed cause may keep the offer.
///
/// Exhaustive on purpose: a new cause does not compile until it is decided
/// here.  The offer exists for one situation, a consumer that ended its
/// stream, so only the causes compatible with that keep it:
///
/// * no typed cause -- the consumer closed, or its forwarding ingress
///   cancelled the peer stream because the consumer closed;
/// * `DelayedCredit` -- attribution only: a *later* record was still parked
///   at the relay for send credit (it is failed explicitly and was never
///   dispatched); it says nothing about why the stream closed.
///
/// Every cause that names the relay or the cluster as the reason withdraws
/// it: lost peer trust, a terminal the carrier refused, a consumer the relay
/// gave up writing to, an admission lease nobody claimed, a planned drain.
const fn cause_keeps_offer(cause: Option<StreamTerminalCause>) -> bool {
    match cause {
        None | Some(StreamTerminalCause::DelayedCredit) => true,
        Some(
            StreamTerminalCause::PeerMembershipExpired
            | StreamTerminalCause::QueueExhausted
            | StreamTerminalCause::PhysicalWriteTimeout
            | StreamTerminalCause::AdmissionLeaseExpired
            | StreamTerminalCause::PlannedDrain
            | StreamTerminalCause::PermissionRanOut,
        ) => false,
    }
}

impl CleanCloseFacts {
    /// The event the first terminal transition of a relay close applies.
    pub(super) const fn event(self) -> CleanCloseEvent {
        let admission_live = match self.peer_admission {
            PeerAdmissionAtClose::LiveOrLocal => true,
            PeerAdmissionAtClose::Cancelled => false,
        };
        if self.relay_fin_published
            && self.record_stream
            && self.confirmed_once
            && !self.authorization_failed
            && admission_live
            && cause_keeps_offer(self.cause)
        {
            CleanCloseEvent::RelayFinClean
        } else {
            CleanCloseEvent::EndedOtherwise
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CleanCloseEvent {
    /// The relay ended a previously confirmed stream with its own FIN --
    /// queued, or held behind a rotation freeze -- with no authorization
    /// failure recorded.
    RelayFinClean,
    /// The stream became terminal any other way, its clean FIN could not be
    /// published (at the close, or later when a FIN held behind a rotation
    /// freeze was refused by the carrier), or the close does not keep the
    /// offer (see [`CleanCloseFacts`]).
    EndedOtherwise,
    /// The connector's own FIN or RESET for the stream was received.
    ConnectorTerminal,
    /// A refresh for the cleanly closed stream was refused.
    RefreshRefused,
}

impl CleanCloseRefresh {
    /// The only place the state changes.  `Withdrawn` is final, and only an
    /// `Open` stream can be offered: a connector that ended first, or any
    /// earlier failure, is never overwritten by a later clean FIN.
    pub(super) const fn on_event(self, event: CleanCloseEvent) -> Self {
        match (self, event) {
            (Self::Open, CleanCloseEvent::RelayFinClean) => Self::Offered,
            (Self::Offered, CleanCloseEvent::RelayFinClean) => Self::Offered,
            (Self::Withdrawn, _)
            | (
                Self::Open | Self::Offered,
                CleanCloseEvent::EndedOtherwise
                | CleanCloseEvent::ConnectorTerminal
                | CleanCloseEvent::RefreshRefused,
            ) => Self::Withdrawn,
        }
    }

    pub(super) fn apply(&mut self, event: CleanCloseEvent) {
        *self = self.on_event(event);
    }

    /// A refresh for this terminal stream is evaluated on its merits.
    pub(super) const fn offered(self) -> bool {
        matches!(self, Self::Offered)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CleanCloseEvent::{ConnectorTerminal, EndedOtherwise, RefreshRefused, RelayFinClean},
        CleanCloseRefresh::{self, Offered, Open, Withdrawn},
    };
    use super::{CleanCloseFacts, PeerAdmissionAtClose, StreamTerminalCause};

    /// A consumer's clean close of a confirmed record stream.
    const CLEAN: CleanCloseFacts = CleanCloseFacts {
        relay_fin_published: true,
        record_stream: true,
        confirmed_once: true,
        authorization_failed: false,
        cause: None,
        peer_admission: PeerAdmissionAtClose::LiveOrLocal,
    };

    /// Each fact alone ends the offer; in particular an HTTP or filesystem
    /// stream is never offered, whatever its terminal.
    #[test]
    fn every_close_fact_is_required_for_the_offer() {
        assert_eq!(CLEAN.event(), RelayFinClean);
        for (what, facts) in [
            (
                "a RESET or an unpublished FIN",
                CleanCloseFacts {
                    relay_fin_published: false,
                    ..CLEAN
                },
            ),
            (
                "an HTTP or filesystem stream",
                CleanCloseFacts {
                    record_stream: false,
                    ..CLEAN
                },
            ),
            (
                "a stream never confirmed",
                CleanCloseFacts {
                    confirmed_once: false,
                    ..CLEAN
                },
            ),
            (
                "an authorization failure",
                CleanCloseFacts {
                    authorization_failed: true,
                    ..CLEAN
                },
            ),
            (
                "a cancelled peer admission",
                CleanCloseFacts {
                    peer_admission: PeerAdmissionAtClose::Cancelled,
                    ..CLEAN
                },
            ),
        ] {
            assert_eq!(facts.event(), EndedOtherwise, "{what}");
        }
    }

    /// Every typed cause, decided: only an unclassified close and the
    /// attribution-only `DelayedCredit` keep the offer.
    #[test]
    fn each_terminal_cause_keeps_or_withdraws_the_offer() {
        use StreamTerminalCause as Cause;
        for (cause, kept) in [
            (None, true),
            (Some(Cause::DelayedCredit), true),
            (Some(Cause::PeerMembershipExpired), false),
            (Some(Cause::QueueExhausted), false),
            (Some(Cause::PhysicalWriteTimeout), false),
            (Some(Cause::AdmissionLeaseExpired), false),
            (Some(Cause::PlannedDrain), false),
        ] {
            let event = CleanCloseFacts { cause, ..CLEAN }.event();
            assert_eq!(
                event,
                if kept { RelayFinClean } else { EndedOtherwise },
                "{cause:?}"
            );
            // A cancelled admission withdraws it whatever the cause.
            let cancelled = CleanCloseFacts {
                cause,
                peer_admission: PeerAdmissionAtClose::Cancelled,
                ..CLEAN
            };
            assert_eq!(cancelled.event(), EndedOtherwise, "{cause:?}");
        }
    }

    #[test]
    fn clean_close_transition_table() {
        // Every state against every event.
        let table = [
            (Open, RelayFinClean, Offered),
            (Open, EndedOtherwise, Withdrawn),
            (Open, ConnectorTerminal, Withdrawn),
            (Open, RefreshRefused, Withdrawn),
            (Offered, RelayFinClean, Offered),
            (Offered, EndedOtherwise, Withdrawn),
            (Offered, ConnectorTerminal, Withdrawn),
            (Offered, RefreshRefused, Withdrawn),
            (Withdrawn, RelayFinClean, Withdrawn),
            (Withdrawn, EndedOtherwise, Withdrawn),
            (Withdrawn, ConnectorTerminal, Withdrawn),
            (Withdrawn, RefreshRefused, Withdrawn),
        ];
        for (state, event, next) in table {
            assert_eq!(state.on_event(event), next, "{state:?} on {event:?}");
        }
        assert!(Offered.offered());
        assert!(!Open.offered() && !Withdrawn.offered());
        assert_eq!(CleanCloseRefresh::default(), Open);
    }
}
