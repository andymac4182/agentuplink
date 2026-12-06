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
//! [`CleanCloseRefresh::on_event`] is the only place the state changes.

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CleanCloseEvent {
    /// The relay ended a previously confirmed stream with its own FIN --
    /// queued, or held behind a rotation freeze -- with no authorization
    /// failure recorded.
    RelayFinClean,
    /// The stream became terminal any other way, or its clean FIN could not
    /// be published.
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
