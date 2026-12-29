//! Explicit lifecycle phase state machine for one supervised child process.

use tokio::sync::watch;

pub use crate::phase_state::{ChildPhase, ChildTransition, IllegalChildTransition};

/// The one published phase of a child, and the only way to change it.
///
/// Every holder shares one `watch` value.  Each writer applies exactly one
/// [`ChildPhase::on_event`] step to it; nothing else is ever done under the
/// channel, so readers sample a phase and never a half-applied one.
#[derive(Clone, Debug)]
pub struct PhaseCell(watch::Sender<ChildPhase>);

impl Default for PhaseCell {
    fn default() -> Self {
        Self::new()
    }
}

impl PhaseCell {
    /// Create a fresh phase cell starting at [`ChildPhase::Running`].
    #[must_use]
    pub fn new() -> Self {
        Self(watch::Sender::new(ChildPhase::Running))
    }

    /// Apply one transition.  Returns whether the phase changed.
    #[must_use]
    pub fn apply(&self, event: ChildTransition) -> bool {
        self.0
            .send_if_modified(|phase| match phase.on_event(event) {
                Ok(next) => {
                    *phase = next;
                    true
                }
                Err(IllegalChildTransition) => false,
            })
    }

    /// Ask for the child to end.  Idempotent.
    pub fn request_kill(&self) {
        let _ = self.apply(ChildTransition::KillRequested);
    }

    /// Read the current published phase.
    #[must_use]
    pub fn get(&self) -> ChildPhase {
        *self.0.borrow()
    }

    /// Subscribe to phase updates on the underlying `watch` channel.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<ChildPhase> {
        self.0.subscribe()
    }

    /// Resolves once a stop has been requested, whenever that was.
    pub async fn stop_requested(&self) {
        let mut phase = self.0.subscribe();
        let _ = phase.wait_for(|phase| phase.stop_requested()).await;
    }

    /// Resolves once the process has been reaped.
    pub async fn exited(&self) {
        let mut phase = self.0.subscribe();
        let _ = phase.wait_for(|phase| phase.is_exited()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{ChildPhase, ChildTransition, IllegalChildTransition, PhaseCell};

    const NATURAL: ChildPhase = ChildPhase::Exited {
        stop_requested: false,
    };
    const STOPPED: ChildPhase = ChildPhase::Exited {
        stop_requested: true,
    };

    #[test]
    fn every_legal_transition_reaches_the_phase_it_names() {
        use ChildTransition::{KillRequested, Reaped};
        assert_eq!(
            ChildPhase::Running.on_event(KillRequested),
            Ok(ChildPhase::KillRequested)
        );
        assert_eq!(ChildPhase::Running.on_event(Reaped), Ok(NATURAL));
        assert_eq!(ChildPhase::KillRequested.on_event(Reaped), Ok(STOPPED));
        // A kill asked for after a natural exit is remembered, so an I/O task
        // still waiting on an inherited pipe stops.
        assert_eq!(NATURAL.on_event(KillRequested), Ok(STOPPED));
    }

    #[test]
    fn a_repeated_request_and_a_second_reap_are_refused() {
        use ChildTransition::{KillRequested, Reaped};
        assert_eq!(
            ChildPhase::KillRequested.on_event(KillRequested),
            Err(IllegalChildTransition)
        );
        assert_eq!(STOPPED.on_event(KillRequested), Err(IllegalChildTransition));
        assert_eq!(NATURAL.on_event(Reaped), Err(IllegalChildTransition));
        assert_eq!(STOPPED.on_event(Reaped), Err(IllegalChildTransition));
    }

    #[test]
    fn exhaustive_transition_table_matches_specification() {
        let phases = [
            ChildPhase::Running,
            ChildPhase::KillRequested,
            NATURAL,
            STOPPED,
        ];
        let events = [ChildTransition::KillRequested, ChildTransition::Reaped];
        let expected = [
            (
                ChildPhase::Running,
                ChildTransition::KillRequested,
                Ok(ChildPhase::KillRequested),
            ),
            (ChildPhase::Running, ChildTransition::Reaped, Ok(NATURAL)),
            (
                ChildPhase::KillRequested,
                ChildTransition::KillRequested,
                Err(IllegalChildTransition),
            ),
            (
                ChildPhase::KillRequested,
                ChildTransition::Reaped,
                Ok(STOPPED),
            ),
            (NATURAL, ChildTransition::KillRequested, Ok(STOPPED)),
            (
                NATURAL,
                ChildTransition::Reaped,
                Err(IllegalChildTransition),
            ),
            (
                STOPPED,
                ChildTransition::KillRequested,
                Err(IllegalChildTransition),
            ),
            (
                STOPPED,
                ChildTransition::Reaped,
                Err(IllegalChildTransition),
            ),
        ];
        let mut checked = 0;
        for phase in phases {
            for event in events {
                let want = expected
                    .iter()
                    .find(|(p, e, _)| *p == phase && *e == event)
                    .expect("every (phase, event) pair is tabulated")
                    .2;
                assert_eq!(phase.on_event(event), want, "({phase:?}, {event:?})");
                checked += 1;
            }
        }
        assert_eq!(checked, phases.len() * events.len());
    }

    #[test]
    fn the_predicates_read_the_phase() {
        assert!(!ChildPhase::Running.stop_requested());
        assert!(!ChildPhase::Running.is_exited());
        assert!(ChildPhase::KillRequested.stop_requested());
        assert!(!ChildPhase::KillRequested.is_exited());
        assert!(!NATURAL.stop_requested());
        assert!(NATURAL.is_exited());
        assert!(STOPPED.stop_requested());
        assert!(STOPPED.is_exited());
    }

    #[test]
    fn the_cell_applies_one_step_and_reports_a_refusal_as_no_change() {
        let cell = PhaseCell::new();
        assert_eq!(cell.get(), ChildPhase::Running);
        assert!(cell.apply(ChildTransition::KillRequested));
        assert!(!cell.apply(ChildTransition::KillRequested));
        assert_eq!(cell.get(), ChildPhase::KillRequested);
        assert!(cell.apply(ChildTransition::Reaped));
        assert!(!cell.apply(ChildTransition::Reaped));
        assert_eq!(cell.get(), STOPPED);
    }

    #[tokio::test]
    async fn cell_waiters_resolve_on_transitions() {
        let cell = PhaseCell::default();
        let stopper = cell.clone();
        let reaper = cell.clone();
        let stop_wait = tokio::spawn(async move { stopper.stop_requested().await });
        let exit_wait = tokio::spawn(async move { reaper.exited().await });

        cell.request_kill();
        stop_wait.await.expect("stop waiter");
        assert_eq!(cell.get(), ChildPhase::KillRequested);

        assert!(cell.apply(ChildTransition::Reaped));
        exit_wait.await.expect("exit waiter");
        assert_eq!(cell.get(), STOPPED);
    }
}
