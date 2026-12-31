use super::{Event, Observer};
use crate::observation::{Measurement, Operation, Outcome, Recorder};
use std::time::Duration;

impl<F: Fn(Measurement)> Observer for Recorder<F> {
    fn event(&mut self, change: Event<'_>) {
        let load = |exits, streams| self.record(Measurement::Active { exits, streams });
        let event = |op, outcome, ms| {
            self.record(Measurement::Event(
                op,
                outcome,
                Duration::from_millis(ms),
                0,
            ));
        };
        match change {
            Event::Ready { .. } => {
                load(1, 0);
                event(Operation::Exit, Outcome::Success, 0);
            }
            Event::Status(status) => load(1, status.streams as u64),
            Event::Disconnected { ready_ms, .. } => {
                load(0, 0);
                event(Operation::Exit, Outcome::Stop, ready_ms.unwrap_or(0));
            }
            Event::Backoff { delay_ms, .. } => {
                event(Operation::Reconnect, Outcome::Start, delay_ms)
            }
            Event::Reconnected { .. } => event(Operation::Reconnect, Outcome::Success, 0),
            Event::Stopped { .. } => load(0, 0),
            Event::RenewalRecovered { .. }
            | Event::IpcUnavailable { .. }
            | Event::Reconnecting { .. }
            | Event::ChildrenUnreaped { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measurements_omit_diagnostics_and_reset_load() {
        let events = std::cell::RefCell::new(Vec::new());
        let mut observer = Recorder(|v| events.borrow_mut().push(v));
        observer.event(Event::Disconnected {
            attempt: 1,
            sessions: 1,
            session_id: Some("opaque"),
            ready_ms: Some(3),
            code: "fixture",
            message: "sensitive",
        });
        observer.event(Event::Backoff {
            attempt: 1,
            sessions: 1,
            code: "fixture",
            message: "sensitive",
            delay_ms: 7,
        });
        assert_eq!(
            *events.borrow(),
            [
                Measurement::Active {
                    exits: 0,
                    streams: 0
                },
                Measurement::Event(Operation::Exit, Outcome::Stop, Duration::from_millis(3), 0),
                Measurement::Event(
                    Operation::Reconnect,
                    Outcome::Start,
                    Duration::from_millis(7),
                    0
                ),
            ]
        );
    }
}
