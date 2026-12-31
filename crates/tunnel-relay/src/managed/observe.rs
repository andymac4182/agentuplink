use super::{Event, Observer, Span, Stage};
use crate::observation::{Measurement, Operation, Outcome, Recorder};
use std::time::Duration;

impl<F: Fn(Measurement)> Observer for Recorder<F> {
    fn span(&self, stage: Stage) -> Span {
        match stage {
            Stage::Startup => {
                tracing::info_span!(target: "tunnel_relay", parent: None, "relay.startup")
            }
            Stage::Drain => {
                tracing::info_span!(target: "tunnel_relay", parent: None, "relay.drain")
            }
            Stage::Shutdown => tracing::info_span!(target: "tunnel_relay", "relay.shutdown"),
        }
    }

    fn event(&self, event: Event) {
        let lifecycle = |result, elapsed| {
            self.record(Measurement::Event(Operation::Lifecycle, result, elapsed, 0))
        };
        match event {
            Event::Active(elapsed) => lifecycle(Outcome::Active, elapsed),
            Event::Inactive => lifecycle(Outcome::Inactive, Duration::ZERO),
            Event::Terminating => lifecycle(Outcome::Terminating, Duration::ZERO),
            Event::StartupFailed(elapsed) => lifecycle(Outcome::Error, elapsed),
            Event::PeerRoutes {
                required,
                reachable,
                available,
            } => {
                tracing::info!(target: "tunnel_relay", required, reachable, available, "relay.peer_routes");
            }
            Event::Load { exits, streams } => self.record(Measurement::Active { exits, streams }),
            Event::Progress(sample) => tracing::info!(target: "tunnel_relay",
                initial=sample.initial, remaining=sample.remaining, idle=sample.idle, cut=sample.cut,
                "relay.drain.progress"),
            Event::Drained { report, complete } => {
                self.record(Measurement::Drain {
                    elapsed: report.elapsed,
                    idle: report.idle as u64,
                    cut: report.cut as u64,
                    complete,
                });
                if !complete {
                    tracing::warn!(target: "tunnel_relay", "relay.drain.incomplete");
                }
                tracing::info!(target: "tunnel_relay", idle=report.idle, cut=report.cut,
                    all_gone=report.all_gone, pending=report.peer_responses_pending,
                    failures=report.peer_writer_failures, "relay.drain.finished");
            }
            Event::Shutdown { elapsed, success } => {
                if !success {
                    tracing::error!(target: "tunnel_relay", "relay.termination.cleanup_failed");
                }
                lifecycle(
                    if success {
                        Outcome::Stop
                    } else {
                        Outcome::Error
                    },
                    elapsed,
                );
                self.record(Measurement::Active {
                    exits: 0,
                    streams: 0,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_cleanup_and_retired_load_are_both_reported() {
        let events = std::cell::RefCell::new(Vec::new());
        let observer = Recorder(|v| events.borrow_mut().push(v));
        observer.event(Event::Shutdown {
            elapsed: Duration::ZERO,
            success: false,
        });
        assert_eq!(
            *events.borrow(),
            [
                Measurement::Event(Operation::Lifecycle, Outcome::Error, Duration::ZERO, 0),
                Measurement::Active {
                    exits: 0,
                    streams: 0
                },
            ]
        );
    }
}
