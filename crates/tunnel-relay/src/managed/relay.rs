use std::time::Duration;

use http::StatusCode;
use tokio::time::{Instant, MissedTickBehavior, interval, interval_at, timeout};
use tracing::Instrument;

use super::{Engine, Event, Gate, Generation, Limits, Observer, Stage};
use crate::{EmbeddedIngress, ExitDrainReport, RunningRelay};

impl Engine for Generation {
    type Route = EmbeddedIngress;

    fn route(&self, gate: Gate) -> EmbeddedIngress {
        self.ingress.clone().with_request_filter(move |parts| {
            gate.allows(&parts.method, parts.uri.path())
                .then_some(())
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)
        })
    }

    async fn monitor(&self, observer: &impl Observer) {
        let running = &self.relay.running;
        let stopped = running.shutdown_requested();
        tokio::pin!(stopped);
        let peers = running
            .peer_runtime()
            .and_then(|runtime| runtime.peer_readiness());
        let mut last = None;
        let mut tick = interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = &mut stopped => return,
                _ = tick.tick() => {
                    if let Some(ref peers) = peers {
                        let snapshot = peers.snapshot();
                        let counts = (snapshot.required_routes, snapshot.reachable_routes, snapshot.capacity_ready_routes);
                        if last != Some(counts) {
                            observer.event(Event::PeerRoutes {
                                required: counts.0, reachable: counts.1, available: counts.2,
                            });
                            last = Some(counts);
                        }
                    }
                    if let Ok(Ok(snapshot)) = timeout(Duration::from_secs(1), running.snapshot()).await {
                        observer.event(Event::Load {
                            exits: snapshot.sessions.len() as u64,
                            streams: snapshot.sessions.iter().map(|session| session.streams.len() as u64).sum(),
                        });
                    }
                }
            }
        }
    }

    async fn retire(self, limits: Limits, observer: &impl Observer) -> Result<(), &'static str> {
        let report = drain(&self.relay.running, limits, observer).await;
        observer.event(Event::Drained {
            report,
            complete: complete(report),
        });
        // Keep peer forwarding and accepted connections alive throughout the
        // drain. Even on timeout, consume the cluster wrapper, not just its
        // running relay, to join membership, peer, rekey and beacon tasks.
        let release = Instant::now();
        let result = timeout(
            limits.shutdown,
            self.relay
                .shutdown()
                .instrument(observer.span(Stage::Shutdown)),
        )
        .await
        .map_err(|_| "ordered cluster shutdown timed out")
        .and_then(|result| result.map_err(|_| "ordered cluster shutdown failed"));
        observer.event(Event::Shutdown {
            elapsed: release.elapsed(),
            success: result.is_ok(),
        });
        observer.event(Event::Load {
            exits: 0,
            streams: 0,
        });
        result
    }
}

fn complete(report: ExitDrainReport) -> bool {
    report.all_gone
        && report.peer_writer_failures == Some(0)
        && report.peer_responses_pending == Some(0)
}

async fn drain(
    running: &RunningRelay,
    limits: Limits,
    observer: &impl Observer,
) -> ExitDrainReport {
    let started = Instant::now();
    let drain = timeout(limits.drain_timeout(), running.drain_exits(limits.leave));
    tokio::pin!(drain);
    let every = Duration::from_secs(2);
    let mut progress = interval_at(started + every, every);
    progress.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last = None;
    loop {
        tokio::select! {
            biased;
            result = &mut drain => {
                if let Ok(Ok(report)) = result {
                    return report;
                }
                let sample = running.drain_progress().unwrap_or_default();
                return ExitDrainReport {
                    all_gone: false, idle: sample.idle, cut: sample.cut,
                    elapsed: started.elapsed(), peer_responses_pending: None,
                    peer_writer_failures: None,
                };
            }
            _ = progress.tick() => {
                if let Some(sample) = running.drain_progress()
                    && last != Some(sample)
                {
                    last = Some(sample);
                    observer.event(Event::Progress(sample));
                }
            }
        }
    }
}

#[test]
fn completion_requires_exit_and_peer_confirmation() {
    let report = ExitDrainReport {
        all_gone: true,
        idle: 1,
        cut: 2,
        elapsed: Duration::ZERO,
        peer_responses_pending: Some(0),
        peer_writer_failures: Some(0),
    };
    assert!(complete(report));
    assert!(!complete(ExitDrainReport {
        all_gone: false,
        ..report
    }));
    assert!(!complete(ExitDrainReport {
        peer_responses_pending: None,
        ..report
    }));
    assert!(!complete(ExitDrainReport {
        peer_writer_failures: Some(1),
        ..report
    }));
    assert!(!complete(ExitDrainReport {
        peer_responses_pending: Some(1),
        ..report
    }));
}
