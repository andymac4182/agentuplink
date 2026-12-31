use super::*;

fn synthetic_pinned_device_snapshot() -> crate::credentials::PinnedCredentials {
    let key = rcgen::KeyPair::generate().expect("synthetic device key");
    let certificate = rcgen::CertificateParams::default()
        .self_signed(&key)
        .expect("synthetic device certificate");
    let certificate_pem = certificate.pem();
    crate::credentials::PinnedCredentials::from_pem(
        certificate_pem.as_bytes(),
        key.serialize_pem().as_bytes(),
        certificate_pem.as_bytes(),
    )
    .expect("pin synthetic device snapshot")
}

#[test]
fn provider_credentials_are_fresh_per_attempt_and_pinned_before_transport() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let extensions =
        crate::ClientExtensions::default().with_device_credential_provider(move || {
            observed.fetch_add(1, Ordering::Relaxed);
            Some(synthetic_pinned_device_snapshot())
        });
    let mut config = ConnectConfig::default();
    config.connection.device_auth = crate::DeviceAuth::KeyProof;

    let (first, first_extensions) =
        prepare_attempt_credentials(&config, &extensions).expect("first provider snapshot");
    let (second, second_extensions) =
        prepare_attempt_credentials(&config, &extensions).expect("rotated provider snapshot");
    let first = first.credentials.pinned.expect("first snapshot pinned");
    let second = second.credentials.pinned.expect("second snapshot pinned");

    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert_ne!(
        first, second,
        "each fresh attempt must pin its provider result"
    );
    assert!(first_extensions.device_credentials.is_none());
    assert!(second_extensions.device_credentials.is_none());
}

#[test]
fn missing_provider_credentials_are_redacted_and_retryable() {
    let extensions = crate::ClientExtensions::default().with_device_credential_provider(|| None);
    let mut config = ConnectConfig::default();
    config.connection.device_auth = crate::DeviceAuth::KeyProof;
    let error = prepare_attempt_credentials(&config, &extensions)
        .expect_err("a missing snapshot fails the attempt closed");
    assert!(error.retryable());
    let message = error.to_string();
    assert!(message.contains("device credential provider"));
    assert!(!message.contains("credentials unavailable"));
    assert!(!message.contains("BEGIN PRIVATE KEY"));
}

/// E1-65: `abandon()` is both requests in one message, so no schedule
/// of the supervisor's thread can see the first without the second.
#[tokio::test]
async fn abandon_is_two_stop_requests_in_one_message() {
    use futures_util::FutureExt as _;

    let (handle, mut source) = StopChannel::new();
    assert!(source.recv().now_or_never().is_none(), "nothing asked yet");
    handle.abandon();
    assert!(source.recv().now_or_never().is_some(), "the stop");
    assert!(
        source.recv().now_or_never().is_some(),
        "the request that abandons it, with no second send"
    );
    assert!(source.recv().now_or_never().is_none(), "and no third");

    // A dropped `recv` loses nothing: the owed request is still there.
    handle.abandon();
    drop(source.recv());
    assert!(source.recv().now_or_never().is_some());
    assert!(source.recv().now_or_never().is_some());
    assert!(source.recv().now_or_never().is_none());

    // `request()` is still exactly one, and after it one more is the
    // second.
    handle.request();
    assert!(source.recv().now_or_never().is_some());
    assert!(source.recv().now_or_never().is_none());
    handle.request();
    assert!(source.recv().now_or_never().is_some());
    assert!(source.recv().now_or_never().is_none());

    // An ordered stop already waiting, then an abandon: three requests,
    // of which the supervisor needs two.
    handle.request();
    handle.abandon();
    for _ in 0..3 {
        assert!(source.recv().now_or_never().is_some());
    }
    assert!(source.recv().now_or_never().is_none());

    // Every handle dropped is one request, once.
    drop(handle);
    assert!(source.recv().now_or_never().is_some());
    assert!(source.recv().now_or_never().is_none());
}

fn snapshot_of(phase: &str) -> Box<crate::supervisor_ipc::SessionStatus> {
    Box::new(crate::supervisor_ipc::SessionStatus {
        phase: phase.to_owned(),
        session_id: Some("session".to_owned()),
        ..crate::supervisor_ipc::SessionStatus::default()
    })
}

fn every_supervisor_phase() -> Vec<SupervisorPhase> {
    vec![
        SupervisorPhase::Starting,
        SupervisorPhase::Connecting { retry: Some(3) },
        SupervisorPhase::Ready {
            retry: Some(3),
            session: Some(snapshot_of("active")),
        },
        SupervisorPhase::SessionStopping {
            retry: Some(3),
            session: Some(snapshot_of("active")),
        },
        SupervisorPhase::Backoff {
            attempt: 4,
            delay_ms: 250,
        },
        SupervisorPhase::ShuttingDown { attempt: Some(4) },
    ]
}

fn every_supervisor_event() -> Vec<SupervisorEvent> {
    vec![
        SupervisorEvent::ConnectStarted,
        SupervisorEvent::SessionReady,
        SupervisorEvent::SessionSnapshot(snapshot_of("draining")),
        SupervisorEvent::SessionEnding,
        SupervisorEvent::BackoffStarted {
            attempt: 5,
            delay_ms: 500,
        },
        SupervisorEvent::Shutdown,
    ]
}

/// The supervisor phase's whole transition table: each legal transition
/// lands on the stated phase, and every other pair is refused.
#[test]
fn supervisor_phase_transition_table_is_exact() {
    let expected = |phase: &SupervisorPhase, event: &SupervisorEvent| match (phase, event) {
        (SupervisorPhase::Starting, SupervisorEvent::ConnectStarted) => {
            Some(SupervisorPhase::Connecting { retry: None })
        }
        (SupervisorPhase::Backoff { .. }, SupervisorEvent::ConnectStarted) => {
            Some(SupervisorPhase::Connecting { retry: Some(4) })
        }
        (SupervisorPhase::Connecting { .. }, SupervisorEvent::SessionReady) => {
            Some(SupervisorPhase::Ready {
                retry: Some(3),
                session: None,
            })
        }
        (SupervisorPhase::Ready { .. }, SupervisorEvent::SessionSnapshot(_)) => {
            Some(SupervisorPhase::Ready {
                retry: Some(3),
                session: Some(snapshot_of("draining")),
            })
        }
        (SupervisorPhase::Connecting { .. }, SupervisorEvent::SessionEnding) => {
            Some(SupervisorPhase::SessionStopping {
                retry: Some(3),
                session: None,
            })
        }
        (SupervisorPhase::Ready { .. }, SupervisorEvent::SessionEnding) => {
            Some(SupervisorPhase::SessionStopping {
                retry: Some(3),
                session: Some(snapshot_of("active")),
            })
        }
        (
            SupervisorPhase::Connecting { .. } | SupervisorPhase::SessionStopping { .. },
            SupervisorEvent::BackoffStarted { .. },
        ) => Some(SupervisorPhase::Backoff {
            attempt: 5,
            delay_ms: 500,
        }),
        (SupervisorPhase::Starting, SupervisorEvent::Shutdown) => {
            Some(SupervisorPhase::ShuttingDown { attempt: None })
        }
        (
            SupervisorPhase::Connecting { .. }
            | SupervisorPhase::Ready { .. }
            | SupervisorPhase::SessionStopping { .. },
            SupervisorEvent::Shutdown,
        ) => Some(SupervisorPhase::ShuttingDown { attempt: Some(3) }),
        (SupervisorPhase::Backoff { .. }, SupervisorEvent::Shutdown) => {
            Some(SupervisorPhase::ShuttingDown { attempt: Some(4) })
        }
        _ => None,
    };
    let mut legal = 0;
    for phase in every_supervisor_phase() {
        for event in every_supervisor_event() {
            let outcome = phase.on_event(event.clone());
            match expected(&phase, &event) {
                Some(next) => {
                    legal += 1;
                    assert_eq!(outcome, Ok(next), "{phase:?} on {event:?}");
                }
                None => assert_eq!(
                    outcome,
                    Err(IllegalSupervisorTransition {
                        from: phase.state(),
                        event: event.clone(),
                    }),
                    "{phase:?} must refuse {event:?}"
                ),
            }
        }
    }
    assert_eq!(legal, 13, "the table has exactly thirteen transitions");
}

/// What the supervisor published before the phase was an enum: the
/// field assignments each call site made by hand. Kept as the reference
/// the projection must reproduce byte for byte.
fn legacy_publication(
    status: &mut crate::supervisor_ipc::SupervisorStatus,
    event: &SupervisorEvent,
) {
    match event {
        SupervisorEvent::ConnectStarted => {
            // `retry` was the attempt the previous backoff published.
            let retry = status.attempt.filter(|_| status.state == "backoff");
            status.state = "connecting".to_owned();
            status.attempt = retry;
            status.retry_delay_ms = None;
            status.session = None;
        }
        SupervisorEvent::SessionReady => status.state = "ready".to_owned(),
        SupervisorEvent::SessionSnapshot(session) => {
            status.session = Some((**session).clone());
        }
        SupervisorEvent::SessionEnding => status.state = "stopping".to_owned(),
        SupervisorEvent::BackoffStarted { attempt, delay_ms } => {
            status.state = "backoff".to_owned();
            status.attempt = Some(*attempt);
            status.retry_delay_ms = Some(*delay_ms);
            status.session = None;
        }
        SupervisorEvent::Shutdown => {
            status.state = "stopping".to_owned();
            // The one deliberate departure from the hand-set fields,
            // which left an interrupted backoff's delay in place
            // (M6-C278 item 6).
            status.retry_delay_ms = None;
            status.session = None;
        }
    }
}

/// Every path the supervisor loop can take publishes, after each step,
/// exactly the bytes the hand-set fields used to, except that a shutdown
/// clears the retry delay.
#[test]
fn supervisor_phase_publishes_the_same_status_bytes_as_before() {
    use SupervisorEvent::{
        BackoffStarted, ConnectStarted, SessionEnding, SessionReady, SessionSnapshot, Shutdown,
    };
    let backoff = |attempt| BackoffStarted {
        attempt,
        delay_ms: 125 * u64::from(attempt),
    };
    let paths: Vec<Vec<SupervisorEvent>> = vec![
        // Credentials could not be pinned.
        vec![Shutdown],
        // A session, stopped in order.
        vec![
            ConnectStarted,
            SessionReady,
            SessionSnapshot(snapshot_of("active")),
            SessionSnapshot(snapshot_of("draining")),
            SessionEnding,
            Shutdown,
        ],
        // A stop request as the attempt completed.
        vec![ConnectStarted, SessionEnding, Shutdown],
        // A session that closed before its first snapshot, then retries
        // that fail before ready, then a stop during the backoff.
        vec![
            ConnectStarted,
            SessionReady,
            SessionEnding,
            backoff(1),
            ConnectStarted,
            backoff(2),
            Shutdown,
        ],
        // A lost session, a successful retry, and a terminal failure.
        vec![
            ConnectStarted,
            SessionReady,
            SessionSnapshot(snapshot_of("active")),
            SessionEnding,
            backoff(1),
            ConnectStarted,
            SessionReady,
            SessionSnapshot(snapshot_of("active")),
            SessionEnding,
            Shutdown,
        ],
        // A terminal failure of the first attempt.
        vec![ConnectStarted, Shutdown],
    ];
    for path in paths {
        let mut phase = SupervisorPhase::Starting;
        let mut published = crate::supervisor_ipc::SupervisorStatus::default();
        phase.project(&mut published);
        let mut legacy = crate::supervisor_ipc::SupervisorStatus {
            state: "starting".to_owned(),
            ..crate::supervisor_ipc::SupervisorStatus::default()
        };
        assert_eq!(
            serde_json::to_string(&published).expect("status"),
            serde_json::to_string(&legacy).expect("status")
        );
        for event in &path {
            phase = phase
                .on_event(event.clone())
                .unwrap_or_else(|illegal| panic!("{illegal:?} in {path:?}"));
            phase.project(&mut published);
            legacy_publication(&mut legacy, event);
            assert_eq!(
                serde_json::to_string(&published).expect("status"),
                serde_json::to_string(&legacy).expect("status"),
                "after {event:?} in {path:?}"
            );
        }
    }
}

/// M6-C278 item 6: `retry_delay_ms` is reported only while the state is
/// `backoff`.  A stop during a backoff ends the wait, so the stopping
/// supervisor reports no delay; it still reports the attempt.
#[test]
fn a_stop_during_backoff_reports_no_retry_delay() {
    let stopped = SupervisorPhase::Backoff {
        attempt: 4,
        delay_ms: 250,
    }
    .on_event(SupervisorEvent::Shutdown)
    .expect("a backoff accepts shutdown");
    let mut status = crate::supervisor_ipc::SupervisorStatus::default();
    stopped.project(&mut status);
    assert_eq!(status.state, "stopping");
    assert_eq!(status.attempt, Some(4));
    assert_eq!(status.retry_delay_ms, None);
}

/// The delay is reported in `backoff` and in no other state, whichever
/// phase and event produced it.
#[test]
fn retry_delay_is_reported_only_in_backoff() {
    let mut phases = every_supervisor_phase();
    for phase in every_supervisor_phase() {
        for event in every_supervisor_event() {
            phases.extend(phase.on_event(event));
        }
    }
    for phase in phases {
        let mut status = crate::supervisor_ipc::SupervisorStatus::default();
        phase.project(&mut status);
        assert_eq!(
            status.retry_delay_ms.is_some(),
            status.state == "backoff",
            "{phase:?}"
        );
    }
}

/// The phase fields of the status answer, pinned as literal JSON.
#[test]
fn supervisor_phase_status_json_is_pinned() {
    let published = |phase: &SupervisorPhase| {
        let mut status = crate::supervisor_ipc::SupervisorStatus::default();
        phase.project(&mut status);
        let value = serde_json::to_value(&status).expect("status");
        format!(
            r#"{{"state":{},"attempt":{},"retry_delay_ms":{},"session":{}}}"#,
            value["state"],
            value["attempt"],
            value["retry_delay_ms"],
            if value["session"].is_null() {
                "null".to_owned()
            } else {
                value["session"]["phase"].to_string()
            }
        )
    };
    let pinned = [
        r#"{"state":"starting","attempt":null,"retry_delay_ms":null,"session":null}"#,
        r#"{"state":"connecting","attempt":3,"retry_delay_ms":null,"session":null}"#,
        r#"{"state":"ready","attempt":3,"retry_delay_ms":null,"session":"active"}"#,
        r#"{"state":"stopping","attempt":3,"retry_delay_ms":null,"session":"active"}"#,
        r#"{"state":"backoff","attempt":4,"retry_delay_ms":250,"session":null}"#,
        r#"{"state":"stopping","attempt":4,"retry_delay_ms":null,"session":null}"#,
    ];
    for (phase, pinned) in every_supervisor_phase().iter().zip(pinned) {
        assert_eq!(published(phase), pinned, "{phase:?}");
    }
    let mut status = crate::supervisor_ipc::SupervisorStatus::default();
    SupervisorPhase::Backoff {
        attempt: 4,
        delay_ms: 250,
    }
    .project(&mut status);
    assert_eq!(
        serde_json::to_string(&status).expect("status"),
        concat!(
            r#"{"pid":0,"state":"backoff","device_id":"","sessions":0,"attempt":4,"#,
            r#""retry_delay_ms":250,"last_error_code":null,"#,
            r#""certificate_expires_at_unix":null,"rotation_policy":{"interval_seconds":0,"#,
            r#""handshake_timeout_seconds":0,"overlap_seconds":0},"exports":[],"#,
            r#""session":null,"ipc":{"requests_served":0,"peers_refused":0,"#,
            r#""bad_requests":0,"disconnects_requested":0},"socket_receive_timeouts":0}"#
        )
    );
}

/// The refusal rate bound's whole transition table.
#[test]
fn refusal_rate_transition_table_is_exact() {
    let at = tokio::time::Instant::now();
    let later = at + std::time::Duration::from_secs(2);
    let cooling = RefusalRate::Cooling { printed_at: at };
    let holding = RefusalRate::Holding { printed_at: at };
    let printed = |refusals_changed| RefusalRateEvent::Printed {
        now: later,
        refusals_changed,
    };
    let withheld = |refusals_unprinted| RefusalRateEvent::Withheld { refusals_unprinted };
    let restarted = RefusalRate::Cooling { printed_at: later };
    let table = [
        (RefusalRate::Unlimited, printed(true), Ok(restarted)),
        (
            RefusalRate::Unlimited,
            printed(false),
            Ok(RefusalRate::Unlimited),
        ),
        (
            RefusalRate::Unlimited,
            withheld(false),
            Ok(RefusalRate::Unlimited),
        ),
        (
            RefusalRate::Unlimited,
            withheld(true),
            Err(HeldWithoutWindow),
        ),
        (cooling, printed(true), Ok(restarted)),
        (cooling, printed(false), Ok(cooling)),
        (cooling, withheld(false), Ok(cooling)),
        (cooling, withheld(true), Ok(holding)),
        (holding, printed(true), Ok(restarted)),
        (holding, printed(false), Ok(cooling)),
        (holding, withheld(false), Ok(cooling)),
        (holding, withheld(true), Ok(holding)),
    ];
    for (from, event, expected) in table {
        assert_eq!(from.on_event(event), expected, "{from:?} on {event:?}");
    }
    assert_eq!(RefusalRate::Unlimited.printed_at(), None);
    assert_eq!(cooling.printed_at(), Some(at));
    assert_eq!(holding.printed_at(), Some(at));
    assert!(holding.holding() && !cooling.holding() && !RefusalRate::Unlimited.holding());
}

fn m7c167_ready_status() -> crate::ConnectionStatus {
    crate::ConnectionStatus {
        phase: "active".to_owned(),
        session_id: Some("session".to_owned()),
        control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
        ..crate::ConnectionStatus::default()
    }
}

fn m7c167_ready() -> crate::Readiness {
    crate::Readiness::Ready(crate::SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    })
}

fn goaway_count(status: &crate::ConnectionStatus) -> Option<u64> {
    status.open_refusals_sent.get("GOAWAY")
}

/// M7-C167 review: a refusal storm does not flood `--json`.  1,000
/// refusals inside one second print at most two `connect-status` events,
/// and the last carries the final count before the session ends.
#[tokio::test(start_paused = true)]
async fn m7c167_a_refusal_storm_prints_at_most_two_status_events_per_second() {
    use tunnel_protocol::open_refusal;

    let initial = m7c167_ready_status();
    let (status_tx, mut status_rx) = tokio::sync::watch::channel(initial.clone());
    let (ready_tx, mut ready_rx) = tokio::sync::watch::channel(m7c167_ready());
    status_rx.borrow_and_update();
    ready_rx.borrow_and_update();
    let mut emitter = ConnectStatusEmitter::new(&initial);
    let mut events: Vec<(tokio::time::Instant, crate::ConnectionStatus)> = Vec::new();
    let started = tokio::time::Instant::now();
    let closed_at = std::cell::Cell::new(None);

    let producer = async {
        let mut refusals = crate::OpenRefusalCounts::default();
        for _ in 0..1_000 {
            refusals.record(open_refusal::CONNECTOR_DRAINING);
            status_tx.send_modify(|status| status.open_refusals_sent = refusals);
            tokio::time::advance(std::time::Duration::from_micros(900)).await;
        }
        // Well past the trailing event, in small steps so the time an
        // event is printed is measured, then the session ends.
        for _ in 0..200 {
            tokio::time::advance(std::time::Duration::from_millis(10)).await;
        }
        closed_at.set(Some(tokio::time::Instant::now()));
        ready_tx
            .send(crate::Readiness::Closed {
                reason: "synthetic close".to_owned(),
            })
            .expect("watch receiver alive");
    };
    let watch = watch_session(
        std::future::pending(),
        &mut ready_rx,
        &mut status_rx,
        &mut emitter,
        |_| {},
        |status| events.push((tokio::time::Instant::now(), status.clone())),
    );
    let (end, ()) = tokio::join!(watch, producer);
    assert!(matches!(end, SessionWatchEnd::Closed(_)), "{end:?}");

    assert!(
        (1..=2).contains(&events.len()),
        "a storm of 1,000 refusals printed {} events",
        events.len()
    );
    let (last_at, last) = events.last().expect("an event");
    assert_eq!(
        goaway_count(last),
        Some(1_000),
        "the last event has the final count"
    );
    // The producer advances in 10 ms steps, and the event is printed at
    // the step after the deadline passes; allow a few steps.
    assert!(
        *last_at <= started + REFUSAL_STATUS_INTERVAL + std::time::Duration::from_millis(50),
        "the final count is printed by the trailing event, not only at the end: {:?} after start",
        *last_at - started
    );
    assert!(Some(*last_at) < closed_at.get());
}

/// M7-C167 re-review: a change to a field other than the counts is never
/// delayed by the refusal rate bound.  A count at 0 ms is printed, a count
/// at 100 ms is held back, and a generation change at 200 ms must be
/// printed at 200 ms carrying the latest counts, leaving nothing for a
/// trailing event at 1 s.
#[tokio::test(start_paused = true)]
async fn m7c167_a_non_count_change_is_printed_at_once_inside_the_refusal_window() {
    use tunnel_protocol::open_refusal;

    let initial = m7c167_ready_status();
    let (status_tx, mut status_rx) = tokio::sync::watch::channel(initial.clone());
    let (ready_tx, mut ready_rx) = tokio::sync::watch::channel(m7c167_ready());
    status_rx.borrow_and_update();
    ready_rx.borrow_and_update();
    let mut emitter = ConnectStatusEmitter::new(&initial);
    let mut events: Vec<(std::time::Duration, crate::ConnectionStatus)> = Vec::new();
    let started = tokio::time::Instant::now();
    let step = std::time::Duration::from_millis(10);
    // The watch sees a publication within a couple of producer steps.
    let promptly = 3 * step;
    let generation_at = std::cell::Cell::new(None);

    let producer = async {
        let mut refusals = crate::OpenRefusalCounts::default();
        refusals.record(open_refusal::CONNECTOR_DRAINING);
        status_tx.send_modify(|status| status.open_refusals_sent = refusals);
        for _ in 0..10 {
            tokio::time::advance(step).await;
        }
        refusals.record(open_refusal::CONNECTOR_DRAINING);
        status_tx.send_modify(|status| status.open_refusals_sent = refusals);
        for _ in 0..10 {
            tokio::time::advance(step).await;
        }
        generation_at.set(Some(tokio::time::Instant::now() - started));
        status_tx.send_modify(|status| status.active_generation = Some(2));
        // Past where a trailing event would fall (about 1 s).
        for _ in 0..120 {
            tokio::time::advance(step).await;
        }
        ready_tx
            .send(crate::Readiness::Closed {
                reason: "synthetic close".to_owned(),
            })
            .expect("watch receiver alive");
    };
    let watch = watch_session(
        std::future::pending(),
        &mut ready_rx,
        &mut status_rx,
        &mut emitter,
        |_| {},
        |status| events.push((tokio::time::Instant::now() - started, status.clone())),
    );
    let (end, ()) = tokio::join!(watch, producer);
    assert!(matches!(end, SessionWatchEnd::Closed(_)), "{end:?}");

    let summary: Vec<_> = events
        .iter()
        .map(|(at, status)| (*at, goaway_count(status), status.active_generation))
        .collect();
    assert_eq!(events.len(), 2, "events: {summary:?}");
    let (first_at, first) = &events[0];
    assert!(*first_at < promptly, "events: {summary:?}");
    assert_eq!(goaway_count(first), Some(1));
    let (second_at, second) = &events[1];
    let generation_at = generation_at.get().expect("generation published");
    assert_eq!(generation_at, 20 * step);
    assert!(
        *second_at >= generation_at && *second_at < generation_at + promptly,
        "the generation change was delayed: {summary:?}"
    );
    assert_eq!(second.active_generation, Some(2));
    assert_eq!(
        goaway_count(second),
        Some(2),
        "it carries the latest counts"
    );
}

/// M7-C167 review: counts published together with the end of the session
/// (a readiness close or a stop request) are printed before the watch
/// returns, even while the rate bound is holding them back.
#[tokio::test(start_paused = true)]
async fn m7c167_the_final_refusal_count_is_printed_when_the_session_ends() {
    use tunnel_protocol::open_refusal;

    for ending in ["closed", "stop"] {
        let initial = m7c167_ready_status();
        let (status_tx, mut status_rx) = tokio::sync::watch::channel(initial.clone());
        let (ready_tx, mut ready_rx) = tokio::sync::watch::channel(m7c167_ready());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        status_rx.borrow_and_update();
        ready_rx.borrow_and_update();
        let mut emitter = ConnectStatusEmitter::new(&initial);
        let mut events: Vec<crate::ConnectionStatus> = Vec::new();

        let producer = async {
            let mut refusals = crate::OpenRefusalCounts::default();
            refusals.record(open_refusal::CONNECTOR_DRAINING);
            status_tx.send_modify(|status| status.open_refusals_sent = refusals);
            for _ in 0..10 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
            }
            // Inside the rate bound: this count is held back, and the
            // session ends in the same instant.
            refusals.record(open_refusal::CONNECTOR_DRAINING);
            status_tx.send_modify(|status| status.open_refusals_sent = refusals);
            if ending == "closed" {
                ready_tx
                    .send(crate::Readiness::Closed {
                        reason: "relay GOAWAY".to_owned(),
                    })
                    .expect("watch receiver alive");
            } else {
                stop_tx.send(()).expect("stop receiver alive");
            }
        };
        let stop = async move {
            if stop_rx.await.is_err() {
                // No stop request in this case.
                std::future::pending::<()>().await;
            }
            Ok(StopRequest::Terminate)
        };
        let watch = watch_session(
            stop,
            &mut ready_rx,
            &mut status_rx,
            &mut emitter,
            |_| {},
            |status| events.push(status.clone()),
        );
        let (end, ()) = tokio::join!(watch, producer);
        match ending {
            "closed" => assert!(matches!(end, SessionWatchEnd::Closed(_)), "{end:?}"),
            _ => assert!(matches!(end, SessionWatchEnd::Stop(Ok(_))), "{end:?}"),
        }
        assert_eq!(
            events.first().and_then(goaway_count),
            Some(1),
            "{ending}: the first count opens the rate window"
        );
        assert_eq!(
            events.last().and_then(goaway_count),
            Some(2),
            "{ending}: the final count was not printed ({} events)",
            events.len()
        );
    }
}

/// M7-C167: a first new refusal count emits a status event. Split from
/// the binary's `m7c167_connect_status_reports_open_refusals_by_fixed_code_with_a_stable_schema`
/// when the emitter moved here (E1-07); that test keeps the schema half.
#[test]
fn m7c167_a_first_new_refusal_count_emits_a_status_event() {
    use tunnel_protocol::open_refusal;

    let mut status = crate::ConnectionStatus {
        session_id: Some("session".to_owned()),
        control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
        ..crate::ConnectionStatus::default()
    };
    let before = status.clone();
    status
        .open_refusals_sent
        .record(open_refusal::CONNECTOR_DRAINING);
    assert!(
        ConnectStatusEmitter::new(&before).observe(&status, tokio::time::Instant::now()),
        "a first new refusal count emits a connect-status event"
    );
}

/// The first compression problem of a kind prints one event. Repeats and
/// ordinary traffic print none.
#[test]
fn a_first_compression_problem_emits_one_status_event() {
    let status = crate::ConnectionStatus {
        session_id: Some("session".to_owned()),
        control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
        ..crate::ConnectionStatus::default()
    };
    let mut emitter = ConnectStatusEmitter::new(&status);
    type Count = fn(&mut crate::HttpBodyZstdCounts) -> &mut u64;
    let steps: [(Count, bool); 12] = [
        (|counts| &mut counts.streams_on, false),
        (|counts| &mut counts.misses_over_ratio, false),
        (|counts| &mut counts.untried_short_chunks, false),
        (|counts| &mut counts.markers_not_selected, true),
        (|counts| &mut counts.markers_not_selected, false),
        (|counts| &mut counts.markers_unknown, true),
        (|counts| &mut counts.corrupt_records, true),
        (|counts| &mut counts.corrupt_records, false),
        (|counts| &mut counts.local_failures, true),
        (|counts| &mut counts.misses_compressor_failed, true),
        (|counts| &mut counts.bad_headers, true),
        (|counts| &mut counts.not_negotiated_records, true),
    ];
    let mut current = status;
    for (step, (count, printed)) in steps.into_iter().enumerate() {
        *count(&mut current.http_body_zstd) += 1;
        assert_eq!(
            emitter.observe(&current, tokio::time::Instant::now()),
            printed,
            "step {step}"
        );
    }
}

/// The first socket whose algorithm could not be changed prints one
/// event. Ordinary decisions print none.
#[test]
fn a_first_failed_algorithm_change_emits_one_status_event() {
    let mut current = crate::ConnectionStatus {
        session_id: Some("session".to_owned()),
        control_local_addr: Some("127.0.0.1:1".parse().expect("address")),
        tcp_start: Some(crate::TcpStartCounts::default()),
        ..crate::ConnectionStatus::default()
    };
    let mut emitter = ConnectStatusEmitter::new(&current);
    for (sets_failed, reno, printed) in [(0, 1, false), (1, 1, true), (2, 2, false)] {
        let counts = current.tcp_start.as_mut().expect("counts");
        counts.sets_failed = sets_failed;
        counts.reno = reno;
        let now = tokio::time::Instant::now();
        assert_eq!(emitter.observe(&current, now), printed, "{sets_failed}");
    }
}

// ---------------------------------------------- bounded stop-path waits
//
// Every wait on the stop path goes through `bounded`, with the next stop
// request as its competitor. These drive the three waits the review
// named with a synthetic stop request, because reaching them in a real
// process needs a relay (and, for the reap, a live MCP session). They
// prove the waits' own logic and bounds; that `run` calls them
// is source-read (M6-C23).

/// A stop request that fires after `delay`.
async fn stop_after(delay: std::time::Duration) -> Result<StopRequest, SupervisorError> {
    tokio::time::sleep(delay).await;
    Ok(StopRequest::Interrupt)
}

async fn never_stops() -> Result<StopRequest, SupervisorError> {
    std::future::pending().await
}

/// A second signal during the reap wait exits 130 promptly, even while
/// a child is still "running" and the 5 s bound is far away.
#[tokio::test]
async fn a_second_stop_during_the_reap_wait_exits_cancelled_promptly() {
    let started = std::time::Instant::now();
    let error = wait_for_supervised_children(
        || 1,
        stop_after(std::time::Duration::from_millis(50)),
        Some(StopRequest::Terminate),
    )
    .await
    .expect_err("a second stop request must abandon the reap wait");
    assert_eq!(error.exit_code(), 130);
    assert!(
        error
            .message
            .contains("SIGINT received during the orderly stop SIGTERM began"),
        "{}",
        error.message
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "the second stop request must end the wait at once, not at its {SUPERVISED_CHILD_REAP_BOUND:?} bound"
    );
}

/// A reap wait that runs out its bound reports how many children are
/// still running, so the caller can say so, instead of returning as if
/// they were reaped.
#[tokio::test]
async fn a_timed_out_reap_wait_reports_the_unreaped_count() {
    let unreaped = wait_for_supervised_children_within(
        || 2,
        std::time::Duration::from_millis(50),
        never_stops(),
        None,
    )
    .await
    .expect("a timed-out reap wait is not an error");
    assert_eq!(unreaped, 2);
    let reaped = wait_for_supervised_children_within(
        || 0,
        std::time::Duration::from_millis(50),
        never_stops(),
        None,
    )
    .await
    .expect("reaped");
    assert_eq!(reaped, 0);
}

/// A drain that never completes still ends within its bound, as 130.
#[tokio::test]
async fn a_stop_whose_join_hangs_exits_cancelled_within_the_bound() {
    let started = std::time::Instant::now();
    let error = join_after_stop(
        std::future::pending::<()>(),
        std::time::Duration::from_millis(100),
        never_stops(),
        StopRequest::Terminate,
    )
    .await
    .expect_err("a join that never completes must time out");
    assert_eq!(error.exit_code(), 130);
    assert!(
        error.message.contains("did not complete within"),
        "{}",
        error.message
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

/// And a second stop request ends that hung join at once, long before
/// its bound.
#[tokio::test]
async fn a_second_stop_during_a_hung_join_exits_cancelled_promptly() {
    let started = std::time::Instant::now();
    let error = join_after_stop(
        std::future::pending::<()>(),
        std::time::Duration::from_secs(60),
        stop_after(std::time::Duration::from_millis(50)),
        StopRequest::Terminate,
    )
    .await
    .expect_err("a second stop request must abandon the join");
    assert_eq!(error.exit_code(), 130);
    assert!(
        error
            .message
            .contains("SIGINT received during the orderly stop"),
        "{}",
        error.message
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

/// The default derivation: 10 s handshake plus 30 s overlap.
#[test]
fn the_stop_join_bound_is_the_handshake_deadline_plus_the_overlap() {
    let config = ConnectConfig {
        rotation: tunnel_core::RotationConfig::default(),
        ..ConnectConfig::default()
    };
    assert_eq!(stop_join_bound(&config), std::time::Duration::from_secs(40));
}

#[test]
fn closed_session_preserves_the_supervisor_error() {
    let error = closed_session_error("closed: owner busy".to_owned(), Err(ClientError::OwnerBusy));
    assert_eq!(error.code(), "OWNER_BUSY");
    assert!(!error.retryable);
    assert!(
        error
            .message
            .contains("stop it before starting another session")
    );
}

#[test]
fn closed_session_falls_back_only_after_a_clean_stop() {
    let error = closed_session_error("stopped".to_owned(), Ok(()));
    assert_eq!(error.code(), "SESSION_CLOSED");
    assert!(error.retryable);
    assert_eq!(error.message, "stopped");
}

/// IN-09: an exhausted recovery episode must report its typed cause even
/// when the connector's channels have already stopped.
///
/// The supervisor publishes `Readiness::Closed` with the typed reason and
/// then returns, dropping both watch senders at once, so the CLI's select
/// loop can observe a stopped status publisher in the same poll as the
/// retained terminal readiness.  This drops the publisher *before* the
/// terminal is consulted -- the exact ordering that made a loaded sweep
/// report `SUPERVISOR_FAILED` for an episode that had really exhausted
/// its third attempt -- and requires the typed diagnostic to survive.
#[test]
fn stopped_status_publisher_still_reports_the_typed_terminal_cause() {
    let terminal = concat!(
        "retained recovery failed: control socket closed during retained recovery; ",
        "recovery_trigger=data_reader_closed; recovery_role=active; ",
        "recovery_generation=1; recovery_attempt=3"
    );
    let (readiness_tx, mut readiness) = tokio::sync::watch::channel(crate::Readiness::Connecting);
    readiness_tx
        .send(crate::Readiness::Closed {
            reason: terminal.to_owned(),
        })
        .expect("the supervisor publishes its typed terminal readiness");
    // The publisher stops before the caller classifies the failure.
    drop(readiness_tx);

    let reason = retained_closed_reason(&mut readiness)
        .expect("a stopped publisher must not erase the retained terminal cause");
    assert_eq!(reason, terminal);

    // Joining the already-finished supervisor normally yields its own
    // typed error, which is the same retained-recovery cause.
    let joined = closed_session_error(
        reason.clone(),
        Err(ClientError::Transport {
            scope: "retained recovery",
            detail: concat!(
                "control socket closed during retained recovery; ",
                "recovery_trigger=data_reader_closed; recovery_role=active; ",
                "recovery_generation=1; recovery_attempt=3"
            )
            .to_owned(),
        }),
    );
    assert_eq!(joined.code(), "TRANSPORT_ERROR");
    assert!(joined.message.contains("recovery_attempt=3"));
    assert!(
        joined
            .message
            .contains("recovery_trigger=data_reader_closed")
    );

    // A supervisor that was already reaped reports a clean stop, and the
    // retained reason is then the diagnostic itself.
    let reaped = closed_session_error(reason, Ok(()));
    assert_eq!(reaped.code(), "SESSION_CLOSED");
    assert!(reaped.message.contains("recovery_attempt=3"));

    for error in [joined, reaped] {
        assert_ne!(error.code(), "SUPERVISOR_FAILED");
        assert!(!error.message.contains("status publisher stopped"));
    }
}

/// The generic supervisor failure is still the right answer when the
/// connector stopped without ever publishing a terminal reason, so the
/// fix above cannot invent a typed cause for a panicked supervisor.
#[test]
fn stopped_publisher_without_a_terminal_reason_stays_a_supervisor_failure() {
    let (readiness_tx, mut readiness) = tokio::sync::watch::channel(crate::Readiness::Connecting);
    readiness_tx
        .send(crate::Readiness::Stopping)
        .expect("a non-terminal readiness is published");
    drop(readiness_tx);
    assert!(retained_closed_reason(&mut readiness).is_none());
}

// ------------------------------------------------ reconnect (M6-C23)

fn policy(initial_ms: u64, max_ms: u64, max_attempts: u32) -> ReconnectPolicy {
    ReconnectPolicy::new(
        &crate::ReconnectConfig {
            enabled: true,
            initial_delay_ms: initial_ms,
            max_delay_ms: max_ms,
            max_attempts,
        },
        false,
        Tolerance::default(),
    )
}

/// The classification docs/runtime.md publishes, cause by cause. A
/// change to any arm must change this table and the document together.
#[test]
fn reconnect_classification_matches_the_documented_table() {
    use ReconnectClass::{OwnerBusy, Retryable, RetryableAtMax, Terminal, Violation};
    let table = [
        (Cause::InvalidInvocation, Terminal),
        (Cause::ConfigError, Terminal),
        (Cause::InvalidConfig, Terminal),
        (Cause::CredentialError, Terminal),
        (Cause::AuthorizationStale, Retryable),
        (Cause::TransportError, Retryable),
        (Cause::SessionClosed, Retryable),
        (Cause::DeadlineExceeded, Retryable),
        (Cause::OwnerBusy, OwnerBusy),
        (Cause::ResourceExhausted, Retryable),
        (Cause::Cancelled, Terminal),
        (Cause::ProtocolError, Violation),
        (Cause::ProtocolUnsupported, Terminal),
        (Cause::SupervisorFailed, Terminal),
        (Cause::SignalError, Terminal),
        (Cause::RelayUntrusted, RetryableAtMax),
        (Cause::TlsVersionUnsupported, RetryableAtMax),
    ];
    for (cause, class) in table {
        assert_eq!(cause.reconnect_class(), class, "{cause:?}");
    }
    // A TLS certificate refusal is a credential error, so terminal.
    let refused = SupervisorError::from_client(ClientError::TlsRefused("synthetic"));
    assert_eq!(refused.cause.reconnect_class(), Terminal);
    assert!(!refused.retryable);
}

/// M6-C895: a violation ends `connect` only before its first session.
/// 33 of 20,000 exits had stayed away for good after a relay's restart.
#[test]
fn a_relay_that_stops_in_order_holds_up_no_return() {
    let policy = policy(1_000, 60_000, 0);
    let now = tokio::time::Instant::now();
    let ready = Some(std::time::Duration::from_secs(5));
    let mut state = ReconnectState::default();
    let mut attempts = |stopped: bool| {
        if stopped {
            state.relay_stopped();
        }
        match state.decide(&policy, Cause::TransportError, ready, now, 0) {
            ReconnectDecision::Retry { attempt, .. } => attempt,
            ReconnectDecision::Exit => panic!("a retry"),
        }
    };
    assert_eq!([true, true, true].map(&mut attempts), [1, 1, 1]);
    assert_eq!([false, false, true].map(&mut attempts), [2, 3, 1]);
    // The loop tells the two by the message of the error.
    for scope in [crate::RELAY_STOPPING_SCOPE, crate::RELAY_LET_GO_SCOPE] {
        let detail = "control socket closed".to_owned();
        let error = SupervisorError::from_client(ClientError::Transport { scope, detail });
        assert!(error.message.contains(scope), "{}", error.message);
    }
    // One that was let go comes back at once, if it comes back at all.
    let delay = std::time::Duration::from_secs(1);
    let let_go = ReconnectDecision::Retry { attempt: 1, delay }.at_once(u64::MAX);
    assert!(matches!(
        let_go,
        ReconnectDecision::Retry { attempt: 1, delay } if delay < crate::LET_GO_SPREAD
    ));
    assert_eq!(ReconnectDecision::Exit.at_once(0), ReconnectDecision::Exit);
}

#[test]
fn a_device_that_has_served_comes_back_after_a_violation() {
    let published = policy(1_000, 60_000, 0);
    let mut unattended = published;
    unattended.tolerance.resilience = Resilience::Unattended;
    let now = tokio::time::Instant::now();
    let at_max = |attempt| ReconnectDecision::Retry {
        attempt,
        delay: std::time::Duration::from_secs(30),
    };
    let mut state = ReconnectState::default();
    let mut decide = |policy, cause, ready| state.decide(policy, cause, ready, now, 0);
    assert_eq!(
        decide(&published, Cause::ProtocolError, None),
        ReconnectDecision::Exit
    );
    assert_eq!(decide(&unattended, Cause::ProtocolError, None), at_max(1));
    // A session that was ready and then met one, and the attempts after.
    let ready = Some(std::time::Duration::from_secs(1));
    assert_eq!(decide(&published, Cause::ProtocolError, ready), at_max(2));
    assert_eq!(decide(&published, Cause::ProtocolError, None), at_max(3));
    // What the relay states about the version or this device stands.
    for policy in [&published, &unattended] {
        for cause in [Cause::ProtocolUnsupported, Cause::CredentialError] {
            assert_eq!(decide(policy, cause, None), ReconnectDecision::Exit);
        }
    }
}

/// M6-C895: a relay of another version, met after a good session, says so
/// in its WELCOME or in its close.  Both end the exit.  A WELCOME had been
/// taken for a violation, which a device that has served retries for good.
#[tokio::test]
async fn a_relay_of_another_version_ends_a_reconnect_both_ways() {
    use futures_util::SinkExt as _;
    use tokio_tungstenite::tungstenite::{
        Message,
        protocol::{CloseFrame, frame::coding::CloseCode},
    };
    let welcome = |major: u16| {
        let text = serde_json::json!({
            "type": "WELCOME",
            "message_id": "welcome",
            "reply_to": "hello",
            "session_id": "session",
            "epoch": "1",
            "protocol_major": major,
            "protocol_minor": 0,
            "generation": "1",
            "connection_id": "connection",
            "attachment_ticket": "ticket",
            "max_frame_payload": 65_536,
            "max_control_message": 32_768,
            "heartbeat_interval_ms": "15000",
            "heartbeat_timeout_ms": "45000",
        });
        Message::Text(text.to_string().into())
    };
    let close = Message::Close(Some(CloseFrame {
        code: CloseCode::from(tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE),
        reason: tunnel_protocol::CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON.into(),
    }));
    let answer = async |answer: Message| {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (relay, exit) = tokio::join!(
            async {
                let (stream, _) = listener.accept().await.unwrap();
                let mut relay = tokio_tungstenite::accept_async(stream).await.unwrap();
                relay.send(answer).await.unwrap();
                relay
            },
            async {
                let stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let stream = tunnel_tcp_start::TcpStart::default().wrap(stream);
                let stream = tokio_tungstenite::MaybeTlsStream::Plain(stream);
                let opened = tokio_tungstenite::client_async(format!("ws://{address}"), stream);
                opened.await.unwrap().0
            }
        );
        let result =
            tunnel_exit_core::receive_welcome_stream(exit, "hello", &CancellationToken::new())
                .await
                .map_err(ClientError::from);
        drop(relay);
        result
    };
    // The control: the same WELCOME of this version is taken.
    let taken = answer(welcome(tunnel_exit_core::PROTOCOL_MAJOR)).await;
    assert!(taken.is_ok(), "{taken:?}");

    let mut unattended = policy(1_000, 60_000, 0);
    unattended.tolerance.resilience = Resilience::Unattended;
    let now = tokio::time::Instant::now();
    for refusal in [welcome(tunnel_exit_core::PROTOCOL_MAJOR + 1), close] {
        let error = answer(refusal).await.expect_err("another version");
        let error = SupervisorError::from_client(error);
        assert_eq!(error.cause, Cause::ProtocolUnsupported);
        assert_eq!(error.code(), "PROTOCOL_ERROR");
        assert!(!error.retryable);
        for policy in [&policy(1_000, 60_000, 0), &unattended] {
            let mut state = ReconnectState::default();
            let ready = Some(std::time::Duration::from_secs(60));
            let lost = state.decide(policy, Cause::TransportError, ready, now, 0);
            assert!(matches!(lost, ReconnectDecision::Retry { .. }), "{lost:?}");
            assert_eq!(
                state.decide(policy, error.cause, None, now, 0),
                ReconnectDecision::Exit
            );
        }
    }
}

/// Review round 2, item 2: an endpoint whose certificate this client
/// cannot validate, and a key-proof terminator without TLS 1.3, say
/// nothing about the device. For an unattended host they are retried
/// under their own codes with the delay at the policy's maximum from
/// the first attempt; `connect` keeps the terminal classification and
/// the codes it has published.
#[test]
fn an_untrusted_relay_is_retried_at_the_maximum_only_for_an_unattended_host() {
    let policy = policy(1_000, 60_000, 0);
    let now = tokio::time::Instant::now();
    for (error, code, published, published_code) in [
        (
            ClientError::RelayUntrusted("the relay's certificate was refused: synthetic"),
            "RELAY_UNTRUSTED",
            Cause::CredentialError,
            "CREDENTIAL_ERROR",
        ),
        (
            ClientError::TlsVersionUnsupported,
            "TLS_VERSION_UNSUPPORTED",
            Cause::ProtocolUnsupported,
            "PROTOCOL_ERROR",
        ),
    ] {
        let message = error.to_string();
        let unattended = Resilience::Unattended.classify(SupervisorError::from_client(error));
        assert_eq!(unattended.code(), code);
        assert!(unattended.retryable);
        assert_eq!(unattended.message, message);
        assert_eq!(
            unattended.cause.reconnect_class(),
            ReconnectClass::RetryableAtMax
        );
        let mut state = ReconnectState::default();
        for attempt in 1..=3 {
            for random in [0, 1, 29_999, u64::MAX] {
                let delay = policy.delay_at_max(random);
                assert!((30_000..=60_000).contains(&delay.as_millis()), "{delay:?}");
            }
            assert_eq!(
                state.decide(&policy, unattended.cause, None, now, 0),
                ReconnectDecision::Retry {
                    attempt,
                    delay: std::time::Duration::from_secs(30),
                },
                "attempt {attempt} waits at the maximum, not at 1 s doubling"
            );
        }
        // The profile's own limit still ends it, under its own code.
        let mut limited = ReconnectState::default();
        let two = self::policy(1_000, 60_000, 2);
        for _ in 0..2 {
            assert!(matches!(
                limited.decide(&two, unattended.cause, None, now, 0),
                ReconnectDecision::Retry { .. }
            ));
        }
        assert_eq!(
            limited.decide(&two, unattended.cause, None, now, 0),
            ReconnectDecision::Exit
        );

        let published_error = Resilience::Published.classify(SupervisorError {
            cause: unattended.cause,
            message: message.clone(),
            retryable: true,
        });
        assert_eq!(published_error.cause, published);
        assert_eq!(published_error.code(), published_code);
        assert!(!published_error.retryable);
        assert_eq!(published_error.message, message);
        assert_eq!(
            ReconnectState::default().decide(&policy, published_error.cause, None, now, 0),
            ReconnectDecision::Exit,
            "connect ends at once, as published"
        );
    }
    // Neither host retries the relay's refusal of this device.
    for resilience in [Resilience::Published, Resilience::Unattended] {
        let refused = resilience.classify(SupervisorError::from_client(ClientError::TlsRefused(
            "synthetic",
        )));
        assert_eq!(refused.cause, Cause::CredentialError);
        assert_eq!(refused.cause.reconnect_class(), ReconnectClass::Terminal);
    }
}

/// `OWNER_BUSY` on a fresh process's first attempt is another
/// connector: exit `7` at once, as before. After this process's own
/// session ended it is that session's lease, retried -- but only inside
/// the window.
#[test]
fn a_stale_lease_owner_busy_retry_waits_at_most_its_own_ceiling() {
    let policy = policy(1_000, 60_000, 0);
    let lost = tokio::time::Instant::now();
    // Two runs of the same history, at the two ends of the jitter.
    for random in [0, u64::MAX] {
        let mut state = ReconnectState::default();
        // The session ends; the first retry is the ordinary one.
        assert_eq!(
            state.decide(
                &policy,
                Cause::TransportError,
                Some(std::time::Duration::from_secs(5)),
                lost,
                random
            ),
            ReconnectDecision::Retry {
                attempt: 1,
                delay: policy.delay(1, random)
            }
        );
        // Refusals 2 to 8: the ordinary ceilings are 2, 4, 8, 16, 32, 60
        // and 60 s; the held one never passes 5 s and keeps its floor.
        for attempt in 2..=8u32 {
            let at = lost + std::time::Duration::from_secs(u64::from(attempt) * 4);
            let ceiling = policy.ceiling(attempt).min(OWNER_BUSY_RETRY_CEILING);
            let ReconnectDecision::Retry {
                attempt: got,
                delay,
            } = state.decide(&policy, Cause::OwnerBusy, None, at, random)
            else {
                panic!("OWNER_BUSY inside the window is retried");
            };
            assert_eq!(got, attempt);
            assert!(
                ceiling / 2 <= delay && delay <= ceiling,
                "{attempt}: {delay:?}"
            );
            if random == 0 {
                assert_eq!(delay, ceiling / 2, "{attempt}: jitter floor");
            }
        }
        assert_eq!(
            policy.ceiling(8).min(OWNER_BUSY_RETRY_CEILING),
            OWNER_BUSY_RETRY_CEILING
        );
        // Any other retryable cause at the same count keeps the ordinary
        // delay: the ceiling is `OWNER_BUSY`'s alone.
        let at = lost + std::time::Duration::from_secs(40);
        assert_eq!(
            state.decide(&policy, Cause::TransportError, None, at, random),
            ReconnectDecision::Retry {
                attempt: 9,
                delay: policy.delay(9, random)
            }
        );
        assert!(policy.delay(9, random) >= std::time::Duration::from_secs(30));
    }
}

#[test]
fn owner_busy_never_ends_a_device_that_has_served() {
    let policy = policy(1_000, 60_000, 0);
    let start = tokio::time::Instant::now();
    let mut fresh = ReconnectState::default();
    assert_eq!(
        fresh.decide(&policy, Cause::OwnerBusy, None, start, 0),
        ReconnectDecision::Exit
    );

    let mut state = ReconnectState::default();
    let lost = start;
    assert!(matches!(
        state.decide(
            &policy,
            Cause::TransportError,
            Some(std::time::Duration::from_secs(5)),
            lost,
            0
        ),
        ReconnectDecision::Retry { attempt: 1, .. }
    ));
    assert!(matches!(
        state.decide(
            &policy,
            Cause::OwnerBusy,
            None,
            lost + std::time::Duration::from_secs(30),
            0
        ),
        ReconnectDecision::Retry { attempt: 2, .. }
    ));
    assert_eq!(
        state.decide(
            &policy,
            Cause::OwnerBusy,
            None,
            lost + std::time::Duration::from_secs(30) + OWNER_BUSY_RECONNECT_WINDOW,
            0
        ),
        ReconnectDecision::Retry {
            attempt: 3,
            delay: policy.delay_at_max(0)
        }
    );
}

/// LOSS-09: an exit that could not reach the relay for long waits up to a
/// minute between attempts.  Its first refusal then came more than a
/// minute after its session, and ended it for good.
#[test]
fn the_first_refusal_after_a_long_outage_does_not_end_an_exit() {
    let policy = policy(1_000, 60_000, 0);
    let lost = tokio::time::Instant::now();
    let mut state = ReconnectState::default();
    let mut decide = |cause, ready, after_s| {
        let at = lost + std::time::Duration::from_secs(after_s);
        state.decide(&policy, cause, ready, at, u64::MAX)
    };
    let ready = Some(std::time::Duration::from_secs(5));
    decide(Cause::TransportError, ready, 0);
    for after_s in [1, 3, 7, 15, 31, 63, 123, 183] {
        decide(Cause::TransportError, None, after_s);
    }
    // The lease of its own session may be what refuses it, so it asks
    // often, although it was once unable to dial.
    for (cause, after_s) in [
        (Cause::OwnerBusy, 243),
        (Cause::OwnerBusy, 248),
        (Cause::TransportError, 253),
        (Cause::OwnerBusy, 302),
    ] {
        let decision = decide(cause, None, after_s);
        let ReconnectDecision::Retry { delay, .. } = decision else {
            panic!("{cause:?} after {after_s} s: {decision:?}");
        };
        assert_eq!(
            delay <= OWNER_BUSY_RETRY_CEILING,
            cause == Cause::OwnerBusy,
            "{cause:?} after {after_s} s: {delay:?}"
        );
    }
    // Somebody else has the place, and may give it up one day.
    let ReconnectDecision::Retry { delay, .. } = decide(Cause::OwnerBusy, None, 303) else {
        panic!("a device that has served stays");
    };
    assert!(delay > OWNER_BUSY_RETRY_CEILING, "{delay:?}");
}

/// Refused for longer than the window, it asks seldom.  Once it has served
/// again, the next refusal is about that session, and it asks often.
#[test]
fn a_new_session_ends_the_count_of_busy_refusals() {
    let policy = policy(1_000, 60_000, 0);
    let start = tokio::time::Instant::now();
    let mut state = ReconnectState::default();
    let mut wait = |cause, ready: Option<u64>, after_s| {
        let at = start + std::time::Duration::from_secs(after_s);
        let ready = ready.map(std::time::Duration::from_secs);
        match state.decide(&policy, cause, ready, at, 0) {
            ReconnectDecision::Retry { delay, .. } => delay,
            ReconnectDecision::Exit => panic!("a device that has served stays"),
        }
    };
    wait(Cause::TransportError, Some(5), 0);
    wait(Cause::OwnerBusy, None, 1);
    assert_eq!(wait(Cause::OwnerBusy, None, 61), policy.max / 2);
    wait(Cause::TransportError, Some(5), 100);
    assert!(wait(Cause::OwnerBusy, None, 101) <= OWNER_BUSY_RETRY_CEILING);
}

/// A relay that 20,000 exits returned to at once registered some whose
/// attempt had just run out of time.  They were refused as busy more than
/// a minute after their session, and ended for good.
#[test]
fn owner_busy_is_retried_after_an_attempt_that_may_have_registered() {
    let policy = policy(1_000, 60_000, 0);
    let mut state = ReconnectState::default();
    let lost = tokio::time::Instant::now();
    let mut decide = |cause, hello_sent, after_s| {
        let at = lost + std::time::Duration::from_secs(after_s);
        if hello_sent {
            state.may_have_registered(cause, at);
        }
        state.decide(&policy, cause, None, at, 0)
    };
    for (cause, hello_sent, after_s) in [
        (Cause::TransportError, true, 0),
        (Cause::DeadlineExceeded, true, 70),
        (Cause::OwnerBusy, true, 85),
        // Neither being refused nor failing to reach the relay moves the
        // window: a second process would then retry for good.
        (Cause::TransportError, false, 120),
        (Cause::OwnerBusy, true, 144),
    ] {
        let decision = decide(cause, hello_sent, after_s);
        assert!(
            matches!(decision, ReconnectDecision::Retry { .. }),
            "{cause:?} after {after_s} s: {decision:?}"
        );
    }
    assert_eq!(decide(Cause::OwnerBusy, true, 145), ReconnectDecision::Exit);
}

/// A second process for a device that is connected already is refused as
/// busy, and now and then cannot dial.  With no startup grace the first
/// refusal ends it, whatever failed before.
#[test]
fn failed_dials_never_open_the_owner_busy_window() {
    let policy = policy(1_000, 60_000, 0);
    let mut state = ReconnectState::default();
    let start = tokio::time::Instant::now();
    for after_s in (0..300).step_by(5) {
        let at = start + std::time::Duration::from_secs(after_s);
        let dial = state.decide(&policy, Cause::TransportError, None, at, 0);
        assert!(matches!(dial, ReconnectDecision::Retry { .. }), "{dial:?}");
        assert_eq!(
            state.decide(&policy, Cause::OwnerBusy, None, at, 0),
            ReconnectDecision::Exit
        );
    }
}

/// Review round 2, item 1: a process started again right after its
/// predecessor was killed meets the predecessor's owner lease, which the
/// relay holds for up to about 30 s. With the startup grace that
/// `OWNER_BUSY` is retried, with the ordinary backoff, until 60 s after
/// the supervisor started; after that it is terminal as before. Without
/// the grace the first one is terminal.
#[test]
fn owner_busy_is_retried_during_the_startup_grace_when_the_host_asks() {
    let tolerant = ReconnectPolicy {
        tolerance: Tolerance {
            owner_busy_startup_grace: true,
            ..Tolerance::default()
        },
        ..policy(1_000, 60_000, 0)
    };
    let start = tokio::time::Instant::now();
    let started = || ReconnectState {
        started: Some(start),
        ..ReconnectState::default()
    };

    let mut state = started();
    // The ordinary backoff: 1 s, 2 s, 4 s ceilings, not the maximum.
    for (attempt, after_s, ceiling_ms) in [(1, 0, 1_000), (2, 20, 2_000), (3, 59, 4_000)] {
        let decision = state.decide(
            &tolerant,
            Cause::OwnerBusy,
            None,
            start + std::time::Duration::from_secs(after_s),
            u64::MAX,
        );
        assert_eq!(
            decision,
            ReconnectDecision::Retry {
                attempt,
                delay: tolerant.delay(attempt, u64::MAX)
            },
            "{after_s} s after the start"
        );
        assert!(tolerant.ceiling(attempt).as_millis() == ceiling_ms);
    }
    // The grace is measured from the start, not from the first refusal.
    assert_eq!(
        state.decide(
            &tolerant,
            Cause::OwnerBusy,
            None,
            start + OWNER_BUSY_STARTUP_GRACE,
            0
        ),
        ReconnectDecision::Exit,
        "another connector holds the device: terminal once the grace is over"
    );

    // Off, the first refusal ends the supervisor.
    assert_eq!(
        started().decide(&policy(1_000, 60_000, 0), Cause::OwnerBusy, None, start, 0),
        ReconnectDecision::Exit
    );
    // Reconnect off wins over the grace.
    let off = ReconnectPolicy {
        enabled: false,
        ..tolerant
    };
    assert_eq!(
        started().decide(&off, Cause::OwnerBusy, None, start, 0),
        ReconnectDecision::Exit
    );
}

/// Review round 2, item 9: an unattended host's first retry is drawn
/// from `[0, max(initial, 5 s)]`, capped at the policy's maximum, so the
/// devices of a restarted relay do not come back within the same half
/// second. Later retries, and `connect`'s first, are unchanged.
#[test]
fn the_first_retry_of_an_unattended_host_is_spread_over_five_seconds() {
    let unattended = |initial_ms, max_ms| ReconnectPolicy {
        tolerance: Tolerance {
            resilience: Resilience::Unattended,
            ..Tolerance::default()
        },
        ..policy(initial_ms, max_ms, 0)
    };
    let default = unattended(1_000, 60_000);
    assert_eq!(default.delay(1, 0).as_millis(), 0);
    assert_eq!(default.delay(1, 5_000).as_millis(), 5_000);
    assert_eq!(default.delay(1, 5_001).as_millis(), 0);
    assert_eq!(default.delay(1, 2_499).as_millis(), 2_499);
    for random in [0, 1, 4_999, 5_000, 123_456_789, u64::MAX] {
        assert!(default.delay(1, random).as_millis() <= 5_000);
        // From the second retry on: equal jitter, as published.
        for attempt in 2..=8 {
            assert_eq!(
                default.delay(attempt, random),
                policy(1_000, 60_000, 0).delay(attempt, random),
                "attempt {attempt}"
            );
        }
    }
    // A slower profile keeps its own, wider, window; a maximum below
    // five seconds caps it.
    assert_eq!(
        unattended(20_000, 60_000).delay(1, 20_000).as_millis(),
        20_000
    );
    assert_eq!(unattended(20_000, 60_000).delay(1, 20_001).as_millis(), 0);
    assert_eq!(unattended(100, 800).delay(1, 800).as_millis(), 800);
    assert_eq!(unattended(100, 800).delay(1, 801).as_millis(), 0);
    // `connect` is unchanged: [500, 1000] for the default policy.
    let published = policy(1_000, 60_000, 0);
    assert_eq!(published.delay(1, 0).as_millis(), 500);
    assert_eq!(published.delay(1, 500).as_millis(), 1_000);
    // A shorter delay starts after a relay's retry hint.
    let mut state = ReconnectState::default();
    assert_eq!(
        state
            .decide(
                &default,
                Cause::TransportError,
                None,
                tokio::time::Instant::now(),
                0
            )
            .honouring(Some(std::time::Duration::from_secs(1))),
        ReconnectDecision::Retry {
            attempt: 1,
            delay: std::time::Duration::from_secs(1)
        }
    );
}

/// A relay that sent everyone away is not asked again sooner because the
/// network changed at the same time.
#[tokio::test(start_paused = true)]
async fn a_new_network_does_not_shorten_the_wait_a_relay_asked_for() {
    let second = std::time::Duration::from_secs(1);
    for (asked, expected) in [(0, 2), (5, 5)] {
        let reconnect_now = ReconnectNow::default();
        let began = tokio::time::Instant::now();
        let woken = reconnect_now.waiting.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        let fresh = tokio::time::sleep(second * 2);
        let retry = retry_when_fresh(fresh, began + second * asked, &reconnect_now);
        tokio::select! {
            () = woken => {}
            never = retry => match never {},
        }
        assert_eq!(began.elapsed(), second * expected);
    }
}

#[test]
fn a_move_ends_both_rows_of_failures() {
    let policy = policy(1_000, 60_000, 0);
    let now = tokio::time::Instant::now();
    let mut state = ReconnectState::default();
    let second = Some(std::time::Duration::from_secs(1));
    for ready in [None, None, None, second, second, second] {
        state.decide(&policy, Cause::TransportError, ready, now, 0);
    }
    // On a train: a session of a second, and then the next network.
    state.moved();
    for (ready, attempt) in [(second, 1), (None, 2)] {
        assert_eq!(
            state.decide(&policy, Cause::TransportError, ready, now, 0),
            ReconnectDecision::Retry {
                attempt,
                delay: policy.delay(1, 0)
            }
        );
    }
}

#[test]
fn a_host_that_moved_is_told_from_a_path_that_failed() {
    let ended = |scope: &'static str| {
        let detail = scope.to_owned();
        SupervisorError::from_client(ClientError::Transport { scope, detail })
    };
    for scope in [crate::NETWORK_CHANGED, crate::HOST_SLEPT] {
        let error = ended(scope);
        assert!(error.host_moved() && error.retryable, "{error}");
    }
    assert!(!ended("control read").host_moved());
    assert!(!SupervisorError::from_client(ClientError::OwnerBusy).host_moved());
}

/// Everyone who is refused at once has to come back spread out.
#[test]
fn a_retry_hint_keeps_the_jitter() {
    let policy = ReconnectPolicy::new(
        &crate::ReconnectConfig::default(),
        false,
        Tolerance::default(),
    );
    let now = tokio::time::Instant::now();
    let mut starts = std::collections::BTreeMap::<u128, u32>::new();
    for device in 0..10_000 {
        let decision = ReconnectState::default()
            .decide(&policy, Cause::TransportError, None, now, device * 7_919)
            .honouring(Some(std::time::Duration::from_secs(1)));
        let ReconnectDecision::Retry { delay, .. } = decision else {
            panic!("not retried");
        };
        *starts.entry(delay.as_millis() / 100).or_default() += 1;
    }
    let busiest = starts.values().max().unwrap();
    assert!(*busiest < 2_500, "in one tenth of a second: {starts:?}");
    assert_eq!(starts.first_key_value().unwrap().0, &15);
}

#[test]
fn a_connection_limit_retry_hint_comes_before_the_backoff() {
    // M6-C194 (a): the default policy's first delay is 500..=1000 ms; a
    // relay at its connection limit asks for 1000 ms, so the retry never
    // comes sooner.
    let policy = ReconnectPolicy::new(
        &crate::ReconnectConfig::default(),
        false,
        Tolerance::default(),
    );
    let now = tokio::time::Instant::now();
    let error = SupervisorError::from_client(ClientError::ConnectionLimit {
        retry_after_ms: 1_000,
    });
    assert_eq!(error.cause, Cause::TransportError);
    assert!(error.retryable);
    for random in [0, 1, 250, u64::MAX] {
        let mut state = ReconnectState::default();
        let decision = state
            .decide(&policy, error.cause, None, now, random)
            .honouring(
                ClientError::ConnectionLimit {
                    retry_after_ms: 1_000,
                }
                .retry_after(),
            );
        let ReconnectDecision::Retry { delay, .. } = decision else {
            panic!("a CONNECTION_LIMIT refusal was not retried");
        };
        assert!(
            delay >= std::time::Duration::from_millis(1_000),
            "{delay:?}"
        );
    }
    let mut state = ReconnectState::default();
    let ReconnectDecision::Retry { delay, .. } = state
        .decide(&policy, error.cause, None, now, 0)
        .honouring(Some(std::time::Duration::from_secs(7)))
    else {
        panic!("not retried");
    };
    assert_eq!(delay, std::time::Duration::from_millis(7_500));
    // A delay that is longer already is what the relay asked for.
    let waiting = || ReconnectDecision::Retry {
        attempt: 4,
        delay: std::time::Duration::from_secs(5),
    };
    assert_eq!(
        waiting().honouring(Some(std::time::Duration::from_secs(1))),
        waiting()
    );
    // No hint, no change.
    let mut state = ReconnectState::default();
    let ReconnectDecision::Retry { delay, .. } = state
        .decide(&policy, error.cause, None, now, 0)
        .honouring(None)
    else {
        panic!("not retried");
    };
    assert_eq!(delay, std::time::Duration::from_millis(500));
}

/// Second E1 review, item 7: `ReconnectNow` ends a wait in progress and
/// nothing else -- a request made while nothing waits is not kept for
/// the next backoff.
#[tokio::test(start_paused = true)]
async fn reconnect_now_wakes_a_wait_in_progress_and_is_not_remembered() {
    let host = ReconnectNow::default();
    // Nothing waits: dropped.
    host.request();
    let woken = host.waiting.notified();
    tokio::pin!(woken);
    woken.as_mut().enable();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(3600), &mut woken)
            .await
            .is_err(),
        "a request before the wait began must not end it"
    );
    host.clone().request();
    tokio::time::timeout(std::time::Duration::from_millis(1), &mut woken)
        .await
        .expect("a request during the wait ends it");
}

struct RequestOnBackoff {
    reconnect_now: ReconnectNow,
    backoffs: u32,
}

impl Observer for RequestOnBackoff {
    fn event(&mut self, event: Event<'_>) {
        if matches!(event, Event::Backoff { .. }) {
            self.backoffs += 1;
            self.reconnect_now.request();
        }
    }
}

/// The host may request a reconnect synchronously from the published
/// backoff. The first retry uses the explicit equal-jitter floor here, so
/// a lost notification would leave this test waiting for thirty seconds.
#[tokio::test]
async fn reconnect_now_from_published_backoff_starts_the_next_attempt_promptly() {
    let host = ReconnectNow::default();
    let mut observer = RequestOnBackoff {
        reconnect_now: host.clone(),
        backoffs: 0,
    };
    let (_handle, mut source) = StopChannel::new();
    let mut stop = Stops {
        source: &mut source,
        disconnect: None,
    };
    let retry_policy = policy(60_000, 60_000, 0);
    let delay = retry_policy.delay(1, 0);
    assert_eq!(delay, std::time::Duration::from_secs(30));

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        wait_for_backoff(&mut stop, &host, delay, || {
            observer.event(Event::Backoff {
                attempt: 1,
                sessions: 0,
                code: "TRANSPORT_ERROR",
                message: "synthetic",
                delay_ms: millis(delay),
            });
        }),
    )
    .await
    .expect("a published backoff request must wake promptly")
    .expect("the synthetic backoff must not stop");

    assert!(matches!(result, BackoffWait::Retry));
    assert_eq!(observer.backoffs, 1);
}

/// The snapshot's cumulative receive-timeout count outlives the session
/// that counted it.
#[test]
fn receive_timeouts_accumulate_across_sessions() {
    let snapshot = |count| {
        SupervisorEvent::SessionSnapshot(Box::new(crate::supervisor_ipc::SessionStatus {
            socket_receive_timeouts: count,
            ..Default::default()
        }))
    };
    let mut timeouts = ReceiveTimeouts::default();
    timeouts.observe(&SupervisorEvent::ConnectStarted);
    timeouts.observe(&snapshot(0));
    timeouts.observe(&snapshot(1));
    timeouts.observe(&snapshot(2));
    assert_eq!(timeouts.total(), 2, "a session's count is not added twice");
    timeouts.observe(&SupervisorEvent::BackoffStarted {
        attempt: 1,
        delay_ms: 1,
    });
    assert_eq!(timeouts.total(), 2);
    timeouts.observe(&SupervisorEvent::ConnectStarted);
    assert_eq!(timeouts.total(), 2, "kept once the session is gone");
    timeouts.observe(&snapshot(1));
    assert_eq!(timeouts.total(), 3);
}

/// Consecutive failures double the ceiling; a session that stayed ready
/// for `max_delay` resets it, a shorter one does not (a relay that
/// accepts and drops at once still backs off).
#[test]
fn backoff_grows_is_capped_and_resets_only_after_a_stable_session() {
    let policy = policy(1_000, 60_000, 0);
    let ceilings: Vec<u64> = (1..=9)
        .map(|attempt| policy.ceiling(attempt).as_millis() as u64)
        .collect();
    assert_eq!(
        ceilings,
        [
            1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000
        ]
    );
    assert_eq!(policy.ceiling(u32::MAX).as_millis(), 60_000);
    for random in [0, 1, 499, 500, 501, u64::MAX] {
        let delay = policy.delay(3, random).as_millis() as u64;
        assert!((2_000..=4_000).contains(&delay), "{random} -> {delay}");
    }
    assert_eq!(policy.delay(3, 0).as_millis(), 2_000);
    assert_eq!(policy.delay(3, 2_000).as_millis(), 4_000);

    let now = tokio::time::Instant::now();
    let mut state = ReconnectState::default();
    for expected in 1..=3 {
        assert!(matches!(
            state.decide(&policy, Cause::TransportError, None, now, 0),
            ReconnectDecision::Retry { attempt, .. } if attempt == expected
        ));
    }
    // Ready for 10 s, less than max_delay: keeps counting.
    assert!(matches!(
        state.decide(
            &policy,
            Cause::SessionClosed,
            Some(std::time::Duration::from_secs(10)),
            now,
            0
        ),
        ReconnectDecision::Retry { attempt: 4, .. }
    ));
    // Ready for max_delay: starts again at 1.
    assert!(matches!(
        state.decide(
            &policy,
            Cause::SessionClosed,
            Some(std::time::Duration::from_secs(60)),
            now,
            0
        ),
        ReconnectDecision::Retry { attempt: 1, .. }
    ));
    assert_eq!(state.sessions, 2);
}

/// A relay that serves again owes nothing to the time when it did not
/// (M6-C941).  In a crash of a full relay the exits that had failed most
/// often before it stayed away longest.
#[test]
fn an_old_outage_does_not_hold_up_an_exits_next_return() {
    let policy = policy(1_000, 60_000, 0);
    let now = tokio::time::Instant::now();
    let mut state = ReconnectState::default();
    let mut wait = |ready: Option<u64>| {
        let ready = ready.map(std::time::Duration::from_secs);
        match state.decide(&policy, Cause::TransportError, ready, now, 0) {
            // The least of its spread, which is half of the ceiling.
            ReconnectDecision::Retry { delay, .. } => 2 * delay.as_millis() / 1_000,
            ReconnectDecision::Exit => panic!("it may not give up"),
        }
    };
    let outage: Vec<_> = (0..8).map(|_| wait(None)).collect();
    assert_eq!(outage, [1, 2, 4, 8, 16, 32, 60, 60]);
    // Served for five seconds, and then the relay restarts.
    assert_eq!(wait(Some(5)), 1);
    assert_eq!([wait(None), wait(None)], [2, 4]);
    // One that was dropped at once has not worked, and clears nothing.
    assert_eq!([wait(Some(4)), wait(None)], [2, 8]);
    // Sessions that keep ending soon still wait longer each time.
    let soon: Vec<_> = (0..5).map(|_| wait(Some(5))).collect();
    assert_eq!(soon, [4, 8, 16, 32, 60]);
    assert_eq!(wait(Some(60)), 1);
}

/// A refusal that lasts is no outage: a revoked exit ends, and one that
/// can't trust its relay waits as long as before, however well its last
/// session worked.
#[test]
fn a_session_that_worked_makes_no_refused_exit_quicker() {
    let mut policy = policy(1_000, 60_000, 0);
    policy.tolerance.resilience = Resilience::Unattended;
    let now = tokio::time::Instant::now();
    let mut state = ReconnectState::default();
    let worked = Some(std::time::Duration::from_secs(3_600));
    state.decide(&policy, Cause::TransportError, worked, now, 0);
    assert!(matches!(
        state.decide(&policy, Cause::RelayUntrusted, None, now, 0),
        ReconnectDecision::Retry { delay, .. } if delay >= policy.max / 2
    ));
    assert_eq!(
        state.decide(&policy, Cause::CredentialError, None, now, 0),
        ReconnectDecision::Exit
    );
}

/// 20,000 exits at a relay that turns them all away, at one that lets them
/// in and drops them after a second, and at one that does both in turn.
#[test]
fn a_fleet_waits_longer_and_longer_for_a_relay_that_keeps_failing() {
    let mut policy = policy(1_000, 60_000, 0);
    policy.tolerance.resilience = Resilience::Unattended;
    let start = tokio::time::Instant::now();
    let second = Some(std::time::Duration::from_secs(1));
    for ways in [[None, None], [second, second], [None, second]] {
        let mut knocks = vec![0_u32; 600];
        for _ in 0..20_000 {
            let (mut state, mut at) = (ReconnectState::default(), std::time::Duration::ZERO);
            for ready in ways.iter().cycle() {
                let Some(knocks) = knocks.get_mut(at.as_secs() as usize) else {
                    break;
                };
                *knocks += 1;
                at += ready.unwrap_or_default();
                let random = jitter_random();
                match state.decide(&policy, Cause::TransportError, *ready, start + at, random) {
                    ReconnectDecision::Retry { delay, .. } => at += delay,
                    ReconnectDecision::Exit => panic!("it may not give up"),
                }
            }
        }
        let busiest = knocks[300..].iter().max().expect("seconds");
        assert!(*busiest < 1_500, "{busiest} in one second, {ways:?}");
    }
}

/// `max_attempts` bounds consecutive retries; `--no-reconnect` and a
/// terminal cause never retry.
#[test]
fn attempt_limit_no_reconnect_and_terminal_causes_exit() {
    let now = tokio::time::Instant::now();
    let limited = policy(100, 200, 2);
    let mut state = ReconnectState::default();
    for _ in 0..2 {
        assert!(matches!(
            state.decide(&limited, Cause::TransportError, None, now, 0),
            ReconnectDecision::Retry { .. }
        ));
    }
    assert_eq!(
        state.decide(&limited, Cause::TransportError, None, now, 0),
        ReconnectDecision::Exit
    );

    let off = ReconnectPolicy::new(
        &crate::ReconnectConfig::default(),
        true,
        Tolerance::default(),
    );
    assert!(!off.enabled);
    assert_eq!(
        ReconnectState::default().decide(&off, Cause::TransportError, None, now, 0),
        ReconnectDecision::Exit
    );
    assert_eq!(
        ReconnectState::default().decide(
            &policy(100, 200, 0),
            Cause::CredentialError,
            None,
            now,
            0
        ),
        ReconnectDecision::Exit
    );
}

#[test]
fn status_projection_reuses_strings_without_stale_fields() {
    let mut current = m7c167_ready_status();
    current.active_connection_id = Some("generation-one".to_owned());
    let mut status = crate::supervisor_ipc::SupervisorStatus::default();
    let mut phase = SupervisorPhase::Ready {
        retry: None,
        session: None,
    };
    let mut project = |current: &crate::ConnectionStatus| {
        let next = phase.snapshot_event(current);
        phase = phase.on_event(next).unwrap();
        phase.project(&mut status);
        let in_phase = phase.session().unwrap();
        let observed = status.session.as_ref().unwrap();
        assert_eq!(
            observed,
            &crate::supervisor_ipc::SessionStatus::from(current)
        );
        assert_eq!(observed, in_phase);
        (
            std::ptr::from_ref(in_phase),
            in_phase.active_connection_id.as_ref().unwrap().as_ptr(),
            observed.active_connection_id.as_ref().unwrap().as_ptr(),
        )
    };
    let first = project(&current);
    current.emitted_sequences = 123;
    current.replay_bytes = 456;
    assert_eq!(project(&current), first);
    current.candidate_connection_id = Some("generation-two".to_owned());
    current.rotation_id = Some("attempt".to_owned());
    project(&current);
    current.active_connection_id = current.candidate_connection_id.take();
    current.rotation_id = None;
    project(&current);
}

#[test]
fn a_rejected_snapshot_preserves_the_stopping_sessions_last_status() {
    let mut current = m7c167_ready_status();
    let mut phase = SupervisorPhase::SessionStopping {
        retry: Some(4),
        session: Some(Box::new((&current).into())),
    };
    let before = phase.clone();
    current.emitted_sequences = 123;
    let next = phase.snapshot_event(&current);
    assert!(phase.on_event(next).is_err());
    assert_eq!(phase, before);
}
