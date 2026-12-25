//! The freeze timing, driven through the real actor handlers.

use tunnel_protocol::rotation::RotationPhase;
use tunnel_protocol::{ControlMessage, Frame, Opened, http_open};

use super::super::connector_rejected::Captured;
use super::super::{FreezeEvent, FreezeOutcome, ReclaimWindow, RotationFreezeTimes};
use super::{FreezeFixture, OPEN_MESSAGE_ID, OPERATION_ID, STREAM_ID, drain_data};

const EVENT: &str = "rotation_freeze_ended";
const EPOCH: u64 = 1;
/// A finished stream whose place the exit still holds.
const FORGOTTEN: u64 = 3;

fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(captured.writer())
        .with_env_filter("debug")
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (captured, guard)
}

fn events(captured: &mut Captured) -> Vec<String> {
    captured
        .text()
        .lines()
        .filter(|line| line.contains(EVENT))
        .map(str::to_owned)
        .collect()
}

fn counts(times: RotationFreezeTimes) -> [u64; 4] {
    [
        times.fence.count,
        times.drain.count,
        times.commit.count,
        times.first_reply.count,
    ]
}

/// Let the time after COMPLETE run out.
fn settle(fixture: &mut FreezeFixture) {
    let key = fixture.key.clone();
    fixture
        .actor
        .advance_freeze_timing(&key, FreezeEvent::Poll { now_ms: u64::MAX });
}

#[tokio::test]
async fn a_rotation_writes_one_event_with_every_step() {
    let (mut captured, _guard) = capture();
    let mut fixture = FreezeFixture::new("timing-full", false);
    let key = fixture.key.clone();
    let session = fixture.actor.session_mut(&key).expect("session");
    session.http_reclaim = ReclaimWindow::negotiate(true, &[http_open::RECLAIM_FEATURE.to_owned()]);
    session.http_reclaim.retire(FORGOTTEN);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    let _held = fixture.write(b"held");
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    let _ = drain_data(&mut fixture.candidate_rx);
    fixture
        .actor
        .inbound_control(
            key.clone(),
            ControlMessage::Opened(Opened::new(
                "opened",
                OPEN_MESSAGE_ID,
                &key.session_id,
                EPOCH,
                STREAM_ID,
                OPERATION_ID,
                4096,
                4096,
            )),
        )
        .await;
    let reply = Frame::data(
        EPOCH,
        fixture.attempt.new_generation,
        STREAM_ID,
        1,
        0,
        vec![0],
    );
    fixture
        .actor
        .inbound_data(
            fixture.candidate_carrier.clone(),
            reply.encode().expect("reply encodes"),
        )
        .await;
    fixture.retire_old_carrier().await;
    assert!(!fixture.session().freeze_timing.is_idle());
    fixture.actor.tick().await;
    assert!(
        events(&mut captured).is_empty(),
        "the event waits for the first calls after COMPLETE"
    );
    fixture
        .actor
        .inbound_control(
            key.clone(),
            ControlMessage::StreamReclaimed(tunnel_protocol::StreamReclaimed {
                message_id: "reclaimed".to_owned(),
                session_id: key.session_id.clone(),
                epoch: EPOCH,
                stream_ids: vec![FORGOTTEN],
            }),
        )
        .await;
    settle(&mut fixture);
    settle(&mut fixture);

    let events = events(&mut captured);
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    for field in [
        "outcome=\"completed\"",
        "epoch=1",
        "own_barrier_ms=",
        "own_frozen_ms=",
        "exit_frozen_ms=",
        "both_proofs_ms=",
        "commit_ms=",
        "committed_ms=",
        "first_opened_ms=",
        "first_request_body_ms=",
        "first_reply_ms=",
        "complete_ms=",
        "first_reclaimed_ms=",
        "queued_bytes_to_complete=",
    ] {
        assert!(event.contains(field), "missing {field}: {event}");
    }
    assert!(event.contains(&key.session_id));
    assert!(!event.contains("ended_ms="));
    // The only stream was open before the freeze.
    assert!(!event.contains("first_new_reply_ms"));
    assert_eq!(counts(fixture.actor.freeze_times), [1, 1, 1, 1]);
    assert_eq!(
        crate::metrics::ActorMetrics::from(&fixture.actor.snapshot()),
        fixture.actor.metrics_snapshot()
    );
    assert_eq!(
        fixture.actor.snapshot().rotation_freeze_times,
        fixture.actor.freeze_times
    );
}

#[tokio::test]
async fn an_aborted_freeze_writes_one_event() {
    let (mut captured, _guard) = capture();
    let mut fixture = FreezeFixture::new("timing-abort", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    let abort = fixture.abort_by_candidate_loss().await;
    assert!(events(&mut captured).is_empty());
    fixture.connector_aborted(&abort).await;
    let events = events(&mut captured);
    assert_eq!(events.len(), 1);
    assert!(events[0].contains("outcome=\"aborted\""));
    assert!(!events[0].contains("commit_ms"));
    let times = fixture.actor.freeze_times;
    assert_eq!(counts(times), [1, 0, 0, 0]);
    assert_eq!(times.aborted.count, 1);
}

fn field(event: &str, name: &str) -> u64 {
    event
        .split_whitespace()
        .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("missing {name}: {event}"))
        .parse()
        .expect("milliseconds")
}

/// Both fences are fast and then the drain stalls. The event and the metrics
/// must show the whole time that writes were held, not only the fences.
#[tokio::test]
async fn an_abort_after_a_stalled_drain_reports_the_whole_hold() {
    const STALL_MS: u64 = 60;
    let (mut captured, _guard) = capture();
    let mut fixture = FreezeFixture::new("timing-stall", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    // The relay's clock is the real one.
    tokio::time::sleep(std::time::Duration::from_millis(STALL_MS)).await;
    let abort = fixture.abort_by_candidate_loss().await;
    fixture.connector_aborted(&abort).await;
    let events = events(&mut captured);
    assert_eq!(events.len(), 1);
    let ended_ms = field(&events[0], "ended_ms");
    let fence_ms = field(&events[0], "exit_frozen_ms");
    assert!(ended_ms >= fence_ms + STALL_MS - 1, "{}", events[0]);
    let times = fixture.actor.freeze_times;
    assert_eq!((times.aborted.count, times.aborted.ms), (1, ended_ms));
}

/// A rotation that never froze the writer has nothing to time.
#[tokio::test]
async fn an_attempt_aborted_before_quiesce_writes_no_event() {
    let (mut captured, _guard) = capture();
    let mut fixture = FreezeFixture::new("timing-prepare", false);
    let abort = fixture.abort_by_candidate_loss().await;
    fixture.connector_aborted(&abort).await;
    assert!(events(&mut captured).is_empty());
    assert_eq!(fixture.actor.freeze_times, RotationFreezeTimes::default());
}

#[tokio::test]
async fn a_freeze_ended_by_recovery_or_the_session_writes_one_event() {
    let (mut captured, _guard) = capture();
    for (label, outcome) in [
        ("timing-recovery", FreezeOutcome::Recovery),
        ("timing-session", FreezeOutcome::SessionEnded),
    ] {
        let mut fixture = FreezeFixture::new(label, false);
        fixture.quiesce();
        if outcome == FreezeOutcome::Recovery {
            fixture
                .actor
                .disconnect_data(fixture.old_carrier.clone())
                .await;
            assert_eq!(fixture.phase(), RotationPhase::Recovering);
        } else {
            let key = fixture.key.clone();
            fixture.actor.close_session(&key, "TEST").await;
        }
        let events: Vec<_> = events(&mut captured)
            .into_iter()
            .filter(|event| event.contains(&fixture.key.session_id))
            .collect();
        assert_eq!(events.len(), 1, "{label}");
        assert!(events[0].contains(outcome.as_str()), "{label}");
        let ended_ms = field(&events[0], "ended_ms");
        let times = fixture.actor.freeze_times;
        let total = match outcome {
            FreezeOutcome::Recovery => times.recovery,
            _ => times.session_ended,
        };
        assert_eq!((total.count, total.ms), (1, ended_ms), "{label}");
    }
}
