//! `pending_output_bytes` counts deferred OUTPUT only: it is raised when an
//! output is retained in `pending_outputs` and lowered when that output is
//! sent.  Input buffered behind an authorization challenge is counted per
//! stream (`pending_bytes`) and summed separately by
//! `aggregate_retained_bytes`, the figure that bounds the connector's
//! retained memory.
//!
//! Three paths that release a stream's buffered input -- a confirmation, an
//! invalidation and an owner CANCEL -- also subtracted those input bytes
//! from the output counter.  With another stream's output deferred at the
//! time, the aggregate then under-counted what was really retained by the
//! size of the released input (found reading the E1-31 change).
use super::*;

const BUFFERING: u64 = 7;
const DEFERRING: u64 = 9;
const DEFERRED: usize = 4_096;

/// Part of one record: buffered input that dispatches nothing when a
/// confirmation releases it.
fn partial_record() -> Vec<u8> {
    let mut payload = 1_024_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(&[0x2a; 512]);
    payload
}

fn deferred_output_bytes(actor: &M2Actor) -> usize {
    actor
        .pending_outputs
        .iter()
        .map(|output| output.payload.len())
        .sum()
}

/// One stream holding input behind its first challenge and another with
/// output deferred behind a writer freeze.
async fn fixture() -> (M2Actor, mpsc::Receiver<CarrierCommand>, usize) {
    let (mut actor, key, carrier, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("deadline");

    let mut buffering = test_stream();
    buffering.sequence = StreamState::new(BUFFERING, 64 * 1024).expect("sequence");
    buffering.auth.deadline = long;
    buffering.auth.operation_deadline = long;
    actor.streams.insert(BUFFERING, buffering);
    let input = partial_record();
    let input_bytes = input.len();
    actor
        .handle_frame(key, Frame::data(1, 1, BUFFERING, 1, 0, input))
        .await
        .expect("input is buffered behind the challenge");
    assert_eq!(actor.streams[&BUFFERING].pending_bytes, input_bytes);

    let mut deferring = test_stream();
    deferring.sequence = StreamState::new(DEFERRING, 64 * 1024).expect("sequence");
    deferring
        .auth
        .transition(AuthEvent::Confirm)
        .expect("confirmed");
    deferring.auth.deadline = long;
    deferring.auth.operation_deadline = long;
    actor.streams.insert(DEFERRING, deferring);
    actor.admission.apply(AdmissionEvent::Freeze);
    actor
        .emit_or_defer(PendingOutput {
            stream_id: DEFERRING,
            kind: FrameKind::Data,
            payload: vec![0x5a; DEFERRED],
            reset_reason: None,
        })
        .await
        .expect("output is deferred behind the freeze");
    assert_eq!(
        (actor.pending_output_bytes, deferred_output_bytes(&actor)),
        (DEFERRED, DEFERRED),
        "the control: the counter matches the deferred output"
    );
    (actor, carrier, input_bytes)
}

#[tokio::test]
async fn releasing_buffered_input_does_not_uncount_another_streams_deferred_output() {
    let mut wrong = Vec::new();
    for release in ["confirmation", "invalidation", "cancel"] {
        let (mut actor, mut carrier, input_bytes) = fixture().await;
        let before = actor.aggregate_retained_bytes();
        match release {
            "confirmation" => actor
                .handle_authorization_confirmed(AuthorizationConfirmed::new(
                    "confirmed",
                    "challenge-message",
                    "session",
                    1,
                    BUFFERING,
                    "challenge",
                    "nonce",
                    "permission",
                    1,
                    2_000,
                ))
                .await
                .expect("the confirmation is handled"),
            "invalidation" => actor
                .handle_authorization_invalidated(AuthorizationInvalidated::new(
                    "invalidated",
                    "session",
                    1,
                    BUFFERING,
                    "challenge",
                    1,
                    "authorization changed",
                ))
                .await
                .expect("the invalidation is handled"),
            "cancel" => actor
                .handle_cancel(Cancel::new("cancel", "session", 1, BUFFERING, "operation"))
                .await
                .expect("the cancel is handled"),
            _ => unreachable!(),
        }
        let stream = &actor.streams[&BUFFERING];
        assert!(
            stream.pending.is_empty() && stream.pending_bytes == 0,
            "{release}: the control: the buffered input was released"
        );
        let deferred = deferred_output_bytes(&actor);
        assert_eq!(
            deferred, DEFERRED,
            "{release}: the control: the other stream's output is still deferred"
        );
        if actor.pending_output_bytes != deferred {
            wrong.push(format!(
                "{release}: pending_output_bytes={} with {deferred} bytes deferred \
                 ({input_bytes} bytes of input were released); aggregate {before} -> {}",
                actor.pending_output_bytes,
                actor.aggregate_retained_bytes()
            ));
        }
        assert!(
            actor.aggregate_retained_bytes() >= deferred || !wrong.is_empty(),
            "{release}: the aggregate covers the deferred output"
        );
        drop(actor);
        while carrier.recv().await.is_some() {}
    }
    assert!(wrong.is_empty(), "the output counter was wrong: {wrong:#?}");
}
