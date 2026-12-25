//! The last messages of a handover, when a connection is lost or a deadline
//! passes while they are on the way.

use super::*;

fn requests(messages: &[ControlMessage]) -> usize {
    messages
        .iter()
        .filter(|message| matches!(message, ControlMessage::RotateRequest(_)))
        .count()
}

/// The owner's ABORT for `attempt`, and the exit's answer to it.
async fn abort(
    actor: &mut M2Actor,
    control: &mut mpsc::Receiver<crate::QueuedMessage>,
    attempt: &RotationAttemptIdentity,
) -> RotateAborted {
    actor
        .handle_control(ControlMessage::RotateAbort(RotateAbort {
            message_id: "abort".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            reason: "candidate transport lost".to_owned(),
            remaining_ms: 5_000,
        }))
        .await
        .expect("ABORT");
    drain_control_messages(control)
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateAborted(aborted) => Some(aborted),
            _ => None,
        })
        .expect("ABORTED")
}

/// A loss that was reported while the rotation was being prepared is not
/// reported again when that rotation ends.
#[tokio::test]
async fn a_loss_reported_in_preparing_is_not_reported_again() {
    let (mut actor, active, active_receiver, mut control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (attempt, _candidate, candidate_receiver) =
        c274_prepare_rotation(&mut actor, "reported").await;
    drop((active_receiver, candidate_receiver));
    actor
        .mark_carrier_closed(&active, true, true)
        .await
        .expect("the loss is recorded");
    assert_eq!(requests(&drain_control_messages(&mut control)), 1);
    let aborted = abort(&mut actor, &mut control, &attempt).await;
    actor
        .handle_control(ControlMessage::RotateAborted(RotateAborted {
            message_id: "owner-aborted".to_owned(),
            reply_to: aborted.message_id,
            attempt: attempt.clone(),
            reason: aborted.reason,
            closed_connection_id: attempt.new_connection_id,
        }))
        .await
        .expect("the final ABORTED");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    assert!(actor.recovery_requested);
    assert!(drain_control_messages(&mut control).is_empty());
}
