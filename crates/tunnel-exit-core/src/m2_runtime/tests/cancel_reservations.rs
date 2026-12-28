//! CANCEL identity and pre-OPEN reservation fences.

use super::super::*;

#[tokio::test]
async fn mismatched_cancel_preserves_pending_reserved_http_open_state() {
    let (mut actor, key, mut carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 1);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);
    let mut open = http_open(2, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "anchor".to_owned(),
    );
    let early_deadline = actor
        .anchor_for_early_frame(open.stream_id, 1)
        .expect("the issued slot accepts early data");
    actor
        .escrow_http_open_frame(
            key,
            Frame::data(1, 1, open.stream_id, 1, 0, vec![1, 2, 3]).into(),
            early_deadline,
        )
        .expect("early data is held before OPEN");
    actor
        .control_queue
        .try_send_with_deadline(Message::Text("held".into()), None)
        .expect("fill the control writer");
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("the OPEN waits behind control pressure");

    let before = actor
        .pending_open
        .as_ref()
        .expect("the reserved OPEN remains pending")
        .authorization
        .as_ref()
        .map(|authorization| {
            (
                authorization.challenge_id.clone(),
                authorization.nonce.clone(),
                authorization.auth_deadline.monotonic,
                authorization.auth_deadline.wall,
            )
        });
    actor
        .handle_cancel(Cancel::new(
            "wrong-cancel",
            "session",
            1,
            open.stream_id,
            "different-operation",
        ))
        .await
        .expect("a mismatched CANCEL is best effort");

    let pending = actor
        .pending_open
        .as_ref()
        .expect("mismatched CANCEL must keep the pending OPEN");
    assert_eq!(pending.open.message_id, open.message_id);
    assert_eq!(
        pending.authorization.as_ref().map(|authorization| {
            (
                authorization.challenge_id.clone(),
                authorization.nonce.clone(),
                authorization.auth_deadline.monotonic,
                authorization.auth_deadline.wall,
            )
        }),
        before
    );
    assert!(actor.openings.escrow.contains_key(&open.stream_id));
    assert_eq!(
        actor.openings.reserved_streams.get(&open.stream_id),
        Some(&"anchor".to_owned())
    );
    assert!(!actor.retired_streams.contains(open.stream_id));
    assert!(!actor.openings.rejected_streams.contains(&open.stream_id));
    assert!(
        carrier.try_recv().is_err(),
        "mismatch must not reset early data"
    );
    let _ = control.try_recv().expect("the held control slot remains");
}

#[tokio::test]
async fn mismatched_cancel_preserves_active_http_authorization_and_escrow() {
    let (mut actor, key, mut carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);
    let mut open = http_open(2, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "anchor".to_owned(),
    );
    let early_deadline = actor
        .anchor_for_early_frame(open.stream_id, 1)
        .expect("the issued slot accepts early data");
    actor
        .escrow_http_open_frame(
            key,
            Frame::data(1, 1, open.stream_id, 1, 0, vec![9]).into(),
            early_deadline,
        )
        .expect("early data is held before OPEN");
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("the reserved OPEN is admitted");
    assert!(actor.streams.contains_key(&open.stream_id));

    actor
        .handle_cancel(Cancel::new(
            "wrong-active-cancel",
            "session",
            1,
            open.stream_id,
            "different-operation",
        ))
        .await
        .expect("a mismatched active CANCEL is best effort");

    let stream = actor.streams.get(&open.stream_id).expect("stream survives");
    assert!(!stream.auth.invalidated());
    assert!(!stream.auth.confirmed());
    assert!(actor.openings.escrow.contains_key(&open.stream_id));
    assert_eq!(
        actor.openings.reserved_streams.get(&open.stream_id),
        Some(&"anchor".to_owned())
    );
    assert!(
        carrier.try_recv().is_err(),
        "mismatch must not reset active data"
    );
}

#[tokio::test]
async fn cancel_before_open_fences_early_data_and_late_matching_open() {
    let (mut actor, key, mut carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);
    let stream_id = 2;
    let early_deadline = actor
        .anchor_for_early_frame(stream_id, 1)
        .expect("the issued slot accepts early data");
    actor
        .escrow_http_open_frame(
            key.clone(),
            Frame::data(1, 1, stream_id, 1, 0, vec![4, 5]).into(),
            early_deadline,
        )
        .expect("early data is held before OPEN");

    actor
        .handle_cancel(Cancel::new(
            "cancel-before-open",
            "session",
            1,
            stream_id,
            "unknown-operation",
        ))
        .await
        .expect("unknown reservation CANCEL fences the stream ID");
    assert!(actor.retired_streams.contains(stream_id));
    assert!(actor.openings.rejected_streams.contains(&stream_id));
    assert!(!actor.openings.escrow.contains_key(&stream_id));

    actor
        .handle_frame(key.clone(), Frame::data(1, 1, stream_id, 2, 0, vec![6]))
        .await
        .expect("late data is ignored by the fence");
    assert!(!actor.openings.escrow.contains_key(&stream_id));
    let reset_count = std::iter::from_fn(|| carrier.try_recv().ok())
        .filter(|command| matches!(command, CarrierCommand::Frame(_)))
        .count();
    assert_eq!(reset_count, 1, "CANCEL publishes only the original reset");

    let mut open = http_open(stream_id, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "anchor".to_owned(),
    );
    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .expect("the later OPEN receives a typed refusal");
    assert!(actor.streams.is_empty());
    assert!(!actor.openings.escrow.contains_key(&stream_id));
    assert!(drain_control_messages(&mut control).iter().any(|message| {
        matches!(message, ControlMessage::Rejected(rejected) if rejected.stream_id == stream_id)
    }));
}

#[tokio::test]
async fn mismatched_cancel_does_not_clear_a_retained_open_identity() {
    let (mut actor, key, mut carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);
    let mut open = http_open(2, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "anchor".to_owned(),
    );
    let early_deadline = actor
        .anchor_for_early_frame(open.stream_id, 1)
        .expect("the issued slot accepts early data");
    actor
        .escrow_http_open_frame(
            key,
            Frame::data(1, 1, open.stream_id, 1, 0, vec![7]).into(),
            early_deadline,
        )
        .expect("early data is held before OPEN");
    let canonical = encode_control(&ControlMessage::Open(open.clone()))
        .expect("OPEN should have a canonical journal form");
    actor
        .open_journal
        .observe(
            &open.message_id,
            &canonical,
            open.stream_id,
            &open.operation_id,
        )
        .expect("retain the OPEN identity");

    actor
        .handle_cancel(Cancel::new(
            "wrong-retained-cancel",
            "session",
            1,
            open.stream_id,
            "different-operation",
        ))
        .await
        .expect("a mismatched retained CANCEL is best effort");
    assert!(actor.openings.escrow.contains_key(&open.stream_id));
    assert!(!actor.retired_streams.contains(open.stream_id));
    assert!(!actor.openings.rejected_streams.contains(&open.stream_id));
    assert!(
        carrier.try_recv().is_err(),
        "mismatch must not reset retained data"
    );
}
