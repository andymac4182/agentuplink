//! Opening offers, independent carrier arrival, cancellation and expiry.
use super::*;
use crate::m2_runtime::reserved_openings::HTTP_OPEN_ANCHOR_LIFETIME;

#[path = "cancel_reservations.rs"]
mod cancel_reservations;

#[test]
fn http_open_anchor_supports_multiple_strictly_later_slots() {
    let (mut actor, _key, _carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);

    for stream_id in [2, 3] {
        let mut open = http_open(stream_id, 1_024);
        open.metadata.insert(
            tunnel_protocol::http_open::RESERVATION.to_owned(),
            "anchor".to_owned(),
        );
        let reservation = actor
            .take_http_open_reservation(&open)
            .expect("reservation is valid")
            .expect("reservation is present");
        assert_eq!(reservation.anchor_id, "anchor");
    }
    assert_eq!(actor.openings.reserved_streams.len(), 2);
    assert!(actor.openings.anchors.contains_key("anchor"));
}

#[test]
fn http_open_eligibility_requires_the_negotiated_bodyless_read_hint() {
    let (mut actor, _key, _carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    let mut open = http_open(2, 1_024);
    open.metadata
        .remove(tunnel_protocol::http_open::BODYLESS_READ_KEY);
    assert!(!actor.http_open_eligible(&open));
    open.metadata.insert(
        tunnel_protocol::http_open::BODYLESS_READ_KEY.to_owned(),
        tunnel_protocol::http_open::BODYLESS_READ.to_owned(),
    );
    open.metadata
        .insert("body_length".to_owned(), "1".to_owned());
    assert!(!actor.http_open_eligible(&open));
    open.metadata
        .insert("body_length".to_owned(), "0".to_owned());
    assert!(actor.http_open_eligible(&open));
}

#[test]
fn http_open_fixed_post_requires_a_configured_proxy_and_a_matched_session() {
    use tunnel_protocol::http_open;
    let (mut actor, _key, _carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    let mut open = http_open(2, http_open::POST_EARLY_BYTES as u64);
    open.metadata.remove(http_open::BODYLESS_READ_KEY);
    open.metadata
        .insert(http_open::POST_BYTES_KEY.into(), "65536".into());
    actor.http_open_256_enabled = true;
    assert!(!actor.http_open_eligible(&open));
    // An in-process handler streams an upload just as a proxy does. It
    // worked without an offer, so an offer must not refuse it.
    let mut upload = open.clone();
    upload.metadata.remove(http_open::POST_BYTES_KEY);
    upload
        .metadata
        .insert(http_open::UPLOAD_BYTES_KEY.into(), "65537".into());
    assert!(!actor.http_open_eligible(&upload));
    actor.http_open_uploads = true;
    assert!(actor.http_open_eligible(&upload));
    actor.http_open_uploads = false;
    actor.config.exports.get_mut("http-svc").unwrap().proxy = Some(crate::HttpProxyConfig {
        upstream: "http://127.0.0.1:1234".to_owned(),
        ..Default::default()
    });
    assert!(actor.http_open_eligible(&open));
    actor.http_open_256_enabled = false;
    assert!(!actor.http_open_eligible(&open));
}

/// The first flight of an upload can be as large as its grant. It may all
/// arrive before OPEN, and none of it may reach the exchange before the
/// owner confirms this exact stream.
#[tokio::test]
async fn a_whole_granted_upload_waits_for_its_open_and_confirmation() {
    use tunnel_protocol::{HttpWindow, http_open};
    const FRAMES: u64 = 68;
    let window = HttpWindow::FRAMED_MIB1_BYTES as u64;
    for negotiated in [true, false] {
        let (mut actor, key, mut carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        register_http_test_export(&mut actor);
        actor.config.exports.get_mut("http-svc").unwrap().proxy = Some(crate::HttpProxyConfig {
            upstream: "http://127.0.0.1:1234".to_owned(),
            ..Default::default()
        });
        actor.config.limits.max_queue_bytes = HttpWindow::EXIT_QUEUE_BYTES;
        actor.data_budget = Arc::new(QueueBudget::new(HttpWindow::EXIT_QUEUE_BYTES));
        actor.http_open_enabled = true;
        actor.http_open_256_enabled = true;
        actor.http_window = HttpWindow::MiB1;
        actor.http_window_large_pool = true;
        actor.http_window_framing = true;
        actor.http_open_uploads = negotiated;
        let expires = actor.new_http_open_deadline().unwrap();
        actor.offer_http_open_anchor("anchor".into(), 1, 1, expires);
        for sequence in 1..=FRAMES {
            actor
                .handle_frame(
                    key.clone(),
                    Frame::data(1, 1, 2, sequence, 0, vec![7; 16 * 1024]),
                )
                .await
                .unwrap();
        }
        let mut open = http_open(2, window);
        open.metadata.remove(http_open::BODYLESS_READ_KEY);
        open.metadata
            .insert(http_open::UPLOAD_BYTES_KEY.into(), "5000000".into());
        open.metadata
            .insert(http_open::RESERVATION.into(), "anchor".into());
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .unwrap();
        if !negotiated {
            // An older session keeps the 84 KiB bound and refuses the shape.
            assert!(actor.streams.is_empty() && actor.openings.escrow.is_empty());
            continue;
        }
        actor.progress_http_openings().await.unwrap();
        let held = &actor.streams[&2];
        assert!(!held.auth.confirmed());
        assert_eq!(held.pending_bytes as u64, window);
        assert_eq!(actor.openings.escrow_bytes, 0);
        while carrier.try_recv().is_ok() {}
        let _ = drain_control_messages(&mut control);

        let confirmation = AuthorizationConfirmed::new(
            "confirmation",
            "anchor",
            open.session_id.clone(),
            open.epoch,
            open.stream_id,
            open.message_id.clone(),
            http_open::nonce(&open, &actor.owner_id, 1),
            "m2-echo",
            0,
            1_000,
        );
        actor
            .handle_authorization_confirmed(confirmation)
            .await
            .unwrap();
        let live = &actor.streams[&2];
        assert!(live.auth.confirmed() && !live.input.reset());
        assert!(live.pending.is_empty());
    }
}

#[test]
fn http_open_anchor_indexes_release_and_expire_together() {
    let (mut actor, _key, _carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    actor.http_open_enabled = true;
    register_http_test_export(&mut actor);
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);
    assert_eq!(
        actor.openings.anchor_by_stream.get(&1),
        Some(&vec!["anchor".to_owned()])
    );
    assert!(
        actor
            .openings
            .anchor_expiry_mono
            .get(&expires.monotonic)
            .is_some_and(|ids| ids.contains("anchor"))
    );

    let mut open = http_open(2, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "anchor".to_owned(),
    );
    actor
        .take_http_open_reservation(&open)
        .expect("reservation is valid")
        .expect("reservation is present");
    assert!(
        actor
            .openings
            .anchor_streams
            .get("anchor")
            .is_some_and(|streams| streams.contains(&2))
    );
    actor.release_http_open_reserved_stream(2);
    assert!(!actor.openings.anchor_streams.contains_key("anchor"));

    let expired = DualDeadline::new(
        Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant"),
        SystemTime::now()
            .checked_sub(Duration::from_secs(1))
            .expect("wall clock"),
        Duration::from_millis(0),
    )
    .expect("expired anchor deadline");
    actor.offer_http_open_anchor("expired".to_owned(), 2, 1, expired);
    actor
        .expire_http_open_anchors()
        .expect("expired anchors are reclaimed");
    assert!(!actor.openings.anchors.contains_key("expired"));
    assert!(!actor.openings.anchor_by_stream.contains_key(&2));
    assert!(
        actor
            .openings
            .anchor_expiry_mono
            .values()
            .all(|ids| !ids.contains("expired"))
    );
}

/// A call that comes just before its offer ends is admitted. One that comes
/// just after is refused in the exact words that let the relay open it once
/// more (task row WAIT-05), and nothing of it is kept.
#[tokio::test]
async fn an_open_just_before_and_just_after_the_end_of_its_offer() {
    const LIFETIME: Duration = Duration::from_secs(2);
    for (age, admitted) in [
        (LIFETIME - Duration::from_millis(400), true),
        (LIFETIME, false),
        (LIFETIME + Duration::from_millis(1), false),
    ] {
        let (mut actor, _key, _carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        register_http_test_export(&mut actor);
        actor.http_open_enabled = true;
        let made = Instant::now().checked_sub(age).expect("instant");
        let made_wall = SystemTime::now().checked_sub(age).expect("wall clock");
        let expires = DualDeadline::new(made, made_wall, LIFETIME).expect("deadline");
        actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);
        let mut open = http_open(2, 1_024);
        open.metadata.insert(
            tunnel_protocol::http_open::RESERVATION.to_owned(),
            "anchor".to_owned(),
        );
        actor
            .handle_control(ControlMessage::Open(open))
            .await
            .expect("the session goes on");
        let refusals: Vec<_> = drain_control_messages(&mut control)
            .into_iter()
            .filter_map(|message| match message {
                ControlMessage::Rejected(rejected) => Some((rejected.code, rejected.reason)),
                _ => None,
            })
            .collect();
        let late = open_refusal::AUTHORIZATION_WINDOW_EXPIRED;
        let expected = (late.code().to_owned(), late.reason().to_owned());
        let expected = if admitted { vec![] } else { vec![expected] };
        assert_eq!(refusals, expected, "{age:?}");
        assert_eq!(actor.streams.contains_key(&2), admitted, "{age:?}");
    }
}

#[tokio::test]
async fn rejected_http_open_tombstone_blocks_late_data_and_reopen() {
    let (mut actor, key, mut carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let mut open = http_open(2, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "missing-anchor".to_owned(),
    );
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("invalid reservation is refused");
    assert!(actor.openings.rejected_streams.contains(&2));
    let rejected = drain_control_messages(&mut control);
    assert!(rejected.iter().any(|message| {
        matches!(message, ControlMessage::Rejected(rejected) if rejected.stream_id == 2)
    }));

    actor
        .handle_frame(key, Frame::data(1, 1, 2, 1, 0, vec![1]))
        .await
        .expect("late data is absorbed by the retired fence");
    assert!(!actor.openings.escrow.contains_key(&2));
    assert!(
        carrier.try_recv().is_err(),
        "late data does not cause a second reset"
    );

    let retry = Open {
        message_id: "different-open-message".to_owned(),
        ..open
    };
    actor
        .handle_control(ControlMessage::Open(retry))
        .await
        .expect("same rejected stream remains refused");
    assert!(actor.streams.is_empty());
}

#[tokio::test]
async fn rejected_id_survives_compaction_with_a_live_offer() {
    let (mut actor, key, mut carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    actor.config.limits.max_streams = 2;
    let expires = actor.new_http_open_deadline().unwrap();
    actor.offer_http_open_anchor("live".into(), 1, 1, expires);
    actor.reject_http_open_frame(&key, 2).unwrap();
    assert!(carrier.try_recv().is_ok());
    for id in 3..=1100 {
        actor.note_http_open_rejected(id);
    }
    assert!(actor.openings.rejected_through >= 2);
    assert!(!actor.openings.rejected_streams.contains(&2));
    assert!(actor.openings.rejected_streams.len() <= 512 + retained_stream_limit(2));
    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 2, 1, 0, vec![1]))
        .await
        .unwrap();
    actor
        .handle_frame(key, Frame::fin(1, 1, 2, 2, 0))
        .await
        .unwrap();
    assert!(actor.openings.escrow.is_empty());
    assert!(carrier.try_recv().is_err());
    let mut open = http_open(2, 1024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.into(),
        "live".into(),
    );
    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .unwrap();
    assert!(actor.streams.is_empty());
    assert!(
        drain_control_messages(&mut control)
            .iter()
            .any(|m| { matches!(m, ControlMessage::Rejected(r) if r.stream_id == 2) })
    );
}

#[tokio::test]
async fn early_fin_keeps_all_possible_issuers_until_the_real_offer_is_named() {
    let (mut actor, key, _carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let expires = actor.new_http_open_deadline().unwrap();
    actor.offer_http_open_anchor("first".into(), 1, 1, expires);
    actor.offer_http_open_anchor("second".into(), 2, 1, expires);
    actor
        .handle_frame(key, Frame::fin(1, 1, 3, 1, 0))
        .await
        .unwrap();
    assert!(actor.openings.escrow[&3].anchor_id.is_none());
    for id in 4..=520 {
        actor.offer_http_open_anchor(format!("issued-{id}"), id, 1, expires);
    }
    assert_eq!(actor.openings.anchors.len(), 512);
    assert!(actor.openings.anchors.contains_key("first"));
    assert!(actor.openings.anchors.contains_key("second"));
    assert!(!actor.openings.anchors.contains_key("issued-4"));
    let mut open = http_open(3, 1024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.into(),
        "first".into(),
    );
    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .unwrap();
    assert_eq!(
        actor.openings.escrow[&3].anchor_id.as_deref(),
        Some("first")
    );
}

#[tokio::test]
async fn an_offer_created_after_input_or_an_expired_escrow_cannot_admit_the_stream() {
    for expired in [true, false] {
        let (mut actor, key, mut carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        register_http_test_export(&mut actor);
        actor.http_open_enabled = true;
        let expires = actor.new_http_open_deadline().unwrap();
        actor.offer_http_open_anchor("first".into(), 1, 1, expires);
        actor
            .handle_frame(key.clone(), Frame::fin(1, 1, 3, 1, 0))
            .await
            .unwrap();
        let held = actor.openings.escrow.get_mut(&3).unwrap();
        let mut open = http_open(3, 1024);
        let selected = if expired {
            // Exercise the same-turn race: maintenance inside handle_open
            // both drops these bytes and rejects the stream.
            held.expires = held.expires.shorten(Duration::ZERO).unwrap();
            "first"
        } else {
            let later = DualDeadline::new(
                held.received + Duration::from_nanos(1),
                SystemTime::now(),
                Duration::from_secs(1),
            )
            .unwrap();
            actor.offer_http_open_anchor("later".into(), 2, 1, later);
            "later"
        };
        open.metadata.insert(
            tunnel_protocol::http_open::RESERVATION.into(),
            selected.into(),
        );
        actor
            .handle_control(ControlMessage::Open(open))
            .await
            .unwrap();
        assert!(actor.streams.is_empty());
        assert!(actor.openings.escrow.is_empty());
        assert!(actor.openings.reserved_streams.is_empty());
        assert!(
            drain_control_messages(&mut control)
                .iter()
                .any(|m| { matches!(m, ControlMessage::Rejected(r) if r.stream_id == 3) })
        );
        assert!(carrier.try_recv().is_ok());
        actor
            .handle_frame(key, Frame::fin(1, 1, 3, 1, 0))
            .await
            .unwrap();
        assert!(carrier.try_recv().is_err());
        assert!(actor.openings.escrow.is_empty());
    }
}

#[test]
fn early_http_escrow_has_an_explicit_stream_scaled_cap() {
    let (mut actor, key, mut carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    actor.http_open_enabled = true;
    actor.config.limits.max_streams = 2;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("escrow deadline");
    for stream_id in [2_u64, 3] {
        for sequence in 0..tunnel_protocol::http_open::EARLY_FRAMES {
            actor
                .escrow_http_open_frame(
                    key.clone(),
                    Frame::data(1, 1, stream_id, sequence as u64 + 1, 0, vec![1]).into(),
                    expires,
                )
                .expect("each stream stays within its early-frame cap");
        }
    }
    assert_eq!(actor.openings.escrow_frames, 16);
    assert_eq!(actor.openings.escrow_bytes, 16);
    actor
        .escrow_http_open_frame(key, Frame::data(1, 1, 4, 1, 0, vec![1]).into(), expires)
        .expect("aggregate overflow is reported by a reset, not a session failure");
    assert_eq!(actor.openings.escrow_frames, 16);
    assert!(actor.openings.rejected_streams.contains(&4));
    assert!(
        carrier.try_recv().is_ok(),
        "overflow publishes a bounded reset"
    );
}

#[tokio::test]
async fn canceling_pending_http_open_retire_fences_the_stream_id() {
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 1);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    actor
        .control_queue
        .try_send_with_deadline(Message::Text("held".into()), None)
        .expect("fill the control writer");
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);
    let open = http_open(2, 1_024);
    let mut open = open;
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "anchor".to_owned(),
    );
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("OPEN is retained behind control pressure");
    assert!(actor.pending_open.is_some() || !actor.pending_open_queue.is_empty());

    actor
        .handle_cancel(Cancel::new(
            "cancel-pending",
            "session",
            1,
            open.stream_id,
            open.operation_id.clone(),
        ))
        .await
        .expect("CANCEL removes the pending OPEN synchronously");
    assert!(actor.pending_open_queue.is_empty());
    assert!(actor.retired_streams.contains(open.stream_id));
    assert!(actor.openings.rejected_streams.contains(&open.stream_id));

    let late_confirmation = AuthorizationConfirmed::new(
        "late-confirmation",
        "anchor",
        open.session_id.clone(),
        open.epoch,
        open.stream_id,
        open.message_id.clone(),
        tunnel_protocol::http_open::nonce(&open, &actor.owner_id, 1),
        "m2-echo",
        0,
        1_000,
    );
    actor
        .handle_authorization_confirmed(late_confirmation)
        .await
        .expect("late confirmation after CANCEL is ignored");
    assert!(actor.openings.pending_auth.is_empty());

    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-canceled".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: open.stream_id,
        operation_id: open.operation_id.clone(),
        direction: Direction::RelayToConnector,
        final_state: no_stream_forget_state(open.stream_id),
    };
    actor
        .handle_stream_forget(forget)
        .expect("STREAM_FORGET for a canceled allocation is benign");

    let _ = control.try_recv().expect("free control writer");
    let retry = Open {
        message_id: "retry-after-cancel".to_owned(),
        ..open
    };
    actor
        .handle_control(ControlMessage::Open(retry))
        .await
        .expect("the retired stream receives a typed refusal");
    assert!(actor.streams.is_empty());
    assert!(actor.pending_open_queue.is_empty());
}

#[test]
fn freeze_defers_http_early_reset_until_the_writer_resumes() {
    let (mut actor, key, mut carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("escrow deadline");
    actor
        .escrow_http_open_frame(key, Frame::data(1, 1, 2, 1, 0, vec![1]).into(), expires)
        .expect("early frame is held");
    actor.apply_admission(AdmissionEvent::Freeze);
    assert!(actor.openings.escrow.is_empty());
    assert!(actor.openings.pending_resets.contains_key(&2));
    assert!(
        carrier.try_recv().is_err(),
        "freeze does not emit an unrostered reset"
    );

    actor.apply_admission(AdmissionEvent::Resume);
    actor
        .flush_http_open_pending_resets()
        .expect("deferred reset flushes after resume");
    assert!(!actor.openings.pending_resets.contains_key(&2));
    assert!(carrier.try_recv().is_ok());
}

#[tokio::test]
async fn frozen_http_early_reset_moves_to_the_replacement_and_keeps_its_fence() {
    let (mut actor, key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("escrow deadline");
    actor
        .escrow_http_open_frame(key, Frame::data(1, 1, 2, 1, 0, vec![1]).into(), expires)
        .expect("early frame is held");

    actor.apply_admission(AdmissionEvent::Freeze);
    assert!(actor.openings.escrow.is_empty());
    assert!(actor.openings.pending_resets.contains_key(&2));
    assert!(actor.openings.rejected_streams.contains(&2));

    // A recovery placeholder cannot carry the deferred refusal.  The reset
    // must survive until the replacement carrier is installed, then move to
    // that carrier without losing the stream-ID fence.
    actor.active = recovery_placeholder(BTreeMap::new());
    actor.apply_admission(AdmissionEvent::Resume);
    actor
        .flush_http_open_pending_resets()
        .expect("placeholder keeps the deferred reset");
    assert!(actor.openings.pending_resets.contains_key(&2));

    let replacement_key = CarrierKey::new(2, "replacement");
    let (replacement_tx, mut replacement) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.active = Carrier {
        writer_failure_announced: Default::default(),
        key: replacement_key.clone(),
        local_addr: None,
        tx: replacement_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    };
    // Writes stay frozen on the placeholder, so recovery resumes them here.
    actor.apply_admission(AdmissionEvent::Resume);
    actor
        .flush_http_open_pending_resets()
        .expect("replacement carries the deferred reset");
    assert!(!actor.openings.pending_resets.contains_key(&2));
    let CarrierCommand::Frame(reset) = replacement.try_recv().expect("replacement reset") else {
        panic!("expected a reset frame on the replacement carrier");
    };
    let reset = Frame::decode(&reset.bytes).expect("reset frame decodes");
    assert_eq!(reset.generation, 2);
    assert_eq!(reset.stream_id, 2);
    assert_eq!(reset.sequence, 1);
    assert_eq!(
        reset.reset_reason().expect("reset reason"),
        Some(M2_RESET_PROTOCOL)
    );

    actor
        .handle_frame(replacement_key, Frame::data(1, 2, 2, 1, 0, vec![9]))
        .await
        .expect("late data remains fenced after replacement");
    assert!(
        replacement.try_recv().is_err(),
        "late data gets no second reset"
    );

    let mut retry = http_open(2, 1_024);
    retry.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "retired-anchor".to_owned(),
    );
    actor
        .handle_control(ControlMessage::Open(retry))
        .await
        .expect("late OPEN is refused by the retained fence");
    assert!(actor.streams.is_empty());
    assert!(drain_control_messages(&mut control).iter().any(|message| {
        matches!(message, ControlMessage::Rejected(rejected) if rejected.stream_id == 2)
    }));
}

#[test]
fn full_data_writer_defers_http_reset_without_ending_the_session() {
    let (mut actor, key, mut carrier, _control) = test_actor_with_control_capacity(1, 16);
    actor.http_open_enabled = true;
    actor
        .active
        .tx
        .try_send(CarrierCommand::Barrier)
        .expect("fill the data writer");
    actor
        .reject_http_open_frame(&key, 2)
        .expect("a full writer parks the reset");
    assert!(actor.openings.pending_resets.contains_key(&2));
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Barrier)));
    actor
        .flush_http_open_pending_resets()
        .expect("the parked reset flushes after capacity returns");
    assert!(actor.openings.pending_resets.is_empty());
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Frame(_))));
}

#[tokio::test]
async fn early_http_data_binds_only_after_the_named_open_arrives() {
    let (mut actor, key, _carrier, _control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("old".to_owned(), 1, 1, expires);
    actor.offer_http_open_anchor("actual".to_owned(), 2, 1, expires);

    let held = Frame::data(1, 1, 3, 1, 0, vec![1, 2, 3]);
    let early_deadline = actor
        .anchor_for_early_frame(3, 1)
        .expect("issued slot accepts early data");
    actor
        .escrow_http_open_frame(key.clone(), held.into(), early_deadline)
        .expect("bounded early data is escrowed");
    assert_eq!(
        actor
            .openings
            .escrow
            .get(&3)
            .and_then(|escrow| escrow.anchor_id.as_deref()),
        None,
        "overlapping offers must not be guessed before OPEN"
    );

    let mut open = http_open(3, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "actual".to_owned(),
    );
    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .expect("reserved OPEN is admitted");
    assert_eq!(
        actor
            .openings
            .escrow
            .get(&3)
            .and_then(|escrow| escrow.anchor_id.as_deref()),
        Some("actual")
    );
    assert!(actor.openings.ready.contains(&3));
    actor
        .drain_http_open_escrow()
        .await
        .expect("escrow drains through normal sequencing");
    assert_eq!(actor.streams[&3].pending.len(), 1);
}

#[tokio::test]
async fn early_reset_discards_the_request_before_a_queued_confirmation_releases_it() {
    let (mut actor, key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let deadline = actor.new_http_open_deadline().unwrap();
    actor.offer_http_open_anchor("anchor".into(), 1, 1, deadline);
    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 2, 1, 0, vec![1]))
        .await
        .unwrap();
    actor
        .handle_frame(
            key,
            Frame::reset(1, 1, 2, 2, 0, tunnel_protocol::reset_reason::CANCELLED),
        )
        .await
        .unwrap();

    let mut open = http_open(2, 1024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.into(),
        "anchor".into(),
    );
    let confirmation = AuthorizationConfirmed::new(
        "confirmation",
        "anchor",
        open.session_id.clone(),
        open.epoch,
        open.stream_id,
        open.message_id.clone(),
        tunnel_protocol::http_open::nonce(&open, &actor.owner_id, 1),
        "m2-echo",
        0,
        1_000,
    );
    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .unwrap();
    let _ = drain_control_messages(&mut control);
    actor
        .hold_pending_http_authorization(2, PendingHttpAuthorization::Confirmed(confirmation))
        .unwrap();
    actor.progress_http_openings().await.unwrap();
    let stream = &actor.streams[&2];
    assert!(stream.peer_reset_discarded_record);
    assert!(stream.input.reset());
    assert!(
        !stream.auth.confirmed(),
        "a peer RESET must fence the late first confirmation"
    );
    assert!(stream.pending.is_empty());
    assert_eq!(stream.pending_bytes, 0);
    assert!(actor.openings.pending_auth.is_empty());
    assert!(actor.openings.escrow.is_empty());

    actor
        .refresh_authorizations()
        .await
        .expect("a reset stream must not schedule authorization refresh");
    assert!(
        drain_control_messages(&mut control)
            .into_iter()
            .all(|message| !matches!(message, ControlMessage::AuthorizationChallenge(_))),
        "a late confirmation must not make the reset stream refreshable"
    );
}

#[tokio::test]
async fn confirmation_waits_for_a_queued_reserved_open_and_is_applied_once_admitted() {
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 2);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    let expires = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
        .expect("anchor deadline");
    actor.offer_http_open_anchor("anchor".to_owned(), 1, 1, expires);

    actor
        .control_queue
        .try_send_with_deadline(Message::Text("held".into()), None)
        .expect("one control slot is occupied");
    actor
        .control_queue
        .try_send_with_deadline(Message::Text("held-again".into()), None)
        .expect("both control slots are occupied");
    let mut open = http_open(2, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        "anchor".to_owned(),
    );
    let confirmation = AuthorizationConfirmed::new(
        "confirmation",
        "anchor",
        open.session_id.clone(),
        open.epoch,
        open.stream_id,
        open.message_id.clone(),
        tunnel_protocol::http_open::nonce(&open, &actor.owner_id, 1),
        "m2-echo",
        0,
        1_000,
    );
    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .expect("OPEN is retained behind bounded control pressure");
    assert!(actor.streams.is_empty());
    actor
        .handle_authorization_confirmed(confirmation)
        .await
        .expect("the exact answer is held, not dropped");
    assert_eq!(actor.openings.pending_auth.len(), 1);

    let _ = control.try_recv().expect("free the occupied control slot");
    actor
        .flush_pending_open()
        .expect("OPEN now admits atomically");
    actor
        .drain_pending_http_authorization()
        .await
        .expect("held confirmation applies after admission");
    assert!(actor.streams[&2].auth.confirmed());
    assert!(actor.openings.pending_auth.is_empty());
}

fn sent_offers(
    control: &mut mpsc::Receiver<crate::QueuedMessage>,
) -> Vec<tunnel_protocol::HttpOpenOffer> {
    drain_control_messages(control)
        .into_iter()
        .filter_map(|message| match message {
            ControlMessage::HttpOpenOffer(offer) => Some(offer),
            _ => None,
        })
        .collect()
}

/// Make the next offer due without waiting for it.
fn come_due(actor: &mut M2Actor) {
    if let offer_renewal::Renewal::Warm { next, .. } = &mut actor.openings.renewal {
        *next = Instant::now();
    }
}

#[tokio::test]
async fn a_call_that_asks_has_the_exit_offer_later_slots_on_its_own() {
    for asks in [true, false] {
        let (mut actor, key, _carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        register_http_test_export(&mut actor);
        actor.http_open_enabled = true;
        actor.openings.renewal = offer_renewal::Renewal::negotiated(true);
        let mut open = http_open(7, 1_024);
        if asks {
            open.metadata.insert(
                tunnel_protocol::http_open::RENEW_KEY.to_owned(),
                tunnel_protocol::http_open::RENEW.to_owned(),
            );
        }
        actor
            .handle_control(ControlMessage::Open(open))
            .await
            .expect("OPEN is admitted");
        assert!(sent_offers(&mut control).is_empty(), "OPENED carries one");
        assert_eq!(actor.openings.renewal.next().is_some(), asks);
        come_due(&mut actor);
        actor.renew_http_open_offer().expect("a due offer");
        let offers = sent_offers(&mut control);
        assert_eq!(offers.len(), usize::from(asks));
        let Some(offer) = offers.first() else {
            continue;
        };
        assert_eq!((offer.generation, offer.stream_id), (1, 7));
        actor.renew_http_open_offer().expect("not due again");
        assert!(sent_offers(&mut control).is_empty());

        // Data for a later stream is held under the newest offer, and an
        // OPEN that names it gets that offer's own clock.
        let expires = actor.openings.anchors[&offer.message_id].expires;
        assert_eq!(
            actor
                .anchor_for_early_frame(9, 1)
                .map(|held| held.monotonic),
            Some(expires.monotonic)
        );
        actor
            .escrow_http_open_frame(key, Frame::data(1, 1, 9, 1, 0, vec![1]).into(), expires)
            .expect("early data is held");
        let mut later = http_open(9, 1_024);
        later.metadata.insert(
            tunnel_protocol::http_open::RESERVATION.to_owned(),
            offer.message_id.clone(),
        );
        let reserved = actor
            .take_http_open_reservation(&later)
            .expect("the offer is valid")
            .expect("the OPEN names it");
        assert_eq!(reserved.auth_deadline.monotonic, expires.monotonic);
        // The offer's own stream was used already.
        let mut used = http_open(7, 1_024);
        used.metadata.insert(
            tunnel_protocol::http_open::RESERVATION.to_owned(),
            offer.message_id.clone(),
        );
        assert!(actor.take_http_open_reservation(&used).is_err());
    }
}

/// The exit's own clock ends an offer, whatever its owner does.
#[tokio::test]
async fn an_offer_of_its_own_ends_after_two_seconds_and_keeps_no_timer_busy() {
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    actor.openings.renewal = offer_renewal::Renewal::negotiated(true);
    actor.openings.last_opened_stream = 7;
    actor
        .openings
        .renewal
        .asked(Instant::now(), SystemTime::now());
    assert!(actor.maintenance_idle());
    come_due(&mut actor);
    actor.renew_http_open_offer().expect("a due offer");
    let offer = sent_offers(&mut control).remove(0);
    assert!(
        actor.maintenance_idle(),
        "a quiet session with an offer out takes no 100 ms tick"
    );
    let anchor = actor.openings.anchors.get_mut(&offer.message_id).unwrap();
    assert_eq!(
        anchor.expires.monotonic - anchor.expires.started,
        HTTP_OPEN_ANCHOR_LIFETIME.min(Duration::from_millis(actor.config.limits.grant_timeout_ms))
    );
    let old = Instant::now()
        .checked_sub(HTTP_OPEN_ANCHOR_LIFETIME)
        .expect("instant");
    anchor.expires = DualDeadline::new(old, SystemTime::now(), HTTP_OPEN_ANCHOR_LIFETIME).unwrap();
    let mut open = http_open(8, 1_024);
    open.metadata.insert(
        tunnel_protocol::http_open::RESERVATION.to_owned(),
        offer.message_id,
    );
    assert!(actor.take_http_open_reservation(&open).is_err());
}

#[tokio::test]
async fn a_session_that_is_moving_or_busy_offers_nothing() {
    for state in ["frozen", "closing", "full", "unused"] {
        let (mut actor, _key, _carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 1);
        register_http_test_export(&mut actor);
        actor.http_open_enabled = true;
        actor.openings.renewal = offer_renewal::Renewal::negotiated(true);
        actor.openings.last_opened_stream = u64::from(state != "unused");
        actor
            .openings
            .renewal
            .asked(Instant::now(), SystemTime::now());
        come_due(&mut actor);
        match state {
            "frozen" => actor.apply_admission(AdmissionEvent::Freeze),
            "closing" => actor.apply_admission(AdmissionEvent::GoAway),
            "full" => actor
                .control_queue
                .try_send_with_deadline(Message::Text("held".into()), None)
                .expect("fill the control writer"),
            _ => {}
        }
        actor.renew_http_open_offer().expect("no failure");
        assert!(actor.openings.anchors.is_empty(), "{state}");
        if state != "full" {
            assert!(sent_offers(&mut control).is_empty(), "{state}");
        }
        assert!(actor.openings.renewal.next().is_some(), "it looks again");
    }
}

/// A closed lid or a paused virtual machine: the offer waits past its time.
/// Nobody asked for it, so the session goes on without it.
#[tokio::test]
async fn a_late_offer_of_its_own_is_left_out_and_the_session_goes_on() {
    let (mut actor, _key, _carrier, control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    register_http_test_export(&mut actor);
    actor.http_open_enabled = true;
    actor.openings.renewal = offer_renewal::Renewal::negotiated(true);
    actor.openings.last_opened_stream = 7;
    actor
        .openings
        .renewal
        .asked(Instant::now(), SystemTime::now());
    come_due(&mut actor);
    actor.renew_http_open_offer().expect("a due offer");
    tokio::time::sleep(Duration::from_millis(250)).await;
    actor
        .control_queue
        .try_send(Message::Text("after".into()))
        .expect("the writer has room");
    let (client, mut peer) = super::test_websocket_pair().await.expect("a socket");
    let (sink, _stream) = client.split();
    let (failure, mut failed) = mpsc::channel(1);
    let stop = CancellationToken::new();
    let writer = tokio::spawn(crate::writer_loop(
        sink,
        control,
        failure,
        stop.clone(),
        None,
    ));
    let first = tokio::time::timeout(Duration::from_secs(5), peer.next())
        .await
        .expect("the writer goes on")
        .expect("the socket is open")
        .expect("a message");
    assert_eq!(
        first,
        Message::Text("after".into()),
        "without the late offer"
    );
    assert!(failed.try_recv().is_err());
    stop.cancel();
    writer.await.expect("joined").expect("no failure");
}

/// Its owner uses an offer for longer than such an exit keeps it.
#[test]
fn an_exit_with_a_short_permission_time_offers_nothing_of_its_own() {
    let mut limits = crate::config::LimitsConfig::default();
    assert!(offer_renewal::supported(&limits));
    limits.grant_timeout_ms = 2_000;
    assert!(offer_renewal::supported(&limits));
    limits.grant_timeout_ms = 1_999;
    assert!(!offer_renewal::supported(&limits));
}
