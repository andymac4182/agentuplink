use super::*;

#[tokio::test]
async fn reserved_reads_require_the_actual_method_and_a_clean_empty_end() {
    use tunnel_http_bridge::{ChannelBody, HandlerCancellation};
    let request = |method: &str, body| http::Request::builder().method(method).body(body).unwrap();
    for method in ["GET", "HEAD", "POST", "PUT"] {
        let mut empty = request(method, ChannelBody::full(bytes::Bytes::new()));
        assert_eq!(
            verify_bodyless_read(&mut empty).await.is_ok(),
            matches!(method, "GET" | "HEAD")
        );
        let mut chunked = request(method, ChannelBody::full(bytes::Bytes::from_static(b"x")));
        assert!(verify_bodyless_read(&mut chunked).await.is_err());
    }
    let (sender, body) = ChannelBody::channel(1, None, None);
    drop(sender);
    assert!(
        verify_bodyless_read(&mut request("GET", body))
            .await
            .is_err()
    );

    let mut cancelled = request("HEAD", ChannelBody::full(bytes::Bytes::new()));
    let cancellation = tokio_util::sync::CancellationToken::new();
    cancellation.cancel();
    cancelled
        .extensions_mut()
        .insert(HandlerCancellation(cancellation));
    assert!(verify_bodyless_read(&mut cancelled).await.is_err());
}

#[tokio::test]
async fn reserved_dispatch_waits_for_confirmation_and_rechecks_both_clocks_after_end() {
    use tunnel_http_bridge::ChannelBody;
    let request = http::Request::get("/")
        .body(ChannelBody::full(bytes::Bytes::new()))
        .unwrap();
    let valid =
        DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60)).unwrap();
    let (mut http, _signal, ()) = state();
    let (tx, rx) = tokio::sync::watch::channel(None);
    http.dispatch_grant = Some(tx);
    let mut pending = std::pin::pin!(check_reserved_dispatch(rx.clone(), &request));
    assert!(futures_util::poll!(&mut pending).is_pending());
    http.note_confirmation(valid);
    http.pause_dispatch_for_refresh();
    assert!(futures_util::poll!(&mut pending).is_pending());
    http.note_confirmation(valid);
    pending.await.unwrap();
    for expired in [
        DualDeadline {
            monotonic: Instant::now(),
            ..valid
        },
        DualDeadline {
            wall: SystemTime::now(),
            ..valid
        },
        DualDeadline {
            started_wall: SystemTime::now() + Duration::from_secs(15),
            ..valid
        },
    ] {
        http.note_confirmation(expired);
        assert!(check_reserved_dispatch(rx.clone(), &request).await.is_err());
    }
    http.note_confirmation(valid);
    http.abort(tunnel_protocol::reset_reason::CANCELLED, true);
    assert!(check_reserved_dispatch(rx, &request).await.is_err());
}

#[tokio::test]
async fn reserved_posts_preserve_only_exact_complete_and_uncancelled_bodies() {
    use bytes::Bytes;
    use http_body_util::BodyExt as _;
    use tunnel_http_bridge::{ChannelBody, HandlerCancellation};
    let post = |body| http::Request::post("/").body(body).unwrap();
    let (sender, body) = ChannelBody::channel(2, Some(65536), None);
    sender.send(Bytes::from(vec![7; 32768])).await.unwrap();
    sender.send(Bytes::from(vec![8; 32768])).await.unwrap();
    sender.finish();
    let mut request = post(body);
    verify_fixed_post(&mut request, 65536).await.unwrap();
    let bytes = request.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..32768], vec![7; 32768]);
    assert_eq!(&bytes[32768..], vec![8; 32768]);
    for (declared, actual, finish) in [
        (None, 3, true),
        (Some(3), 2, true),
        (Some(3), 4, true),
        (Some(4), 3, true),
        (Some(3), 3, false),
    ] {
        let (sender, body) = ChannelBody::channel(1, declared, None);
        sender.send(Bytes::from(vec![1; actual])).await.unwrap();
        if finish {
            sender.finish();
        } else {
            drop(sender);
        }
        assert!(verify_fixed_post(&mut post(body), 3).await.is_err());
    }
    let body = || ChannelBody::full(Bytes::from_static(b"abc"));
    let mut put = http::Request::put("/").body(body()).unwrap();
    assert!(verify_fixed_post(&mut put, 3).await.is_err());
    let mut cancelled = post(body());
    let token = tokio_util::sync::CancellationToken::new();
    token.cancel();
    cancelled
        .extensions_mut()
        .insert(HandlerCancellation(token));
    assert!(verify_fixed_post(&mut cancelled, 3).await.is_err());
}

#[test]
fn a_reserved_upload_must_match_its_method_and_declared_length() {
    use tunnel_http_bridge::ChannelBody;
    const LEN: u64 = 1 << 20;
    for (method, declared, expected, allowed) in [
        ("POST", Some(LEN), LEN, true),
        ("PUT", Some(LEN), LEN, false),
        ("POST", Some(LEN - 1), LEN, false),
        ("POST", None, LEN, false),
    ] {
        // Nothing has arrived yet, so this also shows it never buffers.
        let (_sender, body) = ChannelBody::channel(1, declared, None);
        let request = http::Request::builder().method(method).body(body).unwrap();
        assert_eq!(verify_upload(&request, expected).is_ok(), allowed);
    }
}

#[test]
fn http_pool_scope_requires_canonical_lowercase_sha256_hex() {
    let valid = "01".repeat(32);
    assert!(matches!(
        HttpPoolScope::parse(&valid),
        Some(scope) if scope == HttpPoolScope([0x01; 32])
    ));
    let malformed = [
        String::new(),
        "0".repeat(63),
        "0".repeat(65),
        "0123456789ABCDEF".repeat(4),
        "g".repeat(64),
    ];
    for malformed in &malformed {
        assert!(HttpPoolScope::parse(malformed).is_none(), "{malformed:?}");
    }
    assert!(
        Option::<&str>::None
            .and_then(HttpPoolScope::parse)
            .is_none()
    );
}

// Direct claim/slot ordering controls, not an executed multi-worker reset
// schedule. The real provider/actor coverage lives in fs_report_retirement.
fn accounting_slot() -> (
    Arc<std::sync::atomic::AtomicBool>,
    oneshot::Sender<CompletedFsReport>,
    oneshot::Receiver<CompletedFsReport>,
) {
    let accounted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (sender, receiver) = oneshot::channel();
    (accounted, sender, receiver)
}

fn accounting_envelope(accounted: &Arc<std::sync::atomic::AtomicBool>) -> CompletedFsReport {
    CompletedFsReport {
        report: StreamExchangeReport::default(),
        accounted: Arc::clone(accounted),
    }
}

#[test]
fn fs_report_claim_late_done_survives_empty_slot_retirement() {
    let (done_claim, sender, mut receiver) = accounting_slot();
    assert!(matches!(
        receiver.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    drop(receiver);
    // Completion after the empty read/removal cannot publish to that slot,
    // but Done's independent claim still retains the completed accounting.
    assert!(sender.send(accounting_envelope(&done_claim)).is_err());
    assert!(claim_completed_fs_report(&done_claim));
    assert!(!claim_completed_fs_report(&done_claim));
}

#[test]
fn fs_report_claim_retirement_then_done_is_exactly_once() {
    let (done_claim, sender, mut receiver) = accounting_slot();
    assert!(sender.send(accounting_envelope(&done_claim)).is_ok());
    let report = receiver.try_recv().expect("completed report");
    assert!(claim_completed_fs_report(&report.accounted));
    assert!(!claim_completed_fs_report(&done_claim));
}

#[test]
fn fs_report_claim_done_then_retirement_is_exactly_once() {
    let (done_claim, sender, mut receiver) = accounting_slot();
    assert!(sender.send(accounting_envelope(&done_claim)).is_ok());
    assert!(claim_completed_fs_report(&done_claim));
    let report = receiver.try_recv().expect("completed report");
    assert!(!claim_completed_fs_report(&report.accounted));
}
use tunnel_http_bridge::ResetSignal;
use tunnel_protocol::reset_reason;

fn state() -> (DeviceHttpState, ResetSignal, ()) {
    let (notifier, signal) = reset_signal_pair();
    let freeze = PauseController::new(false);
    (
        DeviceHttpState::new(notifier, 131_072, freeze, None),
        signal,
        (),
    )
}

fn room() -> WriteRoom {
    WriteRoom {
        writes_frozen: false,
        pending_output: false,
        sent_bytes: 0,
        send_credit: 131_072,
        replay_bytes: 0,
        max_replay_bytes: 131_072,
        replay_frames: 0,
        max_replay_frames: 4,
        retained_capacity: true,
    }
}

#[test]
fn a_write_parks_for_freeze_ordering_credit_replay_and_budget() {
    assert!(room().fits(65_536));
    assert!(room().fits(131_072));
    let cases: [(&str, WriteRoom, usize); 6] = [
        (
            "frozen for rotation",
            WriteRoom {
                writes_frozen: true,
                ..room()
            },
            1,
        ),
        (
            "an output for this stream waits ahead",
            WriteRoom {
                pending_output: true,
                ..room()
            },
            1,
        ),
        (
            "send credit",
            WriteRoom {
                sent_bytes: 131_000,
                ..room()
            },
            73,
        ),
        (
            "replay bytes",
            WriteRoom {
                replay_bytes: 131_000,
                ..room()
            },
            73,
        ),
        (
            "replay frames",
            WriteRoom {
                replay_frames: 4,
                ..room()
            },
            1,
        ),
        (
            "retained budget",
            WriteRoom {
                retained_capacity: false,
                ..room()
            },
            1,
        ),
    ];
    for (name, room, len) in cases {
        assert!(!room.fits(len), "{name} must park the write");
    }
    // A thaw alone makes the frozen write fit again.
    assert!(
        WriteRoom {
            writes_frozen: false,
            ..room()
        }
        .fits(1)
    );
}

fn read_now(http: &mut DeviceHttpState) -> Option<DeviceRead> {
    let (reply, mut receiver) = oneshot::channel();
    let released = http.serve_read(reply);
    let read = receiver.try_recv().ok();
    assert_eq!(
        released,
        match &read {
            Some(DeviceRead::Data(bytes) | DeviceRead::Last(bytes)) => bytes.len(),
            _ => 0,
        }
    );
    read
}

#[test]
fn the_request_fin_is_a_half_close_delivered_after_buffered_chunks() {
    let (mut http, _, _) = state();
    let (reader, _waiting) = oneshot::channel();
    http.park_reader(reader);
    assert!(http.take_due_reader().is_none());
    http.accept_payload(b"head".to_vec());
    http.accept_payload(b"body".to_vec());
    assert!(http.take_due_reader().is_some());
    http.accept_fin();
    assert!(matches!(read_now(&mut http), Some(DeviceRead::Last(chunk)) if chunk == b"headbody"));
    assert!(read_now(&mut http).is_none());
    // The response direction is untouched: a write is still accepted.
    assert!(http.accepts_write());
}

#[test]
fn refused_data_and_fin_keep_their_order_and_byte_charge() {
    let (mut http, _, _) = state();
    let first = vec![1; 12_000];
    let allocation = first.as_ptr();
    http.accept_payload(first);
    http.accept_payload(vec![2; 8_000]);
    http.accept_fin();

    let (reply, receiver) = oneshot::channel();
    drop(receiver);
    assert_eq!(http.serve_read(reply), 0);
    assert_eq!(http.buffered, 20_000);
    assert_eq!(http.retained_bytes(), 20_000);
    assert!(!http.request.fin_delivered());

    let (reply, mut receiver) = oneshot::channel();
    assert_eq!(http.serve_read(reply), 12_000);
    let Some(DeviceRead::Data(first)) = receiver.try_recv().ok() else {
        panic!("the refused DATA was lost");
    };
    assert_eq!(first.as_ptr(), allocation);
    assert_eq!(first, vec![1; 12_000]);
    assert_eq!(http.buffered, 8_000);
    assert_eq!(http.retained_bytes(), 8_000);

    // The last DATA and its FIN are refused together, too.
    let (reply, receiver) = oneshot::channel();
    drop(receiver);
    assert_eq!(http.serve_read(reply), 0);
    assert_eq!(http.buffered, 8_000);
    assert!(!http.request.fin_delivered());

    let (reply, mut receiver) = oneshot::channel();
    assert_eq!(http.serve_read(reply), 8_000);
    assert!(matches!(
        receiver.try_recv(),
        Ok(DeviceRead::Last(data)) if data == vec![2; 8_000]
    ));
    assert_eq!(http.buffered, 0);
    assert!(http.request.fin_delivered());
    assert!(read_now(&mut http).is_none());
    assert_eq!(http.retained_bytes(), 0);
}

#[test]
fn cancelled_reader_does_not_replace_a_fresh_parked_reader() {
    let (mut http, _, _) = state();
    let (fresh, mut fresh_receiver) = oneshot::channel();
    http.park_reader(fresh);
    let (cancelled, cancelled_receiver) = oneshot::channel();
    drop(cancelled_receiver);
    http.park_reader(cancelled);

    http.accept_payload(vec![7]);
    let reply = http.take_due_reader().expect("the fresh reader waits");
    assert_eq!(http.serve_read(reply), 1);
    assert!(matches!(
        fresh_receiver.try_recv(),
        Ok(DeviceRead::Data(data)) if data == vec![7]
    ));
}

#[tokio::test]
async fn cancelled_http_read_does_not_invent_window_credit() {
    let (mut actor, mut carrier, _control) = spilled_actor(0);
    let (_, _requests) = start_test_post(&mut actor, false);
    let http = actor.streams.get_mut(&1).unwrap().http.as_mut().unwrap();
    let task = http.task.take().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(http.reader.as_ref().unwrap().is_closed());
    let key = actor.active.key.clone();
    actor
        .handle_frame(key, Frame::data(1, 1, 1, 1, 0, vec![7; 16]))
        .await
        .expect("buffer request");
    let initial = actor.streams[&1]
        .sequence
        .direction(Direction::RelayToConnector)
        .receive_credit();

    actor
        .serve_due_readers()
        .await
        .expect("cancelled first read");
    assert!(actor.streams[&1].http.as_ref().unwrap().reader.is_none());
    let (reply, receiver) = oneshot::channel();
    drop(receiver);
    actor
        .http_read(1, reply)
        .await
        .expect("cancelled read is ignored");
    assert_eq!(actor.streams[&1].http.as_ref().expect("HTTP").buffered, 16);
    assert_eq!(
        actor.streams[&1]
            .sequence
            .direction(Direction::RelayToConnector)
            .receive_credit(),
        initial
    );
    let (reply, mut rx) = oneshot::channel();
    actor.http_read(1, reply).await.expect("second reader");
    assert!(matches!(rx.try_recv(),Ok(DeviceRead::Data(bytes)) if bytes==[7;16]));
    assert_eq!(actor.streams[&1].http.as_ref().unwrap().buffered, 0);
    assert_eq!(
        actor.streams[&1]
            .sequence
            .direction(Direction::RelayToConnector)
            .receive_credit(),
        initial + 16
    );
    let mut windows = Vec::new();
    while let Ok(CarrierCommand::Frame(item)) = carrier.try_recv() {
        let frame = Frame::decode(&item.bytes).unwrap();
        match frame.kind {
            FrameKind::WindowUpdate => windows.push(frame.window),
            FrameKind::Ack => assert_eq!(frame.ack, 1),
            _ => panic!("unexpected response"),
        }
    }
    assert_eq!(windows, [initial + 16]);
}

#[test]
fn a_reset_after_fin_is_signalled_in_order_and_discards_unread_bytes() {
    let (mut http, signal, _) = state();
    http.accept_payload(vec![1; 300]);
    http.accept_fin();
    let (reader, mut reset) = oneshot::channel();
    http.park_reader(reader);
    // Parked reader is woken, then the reset arrives.
    let _ = reset.try_recv();
    let (reader, mut reset) = oneshot::channel();
    http.park_reader(reader);
    http.abort(reset_reason::CANCELLED, true);
    assert!(matches!(
        reset.try_recv(),
        Ok(DeviceRead::Reset(reset_reason::CANCELLED))
    ));
    assert_eq!(http.retained_bytes(), 0, "terminal discard releases bytes");
    assert!(matches!(
        read_now(&mut http),
        Some(DeviceRead::Reset(reset_reason::CANCELLED))
    ));
    // A second RESET keeps the first signal.
    http.abort(reset_reason::ADAPTER_FAILURE, false);
    let mut signal = signal;
    let observed = futures_util::FutureExt::now_or_never(signal.wait()).expect("signalled");
    assert!(observed.after_fin);
    assert_eq!(observed.detail.code.as_str(), "HTTP_CANCELLED");
    // No later payload is buffered after the reset.
    http.accept_payload(vec![2; 10]);
    assert_eq!(http.retained_bytes(), 0);
}

#[test]
fn a_fin_waits_behind_a_parked_write_and_a_reset_fails_both() {
    let (mut http, _, _) = state();
    let (write, mut write_rx) = oneshot::channel();
    http.park_write(vec![9; 1_000], write);
    assert!(!http.accepts_write(), "one parked write at a time");
    assert_eq!(http.retained_bytes(), 1_000);
    let (finish, mut finish_rx) = oneshot::channel();
    assert!(http.defer_finish(finish).is_none(), "FIN deferred");
    // The retry path takes the write, then the deferred FIN, in order.
    let (data, reply) = http.take_parked().expect("parked");
    assert_eq!(data.len(), 1_000);
    let _ = reply.send(true);
    assert!(matches!(write_rx.try_recv(), Ok(true)));
    let reply = http.take_deferred_finish().expect("deferred finish");
    let _ = reply.send(true);
    assert!(matches!(finish_rx.try_recv(), Ok(true)));
    // With nothing parked a FIN is emitted at once.
    let (finish, _) = oneshot::channel();
    assert!(http.defer_finish(finish).is_some());
    // A reset fails a parked write and a deferred FIN.
    let (mut http, _, _) = state();
    let (write, mut write_rx) = oneshot::channel();
    http.park_write(vec![1; 10], write);
    let (finish, mut finish_rx) = oneshot::channel();
    assert!(http.defer_finish(finish).is_none());
    http.abort(reset_reason::ADAPTER_FAILURE, false);
    assert!(matches!(write_rx.try_recv(), Ok(false)));
    assert!(matches!(finish_rx.try_recv(), Ok(false)));
    assert!(!http.accepts_write());
}

#[test]
fn the_request_record_log_counts_heads_bodies_and_end_without_payload() {
    let (mut http, _, _) = state();
    let head = [0x01, 0, 0, 0, 0, 0, 0, 2, b'{', b'}'];
    http.accept_payload(head[..5].to_vec());
    http.accept_payload(head[5..].to_vec());
    http.accept_payload(vec![0x03, 0, 0, 0, 0, 0, 0, 3, 7, 7, 7]);
    http.accept_payload(vec![0x04, 0, 0, 0, 0, 0, 0, 0]);
    let snapshot = http.request_tracker.snapshot();
    assert_eq!((snapshot.heads, snapshot.bodies, snapshot.ends), (1, 1, 1));
    assert_eq!(snapshot.body_bytes, 3);
}

#[test]
fn the_freeze_is_published_to_the_exchange_clock() {
    let (notifier, _) = reset_signal_pair();
    let freeze = PauseController::new(false);
    let signal = freeze.signal();
    let http = DeviceHttpState::new(notifier, 1, freeze, None);
    http.publish_freeze(true);
    assert!(signal.is_paused());
    http.publish_freeze(false);
    assert!(!signal.is_paused());
}

fn http_stream(state: Option<DeviceHttpState>) -> M2Stream {
    let started = Instant::now();
    let deadline = DualDeadline::new(started, SystemTime::now(), Duration::from_secs(1))
        .expect("test deadline");
    M2Stream {
        export: crate::LocalServiceDescriptor::default(),
        operation_id: "operation".to_owned(),
        service_id: "service".to_owned(),
        operation: HTTP_FORWARD_OPERATION.to_owned(),
        auth: AuthContext {
            challenge_id: "challenge".to_owned(),
            nonce: "nonce".to_owned(),
            permission_digest: "permission".to_owned(),
            grant_revision: 1,
            deadline,
            operation_deadline: deadline,
            state: {
                let mut state = crate::AuthLifecycle::unconfirmed();
                state
                    .transition(crate::AuthEvent::Confirm)
                    .expect("a first confirmation");
                state
            },
        },
        sequence: StreamState::new(1, 1024).expect("test sequence"),
        buffered_sequences: Vec::new(),
        pending: VecDeque::new(),
        pending_bytes: 0,
        record_buffer: Vec::new(),
        record_expected: None,
        input: InputState::Open,
        output: OutputState::Open,
        http: state,
        stream_authority: None,
        peer_close_awaited: false,
        peer_reset_discarded_record: false,
    }
}

#[tokio::test]
async fn admission_freeze_edges_reach_existing_and_new_exchange_clocks() {
    let (mut actor, _, _carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut clocks = Vec::new();
    for (id, operation) in [(1, HTTP_FORWARD_OPERATION), (3, FS_STREAM_OPERATION)] {
        let freeze = actor.exchange_freeze();
        clocks.push(freeze.signal());
        let (notifier, _) = reset_signal_pair();
        let mut stream = http_stream(Some(DeviceHttpState::new(notifier, 1, freeze, None)));
        stream.operation = operation.to_owned();
        stream.sequence = StreamState::new(id, 1024).expect("stream sequence");
        actor.streams.insert(id, stream);

        if id == 1 {
            assert!(!clocks[0].is_paused());
            actor.apply_admission(AdmissionEvent::GoAway);
            assert!(!clocks[0].is_paused());
        }
        actor.apply_admission(AdmissionEvent::Freeze);
        assert!(clocks.iter().all(|clock| clock.is_paused()));
    }
    actor.apply_admission(AdmissionEvent::GoAway);
    assert!(clocks.iter().all(|clock| clock.is_paused()));
    actor.apply_admission(AdmissionEvent::Resume);
    assert!(clocks.iter().all(|clock| !clock.is_paused()));
    actor.apply_admission(AdmissionEvent::Freeze);
    actor.apply_admission(AdmissionEvent::Resume);
    assert!(clocks.iter().all(|clock| !clock.is_paused()));
}

#[tokio::test]
async fn active_http_progress_is_sampled_but_a_completed_batch_is_immediate() {
    let (mut actor, key, _carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut updates = actor.status.subscribe();
    actor.streams.insert(1, http_stream(Some(state().0)));
    actor.publish_status();
    assert_eq!(updates.borrow_and_update().streams, 1);

    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 1, 1, 0, vec![7; 16]))
        .await
        .expect("request data");
    let (tx, mut rx) = oneshot::channel();
    actor.http_read(1, tx).await.unwrap();
    assert!(matches!(rx.try_recv(), Ok(DeviceRead::Data(bytes)) if bytes == [7; 16]));
    let (tx, mut rx) = oneshot::channel();
    actor.http_write(1, vec![9; 8], false, tx).await.unwrap();
    assert_eq!(rx.try_recv(), Ok(true));
    actor.publish_due_status();
    assert!(!updates.has_changed().unwrap());

    // The ordinary 100 ms tick publishes even with no queued output
    // and no further carrier or adapter activity.
    actor.flush_maintenance_outputs().await.unwrap();
    assert!(updates.has_changed().unwrap());
    {
        let snapshot = updates.borrow_and_update();
        assert_eq!(snapshot.emitted_sequences, 1);
        assert_eq!(snapshot.received_sequences, 1);
        assert_eq!(snapshot.replay_frames, 1);
        assert_eq!(snapshot.replay_bytes, 8);
    }
    for frame in [Frame::ack(1, 1, 1, 1), Frame::window_update(1, 1, 1, 2048)] {
        actor.handle_frame(key.clone(), frame).await.unwrap();
    }
    actor.publish_due_status();
    assert!(!updates.has_changed().unwrap());
    actor
        .handle_frame(key.clone(), Frame::fin(1, 1, 1, 3, 1))
        .await
        .unwrap();
    // The loop does this at the end of the same turn.
    actor.publish_due_status();
    assert!(updates.has_changed().unwrap());
    assert_eq!(updates.borrow_and_update().received_sequences, 1);
    // A gap-closing DATA can make an already buffered FIN ready.
    actor
        .handle_frame(key, Frame::data(1, 1, 1, 2, 1, vec![8; 16]))
        .await
        .unwrap();
    actor.publish_due_status();
    assert!(updates.has_changed().unwrap());
    let snapshot = updates.borrow_and_update();
    assert_eq!(snapshot.received_sequences, 3);
    assert_eq!(snapshot.replay_frames, 0);
}

#[tokio::test]
async fn status_sampling_is_limited_to_steady_authorized_http() {
    let (mut actor, _key, _carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut updates = actor.status.subscribe();
    let mut stream = http_stream(Some(state().0));
    stream.operation = FS_STREAM_OPERATION.to_owned();
    actor.streams.insert(1, stream);
    actor.publish_frame_status(1, FrameKind::Data);
    actor.publish_due_status();
    assert!(
        updates.has_changed().unwrap(),
        "filesystem uses the same adapter"
    );
    updates.mark_unchanged();

    let stream = actor.streams.get_mut(&1).unwrap();
    stream.operation = HTTP_FORWARD_OPERATION.to_owned();
    stream.auth.transition(AuthEvent::Refresh).unwrap();
    actor.publish_frame_status(1, FrameKind::WindowUpdate);
    actor.publish_due_status();
    assert!(updates.has_changed().unwrap(), "refresh must stay visible");
    updates.mark_unchanged();

    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .auth
        .transition(AuthEvent::Confirm)
        .unwrap();
    actor.publish_frame_status(1, FrameKind::Ack);
    actor.publish_due_status();
    assert!(!updates.has_changed().unwrap());
    actor.publish_frame_status(1, FrameKind::Reset);
    actor.publish_due_status();
    assert!(updates.has_changed().unwrap(), "reset is immediate");
    updates.mark_unchanged();
    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .auth
        .transition(AuthEvent::Invalidate)
        .unwrap();
    actor.publish_frame_status(1, FrameKind::Ack);
    actor.publish_due_status();
    assert!(
        updates.has_changed().unwrap(),
        "invalidated after confirmation"
    );
}

#[tokio::test]
async fn maintenance_publishes_a_parked_write_unblocked_in_the_same_tick() {
    let (mut actor, _key, _carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, http_stream(Some(state().0)));
    let (reply, mut result) = oneshot::channel();
    actor
        .http_write(1, vec![7; 2000], false, reply)
        .await
        .unwrap();
    assert!(matches!(
        result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let mut updates = actor.status.subscribe();
    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .sequence
        .apply_window_update(Direction::ConnectorToRelay, 65_536)
        .unwrap();
    actor.flush_maintenance_outputs().await.unwrap();
    assert_eq!(result.try_recv(), Ok(true));
    assert!(updates.has_changed().unwrap());
    let snapshot = updates.borrow_and_update();
    assert_eq!(snapshot.emitted_sequences, 1);
    assert_eq!(snapshot.replay_bytes, 2000);
}

#[tokio::test]
async fn closed_status_includes_the_last_http_progress_before_carrier_teardown() {
    let (mut actor, key, _carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut updates = actor.status.subscribe();
    actor.streams.insert(1, http_stream(Some(state().0)));
    actor.publish_status();
    let predecessor = updates.borrow_and_update().active_connection_id.clone();
    actor
        .handle_frame(key, Frame::data(1, 1, 1, 1, 0, vec![8; 16]))
        .await
        .unwrap();
    let (write, mut reply) = oneshot::channel();
    actor.http_write(1, vec![9; 8], false, write).await.unwrap();
    assert_eq!(reply.try_recv(), Ok(true));
    assert!(!updates.has_changed().unwrap());
    let retained = actor.aggregate_retained_bytes();
    let status = actor.connection_status();
    actor.active.key = CarrierKey::new(0, "shutdown");
    actor.publish_closed(status, "stopped");
    let snapshot = updates.borrow_and_update();
    assert_eq!(snapshot.phase, "closed");
    assert_eq!(snapshot.active_connection_id, predecessor);
    assert_eq!(snapshot.received_sequences, 1);
    assert_eq!(snapshot.emitted_sequences, 1);
    assert_eq!(snapshot.replay_bytes, 8);
    assert_eq!(snapshot.queue_bytes, retained);
}

#[tokio::test]
async fn refresh_holds_buffered_http_input_until_a_new_confirmation() {
    for (payload, reset) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut actor, key, _carrier, _control) =
            super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = http_stream(Some(state().0));
        let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
            .expect("live deadline");
        stream.auth.deadline = long;
        stream.auth.operation_deadline = long;
        actor.streams.insert(1, stream);
        let frame = if payload {
            Frame::data(1, 1, 1, 1, 0, vec![7; 16])
        } else {
            Frame::fin(1, 1, 1, 1, 0)
        };
        actor
            .handle_frame(key, frame)
            .await
            .expect("buffer request");
        actor
            .streams
            .get_mut(&1)
            .expect("live stream")
            .auth
            .transition(AuthEvent::Refresh)
            .expect("start renewal");
        let (tx, mut rx) = oneshot::channel();
        actor.http_read(1, tx).await.expect("park read");
        assert!(
            matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
            "reader must wait for a current grant"
        );
        let http = actor.streams[&1].http.as_ref().expect("HTTP");
        assert_eq!(http.buffered, if payload { 16 } else { 0 });
        assert!(!http.request.fin_delivered());

        if reset {
            let reason = tunnel_protocol::reset_reason::AUTHORIZATION_STALE;
            actor.http_abort(1, reason);
            assert!(matches!(rx.try_recv(), Ok(DeviceRead::Reset(code)) if code == reason));
            let http = actor.streams[&1].http.as_ref().expect("HTTP");
            assert_eq!(http.buffered, 0);
            assert!(http.reader.is_none());
            continue;
        }

        actor
            .handle_authorization_confirmed(AuthorizationConfirmed::new(
                "reply",
                "request",
                actor.session.session_id.clone(),
                actor.session.epoch,
                1,
                "challenge",
                "nonce",
                "permission",
                1,
                2_000,
            ))
            .await
            .expect("renew");
        actor.serve_due_readers().await.expect("read after renewal");
        let read = rx.try_recv().expect("released immediately");
        if payload {
            assert!(matches!(read, DeviceRead::Data(bytes) if bytes == [7; 16]));
        } else {
            assert!(matches!(read, DeviceRead::Fin));
        }
    }
}

/// What the connector did with HTTP stream 1 when the relay refused its
/// refresh as `stream closed`.
struct RefusedHttpRefresh {
    lapses: u64,
    /// RESET frames the connector put on the carrier.
    resets: usize,
    invalidated: bool,
    /// Input still held for a confirmation that can never come.
    withheld: usize,
}

/// Drive HTTP stream 1, confirmed and then refreshing, with its response
/// complete or not, through the relay's request FIN and the refusal in
/// the given order.
async fn refused_http_refresh(response_complete: bool, fin_first: bool) -> RefusedHttpRefresh {
    let (mut actor, key, mut receiver, _control_receiver) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = http_stream(Some(state().0));
    stream
        .auth
        .transition(crate::AuthEvent::Refresh)
        .expect("refresh");
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    if response_complete {
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("the response FIN is sequenced");
    }
    actor.streams.insert(1, stream);
    let session_id = actor.session.session_id.clone();
    let epoch = actor.session.epoch;
    for fin_step in [fin_first, !fin_first] {
        if fin_step {
            actor
                .handle_frame(key.clone(), Frame::fin(1, 1, 1, 1, 0))
                .await
                .expect("the relay's request FIN is taken");
        } else {
            actor
                .handle_authorization_invalidated(AuthorizationInvalidated::new(
                    "invalidation",
                    session_id.clone(),
                    epoch,
                    1,
                    "challenge",
                    1,
                    tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED,
                ))
                .await
                .expect("the refusal is handled");
        }
    }
    let mut resets = 0;
    while let Ok(command) = receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command
            && Frame::decode(&frame.bytes).expect("frame decodes").kind == FrameKind::Reset
        {
            resets += 1;
        }
    }
    let stream = &actor.streams[&1];
    let outcome = RefusedHttpRefresh {
        lapses: actor.auth_expired_streams,
        resets,
        invalidated: stream.auth.invalidated(),
        withheld: stream.pending.len(),
    };
    drop(actor);
    while receiver.recv().await.is_some() {}
    outcome
}

/// Task row E1-28, the HTTP case.  The response is complete and the
/// relay, whose stream is terminal, refuses the refresh as `stream
/// closed` while its request FIN is on the data socket.  With the FIN
/// read first the exchange was already settled and nothing was counted;
/// with the refusal read first the connector counted an authorization
/// lapse and sent a RESET after its own FIN.  Neither order may count a
/// lapse or send a RESET, and neither may keep the FIN as input nothing
/// will dispatch, which the owner's STREAM_FORGET refuses.
#[tokio::test]
async fn e1_28_a_refusal_after_a_complete_response_is_no_lapse_in_either_order() {
    for fin_first in [true, false] {
        let outcome = refused_http_refresh(true, fin_first).await;
        assert_eq!(outcome.lapses, 0, "fin_first={fin_first}");
        assert_eq!(outcome.resets, 0, "fin_first={fin_first}");
        assert!(outcome.invalidated, "fin_first={fin_first}");
        assert_eq!(outcome.withheld, 0, "fin_first={fin_first}");
    }
}

/// The control: a response the refusal cut short is a lapse and a RESET,
/// in either order.
#[tokio::test]
async fn e1_28_a_refusal_during_an_http_response_is_a_lapse_in_either_order() {
    for fin_first in [true, false] {
        let outcome = refused_http_refresh(false, fin_first).await;
        assert_eq!(outcome.lapses, 1, "fin_first={fin_first}");
        assert_eq!(outcome.resets, 1, "fin_first={fin_first}");
        assert!(outcome.invalidated, "fin_first={fin_first}");
        assert_eq!(outcome.withheld, 0, "fin_first={fin_first}");
    }
}

/// A registry without a diagnostics consumer. Its error path must still
/// send the report to the actor for the failure and refusal logs.
#[derive(Debug)]
struct Unobserved;

impl ServiceRegistry for Unobserved {
    fn http_export(&self, _: &str) -> Option<HttpExport> {
        None
    }

    fn diagnostics(&self) -> crate::DeviceHttpDiagnostics {
        panic!("unobserved history")
    }

    fn exchange_diagnostics(&self) -> Option<crate::DeviceHttpDiagnostics> {
        None
    }

    fn may_record_http_exchanges(&self) -> bool {
        false
    }
}

fn start_test_post(actor: &mut M2Actor, fail: bool) -> (Vec<u8>, mpsc::Receiver<HttpActorRequest>) {
    use crate::http_forward::{HttpHandlerError, HttpHandlerFuture};
    use http_body_util::{BodyExt as _, Full};
    use tunnel_http_forward as wire;

    let mut request = wire::RequestPolicy::new(1_024).unwrap();
    request.allow_route(wire::Method::Post, "/").unwrap();
    request.allow_http_version(wire::HttpVersion::Http11);
    let head = wire::RequestHead {
        method: wire::Method::Post,
        path: "/".into(),
        query: String::new(),
        http_version: wire::HttpVersion::Http11,
        headers: Vec::new(),
        body_length: Some(4),
    };
    let mut bytes = Vec::new();
    wire::encode_request_head(&head, &request, &mut bytes).unwrap();
    wire::encode_body(b"post", &mut bytes);
    bytes.extend_from_slice(&wire::END_RECORD);
    let handler =
        move |request: http::Request<tunnel_http_bridge::ChannelBody>| -> HttpHandlerFuture {
            Box::pin(async move {
                let body = request.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body.as_ref(), b"post");
                if fail {
                    return Err(HttpHandlerError);
                }
                Ok(http::Response::new(
                    Full::new(body).map_err(|never| match never {}).boxed(),
                ))
            })
        };
    let export = HttpExport {
        profile: Arc::new(tunnel_http_bridge::Profile {
            request,
            response: wire::ResponsePolicy::new(1_024).unwrap(),
        }),
        config: tunnel_http_bridge::BridgeConfig::default(),
        handler: Arc::new(handler),
    };
    let open = tunnel_protocol::Open::new(
        "open",
        "session",
        1,
        1,
        "operation",
        "service",
        HTTP_FORWARD_OPERATION,
        1_024,
        1_024,
    );
    // Only this exchange holds senders, so the receiver closes once
    // both pumps and any reporting have finished.
    let (tx, rx) = mpsc::channel(1);
    let previous = std::mem::replace(&mut actor.http_requests, tx);
    let state = actor.start_http_exchange(&open, export, 1_024, 1_024);
    actor.http_requests = previous;
    assert!(state.reader.is_some(), "OPEN registers the first read");
    actor.streams.get_mut(&1).unwrap().http = Some(state);
    (bytes, rx)
}

#[tokio::test]
async fn first_http_read_and_optional_success_report() {
    for (observe, fail) in [(true, false), (false, false), (false, true)] {
        let (mut actor, _carrier, _control) = spilled_actor(0);
        if !observe {
            actor.service_registry = Box::new(Unobserved);
        }
        let (bytes, mut requests) = start_test_post(&mut actor, fail);
        let key = actor.active.key.clone();
        actor
            .handle_frame(key.clone(), Frame::data(1, 1, 1, 1, 0, bytes))
            .await
            .unwrap();
        actor
            .handle_frame(key, Frame::fin(1, 1, 1, 2, 0))
            .await
            .unwrap();
        actor.serve_due_readers().await.unwrap();
        // No actor request was serviced to deliver the whole POST.
        assert!(
            actor.streams[&1]
                .http
                .as_ref()
                .unwrap()
                .request
                .fin_delivered()
        );
        let mut reports = 0;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(request) = requests.recv().await {
                if let HttpActorRequest::Done { record, .. } = &request {
                    reports += 1;
                    assert_eq!(record.report.unwrap().error.is_some(), fail);
                }
                actor.handle_http_request(request).await.unwrap();
            }
        })
        .await
        .expect("exchange completes");
        let state = actor.streams.get_mut(&1).unwrap().http.as_mut().unwrap();
        state.task.take().unwrap().await.unwrap();
        assert_eq!(reports, usize::from(observe || fail));
        if !fail {
            assert!(actor.streams[&1].output.fin());
        }
        if observe {
            let records = actor.service_registry.diagnostics().snapshot();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].request_body_bytes, 4);
            assert_eq!(records[0].request_body_high_water, 4);
        }
    }
}

#[tokio::test]
async fn first_http_read_waits_for_refresh_and_obeys_reset_before_dispatch() {
    let (mut actor, _carrier, _control) = spilled_actor(0);
    let (bytes, _requests) = start_test_post(&mut actor, false);
    let len = bytes.len();
    actor.http_dispatch_payload(1, bytes);
    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .auth
        .transition(AuthEvent::Refresh)
        .unwrap();
    actor.serve_due_readers().await.unwrap();
    let state = actor.streams[&1].http.as_ref().unwrap();
    assert_eq!(state.buffered, len);
    assert!(state.reader.is_some());
    actor.http_abort(1, reset_reason::AUTHORIZATION_STALE);
    let state = actor.streams[&1].http.as_ref().unwrap();
    assert_eq!(state.buffered, 0);
    assert!(state.reader.is_none());
    assert_eq!(
        state.request.reset_reason(),
        Some(reset_reason::AUTHORIZATION_STALE)
    );
}

/// One small call as the actor sees it: the request's DATA and FIN are
/// one read without a WINDOW_UPDATE, and the answer's DATA and FIN are
/// one write, whose first frame brings the ACK.
#[tokio::test]
async fn a_small_call_is_one_read_and_one_write() {
    let (mut actor, key, mut carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = http_stream(Some(state().0));
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    actor.streams.insert(1, stream);
    let mut sent = move || {
        let mut frames = Vec::new();
        while let Ok(CarrierCommand::Frame(frame)) = carrier.try_recv() {
            let frame = tunnel_protocol::Frame::decode(&frame.bytes).unwrap();
            frames.push((frame.kind, frame.ack));
        }
        frames
    };

    let (reader, mut read) = oneshot::channel();
    actor.http_read(1, reader).await.unwrap();
    actor
        .handle_frame(
            key.clone(),
            tunnel_protocol::Frame::data(1, 1, 1, 1, 0, vec![7; 16]),
        )
        .await
        .unwrap();
    actor
        .handle_frame(key.clone(), tunnel_protocol::Frame::fin(1, 1, 1, 2, 0))
        .await
        .unwrap();
    actor.serve_due_readers().await.unwrap();
    assert!(matches!(read.try_recv(), Ok(DeviceRead::Last(data)) if data == [7; 16]));
    assert_eq!(sent(), [], "the answer brings the ACK");
    assert_eq!(
        actor.active.pending_controls[&1].acknowledged,
        Some(2),
        "or else the next tick"
    );

    let (reply, mut written) = oneshot::channel();
    actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 1,
            data: vec![9; 8],
            fin: true,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(written.try_recv(), Ok(true));
    assert_eq!(sent(), [(FrameKind::Data, 2), (FrameKind::Fin, 2)]);
    assert!(actor.active.pending_controls.is_empty());
    assert!(actor.streams[&1].output.fin());
}

/// The bytes of a larger request wait at the relay until their ACK, so
/// that goes out with the request's end and not with the answer.
#[tokio::test]
async fn a_larger_request_is_acknowledged_at_its_end() {
    let small = usize::try_from(super::super::SMALL_REQUEST).unwrap();
    for (length, waits) in [(small, true), (small + 1, false)] {
        let (mut actor, key, mut carrier, _control) =
            super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = http_stream(Some(state().0));
        stream.sequence = tunnel_protocol::StreamState::new(1, 64 * 1024).unwrap();
        actor.streams.insert(1, stream);
        let data = tunnel_protocol::Frame::data(1, 1, 1, 1, 0, vec![7; length]);
        actor.handle_frame(key.clone(), data).await.unwrap();
        let end = tunnel_protocol::Frame::fin(1, 1, 1, 2, 0);
        actor.handle_frame(key.clone(), end).await.unwrap();
        let mut acknowledged = None;
        while let Ok(CarrierCommand::Frame(frame)) = carrier.try_recv() {
            let frame = tunnel_protocol::Frame::decode(&frame.bytes).unwrap();
            acknowledged = Some(frame.ack);
        }
        assert_eq!(acknowledged, (!waits).then_some(2), "{length} bytes");
    }
}

/// While a request is still coming, a relay may hold its next part back
/// for room and sends it on an ACK frame. An answer that has begun does
/// not take that frame's place.
#[tokio::test]
async fn an_early_answer_leaves_the_ack_of_an_unfinished_request() {
    let (mut actor, key, mut carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = http_stream(Some(state().0));
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    actor.streams.insert(1, stream);
    let part = tunnel_protocol::Frame::data(1, 1, 1, 1, 0, vec![7; 16]);
    actor.handle_frame(key.clone(), part).await.unwrap();
    let (reply, _written) = oneshot::channel();
    actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 1,
            data: vec![9; 8],
            fin: false,
            reply,
        })
        .await
        .unwrap();
    let mut kinds = Vec::new();
    while let Ok(CarrierCommand::Frame(frame)) = carrier.try_recv() {
        kinds.push(tunnel_protocol::Frame::decode(&frame.bytes).unwrap().kind);
    }
    assert!(kinds.contains(&FrameKind::Data));
    assert!(
        kinds.contains(&FrameKind::Ack)
            || actor.active.pending_controls[&1].acknowledged == Some(1),
        "the ACK is sent or still due"
    );
}

/// Taking queued messages costs a task nothing of its turn with tokio, so
/// a queue that is always full must not keep the thread from the others.
#[tokio::test]
async fn a_full_queue_leaves_other_tasks_their_turns() {
    let (mut actor, _key, _carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (requests, mut queued) = mpsc::channel(64);
    let (_events, mut events) = mpsc::channel(1);
    let turns = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = std::rc::Rc::clone(&turns);
    let neighbour = async move {
        loop {
            counted.set(counted.get() + 1);
            tokio::task::yield_now().await;
        }
    };
    let local = tokio::task::LocalSet::new();
    local.spawn_local(neighbour);
    local
        .run_until(async {
            for _ in 0..80 {
                while queued.len() < 40 {
                    let (reply, _) = oneshot::channel();
                    requests
                        .try_send(HttpActorRequest::Finish {
                            stream_id: 1,
                            reply,
                        })
                        .unwrap();
                }
                let now = Instant::now() + Duration::from_secs(60);
                actor
                    .drain_ready(now, &mut queued, &mut events)
                    .await
                    .unwrap();
            }
        })
        .await;
    // 1,280 messages, at most 128 for each turn of the session.
    assert!(turns.get() >= 9, "{} turns", turns.get());
}

/// Queued messages follow the one in hand only until the turn's time or
/// count is up, or a stop: control and the deadlines wait no longer.
#[tokio::test]
async fn a_turn_ends_by_time_by_count_and_by_a_stop() {
    let (mut actor, _key, _carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (requests, mut queued) = mpsc::channel(64);
    let (_events, mut events) = mpsc::channel(1);
    for _ in 0..40 {
        let (reply, _) = oneshot::channel();
        requests
            .try_send(HttpActorRequest::Finish {
                stream_id: 1,
                reply,
            })
            .unwrap();
    }
    let now = Instant::now();
    let over = now.checked_sub(super::super::READY_TIME).unwrap();
    actor
        .drain_ready(over, &mut queued, &mut events)
        .await
        .unwrap();
    assert_eq!(queued.len(), 40, "the time is up");
    let long = now + Duration::from_secs(60);
    actor
        .drain_ready(long, &mut queued, &mut events)
        .await
        .unwrap();
    assert_eq!(queued.len(), 40 - super::super::READY_BATCH);
    actor.cancellation.cancel();
    actor
        .drain_ready(long, &mut queued, &mut events)
        .await
        .unwrap();
    assert_eq!(queued.len(), 40 - super::super::READY_BATCH);
}

/// A last write that has to wait parks with its FIN behind it, and its
/// one reply comes when both are out.
#[tokio::test]
async fn a_parked_last_write_keeps_its_fin_and_answers_once() {
    let (mut actor, key, mut carrier, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, http_stream(Some(state().0)));
    let (reply, mut written) = oneshot::channel();
    // The stream has 1,024 bytes of credit.
    actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 1,
            data: vec![9; 2_000],
            fin: true,
            reply,
        })
        .await
        .unwrap();
    assert!(written.try_recv().is_err() && carrier.try_recv().is_err());
    assert!(!actor.streams[&1].output.fin());
    actor
        .handle_frame(key, tunnel_protocol::Frame::window_update(1, 1, 1, 4_096))
        .await
        .unwrap();
    assert_eq!(written.try_recv(), Ok(true));
    let mut kinds = Vec::new();
    while let Ok(CarrierCommand::Frame(frame)) = carrier.try_recv() {
        kinds.push(tunnel_protocol::Frame::decode(&frame.bytes).unwrap().kind);
    }
    assert_eq!(kinds, [FrameKind::Data, FrameKind::Fin]);

    // An abort answers a parked last write with a failure.
    actor.streams.insert(3, http_stream(Some(state().0)));
    let (reply, mut written) = oneshot::channel();
    actor
        .http_write(3, vec![9; 2_000], true, reply)
        .await
        .unwrap();
    actor.http_abort(3, M2_RESET_PROTOCOL);
    assert_eq!(written.try_recv(), Ok(false));
}

/// Task row M6-C277: an actor whose carrier refuses bulk frames (only
/// its reserved slots are free) and whose bounded pending-output queue
/// has `free_pending` slots left, with HTTP stream 1 holding `parked`
/// (a write refused for lack of send credit) and a FIN queued behind it.
struct RefusedRetry {
    actor: M2Actor,
    receiver: mpsc::Receiver<CarrierCommand>,
    /// Reserved carrier slots; dropping them drains the writer.
    held: Vec<mpsc::OwnedPermit<CarrierCommand>>,
    write_rx: oneshot::Receiver<bool>,
    finish_rx: oneshot::Receiver<bool>,
    parked: Vec<u8>,
}

async fn refused_retry(free_pending: usize) -> RefusedRetry {
    const CAPACITY: usize = M2_CARRIER_RESERVED_FRAMES + 4;
    let (mut actor, _key, receiver, _control) =
        super::super::tests::test_actor_with_carrier(CAPACITY);
    let mut stream = http_stream(Some(state().0));
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    actor.streams.insert(1, stream);
    // 1,024 bytes of send credit: a 2,000-byte write parks for credit.
    let parked: Vec<u8> = (0..2_000_u32).map(|byte| (byte % 251) as u8).collect();
    let (write, mut write_rx) = oneshot::channel();
    actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 1,
            data: parked.clone(),
            fin: false,
            reply: write,
        })
        .await
        .expect("a write without credit parks");
    let (finish, mut finish_rx) = oneshot::channel();
    actor
        .handle_http_request(HttpActorRequest::Finish {
            stream_id: 1,
            reply: finish,
        })
        .await
        .expect("the FIN queues behind the parked write");
    assert!(write_rx.try_recv().is_err() && finish_rx.try_recv().is_err());
    assert_eq!(
        actor.streams[&1].http.as_ref().unwrap().parked_len(),
        Some(2_000)
    );
    // The writer has only its reserved slots left, and other streams'
    // retained outputs leave `free_pending` pending-output slots.
    let held = (0..CAPACITY - M2_CARRIER_RESERVED_FRAMES)
        .map(|_| {
            actor
                .active
                .tx
                .clone()
                .try_reserve_owned()
                .expect("a free carrier slot")
        })
        .collect::<Vec<_>>();
    actor.config.limits.max_queue_frames = 4;
    for _ in 0..4 - free_pending {
        actor.pending_outputs.push_back(PendingOutput {
            stream_id: 2,
            kind: FrameKind::Ack,
            payload: Vec::new(),
            reset_reason: None,
        });
    }
    // Credit arrives: the parked write now fits its stream's window.
    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .sequence
        .apply_window_update(Direction::ConnectorToRelay, 65_536)
        .expect("credit");
    assert!(
        actor.http_write_fits(1, 2_000, true),
        "only the queues refuse it"
    );
    RefusedRetry {
        actor,
        receiver,
        held,
        write_rx,
        finish_rx,
        parked,
    }
}

/// Drain the writer, run the actor tick's retries, and return stream 1's
/// sequenced frames as (kind, sequence, payload).
async fn drained_stream_frames(mut retry: RefusedRetry) -> Vec<(FrameKind, u64, Vec<u8>)> {
    retry.held.clear();
    retry
        .actor
        .flush_pending_outputs()
        .await
        .expect("retained outputs flush");
    retry
        .actor
        .retry_all_http_parked()
        .await
        .expect("the tick retries what is held");
    assert!(
        matches!(retry.write_rx.try_recv(), Ok(true)),
        "the parked write completes"
    );
    assert!(
        matches!(retry.finish_rx.try_recv(), Ok(true)),
        "the held FIN is released"
    );
    assert!(retry.actor.streams[&1].output.fin());
    assert!(
        !retry.actor.streams[&1]
            .http
            .as_ref()
            .unwrap()
            .awaits_retry()
    );
    let mut frames = Vec::new();
    while let Ok(command) = retry.receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            let frame = Frame::decode(&frame.bytes).expect("frame decodes");
            if frame.stream_id == 1 {
                frames.push((frame.kind, frame.sequence, frame.payload));
            }
        }
    }
    frames
}

/// Task row M6-C277.  The retry takes the parked write out of its slot;
/// the carrier and the pending-output queue then both refuse it.  The
/// write must go back, the FIN must stay behind it, the session must
/// survive, and once the writer drains the bytes are sequenced exactly
/// once, ahead of the FIN.
#[tokio::test]
async fn m6_c277_a_refused_retry_reparks_the_write_ahead_of_its_fin() {
    let mut retry = refused_retry(0).await;
    for attempt in 0..2 {
        let result = retry.actor.retry_http_parked(1).await;
        assert!(
            result.is_ok(),
            "attempt {attempt}: a full output queue is backpressure, not a session fault: {result:?}"
        );
        let http = retry.actor.streams[&1].http.as_ref().unwrap();
        assert_eq!(
            http.parked_len(),
            Some(2_000),
            "attempt {attempt}: the refused write is parked again"
        );
        assert!(
            http.writer.finish_queued(),
            "attempt {attempt}: the FIN stays queued behind it"
        );
        assert!(
            retry.write_rx.try_recv().is_err() && retry.finish_rx.try_recv().is_err(),
            "attempt {attempt}: neither reply is answered or dropped"
        );
        assert!(!has_pending_output_for_stream(
            &retry.actor.pending_outputs,
            1
        ));
    }
    assert_eq!(
        retry.actor.streams[&1]
            .sequence
            .direction(Direction::ConnectorToRelay)
            .last_emitted(),
        0,
        "nothing was sequenced for the refused write"
    );
    let parked = retry.parked.clone();
    let frames = drained_stream_frames(retry).await;
    assert_eq!(
        frames,
        vec![
            (FrameKind::Data, 1, parked),
            (FrameKind::Fin, 2, Vec::new())
        ]
    );
}

/// Task row M6-C277, the FIN half.  The retried write takes the last
/// pending-output slot, so the FIN taken after it is refused.  It must be
/// held again, not dropped, and follow the bytes once there is room.
#[tokio::test]
async fn m6_c277_a_fin_refused_behind_a_retried_write_is_held_and_follows_it() {
    let mut retry = refused_retry(1).await;
    let result = retry.actor.retry_http_parked(1).await;
    assert!(
        result.is_ok(),
        "a full output queue is backpressure, not a session fault: {result:?}"
    );
    assert!(
        matches!(retry.write_rx.try_recv(), Ok(true)),
        "the write is retained for the carrier in order"
    );
    let http = retry.actor.streams[&1].http.as_ref().unwrap();
    assert_eq!(http.parked_len(), None);
    assert!(http.writer.finish_queued(), "the refused FIN is held again");
    assert!(
        retry.finish_rx.try_recv().is_err(),
        "the FIN reply is neither answered nor dropped"
    );
    assert!(!retry.actor.streams[&1].output.fin());
    let parked = retry.parked.clone();
    let frames = drained_stream_frames_after_write(retry).await;
    assert_eq!(
        frames,
        vec![
            (FrameKind::Data, 1, parked),
            (FrameKind::Fin, 2, Vec::new())
        ]
    );
}

/// As [`drained_stream_frames`], for a write already answered.
async fn drained_stream_frames_after_write(
    mut retry: RefusedRetry,
) -> Vec<(FrameKind, u64, Vec<u8>)> {
    let (answered, receiver) = oneshot::channel();
    answered.send(true).expect("receiver held");
    retry.write_rx = receiver;
    drained_stream_frames(retry).await
}

#[tokio::test]
async fn one_frame_write_keeps_the_same_allocation_on_refusal_and_deferral() {
    let mut full = saturated();
    let body = vec![42; MAX_PAYLOAD_LEN];
    let ptr = body.as_ptr();
    let body = full
        .actor
        .emit_parked_chunks(1, body)
        .await
        .unwrap()
        .expect("full queue");
    assert_eq!(body.as_ptr(), ptr);
    assert_eq!(body.len(), MAX_PAYLOAD_LEN);
    let (mut actor, _key, _receiver, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_RESERVED_FRAMES);
    actor.streams.insert(1, http_stream(Some(state().0)));
    assert!(actor.emit_parked_chunks(1, body).await.unwrap().is_none());
    assert_eq!(actor.pending_outputs.len(), 1);
    assert_eq!(actor.pending_outputs[0].payload.as_ptr(), ptr);
    assert_eq!(actor.pending_output_bytes, MAX_PAYLOAD_LEN);
    assert_eq!(actor.pending_outputs[0].payload, vec![42; MAX_PAYLOAD_LEN]);
}

/// Task row M6-C277: a write longer than one frame whose later chunk is
/// refused parks only the unsequenced rest, so no byte is sent twice.
#[tokio::test]
async fn m6_c277_a_partly_retained_write_reparks_only_its_rest() {
    let (mut actor, _key, _receiver, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_RESERVED_FRAMES);
    actor.streams.insert(1, http_stream(Some(state().0)));
    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .sequence
        .apply_window_update(Direction::ConnectorToRelay, 1 << 20)
        .expect("credit");
    actor.config.limits.max_queue_frames = 1;
    let data: Vec<u8> = (0..MAX_PAYLOAD_LEN as u32 + 10)
        .map(|byte| (byte % 251) as u8)
        .collect();
    let rest = actor
        .emit_parked_chunks(1, data.clone())
        .await
        .expect("a refused chunk is not an error")
        .expect("the second chunk is refused");
    assert_eq!(rest, data[MAX_PAYLOAD_LEN..]);
    assert_eq!(actor.pending_outputs.len(), 1);
    assert_eq!(actor.pending_outputs[0].payload, data[..MAX_PAYLOAD_LEN]);
}

/// Task row M6-C277, the sibling paths: an actor whose carrier has no
/// free slot and whose bounded pending-output queue is full of other
/// streams' outputs, with HTTP stream 1 open and holding send credit.
struct Saturated {
    actor: M2Actor,
    receiver: mpsc::Receiver<CarrierCommand>,
    _control: mpsc::Receiver<crate::QueuedMessage>,
    /// Every carrier slot; dropping them drains the writer.
    held: Vec<mpsc::OwnedPermit<CarrierCommand>>,
}

fn saturated() -> Saturated {
    const CAPACITY: usize = M2_CARRIER_RESERVED_FRAMES + 4;
    let (mut actor, _key, receiver, control) =
        super::super::tests::test_actor_with_carrier(CAPACITY);
    let mut stream = http_stream(Some(state().0));
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    stream
        .sequence
        .apply_window_update(Direction::ConnectorToRelay, 65_536)
        .expect("credit");
    actor.streams.insert(1, stream);
    let held = (0..CAPACITY)
        .map(|_| {
            actor
                .active
                .tx
                .clone()
                .try_reserve_owned()
                .expect("a free carrier slot")
        })
        .collect::<Vec<_>>();
    actor.config.limits.max_queue_frames = 4;
    for _ in 0..4 {
        actor.pending_outputs.push_back(PendingOutput {
            stream_id: 2,
            kind: FrameKind::Ack,
            payload: Vec::new(),
            reset_reason: None,
        });
    }
    Saturated {
        actor,
        receiver,
        _control: control,
        held,
    }
}

impl Saturated {
    /// Drain the writer and run the actor tick's flush and retries.
    async fn drain(&mut self) {
        self.held.clear();
        self.actor
            .flush_pending_outputs()
            .await
            .expect("retained outputs flush");
        self.actor
            .retry_all_http_parked()
            .await
            .expect("the tick retries what is held");
    }

    /// Stream 1's frames on the carrier as (kind, sequence, payload).
    fn stream_frames(&mut self) -> Vec<(FrameKind, u64, Vec<u8>)> {
        let mut frames = Vec::new();
        while let Ok(command) = self.receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                let frame = Frame::decode(&frame.bytes).expect("frame decodes");
                if frame.stream_id == 1 {
                    frames.push((frame.kind, frame.sequence, frame.payload));
                }
            }
        }
        frames
    }
}

/// Task row M6-C277: a first write that fits its stream's window but is
/// refused by the full carrier and pending-output queues parks, as a
/// write without credit does; it does not end the session.
#[tokio::test]
async fn m6_c277_a_first_write_the_queues_refuse_parks() {
    let mut saturated = saturated();
    let data: Vec<u8> = (0..2_000_u32).map(|byte| (byte % 251) as u8).collect();
    let (write, mut write_rx) = oneshot::channel();
    let result = saturated
        .actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 1,
            data: data.clone(),
            fin: false,
            reply: write,
        })
        .await;
    assert!(
        result.is_ok(),
        "a full output queue is backpressure, not a session fault: {result:?}"
    );
    assert_eq!(
        saturated.actor.streams[&1]
            .http
            .as_ref()
            .unwrap()
            .parked_len(),
        Some(2_000)
    );
    assert!(
        write_rx.try_recv().is_err(),
        "the write is not answered yet"
    );
    saturated.drain().await;
    assert!(matches!(write_rx.try_recv(), Ok(true)));
    assert_eq!(saturated.stream_frames(), vec![(FrameKind::Data, 1, data)]);
}

/// Task row M6-C277: a FIN with no write parked ahead of it that the
/// full queues refuse is held and sequenced by a later retry; it does
/// not end the session, and no write is accepted behind it.
#[tokio::test]
async fn m6_c277_a_direct_fin_the_queues_refuse_is_held_and_retried() {
    let mut saturated = saturated();
    let (finish, mut finish_rx) = oneshot::channel();
    let result = saturated
        .actor
        .handle_http_request(HttpActorRequest::Finish {
            stream_id: 1,
            reply: finish,
        })
        .await;
    assert!(
        result.is_ok(),
        "a full output queue is backpressure, not a session fault: {result:?}"
    );
    assert!(finish_rx.try_recv().is_err(), "the FIN is not answered yet");
    assert!(!saturated.actor.streams[&1].output.fin());
    let (write, mut write_rx) = oneshot::channel();
    saturated
        .actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 1,
            data: vec![7; 10],
            fin: false,
            reply: write,
        })
        .await
        .expect("a write behind a held FIN is refused, not fatal");
    assert!(matches!(write_rx.try_recv(), Ok(false)));
    saturated.drain().await;
    assert!(matches!(finish_rx.try_recv(), Ok(true)));
    assert_eq!(
        saturated.stream_frames(),
        vec![(FrameKind::Fin, 1, Vec::new())]
    );
    saturated.drain().await;
    assert!(saturated.stream_frames().is_empty(), "the FIN is sent once");
}

/// Task row M6-C277: a handler RESET the full queues refuse is held for
/// the stream and sequenced exactly once by a later retry.  It neither
/// ends the session nor lets a FIN be sent in its place.
#[tokio::test]
async fn m6_c277_a_reset_the_queues_refuse_is_held_and_sent_once() {
    let mut saturated = saturated();
    let (reset, mut reset_rx) = oneshot::channel();
    let result = saturated
        .actor
        .handle_http_request(HttpActorRequest::Reset {
            stream_id: 1,
            reason: reset_reason::ADAPTER_FAILURE,
            outcome: "failed",
            code: "upstream_failed",
            execution: "unknown",
            reply: reset,
        })
        .await;
    assert!(
        result.is_ok(),
        "a full output queue is backpressure, not a session fault: {result:?}"
    );
    assert!(matches!(reset_rx.try_recv(), Ok(true)));
    assert!(!saturated.actor.streams[&1].output.reset());
    // A FIN asked for while the RESET waits is refused, not sent.
    let (finish, mut finish_rx) = oneshot::channel();
    saturated
        .actor
        .handle_http_request(HttpActorRequest::Finish {
            stream_id: 1,
            reply: finish,
        })
        .await
        .expect("a FIN behind a held RESET is refused, not fatal");
    assert!(matches!(finish_rx.try_recv(), Ok(false)));
    // A retry against the still-full queues keeps holding it.
    saturated
        .actor
        .retry_all_http_parked()
        .await
        .expect("a still refused RESET stays held");
    assert!(!saturated.actor.streams[&1].output.reset());
    saturated.drain().await;
    assert!(saturated.actor.streams[&1].output.reset());
    assert_eq!(
        saturated.stream_frames(),
        vec![(
            FrameKind::Reset,
            1,
            reset_reason::ADAPTER_FAILURE.to_be_bytes().to_vec()
        )]
    );
    saturated.drain().await;
    assert!(
        saturated.stream_frames().is_empty(),
        "the RESET is sent once"
    );
}

/// Task row M6-C303: an actor with a free data carrier and HTTP stream
/// 1, whose critical-control spill holds `spilled` one-byte frames.
fn spilled_actor(
    spilled: usize,
) -> (
    M2Actor,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let (mut actor, _key, receiver, control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = http_stream(Some(state().0));
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    actor.streams.insert(1, stream);
    let deadline = actor.critical_control_deadline().expect("deadline");
    for _ in 0..spilled {
        actor
            .defer_critical_control(Message::Text("x".into()), deadline)
            .expect("a frame within the bound fits the spill");
    }
    (actor, receiver, control)
}

async fn handler_reset(actor: &mut M2Actor) -> Result<(), ClientError> {
    let (reset, mut reset_rx) = oneshot::channel();
    let result = actor
        .handle_http_request(HttpActorRequest::Reset {
            stream_id: 1,
            reason: reset_reason::ADAPTER_FAILURE,
            outcome: "failed",
            code: "upstream_failed",
            execution: "unknown",
            reply: reset,
        })
        .await;
    if result.is_ok() {
        assert!(matches!(reset_rx.try_recv(), Ok(true)));
    }
    result
}

/// Let the control writer take the whole spill, as the actor tick does,
/// and return the decoded control messages that are not spill filler.
fn drain_spill(
    actor: &mut M2Actor,
    control: &mut mpsc::Receiver<crate::QueuedMessage>,
) -> Vec<ControlMessage> {
    let mut messages = Vec::new();
    loop {
        while let Ok(item) = control.try_recv() {
            if let Message::Text(text) = &item.message
                && let Ok(message) = decode_control(text.as_bytes())
            {
                messages.push(message);
            }
        }
        if actor.pending_critical_controls.is_empty() {
            return messages;
        }
        actor
            .flush_pending_critical_controls()
            .expect("the spill drains");
    }
}

fn reset_frames(receiver: &mut mpsc::Receiver<CarrierCommand>) -> Vec<(u64, Vec<u8>)> {
    let mut frames = Vec::new();
    while let Ok(command) = receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            let frame = Frame::decode(&frame.bytes).expect("frame decodes");
            if frame.stream_id == 1 && frame.kind == FrameKind::Reset {
                frames.push((frame.sequence, frame.payload));
            }
        }
    }
    frames
}

fn assert_initial_lapse_status(actor: &M2Actor, statuses: &[ControlMessage]) {
    let [ControlMessage::ResultStatus(status)] = statuses else {
        panic!("expected exactly one correlated RESULT_STATUS")
    };
    assert_eq!(status.session_id, actor.session.session_id);
    assert_eq!(status.epoch, actor.session.epoch);
    assert_eq!(status.stream_id, 1);
    assert_eq!(status.operation_id, "operation");
    assert_eq!(status.outcome, "failed");
    let detail = status.detail.as_ref().expect("dispatch proof");
    assert_eq!(detail.code, "HTTP_STREAM_INTERRUPTED");
    assert_eq!(detail.execution, "not_dispatched");
}

#[tokio::test]
async fn m6_c426_first_http_lapse_reports_only_undelivered_input() {
    for held in [false, true] {
        let (mut actor, mut receiver, mut control) = spilled_actor(0);
        actor.streams.get_mut(&1).unwrap().auth.state = crate::AuthLifecycle::unconfirmed();
        if held {
            let key = actor.active.key.clone();
            actor
                .handle_frame(key.clone(), Frame::data(1, 1, 1, 1, 0, vec![1; 83]))
                .await
                .expect("DATA held");
            actor
                .handle_frame(key, Frame::fin(1, 1, 1, 2, 0))
                .await
                .expect("FIN held");
            assert_eq!(actor.streams[&1].pending.len(), 2);
            assert_eq!(actor.streams[&1].pending_bytes, 83);
        }
        actor.expire_stream(1).await.expect("lapse");
        let stream = &actor.streams[&1];
        assert!(stream.auth.invalidated());
        assert!(stream.pending.is_empty());
        assert_eq!(stream.pending_bytes, 0);
        assert!(!stream.input.fin());
        assert_eq!(actor.auth_expired_streams, 1);
        let statuses = drain_spill(&mut actor, &mut control);
        assert_initial_lapse_status(&actor, &statuses);
        assert_eq!(
            reset_frames(&mut receiver),
            vec![(1, reset_reason::AUTHORIZATION_STALE.to_be_bytes().to_vec())]
        );
    }
}

#[tokio::test]
async fn m6_c426_lapse_claim_excludes_confirmed_refresh_filesystem_and_revocation() {
    let stale = reset_reason::AUTHORIZATION_STALE;
    for (operation, events, reason) in [
        (HTTP_FORWARD_OPERATION, &[AuthEvent::Confirm][..], stale),
        (
            HTTP_FORWARD_OPERATION,
            &[AuthEvent::Confirm, AuthEvent::Refresh],
            stale,
        ),
        (HTTP_FORWARD_OPERATION, &[AuthEvent::Invalidate], stale),
        (FS_STREAM_OPERATION, &[], stale),
        (HTTP_FORWARD_OPERATION, &[], M2_RESET_AUTH_EXPIRED),
    ] {
        let (mut actor, mut receiver, mut control) = spilled_actor(0);
        let stream = actor.streams.get_mut(&1).unwrap();
        stream.operation = operation.to_owned();
        stream.auth.state = crate::AuthLifecycle::unconfirmed();
        for &event in events {
            stream.auth.transition(event).expect("fixture transition");
        }
        actor
            .invalidate_stream(1, reason)
            .await
            .expect("invalidate");
        assert!(drain_spill(&mut actor, &mut control).is_empty());
        assert_eq!(
            reset_frames(&mut receiver),
            vec![(1, reason.to_be_bytes().to_vec())]
        );
    }
}

/// Task row M6-C821: a lapse after the first grant queues a bare RESET.
/// If the bridge then proves that no handler ran, the relay is told once.
#[tokio::test]
async fn a_later_lapse_reports_only_the_bridges_proof_and_only_once() {
    for (operation, execution, reported) in [
        (HTTP_FORWARD_OPERATION, "not_dispatched", 1),
        (HTTP_FORWARD_OPERATION, "dispatched", 0),
        (HTTP_FORWARD_OPERATION, "unknown", 0),
        (FS_STREAM_OPERATION, "not_dispatched", 0),
    ] {
        let (mut actor, mut receiver, mut control) = spilled_actor(0);
        let stream = actor.streams.get_mut(&1).unwrap();
        stream.operation = operation.to_owned();
        stream.auth.state = crate::AuthLifecycle::unconfirmed();
        stream
            .auth
            .transition(AuthEvent::Confirm)
            .expect("confirmed");
        actor.expire_stream(1).await.expect("lapse");
        assert!(drain_spill(&mut actor, &mut control).is_empty());
        let mut statuses = Vec::new();
        for _ in 0..2 {
            actor
                .http_reset(
                    1,
                    reset_reason::ADAPTER_FAILURE,
                    "failed",
                    "HTTP_STREAM_INTERRUPTED",
                    execution,
                )
                .await
                .expect("bridge report");
            statuses.extend(drain_spill(&mut actor, &mut control));
        }
        assert_eq!(statuses.len(), reported, "{operation} {execution}");
        if reported == 1 {
            assert_initial_lapse_status(&actor, &statuses);
        }
        assert_eq!(
            reset_frames(&mut receiver),
            vec![(1, reset_reason::AUTHORIZATION_STALE.to_be_bytes().to_vec())],
            "the lapse keeps its one RESET"
        );
    }
}

/// Task row M6-C821, through the exchange task that a real OPEN starts.
#[tokio::test]
async fn a_reserved_call_is_claimed_only_after_its_checks_pass() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tunnel_http_forward as wire;
    use tunnel_protocol::http_open;
    for (case, method, expected) in [
        ("lapsed", wire::Method::Get, "not_dispatched"),
        ("mismatch", wire::Method::Post, "not_dispatched"),
        ("granted", wire::Method::Get, "dispatched"),
    ] {
        let (mut actor, _receiver, _control) = spilled_actor(0);
        let (requests, mut received) = mpsc::channel(16);
        actor.http_requests = requests;
        let called = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&called);
        let mut request = wire::RequestPolicy::new(1_024).expect("policy");
        request.allow_route(method, "/").expect("route");
        request.allow_http_version(wire::HttpVersion::Http11);
        let head = wire::RequestHead {
            method,
            path: "/".into(),
            query: String::new(),
            http_version: wire::HttpVersion::Http11,
            headers: Vec::new(),
            body_length: Some(0),
        };
        let mut bytes = Vec::new();
        wire::encode_request_head(&head, &request, &mut bytes).expect("head");
        bytes.extend_from_slice(&wire::END_RECORD);
        let export = HttpExport {
            profile: Arc::new(tunnel_http_bridge::Profile {
                request,
                response: wire::ResponsePolicy::new(1_024).expect("policy"),
            }),
            config: tunnel_http_bridge::BridgeConfig::default(),
            handler: Arc::new(
                move |_: http::Request<tunnel_http_bridge::ChannelBody>|
                      -> crate::http_forward::HttpHandlerFuture {
                    seen.store(true, Ordering::SeqCst);
                    Box::pin(async { Err(crate::http_forward::HttpHandlerError) })
                },
            ),
        };
        let mut open = tunnel_protocol::Open::new(
            "open",
            "session",
            1,
            1,
            "operation",
            "service",
            HTTP_FORWARD_OPERATION,
            65_536,
            65_536,
        );
        for (key, value) in [
            ("body_length", "0"),
            (http_open::BODYLESS_READ_KEY, http_open::BODYLESS_READ),
            (http_open::RESERVATION, "offer"),
        ] {
            open.metadata.insert(key.to_owned(), value.to_owned());
        }
        let exchange = actor.start_http_exchange(&open, export, 65_536, 65_536);
        let stream = actor.streams.get_mut(&1).expect("stream");
        stream.http = Some(exchange);
        if case != "lapsed" {
            let grant = stream.auth.deadline;
            let http = stream.http.as_mut().expect("exchange");
            http.note_confirmation(grant);
        }
        actor.http_dispatch_payload(1, bytes);
        actor.http_dispatch_fin(1);
        actor.serve_due_readers().await.expect("first read");
        let mut reported = None;
        let mut lapse = std::pin::pin!(tokio::time::sleep(Duration::from_millis(50)));
        let mut lapsed = case != "lapsed";
        while reported.is_none() {
            tokio::select! {
                request = received.recv() => match request.expect("exchange task") {
                    HttpActorRequest::Reset { execution, reply, .. } => {
                        let _ = reply.send(true);
                        reported = Some(execution);
                    }
                    other => actor.handle_http_request(other).await.expect("request"),
                },
                // The whole request has been read by now. Only the grant
                // is missing.
                () = &mut lapse, if !lapsed => {
                    lapsed = true;
                    actor.http_abort(1, reset_reason::AUTHORIZATION_STALE);
                }
                () = tokio::time::sleep(Duration::from_secs(5)) => panic!("{case}: no RESET"),
            }
        }
        assert_eq!(reported, Some(expected), "{case}");
        assert_eq!(called.load(Ordering::SeqCst), case == "granted", "{case}");
    }
}

#[tokio::test]
async fn m6_c426_a_late_confirmation_cannot_overtake_a_held_lapse_status() {
    let (mut actor, mut receiver, mut control) = spilled_actor(0);
    let limit = actor.pending_critical_control_frame_limit();
    let deadline = actor.critical_control_deadline().expect("deadline");
    for _ in 0..limit {
        actor
            .defer_critical_control(Message::Text("x".into()), deadline)
            .expect("spill");
    }
    actor.streams.get_mut(&1).unwrap().auth.state = crate::AuthLifecycle::unconfirmed();
    actor.expire_stream(1).await.expect("lapse");
    assert!(
        actor.streams[&1]
            .http
            .as_ref()
            .unwrap()
            .held_status
            .is_some()
    );
    actor
        .handle_authorization_confirmed(AuthorizationConfirmed::new(
            "confirmation",
            "challenge-message",
            actor.session.session_id.clone(),
            actor.session.epoch,
            1,
            "challenge",
            "nonce",
            "permission",
            1,
            500,
        ))
        .await
        .expect("late confirmation");
    actor.retry_all_http_parked().await.expect("still full");
    assert!(reset_frames(&mut receiver).is_empty());
    assert!(drain_spill(&mut actor, &mut control).is_empty());
    actor.retry_all_http_parked().await.expect("resume");
    actor.retry_all_http_parked().await.expect("idempotent");
    let statuses = drain_spill(&mut actor, &mut control);
    assert_initial_lapse_status(&actor, &statuses);
    assert_eq!(actor.auth_expired_streams, 1);
    assert_eq!(
        reset_frames(&mut receiver),
        vec![(1, reset_reason::AUTHORIZATION_STALE.to_be_bytes().to_vec())]
    );
}

#[tokio::test]
async fn m6_c426_a_lapse_cannot_replace_a_competing_terminal() {
    let (mut actor, mut receiver, mut control) = spilled_actor(0);
    actor.streams.get_mut(&1).unwrap().auth.state = crate::AuthLifecycle::unconfirmed();
    actor.admission.apply(AdmissionEvent::Freeze);
    handler_reset(&mut actor)
        .await
        .expect("handler failed first");
    actor.expire_stream(1).await.expect("lapse after failure");
    let statuses = drain_spill(&mut actor, &mut control);
    assert!(
        matches!(statuses.as_slice(), [ControlMessage::ResultStatus(status)]
        if status.detail.as_ref().is_some_and(|detail| detail.execution == "unknown"))
    );
    assert!(reset_frames(&mut receiver).is_empty());
    actor.admission.apply(AdmissionEvent::Resume);
    actor.flush_pending_outputs().await.expect("thaw");
    assert_eq!(
        reset_frames(&mut receiver),
        vec![(1, reset_reason::ADAPTER_FAILURE.to_be_bytes().to_vec())]
    );

    // Even a cancellation whose bridge RESET is still outstanding
    // disqualifies an initial lapse from claiming a dispatch outcome.
    let (mut actor, mut receiver, mut control) = spilled_actor(0);
    actor.streams.get_mut(&1).unwrap().auth.state = crate::AuthLifecycle::unconfirmed();
    actor.http_cancel(1);
    actor
        .expire_stream(1)
        .await
        .expect("lapse during cancellation");
    assert!(drain_spill(&mut actor, &mut control).is_empty());
    assert_eq!(
        reset_frames(&mut receiver),
        vec![(1, reset_reason::AUTHORIZATION_STALE.to_be_bytes().to_vec())]
    );
}

#[tokio::test]
async fn m6_c426_lapse_preserves_reserved_terminal_under_data_pressure() {
    let mut full = saturated();
    full.actor.streams.get_mut(&1).unwrap().auth.state = crate::AuthLifecycle::unconfirmed();
    full.actor.expire_stream(1).await.expect("lapse");
    let statuses = drain_spill(&mut full.actor, &mut full._control);
    assert_initial_lapse_status(&full.actor, &statuses);
    assert!(full.actor.streams[&1].output.reset_queued());
    assert!(full.stream_frames().is_empty());
    full.drain().await;
    assert_eq!(
        reset_frames(&mut full.receiver),
        vec![(1, reset_reason::AUTHORIZATION_STALE.to_be_bytes().to_vec())]
    );
}

/// Task row M6-C303: a handler RESET whose RESULT_STATUS finds the
/// critical spill full used to return `QueueLimit` to the actor loop and
/// end the session.  The status is held with its RESET, and once the
/// control writer drains both leave exactly once, status first.
#[tokio::test]
async fn m6_c303_a_reset_status_the_full_spill_refuses_is_held_with_its_reset() {
    let (mut actor, mut receiver, mut control) = spilled_actor(0);
    let limit = actor.pending_critical_control_frame_limit();
    let deadline = actor.critical_control_deadline().expect("deadline");
    for _ in 0..limit {
        actor
            .defer_critical_control(Message::Text("x".into()), deadline)
            .expect("a frame within the bound fits the spill");
    }
    let result = handler_reset(&mut actor).await;
    assert!(
        result.is_ok(),
        "one exchange's status must not end the session: {result:?}"
    );
    assert_eq!(actor.pending_critical_controls.len(), limit);
    let http = actor.streams[&1].http.as_ref().unwrap();
    assert_eq!(http.held_reset, Some(reset_reason::ADAPTER_FAILURE));
    assert!(
        http.held_status.is_some(),
        "the status waits with its RESET"
    );
    assert!(!actor.streams[&1].output.reset_queued());
    assert!(reset_frames(&mut receiver).is_empty(), "no RESET yet");
    // A retry against the still-full spill keeps holding both, and a
    // second RESET of the same exchange adds nothing.
    actor.retry_all_http_parked().await.expect("still held");
    handler_reset(&mut actor)
        .await
        .expect("a repeated handler RESET is absorbed");
    assert_eq!(actor.pending_critical_controls.len(), limit);
    assert!(reset_frames(&mut receiver).is_empty());

    let mut messages = drain_spill(&mut actor, &mut control);
    assert!(messages.is_empty(), "the status was not in the spill");
    actor
        .retry_all_http_parked()
        .await
        .expect("the tick retries what is held");
    messages.extend(drain_spill(&mut actor, &mut control));
    assert!(
        matches!(
            messages.as_slice(),
            [ControlMessage::ResultStatus(status)] if status.stream_id == 1
        ),
        "exactly one RESULT_STATUS: {messages:?}"
    );
    assert_eq!(
        reset_frames(&mut receiver),
        vec![(1, reset_reason::ADAPTER_FAILURE.to_be_bytes().to_vec())]
    );
    let http = actor.streams[&1].http.as_ref().unwrap();
    assert!(http.held_reset.is_none() && http.held_status.is_none());
    actor
        .retry_all_http_parked()
        .await
        .expect("nothing is left");
    assert!(drain_spill(&mut actor, &mut control).is_empty());
    assert!(reset_frames(&mut receiver).is_empty());
}

/// Task row M6-C303: a handler's status does not take the spill's fixed
/// allowance.  With the read gate closed and three frames free, the
/// status is held, so the control replies the allowance exists for still
/// fit; before the fix each exchange's status took one of them.
#[tokio::test]
async fn m6_c303_a_reset_status_does_not_take_the_fixed_critical_allowance() {
    let (mut actor, mut receiver, _control) = spilled_actor(0);
    let limit = actor.pending_critical_control_frame_limit();
    let spilled = limit - (M2_PENDING_CRITICAL_CONTROL_FRAMES - 1);
    let deadline = actor.critical_control_deadline().expect("deadline");
    for _ in 0..spilled {
        actor
            .defer_critical_control(Message::Text("x".into()), deadline)
            .expect("a frame within the bound fits the spill");
    }
    assert!(!actor.control_read_ready(), "the read gate is closed");
    handler_reset(&mut actor)
        .await
        .expect("the RESET is accepted");
    assert_eq!(
        actor.pending_critical_controls.len(),
        spilled,
        "the status must wait rather than take the fixed allowance"
    );
    assert!(
        actor.streams[&1]
            .http
            .as_ref()
            .unwrap()
            .held_status
            .is_some()
    );
    assert!(reset_frames(&mut receiver).is_empty());
    for _ in 0..M2_PENDING_CRITICAL_CONTROL_FRAMES - 1 {
        actor
            .defer_critical_control(Message::Text("x".into()), deadline)
            .expect("the fixed allowance is still free for control replies");
    }
}

/// Task row M6-C303: with room in the spill beyond the fixed allowance
/// the status is sent at once, as before, and the RESET follows.
#[tokio::test]
async fn m6_c303_a_reset_status_with_spill_room_is_sent_at_once() {
    let (mut actor, mut receiver, mut control) = spilled_actor(1);
    handler_reset(&mut actor).await.expect("the RESET is sent");
    assert_eq!(actor.pending_critical_controls.len(), 2);
    assert!(
        actor.streams[&1]
            .http
            .as_ref()
            .unwrap()
            .held_status
            .is_none()
    );
    assert_eq!(
        reset_frames(&mut receiver),
        vec![(1, reset_reason::ADAPTER_FAILURE.to_be_bytes().to_vec())]
    );
    let messages = drain_spill(&mut actor, &mut control);
    assert!(matches!(
        messages.as_slice(),
        [ControlMessage::ResultStatus(status)] if status.stream_id == 1
    ));
}

/// Task row M6-C277: an emit error that is not backpressure (here the
/// data writer has stopped) stays session-fatal, and the retry answers
/// both the taken write and the FIN queued behind it with an explicit
/// refusal and aborts the stream's HTTP state.
#[tokio::test]
async fn m6_c277_a_fatal_retry_error_fails_the_write_and_its_fin_explicitly() {
    let mut retry = refused_retry(1).await;
    retry.held.clear();
    retry.receiver.close();
    let result = retry.actor.retry_http_parked(1).await;
    assert!(
        matches!(result, Err(ClientError::Transport { .. })),
        "a stopped data writer is session-fatal: {result:?}"
    );
    assert!(
        matches!(retry.write_rx.try_recv(), Ok(false)),
        "the taken write is refused explicitly"
    );
    assert!(
        matches!(retry.finish_rx.try_recv(), Ok(false)),
        "the FIN queued behind it is refused explicitly"
    );
    let http = retry.actor.streams[&1].http.as_ref().unwrap();
    assert!(!http.awaits_retry());
    assert_eq!(http.request.reset_reason(), Some(M2_RESET_PROTOCOL));
}

/// Task row M6-C277: a parked write is already charged to the session
/// budget, so its retry must not charge it a second time.  With a bulk
/// budget of 3,600 bytes a parked 2,000-byte write counted twice never
/// fits. It can enter the pending queue immediately. Sequencing must
/// wait for enough space for replay and the encoded frame together.
#[tokio::test]
async fn m6_c277_a_parked_write_is_not_charged_twice_at_its_retry() {
    let (mut actor, _key, mut receiver, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = 4_800;
    assert_eq!(critical_reserved_bytes(4_800), 1_200);
    actor.streams.insert(1, http_stream(Some(state().0)));
    let data: Vec<u8> = (0..2_000_u32).map(|byte| (byte % 251) as u8).collect();
    let (write, mut write_rx) = oneshot::channel();
    actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 1,
            data: data.clone(),
            fin: false,
            reply: write,
        })
        .await
        .expect("a write without credit parks");
    assert_eq!(
        actor.streams[&1].http.as_ref().unwrap().parked_len(),
        Some(2_000)
    );
    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .sequence
        .apply_window_update(Direction::ConnectorToRelay, 65_536)
        .expect("credit");
    assert!(actor.http_write_fits(1, data.len(), true));
    assert!(!actor.http_write_fits(1, data.len(), false));
    actor.retry_http_parked(1).await.expect("the retry runs");
    assert!(
        matches!(write_rx.try_recv(), Ok(true)),
        "the parked write fits the budget it is already charged to"
    );
    assert_eq!(actor.aggregate_retained_bytes(), 2_000);
    assert_eq!(actor.pending_output_bytes, 2_000);
    assert!(receiver.try_recv().is_err());
    actor.config.limits.max_queue_bytes = 5_417; // 4,063 data bytes
    actor.flush_pending_outputs().await.unwrap();
    let mut delivered = Vec::new();
    let mut sequence = 0;
    while let Ok(CarrierCommand::Frame(frame)) = receiver.try_recv() {
        let frame = Frame::decode(&frame.bytes).expect("frame decodes");
        assert_eq!(frame.kind, FrameKind::Data);
        sequence += 1;
        assert_eq!(frame.sequence, sequence);
        assert_ne!(
            frame.payload, data,
            "the full parked write still needs room for replay and the encoded frame together"
        );
        delivered.extend_from_slice(&frame.payload);
    }
    actor.config.limits.max_queue_bytes += 1;
    actor.flush_pending_outputs().await.unwrap();
    while actor.pending_output_bytes > 0 {
        actor.config.limits.max_queue_bytes += 1;
        actor.flush_pending_outputs().await.unwrap();
    }
    while let Ok(CarrierCommand::Frame(frame)) = receiver.try_recv() {
        let frame = Frame::decode(&frame.bytes).expect("frame decodes");
        assert_eq!(frame.kind, FrameKind::Data);
        sequence += 1;
        assert_eq!(frame.sequence, sequence);
        delivered.extend_from_slice(&frame.payload);
    }
    assert_eq!(actor.pending_output_bytes, 0);
    assert_eq!(delivered, data);
}

#[tokio::test]
async fn valid_request_pressure_resets_only_its_exchange_and_keeps_duplicate_checks() {
    let (mut actor, key, mut carrier, mut control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = 1024; // 768 bulk bytes
    actor.streams.insert(1, http_stream(Some(state().0)));
    let mut sibling = http_stream(Some(state().0));
    sibling.sequence = StreamState::new(2, 1024).unwrap();
    actor.streams.insert(2, sibling);
    let data = |seq, byte, len| Frame::data(1, 1, 1, seq, 0, vec![byte; len]);
    let direction = Direction::RelayToConnector;
    actor
        .handle_frame(key.clone(), data(1, 1, 600))
        .await
        .unwrap();
    // The duplicate would exceed the bulk limit if charged again.
    actor
        .handle_frame(key.clone(), data(1, 1, 600))
        .await
        .unwrap();
    assert_eq!(actor.aggregate_retained_bytes(), 600);
    assert!(actor.streams[&1].auth.confirmed());
    assert!(reset_frames(&mut carrier).is_empty());
    // A genuine gap above the limit discards the unread prefix and
    // the new DATA, retaining the identity and original byte length.
    actor
        .handle_frame(key.clone(), data(3, 3, 200))
        .await
        .unwrap();
    let receive = actor.streams[&1].sequence.direction(direction);
    assert!(receive.discarding_data());
    assert_eq!(receive.reorder_bytes(), 0);
    assert_eq!(receive.received_bytes(), 800);
    assert!(actor.streams[&1].auth.invalidated());
    assert_eq!(actor.streams[&1].http.as_ref().unwrap().retained_bytes(), 0);
    assert_eq!(
        reset_frames(&mut carrier),
        vec![(1, reset_reason::ADAPTER_FAILURE.to_be_bytes().to_vec())]
    );
    let messages = drain_spill(&mut actor, &mut control);
    let [ControlMessage::ResultStatus(status)] = messages.as_slice() else {
        panic!("expected one bounded status");
    };
    assert_eq!(status.stream_id, 1);
    assert_eq!(status.outcome, "outcome_unknown");
    let detail = status.detail.as_ref().unwrap();
    assert_eq!(detail.code, "HTTP_STREAM_INTERRUPTED");
    assert_eq!(detail.execution, "unknown");
    actor
        .handle_frame(key.clone(), data(3, 3, 200))
        .await
        .unwrap();
    assert!(matches!(
        actor.handle_frame(key.clone(), data(3, 4, 200)).await,
        Err(ClientError::Protocol(_))
    ));
    actor
        .handle_frame(key.clone(), data(2, 2, 96))
        .await
        .unwrap();
    actor
        .handle_frame(key.clone(), Frame::fin(1, 1, 1, 4, 1))
        .await
        .unwrap();
    let receive = actor.streams[&1].sequence.direction(direction);
    assert_eq!(receive.received_bytes(), 896);
    assert_eq!(receive.receive_credit(), 1024);
    assert_eq!(receive.recv_contiguous(), 4);
    assert_eq!(receive.delivered_contiguous(), 4);
    assert!(reset_frames(&mut carrier).is_empty());
    assert!(drain_spill(&mut actor, &mut control).is_empty());
    actor
        .handle_frame(key, Frame::data(1, 1, 2, 1, 0, vec![7; 128]))
        .await
        .unwrap();
    let sibling = &actor.streams[&2];
    assert!(sibling.auth.confirmed());
    assert_eq!(sibling.http.as_ref().unwrap().retained_bytes(), 128);
}

#[tokio::test]
async fn pressure_cannot_hide_invalid_credit_or_a_conflicting_duplicate() {
    let (mut actor, key, mut carrier, mut control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = 1024;
    actor.streams.insert(1, http_stream(Some(state().0)));
    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 1, 1, 0, vec![1; 600]))
        .await
        .unwrap();
    for (seq, len) in [(1, 600), (2, 425)] {
        assert!(matches!(
            actor
                .handle_frame(key.clone(), Frame::data(1, 1, 1, seq, 0, vec![2; len]))
                .await,
            Err(ClientError::Protocol(_))
        ));
    }
    assert!(actor.streams[&1].auth.confirmed());
    assert!(drain_spill(&mut actor, &mut control).is_empty());
    assert!(reset_frames(&mut carrier).is_empty());
    assert_eq!(actor.aggregate_retained_bytes(), 600);
    // The reply cannot fit even as a parked write. Preserve the
    // control reserve for its single RESET and release the request.
    let (tx, rx) = oneshot::channel();
    actor.http_write(1, vec![5; 180], false, tx).await.unwrap();
    assert!(!rx.await.unwrap());
    assert_eq!(reset_frames(&mut carrier).len(), 1);
    assert_eq!(drain_spill(&mut actor, &mut control).len(), 1);
    assert!(actor.aggregate_retained_bytes() < 768);
    assert!(actor.streams[&1].auth.invalidated());
}

#[tokio::test]
async fn response_limit_protects_the_exit_even_with_legacy_open_credit() {
    for max in [256 * 1024, 8 * 1024 * 1024] {
        let (mut actor, ..) = super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.config.limits.max_queue_bytes = max;
        let mut sum = 0;
        for id in 1..=64 {
            let limit = actor.response_limit(131_072);
            assert!((1..=131_072).contains(&limit));
            if max == 8 * 1024 * 1024 && id <= 12 {
                assert_eq!(limit, 131_072);
            }
            let mut http = state().0;
            http.response_limit = Some(limit);
            actor.streams.insert(id, http_stream(Some(http)));
            sum += limit;
        }
        let bulk = max - critical_reserved_bytes(max);
        assert!(sum * 3 + (bulk / 2).min(M2_CARRIER_RESERVED_BYTES) <= bulk);
        assert!(actor.response_limit(20) <= 20);
        actor.streams.clear();
        assert_eq!(actor.response_limit(8_192), 8_192);
    }
}

#[test]
fn negotiated_extended_response_budget_stays_inside_the_selected_profile() {
    let (mut actor, ..) = super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.http_window = tunnel_protocol::HttpWindow::KiB512;
    assert_eq!(actor.response_limit(512 * 1024), 512 * 1024);
    assert_eq!(
        actor.response_limit(1024 * 1024),
        512 * 1024,
        "a larger sender claim cannot enlarge local replay"
    );

    actor.http_window = tunnel_protocol::HttpWindow::MiB1;
    assert_eq!(actor.response_limit(1024 * 1024), 1024 * 1024);
}

#[test]
fn a_response_limit_follows_only_negotiated_credit_beyond_the_window() {
    let (mut actor, ..) = super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let window = 1024 * 1024;
    let direction = Direction::ConnectorToRelay;
    for id in 1..=4 {
        let mut http = state().0;
        // One large reply beside smaller ones.
        http.response_limit = Some(if id == 1 { window } else { 84 * 1024 });
        actor.streams.insert(id, http_stream(Some(http)));
    }
    let limit = |actor: &M2Actor, id: u64| actor.streams[&id].http.as_ref().unwrap().response_limit;
    let credit = |actor: &mut M2Actor, id: u64, bytes: usize| {
        let update = Frame::window_update(1, 1, 1, bytes as u64);
        let sequence = &mut actor.streams.get_mut(&id).unwrap().sequence;
        sequence
            .receive_frame(Direction::RelayToConnector, &update)
            .expect("credit update");
        assert_eq!(sequence.direction(direction).send_credit(), bytes as u64);
        actor.grow_response_limit(id);
    };
    credit(&mut actor, 1, 1 << 30);
    assert_eq!(limit(&actor, 1), Some(window), "not negotiated");
    actor.http_response_growth = true;
    credit(&mut actor, 2, 84 * 1024);
    assert_eq!(
        limit(&actor, 2),
        Some(84 * 1024),
        "ordinary returned credit"
    );
    // An owner that raises every stream still meets the exit's pool.
    for id in 1..=4 {
        credit(&mut actor, id, (1 << 30) + id as usize);
    }
    let limits: Vec<_> = (1..=4).map(|id| limit(&actor, id).unwrap()).collect();
    assert!(limits[0] > window && limits[0] <= tunnel_protocol::HttpWindow::GROWN_BYTES);
    let floors = 252 * tunnel_protocol::http_open::POST_EARLY_BYTES;
    assert!(limits.iter().sum::<usize>() + floors <= tunnel_protocol::HttpWindow::LARGE_POOL_BYTES);
}

#[test]
fn a_response_limit_grows_while_the_whole_first_window_is_in_flight() {
    use tunnel_protocol::HttpWindow;
    let first = HttpWindow::FRAMED_MIB1_BYTES;
    let direction = Direction::ConnectorToRelay;
    for others in 0..=1 {
        let (mut actor, ..) = super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.http_response_growth = true;
        let mut owner = tunnel_http_bridge::stream::ResponseBudget::extended_large_256();
        for id in 1..=1 + others {
            let mut http = state().0;
            http.response_limit = Some(first);
            actor.streams.insert(id, http_stream(Some(http)));
            owner.reserve(first);
        }
        let limits = tunnel_protocol::SequenceLimits::new(
            128,
            HttpWindow::GROWN_BYTES,
            128,
            HttpWindow::GROWN_BYTES,
        );
        let sequence = &mut actor.streams.get_mut(&1).unwrap().sequence;
        *sequence = tunnel_protocol::StreamState::with_credits_and_limits(
            1,
            first as u64,
            first as u64,
            limits,
        )
        .expect("sequence");
        let mut sent = 0;
        while sent < first {
            let size = (first - sent).min(MAX_PAYLOAD_LEN);
            let next = sequence.direction(direction).last_emitted() + 1;
            let frame = Frame::data(1, 1, 1, next, 0, vec![0; size]);
            sequence.send_frame(direction, &frame).expect("in flight");
            sent += size;
        }
        // The owner raised its window when it saw the reply head.
        let grown = owner.grow(first, HttpWindow::GROWN_BYTES);
        assert!(grown > first);
        let update = Frame::window_update(1, 1, 1, grown as u64);
        sequence
            .receive_frame(Direction::RelayToConnector, &update)
            .expect("growth credit");
        actor.grow_response_limit(1);
        let limit = actor.streams[&1].http.as_ref().unwrap().response_limit;
        assert_eq!(limit, Some(grown), "{others} other streams");
    }
}

#[tokio::test]
async fn minimum_exit_redistributes_replay_only_on_new_exchanges() {
    let (mut actor, ..) = super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = 256 * 1024;
    // The first stream has retired. Two small grants remain,
    // alongside one 8 KiB response. Only a new grant can be resized.
    for (id, limit) in [(1, 8_192), (2, 512), (3, 512)] {
        let mut http = state().0;
        http.response_limit = Some(limit);
        actor.streams.insert(id, http_stream(Some(http)));
    }
    assert_eq!(actor.response_limit(8_192), 4_096);
    assert_eq!(actor.response_limit(2_048), 2_048);
    assert_eq!(
        actor.streams[&1].http.as_ref().unwrap().response_limit,
        Some(8_192)
    );
}

#[tokio::test]
async fn the_local_response_limit_waits_for_ack_without_changing_wire_credit() {
    let (mut actor, _key, mut receiver, _control) =
        super::super::tests::test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut http = state().0;
    http.response_limit = Some(256);
    actor.streams.insert(1, http_stream(Some(http)));
    let (tx, rx) = oneshot::channel();
    actor.http_write(1, vec![1; 256], false, tx).await.unwrap();
    assert!(rx.await.unwrap());
    assert!(matches!(receiver.try_recv(), Ok(CarrierCommand::Frame(_))));
    let (tx, mut rx) = oneshot::channel();
    actor.http_write(1, vec![2; 256], false, tx).await.unwrap();
    assert!(matches!(
        rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let direction = Direction::ConnectorToRelay;
    let sequence = &mut actor.streams.get_mut(&1).unwrap().sequence;
    assert_eq!(sequence.direction(direction).send_credit(), 1_024);
    assert_eq!(sequence.direction(direction).last_emitted(), 1);
    sequence.apply_ack(direction, 1).unwrap();
    actor.retry_http_parked(1).await.unwrap();
    assert!(rx.try_recv().unwrap());
    let sent = actor.streams[&1].sequence.direction(direction);
    assert_eq!(sent.last_emitted(), 2);
    assert_eq!(sent.replay_bytes(), 256);
    assert_eq!(sent.send_credit(), 1_024);
}

#[test]
fn only_an_exchange_with_both_fins_is_settled_for_authorization() {
    let (http, _, ()) = state();
    let mut stream = http_stream(Some(http));
    assert!(!stream.http_exchange_settled(false), "nothing ended yet");
    let fin = Frame::fin(1, 1, 1, 1, 0);
    stream
        .sequence
        .receive_frame(Direction::RelayToConnector, &fin)
        .expect("request FIN");
    assert!(
        !stream.http_exchange_settled(false),
        "the response is still running and its writes need authorization"
    );
    assert!(
        stream.http_exchange_settled(true),
        "a response FIN retained behind a freeze settles the exchange too"
    );
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    assert!(stream.http_exchange_settled(false));
    let mut upload = http_stream(Some(state().0));
    upload
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    assert!(
        !upload.http_exchange_settled(false),
        "the request FIN has not arrived: request bytes may still need authorization"
    );
    stream
        .output
        .transition(OutputEvent::QueueReset {
            may_follow_fin: true,
        })
        .expect("a raw stream's RESET may follow its FIN");
    stream
        .output
        .transition(OutputEvent::ResetSequenced)
        .expect("a queued RESET is sequenced");
    assert!(
        !stream.http_exchange_settled(false),
        "a reset exchange is not settled"
    );

    let mut echo = http_stream(None);
    echo.output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    echo.sequence
        .receive_frame(Direction::RelayToConnector, &fin)
        .expect("request FIN");
    assert!(!echo.http_exchange_settled(false), "only HTTP streams");
}
