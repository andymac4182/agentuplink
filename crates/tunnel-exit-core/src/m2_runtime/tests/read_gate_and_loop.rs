use super::*;

const TEST_SETUP_TIMEOUT: Duration = Duration::from_secs(2);
const TEST_ASSERT_TIMEOUT: Duration = Duration::from_millis(750);
const TEST_ACTOR_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) async fn test_websocket_pair()
-> Result<(ClientWebSocket, WebSocketStream<TcpStream>), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|error| format!("test websocket listener should bind: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("test websocket listener should have an address: {error}"))?;
    let result = timeout(TEST_SETUP_TIMEOUT, async {
        let client = async {
            crate::plain_test_socket(address)
                .await
                .map_err(|error| format!("test websocket client handshake failed: {error}"))
        };
        let server = async {
            let (socket, _) = listener
                .accept()
                .await
                .map_err(|error| format!("test websocket listener accept failed: {error}"))?;
            accept_async(socket)
                .await
                .map_err(|error| format!("test websocket server handshake failed: {error}"))
        };
        tokio::try_join!(client, server)
    })
    .await
    .map_err(|_| "test websocket setup exceeded its bounded deadline".to_owned())??;
    Ok(result)
}

pub(super) fn runtime_welcome() -> tunnel_protocol::Welcome {
    let mut welcome = tunnel_protocol::Welcome::new(
        "welcome",
        "hello",
        "session",
        1,
        1,
        "connection",
        "ticket",
        "reconnect",
    );
    welcome.supported_features = vec![M2_FEATURE.to_owned()];
    welcome
}

pub(super) fn websocket_control(message: &ControlMessage) -> Message {
    Message::Text(
        String::from_utf8(encode_control(message).expect("test control should encode"))
            .expect("test control should be UTF-8")
            .into(),
    )
}

struct ControlWriterGateGuard(Arc<test_hooks::ControlWriterGate>);

impl Drop for ControlWriterGateGuard {
    fn drop(&mut self) {
        self.0.release.notify_waiters();
    }
}

#[tokio::test(start_paused = true)]
async fn retiring_a_stalled_writer_uses_only_the_remaining_overlap_and_joins_it() {
    for remaining in [Duration::ZERO, Duration::from_millis(25)] {
        let (mut actor, _, active, _, old_task, _candidate, _control) =
            retiring_connector_actor().await;
        let old = actor.retiring.as_mut().expect("old carrier");
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(CarrierCommand::Barrier).expect("full queue");
        old.tx = tx.clone();
        let writer = tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(rx);
        });
        let done = writer.abort_handle();
        old.writer = Some(writer);
        old_task.await.expect("replaced old writer");
        let now = tokio::time::Instant::now();
        if remaining.is_zero() {
            cross_overlap_deadline_and_grace(&mut actor);
            actor
                .handle_rotation_deadline()
                .await
                .expect("forced retirement");
        } else {
            let old = actor.retiring.take().expect("old carrier");
            let closed = close_carrier_by(old, now + remaining).await;
            assert!(closed.local_closed && !closed.peer_closed);
        }
        assert_eq!(now.elapsed(), remaining);
        assert!(tx.is_closed() && done.is_finished());
        assert!(actor.retiring.is_none());
        assert_eq!(actor.active.key, active);
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
    }
}

/// Task row M6-C158.  A carrier writer that exits on the session's
/// cancellation can leave the Close that `close_carrier` queued stranded
/// behind its dropped receiver (a send that reserved its slot before the
/// drop and stored its value after the drain), so the Close is never
/// answered.  This forces the same state deterministically: the writer
/// task parks its receiver elsewhere, unread, and finishes.  The close
/// must end once the writer has finished instead of waiting out the
/// whole close timeout, and must still report the carrier locally
/// closed.  Before the fix it waited `M2_CLOSE_TIMEOUT` (5 s), which is
/// how `m6c120_read_gate_stops_control_reads_under_back_pressure` came
/// to be aborted by its 2 s cleanup bound on hosted Linux.
#[tokio::test]
async fn closing_a_carrier_whose_writer_already_exited_does_not_wait_for_a_reply() {
    let (tx, receiver) = mpsc::channel::<CarrierCommand>(M2_CARRIER_QUEUE_FRAMES);
    let (park, parked) = std::sync::mpsc::channel();
    let exited = Arc::new(Notify::new());
    let writer_exited = exited.clone();
    let writer = tokio::spawn(async move {
        // Keep the receiver alive but unread, as the stranded Close is.
        let _ = park.send(receiver);
        writer_exited.notify_one();
    });
    exited.notified().await;
    let carrier = Carrier {
        writer_failure_announced: Default::default(),
        key: CarrierKey::new(1, "connection"),
        local_addr: None,
        tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: Some(writer),
    };
    let started = Instant::now();
    let closed = timeout(M2_CLOSE_TIMEOUT * 2, close_carrier(carrier))
        .await
        .expect("close_carrier is bounded");
    let elapsed = started.elapsed();
    drop(parked);
    assert!(
        elapsed < Duration::from_secs(1),
        "closing a carrier whose writer had exited waited {elapsed:?} for a reply \
         no writer could send"
    );
    assert!(closed.local_closed, "the finished writer counts as joined");
}

/// M6-C120, review: the read gate on the real session loop.  With the
/// control writer held, an OPEN flood fills the writer queue and then the
/// critical spill with refusals.  Once the spill lacks headroom the actor
/// must stop reading control: a CANCEL (and, with `with_prepare`, a
/// ROTATE_PREPARE ahead of it) sent after the flood stays unread -- no
/// RESET, no rotation -- and the session stays up instead of failing with
/// `QueueLimit`.  Once the writer is released, reading resumes and the
/// CANCEL is handled.  Without the gate the spill overflows and the
/// session ends "bounded connector queue limit reached".
async fn m6c120_read_gate_on_real_session_loop(with_prepare: bool) -> Result<(), String> {
    let (gate, _read_gate_log) = test_hooks::ControlWriterGate::new(true, None);
    let _gate_guard = ControlWriterGateGuard(gate.clone());
    let (control_client, mut control_peer) = test_websocket_pair().await?;
    let (data_client, mut data_peer) = test_websocket_pair().await?;
    let (control_sink, control_stream) = control_client.split();
    let (data_sink, data_stream) = data_client.split();
    let cancellation = CancellationToken::new();
    let (readiness, _readiness_receiver) = watch::channel(Readiness::Connecting);
    let (status, status_receiver) = watch::channel(ConnectionStatus::default());
    let mut config = SessionConfig::default();
    // A small live limit keeps the spill small: 4 critical frames plus
    // `retained_stream_limit(2)` = 4 refusal slots.
    config.limits.max_streams = 2;
    let session = SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    };
    let mut actor = tokio::spawn(run_m2_session(
        config,
        None,
        session,
        runtime_welcome(),
        "owner".to_owned(),
        None,
        RotationConfig::default(),
        control_sink,
        control_stream,
        None,
        Some(data_sink),
        Some(data_stream),
        cancellation.clone(),
        readiness,
        status,
        None,
        None,
        Some(gate.clone()),
        Box::new(ServiceHandlers::default()),
        Box::new(DefaultStatusProjection::default()),
    ));

    let proof = async {
        let entered = gate.entered.notified();
        control_peer
            .send(websocket_control(&ControlMessage::Open(test_open(1))))
            .await
            .map_err(|error| format!("first OPEN should reach the actor: {error}"))?;
        timeout(TEST_SETUP_TIMEOUT, entered)
            .await
            .map_err(|_| "control writer did not enter the deterministic hold".to_owned())?;
        // Far more refusals than the writer queue (16) plus the spill (8).
        for stream_id in 2..=48 {
            control_peer
                .send(websocket_control(&ControlMessage::Open(test_open(
                    stream_id,
                ))))
                .await
                .map_err(|error| format!("OPEN flood should reach the socket: {error}"))?;
        }
        if with_prepare {
            control_peer
                .send(websocket_control(&ControlMessage::RotatePrepare(
                    tunnel_protocol::rotation_control::RotatePrepare {
                        message_id: "prepare-under-back-pressure".to_owned(),
                        reply_to: String::new(),
                        attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity {
                            session_id: "session".to_owned(),
                            epoch: 1,
                            owner_id: "owner".to_owned(),
                            rotation_id: "rotation-under-back-pressure".to_owned(),
                            old_generation: 1,
                            new_generation: 2,
                            old_connection_id: "connection".to_owned(),
                            new_connection_id: "candidate".to_owned(),
                        },
                        attachment_purpose: Default::default(),
                        attachment_ticket: "ticket".to_owned(),
                        reconnect_credential: None,
                        remaining_ms: 60_000,
                    },
                )))
                .await
                .map_err(|error| format!("PREPARE should reach the socket: {error}"))?;
        }
        control_peer
            .send(websocket_control(&ControlMessage::Cancel(Cancel::new(
                "cancel-1",
                "session",
                1,
                1,
                "operation-1",
            ))))
            .await
            .map_err(|error| format!("CANCEL should reach the socket: {error}"))?;

        // While the writer is held, nothing after the flood is read.
        let early_reset = timeout(TEST_ASSERT_TIMEOUT, async {
            while let Some(message) = data_peer.next().await {
                let Ok(Message::Binary(bytes)) = message else {
                    continue;
                };
                let Ok(frame) = Frame::decode(bytes.as_ref()) else {
                    continue;
                };
                if frame.kind == FrameKind::Reset && frame.stream_id == 1 {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        if early_reset {
            return Err("CANCEL was read while the spill lacked headroom".to_owned());
        }
        if actor.is_finished() {
            return Err("the session ended under back-pressure".to_owned());
        }
        let held = status_receiver.borrow().clone();
        if held.rotation_id.is_some() {
            return Err("ROTATE_PREPARE was read while the spill lacked headroom".to_owned());
        }
        Ok::<(), String>(())
    }
    .await;

    // Release the writer: the spill drains, reading resumes.
    gate.release.notify_waiters();
    let resumed = if proof.is_ok() && !with_prepare {
        timeout(TEST_SETUP_TIMEOUT, async {
            while let Some(message) = data_peer.next().await {
                let Ok(Message::Binary(bytes)) = message else {
                    continue;
                };
                let Ok(frame) = Frame::decode(bytes.as_ref()) else {
                    continue;
                };
                if frame.kind == FrameKind::Reset && frame.stream_id == 1 {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false)
    } else {
        true
    };
    let ended_early = actor.is_finished();
    cancellation.cancel();
    let actor_result = match timeout(TEST_ACTOR_CLEANUP_TIMEOUT, &mut actor).await {
        Ok(joined) => joined,
        Err(_) => {
            actor.abort();
            (&mut actor).await
        }
    };
    proof?;
    assert!(
        !matches!(&actor_result, Ok(Err(ClientError::QueueLimit))),
        "the flood must never end the session with QueueLimit: {actor_result:?}"
    );
    if !with_prepare {
        assert!(
            !ended_early,
            "the session survives the release: {actor_result:?}"
        );
        assert!(
            matches!(&actor_result, Ok(Ok(()))),
            "session actor must be joined cleanly after cancellation: {actor_result:?}"
        );
    }
    assert!(
        resumed,
        "after the writer drains, the CANCEL is read and handled"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m6c120_read_gate_stops_control_reads_under_back_pressure() -> Result<(), String> {
    m6c120_read_gate_on_real_session_loop(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m6c120_rotation_prepare_under_back_pressure_is_held_not_failed() -> Result<(), String> {
    m6c120_read_gate_on_real_session_loop(true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_open_does_not_starve_cancel_on_real_session_control_loop() -> Result<(), String> {
    let (gate, _read_gate_log) = test_hooks::ControlWriterGate::new(true, None);
    let _gate_guard = ControlWriterGateGuard(gate.clone());

    let (control_client, mut control_peer) = test_websocket_pair().await?;
    let (data_client, mut data_peer) = test_websocket_pair().await?;
    let (control_sink, control_stream) = control_client.split();
    let (data_sink, data_stream) = data_client.split();
    let cancellation = CancellationToken::new();
    let (readiness, _readiness_receiver) = watch::channel(Readiness::Connecting);
    let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
    let session = SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    };
    let mut actor = tokio::spawn(run_m2_session(
        SessionConfig::default(),
        None,
        session,
        runtime_welcome(),
        "owner".to_owned(),
        None,
        RotationConfig::default(),
        control_sink,
        control_stream,
        None,
        Some(data_sink),
        Some(data_stream),
        cancellation.clone(),
        readiness,
        status,
        None,
        None,
        Some(gate.clone()),
        Box::new(ServiceHandlers::default()),
        Box::new(DefaultStatusProjection::default()),
    ));

    // The test-only writer gate holds the first control item after the
    // real writer receives it. The actor can therefore admit seven more
    // OPEN pairs, leaving one slot free, while the ninth pair requires
    // two permits and becomes the pending head; the tenth is queued in
    // the bounded OPEN FIFO.
    let proof = async {
        let entered = gate.entered.notified();
        control_peer
            .send(websocket_control(&ControlMessage::Open(test_open(1))))
            .await
            .map_err(|error| format!("first OPEN should reach the actor: {error}"))?;
        timeout(TEST_SETUP_TIMEOUT, entered)
            .await
            .map_err(|_| "control writer did not enter the deterministic hold".to_owned())?;
        for stream_id in 2..=10 {
            control_peer
                .send(websocket_control(&ControlMessage::Open(test_open(
                    stream_id,
                ))))
                .await
                .map_err(|error| format!("OPEN burst should reach the actor: {error}"))?;
        }

        // This CANCEL is ordered after the ninth and tenth OPENs on the
        // real control socket. The ninth pair is pending and the tenth
        // OPEN must enter the bounded FIFO rather than closing the
        // session. A responsive control path must still cancel stream 1
        // and emit its RESET on the independent data carrier without
        // waiting for the control writer to drain.
        control_peer
            .send(websocket_control(&ControlMessage::Cancel(Cancel::new(
                "cancel-1",
                "session",
                1,
                1,
                "operation-1",
            ))))
            .await
            .map_err(|error| format!("CANCEL should reach the actor: {error}"))?;

        let reset_seen = timeout(TEST_ASSERT_TIMEOUT, async {
            while let Some(message) = data_peer.next().await {
                let Ok(Message::Binary(bytes)) = message else {
                    continue;
                };
                let Ok(frame) = Frame::decode(bytes.as_ref()) else {
                    continue;
                };
                if frame.kind == FrameKind::Reset && frame.stream_id == 1 {
                    return true;
                }
            }
            false
        })
        .await
        .map_err(|_| "CANCEL did not produce RESET before the bounded deadline".to_owned())?;
        Ok::<bool, String>(reset_seen)
    }
    .await;

    // Always release the injected hold before joining the actor, including
    // on the current red implementation where the proof above fails.
    gate.release.notify_waiters();
    cancellation.cancel();
    let actor_result = match timeout(TEST_ACTOR_CLEANUP_TIMEOUT, &mut actor).await {
        Ok(joined) => joined,
        Err(_) => {
            actor.abort();
            (&mut actor).await
        }
    };
    assert!(
        matches!(&actor_result, Ok(Ok(()))),
        "session actor must be joined cleanly after cancellation: {actor_result:?}"
    );
    assert!(
        matches!(&proof, Ok(true)),
        "CANCEL must be handled while one OPEN waits for a bounded control pair; result={proof:?}"
    );
    Ok(())
}

/// Task row M7-C95, on the real session loop.  An owner that never
/// forgets fills the connector's OPEN journal: here every OPEN is refused
/// (the service is not exported) and each journaled refusal waits for a
/// `STREAM_FORGET` that never comes, until the journal refuses with
/// `RESOURCE_EXHAUSTED` "start a fresh session".  Before the fix the
/// session then stayed up forever, refusing everything.  It must instead
/// end, once the exhaustion has outlasted its bounded grace without any
/// reclamation, with the typed, retryable `OpenRetentionFull`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_that_never_forgets_makes_the_session_give_up_with_a_typed_cause()
-> Result<(), String> {
    let (control_client, mut control_peer) = test_websocket_pair().await?;
    let (data_client, mut data_peer) = test_websocket_pair().await?;
    let (control_sink, control_stream) = control_client.split();
    let (data_sink, data_stream) = data_client.split();
    let cancellation = CancellationToken::new();
    let (readiness, readiness_receiver) = watch::channel(Readiness::Connecting);
    let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
    let session = SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    };
    // A short rotation bound keeps the grace (bound + 5 s margin) small.
    let rotation_config = RotationConfig::new(300_000, 100, 200)
        .map_err(|error| format!("test rotation config: {error:?}"))?;
    let mut actor = tokio::spawn(run_m2_session(
        SessionConfig::default(),
        None,
        session,
        runtime_welcome(),
        "owner".to_owned(),
        None,
        rotation_config,
        control_sink,
        control_stream,
        None,
        Some(data_sink),
        Some(data_stream),
        cancellation.clone(),
        readiness,
        status,
        None,
        None,
        None,
        Box::new(ServiceHandlers::default()),
        Box::new(DefaultStatusProjection::default()),
    ));
    tokio::spawn(async move { while data_peer.next().await.is_some() {} });

    let started = Instant::now();
    let mut stream_id = 1;
    let mut exhausted_at = None;
    while exhausted_at.is_none() && stream_id <= 200 {
        control_peer
            .send(websocket_control(&ControlMessage::Open(test_open(
                stream_id,
            ))))
            .await
            .map_err(|error| format!("OPEN {stream_id} should reach the actor: {error}"))?;
        stream_id += 1;
        while let Ok(Some(Ok(Message::Text(text)))) =
            timeout(Duration::from_millis(50), control_peer.next()).await
        {
            if let Ok(ControlMessage::Rejected(rejected)) = decode_control(text.as_bytes())
                && rejected.code == "RESOURCE_EXHAUSTED"
                && rejected
                    .reason
                    .contains("OPEN idempotency retention is full")
            {
                exhausted_at = Some(Instant::now());
            }
        }
    }
    let exhausted_at =
        exhausted_at.ok_or_else(|| "the OPEN journal never reported exhaustion".to_owned())?;
    tokio::spawn(async move { while control_peer.next().await.is_some() {} });

    let joined = timeout(Duration::from_secs(30), &mut actor).await;
    let actor_result = match joined {
        Ok(joined) => joined,
        Err(_) => {
            cancellation.cancel();
            actor.abort();
            return Err(format!(
                "the session stayed up {:?} after its OPEN retention was exhausted",
                exhausted_at.elapsed()
            ));
        }
    };
    assert!(
        matches!(&actor_result, Ok(Err(ClientError::OpenRetentionFull))),
        "the session must end with the typed retention cause: {actor_result:?}"
    );
    let grace = Duration::from_millis(300) + OPEN_RETENTION_EXHAUSTION_MARGIN;
    assert!(
        started.elapsed() >= grace,
        "it gave up only after the bounded grace"
    );
    assert!(ClientError::OpenRetentionFull.retryable());
    let closed = readiness_receiver.borrow().clone();
    assert!(
        matches!(&closed, Readiness::Closed { reason }
            if reason == "OPEN idempotency retention is full; start a fresh session"),
        "{closed:?}"
    );
    Ok(())
}

/// Task row M6-C196, on the real session loop: the mechanism of the hosted
/// failure of the test above (run 36270434775), made deterministic.  The
/// test above paces its OPENs so that live streams end while it fills the
/// journal, and passes only when the session happens to be below its live
/// limit at the refusal that exhausts retention.  Here the OPENs arrive
/// faster than any stream ends, so the session reaches its live limit
/// around that refusal: either the refusal is made at the limit (the old
/// code never armed the clock) or deferred OPENs are admitted just after
/// it (the old busy check disarmed the clock).  No further OPEN arrives
/// and the owner never forgets.  Once the live streams' own deadlines end
/// them the session must give up with the typed retention cause; before
/// the fix it stayed up for good (traced: armed at 49 live streams, then
/// disarmed once the deferred OPENs took it to 64).
#[tokio::test]
async fn m6c196_retention_exhausted_at_the_live_limit_gives_up_after_the_streams_end()
-> Result<(), String> {
    let (control_client, mut control_peer) = test_websocket_pair().await?;
    let (data_client, mut data_peer) = test_websocket_pair().await?;
    let (control_sink, control_stream) = control_client.split();
    let (data_sink, data_stream) = data_client.split();
    let cancellation = CancellationToken::new();
    let (readiness, readiness_receiver) = watch::channel(Readiness::Connecting);
    let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
    let config = SessionConfig::default();
    let max = config.limits.max_streams as u64;
    let session = SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    };
    let rotation_config = RotationConfig::new(300_000, 100, 200)
        .map_err(|error| format!("test rotation config: {error:?}"))?;
    let mut actor = tokio::spawn(run_m2_session(
        config,
        None,
        session,
        runtime_welcome(),
        "owner".to_owned(),
        None,
        rotation_config,
        control_sink,
        control_stream,
        None,
        Some(data_sink),
        Some(data_stream),
        cancellation.clone(),
        readiness,
        status,
        None,
        None,
        None,
        Box::new(ServiceHandlers::default()),
        Box::new(DefaultStatusProjection::default()),
    ));
    tokio::spawn(async move { while data_peer.next().await.is_some() {} });

    // Send the live limit's worth of OPENs, each after the reply to the
    // one before, so none is refused for a full spill.
    for stream_id in 1..=max {
        control_peer
            .send(websocket_control(&ControlMessage::Open(test_open(
                stream_id,
            ))))
            .await
            .map_err(|error| format!("OPEN {stream_id} should reach the actor: {error}"))?;
        match timeout(Duration::from_secs(5), control_peer.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => match decode_control(text.as_bytes()) {
                Ok(ControlMessage::Rejected(rejected)) => {
                    return Err(format!(
                        "OPEN {stream_id} was refused {} below the live limit",
                        rejected.code
                    ));
                }
                Ok(_) => {}
                Err(error) => return Err(format!("undecodable control reply: {error}")),
            },
            other => return Err(format!("OPEN {stream_id} got no reply: {other:?}")),
        }
    }
    // Then, without waiting, as many OPENs as fill the journal and one more
    // that the full journal refuses.  No OPEN follows.
    let burst = 2 * max + 1;
    let mut last_sent_at = Instant::now();
    for stream_id in max + 1..=burst {
        last_sent_at = Instant::now();
        control_peer
            .send(websocket_control(&ControlMessage::Open(test_open(
                stream_id,
            ))))
            .await
            .map_err(|error| format!("OPEN {stream_id} should reach the actor: {error}"))?;
    }
    let exhausted = timeout(Duration::from_secs(10), async {
        while let Some(Ok(message)) = control_peer.next().await {
            if let Message::Text(text) = message
                && let Ok(ControlMessage::Rejected(rejected)) = decode_control(text.as_bytes())
                && rejected.code == "RESOURCE_EXHAUSTED"
                && rejected
                    .reason
                    .contains("OPEN idempotency retention is full")
            {
                return Some(rejected.stream_id);
            }
        }
        None
    })
    .await
    .map_err(|_| "the OPEN journal never reported exhaustion".to_owned())?
    .ok_or_else(|| "the control socket closed before exhaustion".to_owned())?;
    let exhausted_at = Instant::now();
    if exhausted != burst {
        return Err(format!(
            "retention was exhausted at stream {exhausted}, not by the burst's last OPEN \
             {burst}"
        ));
    }
    tokio::spawn(async move { while control_peer.next().await.is_some() {} });

    let joined = timeout(Duration::from_secs(30), &mut actor).await;
    let actor_result = match joined {
        Ok(joined) => joined,
        Err(_) => {
            cancellation.cancel();
            actor.abort();
            return Err(format!(
                "the session stayed up {:?} after its OPEN retention was exhausted at its \
                 live limit",
                exhausted_at.elapsed()
            ));
        }
    };
    assert!(
        matches!(&actor_result, Ok(Err(ClientError::OpenRetentionFull))),
        "the session must end with the typed retention cause: {actor_result:?}"
    );
    let grace = Duration::from_millis(300) + OPEN_RETENTION_EXHAUSTION_MARGIN;
    assert!(
        last_sent_at.elapsed() >= grace,
        "it gave up only after the bounded grace"
    );
    let closed = readiness_receiver.borrow().clone();
    assert!(
        matches!(&closed, Readiness::Closed { reason }
            if reason == "OPEN idempotency retention is full; start a fresh session"),
        "{closed:?}"
    );
    Ok(())
}

/// Task row M7-C95, review of PR #171: a session whose retention is full
/// because it is at its negotiated live-stream limit is busy, not wedged,
/// and must never be given up; the clock restarts instead.  Once the
/// live streams fall below the limit an exhaustion that outlives the
/// grace still gives up.
#[tokio::test]
async fn a_busy_session_at_its_live_limit_is_not_given_up_for_retention() {
    let (mut actor, _key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let max = actor.config.limits.max_streams;
    for stream_id in 1..=max as u64 {
        actor.streams.insert(stream_id, test_stream());
    }
    // Time moves forward from the exhaustion's start rather than the start
    // being back-dated: `Instant::now() - 3_600 s` panicked on hosted
    // Windows, whose monotonic clock counts from boot (PR #186).
    let since = Instant::now();
    let past_grace = since + actor.open_retention_exhaustion_grace() + Duration::from_secs(1);
    actor.open_retention_exhausted_since = Some(since);
    assert!(
        actor.check_open_retention_exhaustion_at(past_grace).is_ok(),
        "a session at its live limit is busy"
    );
    // The clock restarts rather than disarms (task row M6-C196): the
    // retention is still exhausted, and no later OPEN need re-arm it.
    assert_eq!(actor.open_retention_exhausted_since, Some(past_grace));
    actor.streams.remove(&1);
    assert!(
        actor
            .check_open_retention_exhaustion_at(past_grace + Duration::from_secs(1))
            .is_ok(),
        "the grace counts from the last busy check"
    );
    assert!(matches!(
        actor.check_open_retention_exhaustion_at(
            past_grace + actor.open_retention_exhaustion_grace()
        ),
        Err(ClientError::OpenRetentionFull)
    ));
}

/// Task row M6-C196, review of PR #219: the retained-stream-table refusal
/// arms the give-up clock when the table is full, even at the live limit.
/// 64 live and 64 terminal streams fill the 128-entry table with the
/// journal still empty, so the OPEN that follows is refused for the table
/// rather than the journal.  The session stays busy past the grace, the
/// live streams then end unreclaimed with no further OPEN, and it must
/// give up.  Before the fix that refusal armed nothing at the live limit.
#[tokio::test]
async fn m6c196_a_full_stream_table_at_the_live_limit_gives_up_once_the_live_streams_drain() {
    let (mut actor, _key, _receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let max = actor.config.limits.max_streams as u64;
    let table = retained_stream_limit(actor.config.limits.max_streams) as u64;
    for stream_id in 1..=table {
        let mut stream = test_stream();
        // The first `max` stay live; the rest are terminal, unforgotten.
        if stream_id > max {
            stream
                .output
                .transition(OutputEvent::FinSequenced)
                .expect("an open response direction accepts its FIN");
        }
        actor.streams.insert(stream_id, stream);
    }
    assert_eq!(actor.active_stream_count() as u64, max);
    actor
        .handle_control(ControlMessage::Open(test_open(table + 1)))
        .await
        .expect("a full stream table refuses the OPEN");
    assert!(
        drain_control_messages(&mut control_receiver).iter().any(
            |message| matches!(message, ControlMessage::Rejected(rejected)
                if rejected.stream_id == table + 1)
        ),
        "the OPEN is refused"
    );
    assert!(
        actor.open_retention_exhausted_since.is_some(),
        "a full stream table arms the give-up clock at the live limit"
    );
    let refused_at = Instant::now();
    let grace = actor.open_retention_exhaustion_grace();
    let busy_until = refused_at + grace + Duration::from_secs(1);
    assert!(
        actor.check_open_retention_exhaustion_at(busy_until).is_ok(),
        "a session at its live limit is busy"
    );
    for stream in actor.streams.values_mut() {
        // Streams above `max` already have their FIN.
        let _ = stream.output.transition(OutputEvent::FinSequenced);
    }
    assert!(
        actor
            .check_open_retention_exhaustion_at(busy_until + Duration::from_secs(1))
            .is_ok(),
        "the grace counts from the last busy check"
    );
    assert!(
        matches!(
            actor.check_open_retention_exhaustion_at(busy_until + grace),
            Err(ClientError::OpenRetentionFull)
        ),
        "a full stream table at the live limit must give up once the live streams drain"
    );
}

/// Task row M6-C196 (hosted run 36270434775): OPEN retention that fills
/// while the session is at its live limit must still give the session up
/// once those live streams finish and the owner never forgets them.  The
/// clock used to be armed only by a refusal made below the live limit and
/// cleared by any busy check, so a session exhausted while busy, whose
/// owner sent no further OPEN, stayed up forever with a journal that
/// refuses every OPEN "start a fresh session".
#[tokio::test]
async fn m6c196_retention_exhausted_while_busy_gives_up_once_the_live_streams_drain() {
    let (mut actor, _key, _receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let max = actor.config.limits.max_streams as u64;
    for stream_id in 1..=max {
        actor.streams.insert(stream_id, test_stream());
    }
    // Fill the OPEN journal with retention the owner never forgets.
    let mut filler = 0_u64;
    loop {
        match actor.open_journal.observe(
            &format!("filler-{filler}"),
            b"filler",
            10_000 + filler,
            "filler",
        ) {
            Ok(_) => filler += 1,
            Err(OpenJournalError::Capacity) => break,
            Err(error) => panic!("unexpected journal error: {error:?}"),
        }
    }
    actor
        .handle_control(ControlMessage::Open(test_open(max + 1)))
        .await
        .expect("a full journal refuses the OPEN");
    assert!(
        drain_control_messages(&mut control_receiver).iter().any(
            |message| matches!(message, ControlMessage::Rejected(rejected)
                if rejected.code == "RESOURCE_EXHAUSTED"
                    && rejected.reason.contains("OPEN idempotency retention is full"))
        ),
        "the OPEN is refused for exhausted retention"
    );
    let refused_at = Instant::now();
    let grace = actor.open_retention_exhaustion_grace();
    // Busy for longer than the grace: never given up.
    let busy_until = refused_at + grace + Duration::from_secs(1);
    assert!(
        actor.check_open_retention_exhaustion_at(busy_until).is_ok(),
        "a session at its live limit is busy"
    );
    // Every live stream finishes; the owner never forgets any of them,
    // and sends no further OPEN.
    for stream in actor.streams.values_mut() {
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
    }
    assert!(
        actor
            .check_open_retention_exhaustion_at(busy_until + Duration::from_secs(1))
            .is_ok(),
        "the grace counts from the last busy check"
    );
    assert!(
        matches!(
            actor.check_open_retention_exhaustion_at(busy_until + grace),
            Err(ClientError::OpenRetentionFull)
        ),
        "a session exhausted while busy must give up once its live streams drain"
    );
}

/// Task row M6-C148, on the real session loop.  OPEN retention is
/// exhausted while control is read normally, so the M7-C95 give-up clock
/// starts.  Part-way through its grace the control writer is held and an
/// OPEN flood fills the critical spill, so the M6-C120 read gate stops
/// control reads.  The hold outlasts the rest of the grace (but not the
/// critical-control deadline).  While reads are stopped the session
/// cannot read a reclaiming `STREAM_FORGET`, so it must stay up; once
/// the writer is released and reads resume, retention that is still not
/// reclaimed must give the session up with `OpenRetentionFull` after the
/// unpaused remainder of the grace, and not at the moment reads resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_control_reads_pause_the_open_retention_give_up_clock() -> Result<(), String> {
    let (gate, mut read_gate_log) = test_hooks::ControlWriterGate::new(false, None);
    let _gate_guard = ControlWriterGateGuard(gate.clone());
    let (control_client, mut control_peer) = test_websocket_pair().await?;
    let (data_client, mut data_peer) = test_websocket_pair().await?;
    let (control_sink, control_stream) = control_client.split();
    let (data_sink, data_stream) = data_client.split();
    let cancellation = CancellationToken::new();
    let (readiness, _readiness_receiver) = watch::channel(Readiness::Connecting);
    let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
    let mut config = SessionConfig::default();
    // A small live limit keeps the journal and the spill small.
    config.limits.max_streams = 2;
    let session = SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    };
    // Grace = 100 + 200 ms + the 5 s margin = 5.3 s.
    let rotation_config = RotationConfig::new(300_000, 100, 200)
        .map_err(|error| format!("test rotation config: {error:?}"))?;
    let grace = Duration::from_millis(300) + OPEN_RETENTION_EXHAUSTION_MARGIN;
    let mut actor = tokio::spawn(run_m2_session(
        config,
        None,
        session,
        runtime_welcome(),
        "owner".to_owned(),
        None,
        rotation_config,
        control_sink,
        control_stream,
        None,
        Some(data_sink),
        Some(data_stream),
        cancellation.clone(),
        readiness,
        status,
        None,
        None,
        Some(gate.clone()),
        Box::new(ServiceHandlers::default()),
        Box::new(DefaultStatusProjection::default()),
    ));
    tokio::spawn(async move { while data_peer.next().await.is_some() {} });
    // Every OPEN names a service this connector does not export, so each
    // is refused and journaled, and no stream is live: the retention that
    // fills is terminal work the owner never forgets.
    let unexported_open = |stream_id: u64| {
        let mut open = test_open(stream_id);
        open.service_id = "not_exported".to_owned();
        open
    };

    let proof = async {
        // 1. Exhaust OPEN retention with the writer free.
        let mut stream_id = 1;
        let mut exhausted_at = None;
        while exhausted_at.is_none() && stream_id <= 200 {
            control_peer
                .send(websocket_control(&ControlMessage::Open(unexported_open(
                    stream_id,
                ))))
                .await
                .map_err(|error| format!("OPEN {stream_id} should reach the actor: {error}"))?;
            stream_id += 1;
            while let Ok(Some(Ok(Message::Text(text)))) =
                timeout(Duration::from_millis(50), control_peer.next()).await
            {
                if let Ok(ControlMessage::Rejected(rejected)) = decode_control(text.as_bytes())
                    && rejected.code == "RESOURCE_EXHAUSTED"
                    && rejected
                        .reason
                        .contains("OPEN idempotency retention is full")
                {
                    exhausted_at = Some(Instant::now());
                }
            }
        }
        let exhausted_at =
            exhausted_at.ok_or_else(|| "the OPEN journal never reported exhaustion".to_owned())?;
        // 2. Read control, unpaused, for part of the grace.
        tokio::time::sleep_until((exhausted_at + Duration::from_secs(3)).into()).await;
        if actor.is_finished() {
            return Err("the session gave up before the grace elapsed".to_owned());
        }
        // 3. Hold the writer and flood, so the read gate stops reads.
        gate.block_once.store(true, Ordering::Release);
        let entered = gate.entered.notified();
        control_peer
            .send(websocket_control(&ControlMessage::Open(unexported_open(
                stream_id,
            ))))
            .await
            .map_err(|error| format!("held OPEN should reach the actor: {error}"))?;
        stream_id += 1;
        timeout(TEST_SETUP_TIMEOUT, entered)
            .await
            .map_err(|_| "control writer did not enter the deterministic hold".to_owned())?;
        for _ in 0..47 {
            control_peer
                .send(websocket_control(&ControlMessage::Open(unexported_open(
                    stream_id,
                ))))
                .await
                .map_err(|error| format!("OPEN flood should reach the socket: {error}"))?;
            stream_id += 1;
        }
        // Time the rest from the instant the session itself stopped
        // reading, as its give-up clock does, not from the test's sends.
        let paused_at = timeout(
            TEST_SETUP_TIMEOUT,
            read_gate_event(&mut read_gate_log, true),
        )
        .await
        .map_err(|_| "the read gate never stopped control reads".to_owned())?;
        let read_before_pause = paused_at.saturating_duration_since(exhausted_at);
        if read_before_pause < Duration::from_secs(2) {
            return Err(format!(
                "reads stopped only {read_before_pause:?} into the exhaustion; the test \
                 cannot tell a credited clock from a restarted one"
            ));
        }
        // 4. Hold past the rest of the grace, inside the critical deadline
        // of the first spilled refusal (spilled just before the pause).
        tokio::time::sleep_until((paused_at + Duration::from_millis(3_300)).into()).await;
        if exhausted_at.elapsed() < grace {
            return Err("the hold did not outlast the grace".to_owned());
        }
        if actor.is_finished() {
            return Err(format!(
                "the session was given up {:?} after its retention was exhausted, while \
                 control reads were paused",
                exhausted_at.elapsed()
            ));
        }
        Ok::<_, String>((control_peer, read_before_pause))
    }
    .await;

    // 5. Release: reads resume; nothing reclaims, so the rest of the grace
    // runs out and the session gives up.
    gate.release.notify_waiters();
    let proof = match proof {
        Ok((mut control_peer, read_before_pause)) => {
            tokio::spawn(async move { while control_peer.next().await.is_some() {} });
            match timeout(
                TEST_SETUP_TIMEOUT,
                read_gate_event(&mut read_gate_log, false),
            )
            .await
            {
                Ok(resumed_at) => Ok((read_before_pause, resumed_at)),
                Err(_) => Err("control reads never resumed after the release".to_owned()),
            }
        }
        Err(error) => Err(error),
    };
    let joined = if proof.is_ok() {
        timeout(Duration::from_secs(15), &mut actor).await.ok()
    } else {
        None
    };
    let ended_at = Instant::now();
    cancellation.cancel();
    let actor_result = match joined {
        Some(joined) => joined,
        None => match timeout(TEST_ACTOR_CLEANUP_TIMEOUT, &mut actor).await {
            Ok(joined) => joined,
            Err(_) => {
                actor.abort();
                (&mut actor).await
            }
        },
    };
    let (read_before_pause, resumed_at) = proof?;
    assert!(
        matches!(&actor_result, Ok(Err(ClientError::OpenRetentionFull))),
        "unreclaimed retention still gives the session up once reads resume: {actor_result:?}"
    );
    // Credited, the clock has `grace - read_before_pause` left when reads
    // resume.  Restarted, it would have the whole grace; not paused, none.
    // `read_before_pause` is at least 2 s, so the window below excludes
    // both: its upper edge is at most `grace - 1 s`.
    let remainder = grace.saturating_sub(read_before_pause);
    let ended_after = ended_at.saturating_duration_since(resumed_at);
    assert!(
        ended_after + Duration::from_millis(500) >= remainder,
        "the paused time is credited back, so the give-up waits for the reading \
         remainder of the grace ({remainder:?}): ended {ended_after:?} after reads resumed"
    );
    assert!(
        ended_after < remainder + Duration::from_secs(1),
        "only the paused time is credited back, not a fresh grace: the remainder was \
         {remainder:?} but the session ended {ended_after:?} after reads resumed"
    );
    Ok(())
}

/// The first change of the read gate to `stopped` that the session loop
/// recorded (task row M6-C148), polled until it appears.
async fn read_gate_event(log: &mut test_hooks::ReadGateLog, stopped: bool) -> Instant {
    loop {
        if let Some(at) = log.first(stopped) {
            return at;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Task row M7-C84, forced end to end on the real session loop.  A
/// `STREAM_FORGET` whose carrier barrier could not be queued yet (the
/// carrier queue was full when it arrived) is retried from the deadline
/// tick.  The stop lands inside that tick body: the hook pauses the real
/// loop just before `retry_pending_forget_barriers`, the test cancels the
/// session's token, waits until the carrier writer has exited on that
/// token and dropped its queue, and only then lets the tick continue.
/// The real retry then fails exactly as the hosted cleanup did ("data
/// writer stopped before barrier completion"), and the session must still
/// report the orderly stop: `Ok(())` and the closed reason `stopped`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_inside_the_forget_barrier_tick_is_reported_as_stopped_by_the_real_loop()
-> Result<(), String> {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    // The hook hands the seeded carrier's sender to the test exactly once.
    let (seeded_tx, mut carrier_tx) = mpsc::channel::<mpsc::Sender<CarrierCommand>>(1);
    let seed = move |actor: &mut dyn std::any::Any| {
        let actor = actor
            .downcast_mut::<M2Actor>()
            .expect("the tick hook receives the M2 actor");
        let (stream, final_state) = test_stream_with_owner_forget_proof(1);
        actor.streams.insert(1, stream);
        let key = actor.active.key.clone();
        actor.pending_forgets.insert(
            1,
            PendingStreamForget {
                forget: tunnel_protocol::rotation_control::StreamForget {
                    message_id: "forget".to_owned(),
                    reply_to: String::new(),
                    session_id: "session".to_owned(),
                    epoch: 1,
                    stream_id: 1,
                    operation_id: "operation".to_owned(),
                    direction: Direction::RelayToConnector,
                    final_state,
                },
                terminal_ack: None,
                carriers: vec![key],
                // Not queued: the carrier queue was full when it arrived.
                barriers: ForgetBarriers::default(),
                proof: ForgetProof::Validated,
                defer_reclamation: false,
            },
        );
        seeded_tx
            .try_send(actor.active.tx.clone())
            .expect("carrier slot");
    };
    let (gate, _read_gate_log) = test_hooks::ControlWriterGate::new(
        false,
        Some(test_hooks::ForgetTickHook {
            seed: Box::new(seed),
            entered: entered.clone(),
            release: release.clone(),
        }),
    );

    let (control_client, _control_peer) = test_websocket_pair().await?;
    let (data_client, _data_peer) = test_websocket_pair().await?;
    let (control_sink, control_stream) = control_client.split();
    let (data_sink, data_stream) = data_client.split();
    let cancellation = CancellationToken::new();
    let (readiness, readiness_receiver) = watch::channel(Readiness::Connecting);
    let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
    let session = SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    };
    let mut actor = tokio::spawn(run_m2_session(
        SessionConfig::default(),
        None,
        session,
        runtime_welcome(),
        "owner".to_owned(),
        None,
        RotationConfig::default(),
        control_sink,
        control_stream,
        None,
        Some(data_sink),
        Some(data_stream),
        cancellation.clone(),
        readiness,
        status,
        None,
        None,
        Some(gate.clone()),
        Box::new(ServiceHandlers::default()),
        Box::new(DefaultStatusProjection::default()),
    ));

    let forced = async {
        timeout(TEST_SETUP_TIMEOUT, entered.notified())
            .await
            .map_err(|_| "the deadline tick never reached the forget retry".to_owned())?;
        // The stop: the same token `ConnectionHandle::stop` cancels.
        cancellation.cancel();
        let tx = carrier_tx
            .try_recv()
            .map_err(|_| "the hook did not seed the carrier".to_owned())?;
        timeout(TEST_SETUP_TIMEOUT, tx.closed())
            .await
            .map_err(|_| "the carrier writer did not exit on the stop".to_owned())?;
        Ok::<(), String>(())
    }
    .await;
    release.notify_one();
    let actor_result = match timeout(TEST_ACTOR_CLEANUP_TIMEOUT, &mut actor).await {
        Ok(joined) => joined,
        Err(_) => {
            actor.abort();
            (&mut actor).await
        }
    };
    forced?;
    assert!(
        matches!(&actor_result, Ok(Ok(()))),
        "an orderly stop inside the forget-barrier tick must end the session Ok: {actor_result:?}"
    );
    let closed = readiness_receiver.borrow().clone();
    assert!(
        matches!(&closed, Readiness::Closed { reason } if reason == "stopped"),
        "the closed reason must be `stopped`, not a transport fault: {closed:?}"
    );
    Ok(())
}
