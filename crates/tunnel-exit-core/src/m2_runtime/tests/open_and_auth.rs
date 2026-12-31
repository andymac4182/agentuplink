use super::*;

#[tokio::test]
async fn a_session_closed_during_launch_keeps_its_terminal_readiness() {
    let (sender, receiver) = watch::channel(Readiness::DataOpening);
    let info = SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    };
    let closed = Readiness::Closed {
        reason: "control lost".to_owned(),
    };
    let join = launch_ready_session(sender, info.clone(), |actor| {
        // Model an actor that finishes before spawn returns on its caller.
        assert_eq!(*receiver.borrow(), Readiness::Ready(info));
        actor.send(Readiness::Stopping).expect("stopping");
        actor.send(closed.clone()).expect("closed");
        tokio::spawn(async { Ok(()) })
    })
    .expect("launched");
    join.await.expect("joined").expect("supervisor");
    assert_eq!(*receiver.borrow(), closed);
}

#[tokio::test(start_paused = true)]
async fn hello_write_timeout_preserves_possible_registration() {
    let cancellation = CancellationToken::new();
    let sent = AtomicBool::new(false);
    let start = tokio::time::Instant::now();
    let result = write_hello(std::future::pending(), &sent, &cancellation).await;
    assert!(matches!(result, Err(ClientError::HandshakeTimeout)));
    assert_eq!(start.elapsed(), crate::HANDSHAKE_TIMEOUT);
    assert!(sent.load(Ordering::Relaxed));
}

#[tokio::test(start_paused = true)]
async fn hello_write_cancelled_before_poll_does_not_signal_registration() {
    let cancellation = CancellationToken::new();
    let sent = AtomicBool::new(false);
    cancellation.cancel();
    let result = write_hello(async { Ok(()) }, &sent, &cancellation).await;
    assert!(matches!(result, Err(ClientError::Cancelled)));
    assert!(!sent.load(Ordering::Relaxed));
}

#[test]
fn idle_maintenance_stays_armed_for_deadlines_and_writer_bytes_without_streams() {
    let (mut actor, _, _carrier, _control) = test_actor_with_carrier(8);
    assert!(actor.maintenance_idle());
    actor.open_retention_exhausted_since = Some(Instant::now());
    assert!(!actor.maintenance_idle());
    actor.open_retention_exhausted_since = None;
    actor.data_budget.reserve(13).unwrap();
    assert!(!actor.maintenance_idle());
    actor.data_budget.release(13);
    assert!(actor.maintenance_idle());
    actor.recovery_requested = true;
    assert!(!actor.maintenance_idle());
}

/// The candidate lifecycle's whole transition table: every legal
/// transition, and every other (state, event) pair refused with the
/// state unchanged and a carried socket handed back.
#[test]
fn candidate_state_transition_table_is_exact() {
    use crate::m2_runtime::candidate_state::IllegalCandidateTransition;
    type State = CandidateState<u8>;
    fn after(events: &[CandidateEvent<u8>]) -> State {
        let mut state = State::dialing();
        for event in events {
            let event = match event {
                CandidateEvent::SocketOpened(socket) => CandidateEvent::SocketOpened(*socket),
                CandidateEvent::ReadyAcked => CandidateEvent::ReadyAcked,
                CandidateEvent::Install => CandidateEvent::Install,
            };
            state.transition(event).expect("legal path");
        }
        state
    }
    let opened = || CandidateEvent::SocketOpened(7u8);
    let dialing = || after(&[]);
    let socket_open = || after(&[opened()]);
    let ready_acked = || after(&[CandidateEvent::ReadyAcked]);
    let installable = || after(&[opened(), CandidateEvent::ReadyAcked]);
    let installed = || {
        after(&[
            CandidateEvent::ReadyAcked,
            opened(),
            CandidateEvent::Install,
        ])
    };

    // Legal transitions, in either arrival order.
    assert_eq!(dialing().name(), "dialing");
    assert_eq!(socket_open().name(), "socket_open");
    assert_eq!(ready_acked().name(), "ready_acked");
    assert_eq!(installable().name(), "installable");
    assert_eq!(
        after(&[CandidateEvent::ReadyAcked, opened()]),
        installable(),
        "either arrival order reaches the same installable state"
    );
    assert_eq!(installed().name(), "installed");
    let mut state = installable();
    assert!(state.is_installable());
    assert_eq!(state.transition(CandidateEvent::Install), Ok(Some(7)));
    assert!(!state.is_installable());
    assert_eq!(state.into_socket(), None, "an installed socket is gone");

    // Only `Installable` is installable, and only socket-holding states
    // give a socket back when the candidate is given up.
    for (state, holds) in [
        (dialing(), None),
        (socket_open(), Some(7)),
        (ready_acked(), None),
        (installable(), Some(7)),
        (installed(), None),
    ] {
        assert_eq!(state.is_installable(), state.name() == "installable");
        assert_eq!(state.into_socket(), holds);
    }

    // Every other pair is refused and leaves the state as it was.
    type Make = fn() -> CandidateEvent<u8>;
    let second: Make = || CandidateEvent::SocketOpened(9);
    let ready: Make = || CandidateEvent::ReadyAcked;
    let install: Make = || CandidateEvent::Install;
    let illegal: [(State, Make, &str, Option<u8>); 10] = [
        (dialing(), install, "install", None),
        (socket_open(), second, "socket_opened", Some(9)),
        (socket_open(), install, "install", None),
        (ready_acked(), ready, "ready_acked", None),
        (ready_acked(), install, "install", None),
        (installable(), second, "socket_opened", Some(9)),
        (installable(), ready, "ready_acked", None),
        (installed(), second, "socket_opened", Some(9)),
        (installed(), ready, "ready_acked", None),
        (installed(), install, "install", None),
    ];
    for (mut state, event, name, socket) in illegal {
        let from = state.name();
        let held = match from {
            "socket_open" | "installable" => Some(7),
            _ => None,
        };
        assert_eq!(
            state.transition(event()),
            Err(IllegalCandidateTransition {
                from,
                event: name,
                socket,
            }),
            "{from} must refuse {name}"
        );
        assert_eq!(state.name(), from, "a refused event changes nothing");
        assert_eq!(state.into_socket(), held, "the held socket is kept");
    }
}

/// A retained FORGET's proof has one transition: awaited to validated.
#[test]
fn forget_proof_converges_once_and_only_from_awaiting() {
    let deadline = Instant::now();
    let mut proof = ForgetProof::Awaiting { deadline };
    assert!(proof.pending());
    assert_eq!(proof.deadline(), Some(deadline));
    assert_eq!(proof.converged(), Ok(()));
    assert_eq!(proof, ForgetProof::Validated);
    assert!(!proof.pending());
    assert_eq!(proof.deadline(), None, "a validated proof has no deadline");
    assert_eq!(proof.converged(), Err(ForgetProofAlreadyValidated));
    assert_eq!(proof, ForgetProof::Validated, "a refusal changes nothing");
}

/// The owner-to-connector direction has no STREAM_RECLAIMED acknowledgement.
#[tokio::test]
async fn stream_reclaimed_is_rejected_in_the_reverse_direction() {
    let (mut actor, ..) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let error = actor
        .handle_control(ControlMessage::StreamReclaimed(
            tunnel_protocol::StreamReclaimed {
                message_id: "reclaim-inbound".to_owned(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_ids: vec![1],
            },
        ))
        .await
        .expect_err("owner-to-connector STREAM_RECLAIMED is invalid");
    assert!(matches!(error, ClientError::Protocol(detail) if detail.contains("STREAM_RECLAIMED")));
}

/// M7-C167: every OPEN refusal the connector sends is counted under its
/// fixed code in the published status, once per refusal, and the status
/// carries no reason text.
#[tokio::test]
async fn m7c167_sent_open_refusals_are_counted_by_code_in_the_status() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    assert_eq!(
        actor.open_refusals_sent,
        crate::OpenRefusalCounts::default()
    );

    // A draining connector refuses GOAWAY "connector is draining"
    // (journaled path).
    actor.admission.apply(AdmissionEvent::GoAway);
    for stream_id in [9, 11] {
        actor
            .handle_control(ControlMessage::Open(test_open(stream_id)))
            .await
            .expect("a draining connector refuses the OPEN");
    }
    let refused: Vec<_> = drain_control_messages(&mut control_receiver)
        .into_iter()
        .filter_map(|message| match message {
            ControlMessage::Rejected(rejected) => Some(rejected.code),
            _ => None,
        })
        .collect();
    assert_eq!(refused, ["GOAWAY", "GOAWAY"]);
    let status = last_published_status(&mut actor);
    assert_eq!(status.open_refusals_sent.get("GOAWAY"), Some(2));

    // A retried OPEN answered from the journal is not a new refusal.
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("a retried OPEN is answered from the journal");
    let replayed = drain_control_messages(&mut control_receiver);
    assert!(
        replayed
            .iter()
            .any(|message| matches!(message, ControlMessage::Rejected(rejected) if rejected.stream_id == 9)),
        "the retry is answered with the stored refusal"
    );
    assert_eq!(
        last_published_status(&mut actor)
            .open_refusals_sent
            .get("GOAWAY"),
        Some(2)
    );

    // A stream past the retry horizon is refused STREAM_EXISTS without
    // journaling (the other send path).
    actor.forgotten_stream_through = 5;
    actor
        .handle_control(ControlMessage::Open(test_open(3)))
        .await
        .expect("a forgotten stream is refused");
    let status = last_published_status(&mut actor);
    let counts: Vec<_> = status.open_refusals_sent.iter().collect();
    assert_eq!(
        counts,
        [
            ("GOAWAY", 2),
            ("RESOURCE_EXHAUSTED", 0),
            ("EXPORT_DENIED", 0),
            ("OPERATION_DENIED", 0),
            ("STREAM_EXISTS", 1),
            ("STALE_REQUEST", 0),
            ("AUTHORIZATION_EXPIRED", 0),
            ("CANCELLED", 0),
        ]
    );
    assert_eq!(status.open_refusals_sent.get("goaway"), None);
    assert_eq!(status.open_refusals_sent.get("connector is draining"), None);
    let rendered = format!("{:?}", status.open_refusals_sent);
    for refusal in tunnel_protocol::open_refusal::ALL {
        assert!(
            !rendered.contains(refusal.reason()) && !rendered.contains(refusal.category()),
            "the counter carries no reason text or category: {rendered}"
        );
    }
}

#[tokio::test]
async fn terminal_stream_does_not_consume_active_open_capacity() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let mut terminal = test_stream();
    terminal
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(1, terminal);
    for stream_id in 2..=64 {
        actor.streams.insert(stream_id, test_stream());
    }
    assert_eq!(actor.streams.len(), 64);
    assert_eq!(
        actor
            .streams
            .values()
            .filter(|stream| !stream.terminal())
            .count(),
        63
    );
    for stream_id in 1..=64 {
        let open = test_open(stream_id);
        let canonical =
            encode_control(&ControlMessage::Open(open.clone())).expect("test OPEN should encode");
        assert!(matches!(
            actor.open_journal.observe(
                &open.message_id,
                &canonical,
                open.stream_id,
                &open.operation_id,
            ),
            Ok(OpenJournalObservation::New)
        ));
    }
    assert_eq!(actor.open_journal.active_entries, 64);

    let open = test_open(65);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("one terminal entry must leave one active OPEN slot");
    assert!(actor.streams.contains_key(&open.stream_id));
}

#[tokio::test]
async fn retained_terminal_table_has_a_separate_bounded_limit() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    for stream_id in 1..=128 {
        let mut stream = test_stream();
        if stream_id > 63 {
            stream
                .output
                .transition(OutputEvent::FinSequenced)
                .expect("an open response direction accepts its FIN");
        }
        actor.streams.insert(stream_id, stream);
    }
    assert_eq!(
        actor
            .streams
            .values()
            .filter(|stream| !stream.terminal())
            .count(),
        63
    );
    assert_eq!(actor.streams.len(), 128);

    let open = test_open(129);
    actor
        .handle_control(ControlMessage::Open(open.clone()))
        .await
        .expect("retained-table exhaustion must be a typed rejection");
    assert!(!actor.streams.contains_key(&open.stream_id));
    assert!(matches!(
        drain_control_messages(&mut control_receiver).last(),
        Some(ControlMessage::Rejected(rejected))
            if rejected.code == "RESOURCE_EXHAUSTED"
                && rejected.stream_id == open.stream_id
    ));
}

#[tokio::test]
async fn open_burst_defers_without_half_admission_and_delivers_after_writer_drain() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    assert_eq!(control_receiver.len(), 15);
    let queued_bytes_before_open = actor.control_queue.budget.current();
    let result = actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await;
    result.expect("queue pressure should defer one bounded OPEN");
    assert_eq!(control_receiver.len(), 15);
    assert_eq!(
        actor.control_queue.budget.current(),
        queued_bytes_before_open
    );
    assert_eq!(actor.streams.len(), 8);
    assert!(actor.streams.contains_key(&1));
    assert!(!actor.streams.contains_key(&9));
    assert!(actor.pending_open.is_some());
    let pending_auth_deadline = actor
        .pending_open
        .as_ref()
        .and_then(|pending| pending.authorization.as_ref())
        .map(|authorization| authorization.auth_deadline.monotonic)
        .expect("valid deferred OPEN should retain its challenge deadline");
    let pending_operation_deadline = actor
        .pending_open
        .as_ref()
        .expect("pending OPEN should retain its operation deadline")
        .operation_deadline
        .monotonic;
    assert_eq!(actor.active.key, active_key);
    assert!(actor.candidate.is_none());
    assert!(actor.retiring.is_none());

    // The carrier remains live while the control writer drains the two
    // slots required by one OPEN. The operation deadline is anchored at
    // receipt, and the first challenge deadline is retained rather than
    // regenerated while the pair waits for bounded queue capacity.
    assert!(matches!(
        carrier_receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    control_receiver
        .try_recv()
        .expect("first queued control response should drain");
    control_receiver
        .try_recv()
        .expect("second queued control response should drain");
    assert_eq!(control_receiver.len(), 13);
    actor
        .flush_pending_open()
        .expect("drained queue should admit the deferred OPEN");
    assert!(actor.pending_open.is_none());
    assert_eq!(actor.streams.len(), 9);
    assert!(actor.streams.contains_key(&9));
    assert_eq!(control_receiver.len(), 15);
    assert_eq!(actor.active.key, active_key);
    assert!(matches!(
        carrier_receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let stream = actor.streams.get(&9).expect("deferred stream admitted");
    assert!(stream.auth.refresh_in_flight());
    assert_eq!(
        stream.auth.deadline.monotonic, pending_auth_deadline,
        "admission retry must not refresh the authorization deadline"
    );
    assert_eq!(
        stream.auth.operation_deadline.monotonic, pending_operation_deadline,
        "admission retry must not refresh the operation deadline"
    );
    assert!(
        !stream
            .auth
            .deadline
            .expired_at(Instant::now(), SystemTime::now())
    );

    let mut queued_messages = Vec::new();
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        queued_messages
            .push(decode_control(text.as_bytes()).expect("queued control JSON should decode"));
    }
    assert!(matches!(
        queued_messages.get(queued_messages.len().saturating_sub(2)),
        Some(ControlMessage::Opened(opened)) if opened.stream_id == 9
    ));
    assert!(matches!(
        queued_messages.last(),
        Some(ControlMessage::AuthorizationChallenge(challenge)) if challenge.stream_id == 9
    ));
    assert_eq!(actor.control_queue.budget.current(), 0);
}

#[tokio::test]
async fn a_blocked_echo_pair_waits_for_exact_bytes_and_reuses_the_original_grant() {
    let (mut actor, _, _data, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 2);
    let budget = Arc::clone(&actor.control_queue.budget);
    budget.reserve(budget.maximum).unwrap();
    let mut open = test_open(9);
    open.operation_id.push_str("-quoted-\"");
    open.metadata
        .insert("permission_digest".into(), "test-digest".into());
    actor.handle_open(open.clone()).unwrap();
    let pending = actor.pending_open.as_ref().unwrap();
    let proof = pending.authorization.as_ref().unwrap();
    let pair = proof.blocked_echo.unwrap();
    let needed = usize::from(pair.opened) + usize::from(pair.challenge);
    let opened_id = proof.opened_message_id.clone();
    let challenge_id = proof.challenge_message_id.unwrap().to_string();
    let nonce = proof.nonce.clone();
    let challenge = proof.challenge_id.clone();
    let storage = [
        pending.open.operation_id.as_ptr(),
        pending.open.service_id.as_ptr(),
        proof.nonce.as_ptr(),
        proof.permission_digest.as_ptr(),
    ];
    budget.release(needed - 1);
    for _ in 0..4 {
        actor.flush_pending_open().unwrap();
        assert_eq!(actor.pending_open.as_ref().unwrap().open, open);
        assert_eq!(budget.current(), budget.maximum - needed + 1);
        assert!(control.is_empty());
        assert!(!actor.streams.contains_key(&9));
    }
    budget.release(1);
    actor.flush_pending_open().unwrap();
    assert_eq!(budget.current(), budget.maximum);
    assert!(actor.pending_open.is_none());
    let stream = actor.streams.get(&9).unwrap();
    assert_eq!(
        storage,
        [
            stream.operation_id.as_ptr(),
            stream.service_id.as_ptr(),
            stream.auth.nonce.as_ptr(),
            stream.auth.permission_digest.as_ptr(),
        ]
    );
    let replies = drain_control_messages(&mut control);
    let [
        ControlMessage::Opened(reply),
        ControlMessage::AuthorizationChallenge(proof),
    ] = replies.as_slice()
    else {
        panic!("expected exactly one OPENED and challenge")
    };
    assert_eq!(reply.message_id, opened_id);
    assert_eq!(reply.reply_to, open.message_id);
    assert_eq!(reply.operation_id, open.operation_id);
    assert_eq!(proof.message_id, challenge_id);
    assert_eq!(proof.challenge_id, challenge);
    assert_eq!(proof.nonce, nonce);
    assert_eq!(proof.permission_digest, "test-digest");
    budget.release(budget.maximum - needed);
    assert_eq!(budget.current(), 0);
    actor
        .handle_authorization_confirmed(AuthorizationConfirmed::new(
            "grant-confirmed",
            proof.message_id.clone(),
            proof.session_id.clone(),
            proof.epoch,
            proof.stream_id,
            proof.challenge_id.clone(),
            proof.nonce.clone(),
            proof.permission_digest.clone(),
            proof.grant_revision,
            1000,
        ))
        .await
        .unwrap();
    let auth = &actor.streams[&9].auth;
    assert!(auth.confirmed());
    assert_eq!(auth.nonce.capacity(), 0);
    assert_eq!(auth.challenge_id, proof.challenge_id);
}

#[tokio::test]
async fn a_blocked_echo_pair_rechecks_journal_capacity_and_writer_closure() {
    for shutdown in [false, true] {
        let (mut actor, _, _data, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor).await.unwrap();
        actor.handle_open(test_open(9)).unwrap();
        let before = actor.control_queue.budget.current();
        actor.flush_pending_open().unwrap();
        assert_eq!(control.len(), 15);
        if shutdown {
            control.close();
            assert!(matches!(
                actor.flush_pending_open(),
                Err(ClientError::Transport {
                    scope: "writer",
                    ..
                })
            ));
        } else {
            actor.open_journal.max_bytes = actor.open_journal.used_bytes;
            assert!(matches!(
                actor.flush_pending_open(),
                Err(ClientError::OpenRetentionFull)
            ));
        }
        assert!(!actor.streams.contains_key(&9));
        assert_eq!(control.len(), 15);
        assert_eq!(actor.control_queue.budget.current(), before);
    }
}

#[tokio::test]
async fn a_failed_open_encode_restores_all_fields_before_returning() {
    for bad_challenge in [false, true] {
        let (mut actor, _, _data, control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 2);
        let mut open = test_open(1);
        if bad_challenge {
            open.metadata
                .insert("permission_digest".into(), "x".repeat(257));
        } else {
            open.operation_id = "x".repeat(257);
        }
        let reservation = actor.reserve_pending_open(&open).unwrap();
        let mut pending = actor
            .prepare_pending_open(open.clone(), reservation)
            .unwrap();
        assert!(matches!(
            actor.try_admit_open(&mut pending),
            Err(ClientError::Protocol(_))
        ));
        assert_eq!(pending.open, open);
        let proof = pending.authorization.unwrap();
        assert!(proof.blocked_echo.is_none());
        assert!(!proof.opened_message_id.is_empty() && !proof.challenge_id.is_empty());
        assert!(!proof.nonce.is_empty());
        if bad_challenge {
            assert_eq!(proof.permission_digest, "x".repeat(257));
        }
        assert!(control.is_empty());
        assert_eq!(actor.control_queue.budget.current(), 0);
    }
}

#[tokio::test]
async fn pending_open_fifo_preserves_deadlines_and_admits_without_protocol_failure() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("first OPEN should be retained at the atomic pair boundary");
    let first_deadline = actor
        .pending_open
        .as_ref()
        .expect("first deferred OPEN should occupy the atomic head")
        .operation_deadline
        .monotonic;

    actor
        .handle_control(ControlMessage::Open(test_open(10)))
        .await
        .expect("second OPEN should enter the bounded FIFO");
    assert_eq!(actor.pending_open_queue.len(), 1);
    let second_deadline = actor
        .pending_open_queue
        .front()
        .expect("second OPEN should retain its queue entry")
        .operation_deadline
        .monotonic;
    assert!(
        second_deadline >= first_deadline,
        "each queued OPEN must retain its receive-time operation deadline"
    );
    assert_eq!(actor.streams.len(), 8);

    control_receiver
        .try_recv()
        .expect("first queued control response should drain");
    control_receiver
        .try_recv()
        .expect("second queued control response should drain");
    actor
        .flush_pending_open()
        .expect("head OPEN should admit after its pair has room");
    // The same flush goes on to the next queued OPEN (M6-C142); the
    // writer has one slot left, so it becomes the head and waits.
    assert_eq!(
        actor.pending_open.as_ref().map(|open| open.open.stream_id),
        Some(10)
    );
    assert!(actor.pending_open_queue.is_empty());
    assert_eq!(actor.streams.len(), 9);
    assert_eq!(
        actor
            .streams
            .get(&9)
            .expect("head OPEN should be admitted")
            .auth
            .operation_deadline
            .monotonic,
        first_deadline
    );

    control_receiver
        .try_recv()
        .expect("first admitted pair should drain before the FIFO head");
    control_receiver
        .try_recv()
        .expect("second admitted pair should drain before the FIFO head");
    actor
        .flush_pending_open()
        .expect("FIFO OPEN should admit after its pair has room");
    assert!(actor.pending_open.is_none());
    assert!(actor.pending_open_queue.is_empty());
    assert_eq!(actor.streams.len(), 10);
    assert_eq!(
        actor
            .streams
            .get(&10)
            .expect("FIFO OPEN should be admitted")
            .auth
            .operation_deadline
            .monotonic,
        second_deadline
    );
}

#[tokio::test]
async fn deferred_open_refuses_after_drain_without_closing_existing_carrier() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    let queued_bytes_before_open = actor.control_queue.budget.current();
    let result = actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await;
    result.expect("queue pressure should defer one bounded OPEN");
    assert_eq!(control_receiver.len(), 15);
    assert_eq!(
        actor.control_queue.budget.current(),
        queued_bytes_before_open
    );
    assert_eq!(actor.streams.len(), 8);
    assert!(actor.streams.contains_key(&1));
    assert!(actor.pending_open.is_some());
    control_receiver
        .try_recv()
        .expect("first queued control response should drain");
    control_receiver
        .try_recv()
        .expect("second queued control response should drain");
    actor.admission.apply(AdmissionEvent::GoAway);
    actor
        .flush_pending_open()
        .expect("drained queue should emit a bounded refusal");
    assert!(actor.pending_open.is_none());
    assert_eq!(actor.streams.len(), 8);
    assert!(!actor.streams.contains_key(&9));
    assert_eq!(control_receiver.len(), 14);
    assert_eq!(actor.active.key, active_key);
    assert!(actor.candidate.is_none());
    assert!(actor.retiring.is_none());
    assert!(matches!(
        carrier_receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let mut rejected_stream = false;
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        if let ControlMessage::Rejected(rejected) =
            decode_control(text.as_bytes()).expect("queued control JSON should decode")
            && rejected.stream_id == 9
        {
            assert_eq!(rejected.code, "GOAWAY");
            rejected_stream = true;
        }
    }
    assert!(
        rejected_stream,
        "deferred OPEN should receive a typed refusal"
    );
    assert_eq!(actor.control_queue.budget.current(), 0);
}

#[tokio::test]
async fn deferred_open_expiry_emits_bounded_refusal_without_admission() {
    let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    fill_control_queue_before_open(&mut actor)
        .await
        .expect("initial OPEN burst should be admitted");
    actor
        .handle_control(ControlMessage::Open(test_open(9)))
        .await
        .expect("queue pressure should defer one bounded OPEN");
    let pending = actor
        .pending_open
        .as_mut()
        .expect("queue pressure should retain the OPEN");
    let expired_started = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("test instant should support a bounded subtraction");
    let expired_wall = SystemTime::now()
        .checked_sub(Duration::from_secs(1))
        .expect("test wall clock should support a bounded subtraction");
    pending
        .authorization
        .as_mut()
        .expect("valid deferred OPEN should retain its challenge")
        .auth_deadline = DualDeadline::new(expired_started, expired_wall, Duration::from_millis(1))
        .expect("expired test deadline should be representable");

    control_receiver
        .try_recv()
        .expect("first queued control response should drain");
    control_receiver
        .try_recv()
        .expect("second queued control response should drain");
    actor
        .flush_pending_open()
        .expect("expired OPEN should receive a bounded refusal");
    assert!(actor.pending_open.is_none());
    assert_eq!(actor.streams.len(), 8);
    assert!(!actor.streams.contains_key(&9));
    assert_eq!(control_receiver.len(), 14);
    assert_eq!(actor.active.key, active_key);
    assert!(matches!(
        carrier_receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let mut saw_expired = false;
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        if let ControlMessage::Rejected(rejected) =
            decode_control(text.as_bytes()).expect("queued control JSON should decode")
            && rejected.stream_id == 9
        {
            assert_eq!(rejected.code, "AUTHORIZATION_EXPIRED");
            saw_expired = true;
        }
    }
    assert!(saw_expired, "expired OPEN should receive a typed refusal");
    assert_eq!(actor.control_queue.budget.current(), 0);
}

/// M6-C88: a stream whose authorization has lapsed is expired once.
/// Before the fix every later tick selected it again, because the
/// selection never checked `auth.invalidated`, and re-ran the expiry
/// until the stream was forgotten -- 235 times for one stream in the
/// M6-C84 reproduction.
#[tokio::test]
async fn a_lapsed_stream_is_expired_once_not_on_every_tick() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    let past = Instant::now()
        .checked_sub(Duration::from_millis(10))
        .expect("a monotonic instant 10 ms ago");
    stream.auth.deadline = DualDeadline::new(past, SystemTime::now(), Duration::from_millis(1))
        .expect("an already-lapsed deadline");
    actor.streams.insert(7, stream);

    for _ in 0..5 {
        actor
            .refresh_authorizations()
            .await
            .expect("a refresh tick over a lapsed stream");
    }
    assert_eq!(actor.expire_stream_calls, 1, "expired once, then skipped");
    assert_eq!(actor.auth_expired_streams, 1);
    assert!(
        actor
            .streams
            .get(&7)
            .is_none_or(|stream| stream.auth.invalidated())
    );
}

/// M4-70 observes the RESET emitted by the real deadline/invalidation
/// entry points, including a terminal held behind a rotation freeze.
async fn m4c70_reset_for_cause(local_deadline: Option<bool>, frozen: bool, reason: u16) {
    let (mut actor, _key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("stream sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    let live = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("live deadline");
    let expired = DualDeadline::new(
        Instant::now() - Duration::from_secs(1),
        SystemTime::now(),
        Duration::from_millis(1),
    )
    .expect("expired deadline");
    stream.auth.deadline = if local_deadline == Some(true) {
        expired
    } else {
        live
    };
    stream.auth.operation_deadline = if local_deadline == Some(false) {
        expired
    } else {
        live
    };
    stream.pending.push_back(BufferedInput::Data(vec![0x2a]));
    stream.pending_bytes = 1;
    actor.streams.insert(7, stream);
    actor.admission.apply(if frozen {
        AdmissionEvent::Freeze
    } else {
        AdmissionEvent::Resume
    });
    if local_deadline.is_some() {
        actor.refresh_authorizations().await.expect("deadline pass");
    } else {
        actor
            .handle_authorization_invalidated(AuthorizationInvalidated::new(
                "m4c70-invalidation",
                "session",
                1,
                7,
                "challenge",
                1,
                "grant unavailable",
            ))
            .await
            .expect("explicit invalidation");
    }
    assert!(actor.streams[&7].auth.invalidated());
    assert!(actor.streams[&7].pending.is_empty());
    assert_eq!(actor.streams[&7].pending_bytes, 0);
    assert_eq!(actor.pending_output_bytes, 0);
    if frozen {
        assert!(receiver.try_recv().is_err(), "no data writes during freeze");
        assert_eq!(actor.pending_outputs.len(), 1);
        assert_eq!(actor.pending_outputs[0].reset_reason, Some(reason));
        actor.admission.apply(AdmissionEvent::Resume);
        actor.flush_pending_outputs().await.expect("terminal flush");
    }
    let mut reasons = Vec::new();
    while let Ok(command) = receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            let frame = Frame::decode(&frame.bytes).expect("emitted frame");
            if let Some(reason) = frame.reset_reason().expect("reset framing") {
                reasons.push(reason);
            }
        }
    }
    assert_eq!(
        reasons,
        [reason],
        "exactly one RESET for the observed cause"
    );
    assert!(actor.pending_outputs.is_empty());
}

#[tokio::test]
async fn m4c70_local_authorization_lapse_emits_retryable_reset() {
    m4c70_reset_for_cause(Some(true), false, 4_006).await;
}

#[tokio::test]
async fn m4c70_local_operation_deadline_emits_retryable_reset() {
    m4c70_reset_for_cause(Some(false), false, 4_006).await;
}

#[tokio::test]
async fn m4c70_explicit_authorization_invalidation_remains_terminal() {
    m4c70_reset_for_cause(None, false, 4_001).await;
}

#[tokio::test]
async fn m4c70_a_frozen_lapse_keeps_its_retryable_reason() {
    m4c70_reset_for_cause(Some(true), true, 4_006).await;
}

#[tokio::test]
async fn refresh_burst_does_not_fail_on_bounded_control_queue() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let operation_deadline =
        DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
            .expect("test operation deadline");
    for stream_id in 1..=20 {
        let mut stream = test_stream();
        stream.sequence = StreamState::new(stream_id, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.auth.operation_deadline = operation_deadline;
        actor.streams.insert(stream_id, stream);
    }

    let result = actor.refresh_authorizations().await;
    assert!(
        result.is_ok(),
        "refreshing many established streams must defer bounded queue pressure, got {result:?}"
    );
    assert_eq!(actor.streams.len(), 20);
    assert_eq!(control_receiver.len(), 16);
    let pending = actor
        .pending_authorization_refresh
        .as_ref()
        .expect("deferred refresh");
    assert_eq!(pending.stream_id, 17);
    let first_pending_deadline = pending.auth_deadline.monotonic;
    let first_pending_nonce = pending.nonce.clone();
    let first_challenge_id = pending.challenge_id.clone();
    let first_wire = pending.encoded.clone();
    actor
        .refresh_authorizations()
        .await
        .expect("writer still full");
    let retry = actor
        .pending_authorization_refresh
        .as_ref()
        .expect("still deferred");
    assert_eq!(retry.stream_id, 17);
    assert_eq!(retry.nonce, first_pending_nonce);
    assert_eq!(retry.challenge_id, first_challenge_id);
    assert_eq!(retry.encoded, first_wire);
    assert_eq!(
        retry.encoded.to_text().unwrap().as_ptr(),
        first_wire.to_text().unwrap().as_ptr()
    );
    assert_eq!(retry.auth_deadline.monotonic, first_pending_deadline);

    let mut queued_refresh_ids = BTreeSet::new();
    for _ in 0..4 {
        let item = control_receiver
            .try_recv()
            .expect("one queued challenge should drain before each retry");
        let Message::Text(text) = &item.message else {
            panic!("queued refresh should be a text control message");
        };
        if let ControlMessage::AuthorizationChallenge(challenge) =
            decode_control(text.as_bytes()).expect("queued challenge should decode")
        {
            queued_refresh_ids.insert(challenge.stream_id);
        }
        actor
            .refresh_authorizations()
            .await
            .expect("a drained control slot should release one refresh");
    }
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        if let ControlMessage::AuthorizationChallenge(challenge) =
            decode_control(text.as_bytes()).expect("queued challenge should decode")
        {
            queued_refresh_ids.insert(challenge.stream_id);
        }
    }
    assert!(
        actor.pending_authorization_refresh.is_none(),
        "all prepared refreshes should drain without extending their deadlines"
    );
    assert_eq!(queued_refresh_ids.len(), 20);
    assert_eq!(
        actor
            .streams
            .get(&17)
            .expect("stream 17 remains established")
            .auth
            .deadline
            .monotonic,
        first_pending_deadline,
        "a deferred refresh must retain its original absolute deadline"
    );
    for (&stream_id, stream) in actor.streams.iter() {
        assert!(
            stream.auth.refresh_in_flight() && queued_refresh_ids.contains(&stream_id),
            "stream {stream_id} was not marked in-flight only after its challenge queued"
        );
    }
    assert_eq!(actor.control_queue.budget.current(), 0);
}

#[test]
fn only_a_small_256_session_gets_the_larger_control_queue() {
    let mut limits = crate::config::LimitsConfig::default();
    assert_eq!(control_queue_bounds(&limits, false), (16, 64 * 1024));
    limits.max_queue_frames = 1_024;
    limits.max_queue_bytes = 128 << 20;
    assert_eq!(control_queue_bounds(&limits, false), (16, 64 * 1024));
    assert_eq!(control_queue_bounds(&limits, true), (256, 512 * 1024));
    // A lower configured limit still wins.
    limits.max_queue_frames = 8;
    limits.max_queue_bytes = 32 * 1024;
    assert_eq!(control_queue_bounds(&limits, true), (8, 32 * 1024));
}

/// Every stream of a full session renews its grant while the control
/// writer is paused. All of the renewals are queued at once, and a reply
/// that must not be lost still goes ahead of the renewals not yet queued.
#[tokio::test]
async fn every_renewal_of_a_full_session_queues_behind_a_paused_writer() {
    const STREAMS: usize = crate::config::HTTP_OPEN_SMALL_256_STREAMS;
    let limits = crate::config::LimitsConfig {
        max_queue_frames: 1_024,
        ..Default::default()
    };
    for (small_256, slots) in [(true, STREAMS), (false, 16)] {
        let (mut actor, _key, _carrier, mut control) = test_actor_with_control_bounds(
            M2_CARRIER_QUEUE_FRAMES,
            control_queue_bounds(&limits, small_256),
        );
        actor.http_open_256_enabled = small_256;
        let operation_deadline =
            DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
                .expect("test operation deadline");
        // One renewal more than there are slots.
        for stream_id in 1..=slots as u64 + 1 {
            let mut stream = test_stream();
            stream.sequence = StreamState::new(stream_id, 1_024).expect("sequence");
            stream.auth.transition(AuthEvent::Confirm).expect("confirm");
            stream.auth.operation_deadline = operation_deadline;
            actor.streams.insert(stream_id, stream);
        }
        actor.refresh_authorizations().await.expect("deferred");
        assert_eq!(control.len(), slots);
        assert!(actor.pending_authorization_refresh.is_some());

        let ping = Ping::new("while-full", "session", 1, 1);
        actor
            .handle_control(ControlMessage::Ping(ping))
            .await
            .expect("the reply is kept");
        assert_eq!(actor.pending_critical_controls.len(), 1);
        // One slot comes free. The renewal may not take it.
        control.try_recv().expect("the writer takes one");
        actor.refresh_authorizations().await.expect("still held");
        assert_eq!(control.len(), slots - 1);
        actor.flush_pending_critical_controls().expect("reply");
        assert_eq!(control.len(), slots);
        control.try_recv().expect("the writer takes one more");
        actor.refresh_authorizations().await.expect("last renewal");
        assert!(actor.pending_authorization_refresh.is_none());
        let queued = drain_control_messages(&mut control);
        assert!(matches!(
            &queued[queued.len() - 2..],
            [
                ControlMessage::Pong(pong),
                ControlMessage::AuthorizationChallenge(_)
            ] if pong.reply_to == "while-full"
        ));
        assert_eq!(actor.control_queue.budget.current(), 0);
        // Retries of the same renewal count once.
        let counts = actor.control_queue_counts;
        assert_eq!((counts.renewals_deferred, counts.replies_deferred), (1, 1));
    }
}

/// Task row M4-55: a filesystem session is not ended at one request's
/// deadline.  Before the fix `prepare_pending_open` gave an `fs_9p` OPEN
/// `limits.operation_timeout_ms` (30 s by default) as its operation
/// deadline, so the refresh tick expired every live filesystem session
/// 30 s after its OPEN and reset it `AUTHORIZATION_EXPIRED`, which the
/// relay closes 1008 `AUTH_EXPIRED`.  The control is an `http-forward/1`
/// request, which is one exchange and still takes that deadline.
#[tokio::test]
async fn a_filesystem_session_outlives_the_single_operation_timeout() {
    async fn expired_after_the_operation_timeout(operation: &str) -> u64 {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        actor.config.limits.operation_timeout_ms = 1;
        let mut open = test_open(1);
        open.operation = operation.to_owned();
        let reservation = actor
            .reserve_pending_open(&open)
            .expect("the OPEN is within its budget");
        let pending = actor
            .prepare_pending_open(open, reservation)
            .expect("the OPEN is well formed");
        let mut stream = test_stream();
        stream.operation = operation.to_owned();
        stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.auth.deadline =
            DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(5))
                .expect("a confirmed five-second window");
        stream.auth.operation_deadline = pending.operation_deadline;
        actor.streams.insert(1, stream);
        tokio::time::sleep(Duration::from_millis(20)).await;
        actor
            .refresh_authorizations()
            .await
            .expect("a refresh tick");
        actor.auth_expired_streams
    }

    assert_eq!(
        expired_after_the_operation_timeout(FS_STREAM_OPERATION).await,
        0,
        "a live filesystem session must not expire at the single-operation timeout"
    );
    assert_eq!(
        expired_after_the_operation_timeout(HTTP_FORWARD_OPERATION).await,
        1,
        "an http-forward/1 request still ends at the single-operation timeout"
    );
}

/// Task row M4-71: an admitted `http-forward/1` exchange is not ended at
/// the single-request timeout.  Before the fix the actor gave it
/// `limits.operation_timeout_ms` (30 s by default) as its operation
/// deadline and clamped the bridge's absolute deadline to it, so a live
/// SSE GET was reset 30 s after its OPEN.  Now the timeout survives only
/// as the bridge's response-head bound; the actor's deadline is a
/// backstop behind the export's absolute deadline.  The control is the
/// same stream carrying the un-admitted deadline, which still expires.
#[tokio::test]
async fn an_admitted_http_exchange_outlives_the_single_operation_timeout() {
    const TIMEOUT_MS: u64 = 50;
    async fn expired_count(admitted: bool) -> (u64, Option<Duration>, Duration) {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        actor.config.limits.operation_timeout_ms = TIMEOUT_MS;
        let mut open = test_open(1);
        open.operation = HTTP_FORWARD_OPERATION.to_owned();
        let reservation = actor
            .reserve_pending_open(&open)
            .expect("the OPEN is within its budget");
        let pending = actor
            .prepare_pending_open(open, reservation)
            .expect("the OPEN is well formed");
        let export = tunnel_http_bridge::BridgeConfig::default();
        let (config, backstop) = m2_http::http_exchange_bounds(
            export,
            pending.operation_deadline,
            Instant::now(),
            SystemTime::now(),
        )
        .expect("an unexpired OPEN is admitted");
        let mut stream = test_stream();
        stream.operation = HTTP_FORWARD_OPERATION.to_owned();
        stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.auth.deadline =
            DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(5))
                .expect("a confirmed five-second window");
        stream.auth.operation_deadline = if admitted {
            backstop
        } else {
            pending.operation_deadline
        };
        let backstop_remaining = stream.auth.operation_deadline.remaining(Instant::now());
        actor.streams.insert(1, stream);
        tokio::time::sleep(Duration::from_millis(TIMEOUT_MS * 2)).await;
        actor
            .refresh_authorizations()
            .await
            .expect("a refresh tick");
        (
            actor.auth_expired_streams,
            config.response_head_deadline(),
            if admitted {
                backstop_remaining
            } else {
                Duration::ZERO
            },
        )
    }

    let (expired, head, backstop) = expired_count(true).await;
    assert_eq!(
        expired, 0,
        "an admitted http-forward/1 exchange must not expire at the single-request timeout"
    );
    let head = head.expect("the single-request timeout survives as the response-head bound");
    assert!(
        head > Duration::ZERO && head <= Duration::from_millis(TIMEOUT_MS),
        "the head bound is what remains of the OPEN's timeout: {head:?}"
    );
    assert!(
        backstop >= tunnel_http_bridge::BridgeConfig::default().discard_bound(),
        "the actor's deadline lies behind the bridge's own terminal bound: {backstop:?}"
    );
    let (expired, _, _) = expired_count(false).await;
    assert_eq!(
        expired, 1,
        "the control: the un-admitted single-request deadline still expires"
    );
    let past = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_millis(1))
        .expect("a one-millisecond deadline");
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(
        m2_http::http_exchange_bounds(
            tunnel_http_bridge::BridgeConfig::default(),
            past,
            Instant::now(),
            SystemTime::now(),
        )
        .is_none(),
        "an OPEN whose single-request timeout already passed is refused, not admitted"
    );
    // An HTTP proxy with a `timeout_seconds` of its own waits that long.
    let own = Duration::from_secs(900);
    let export = tunnel_http_bridge::BridgeConfig::default()
        .with_deadline(own)
        .and_then(|config| config.with_response_head_deadline(own))
        .expect("limits");
    let open = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(30))
        .expect("a deadline");
    let (config, _) =
        m2_http::http_exchange_bounds(export, open, Instant::now(), SystemTime::now())
            .expect("admitted");
    assert_eq!(config.response_head_deadline(), Some(own));
}

#[tokio::test]
async fn enlarged_http_open_needs_a_matching_selection_before_any_handler_or_challenge() {
    use tunnel_protocol::HttpWindow::{KiB512, MiB1, Standard};
    for (mode, bad, good) in [(Standard, 256, 128), (KiB512, 1024, 512), (MiB1, 768, 1024)] {
        let (mut actor, _key, _carrier, mut control) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        register_http_test_export(&mut actor);
        actor.http_window = mode;
        let refused = http_open(1, bad * 1024);
        // An identical retry is answered by the OPEN journal. It must
        // not emit OPENED, start a handler or take a pending slot.
        let mut previous = None;
        for _ in 0..2 {
            actor
                .handle_control(ControlMessage::Open(refused.clone()))
                .await
                .expect("bounded refusal");
            let replies = drain_control_messages(&mut control);
            let [ControlMessage::Rejected(rejected)] = replies.as_slice() else {
                panic!("expected precisely one REJECTED");
            };
            assert_eq!(rejected.reply_to, refused.message_id);
            assert_eq!(rejected.code, open_refusal::OPEN_ADMISSION_FULL.code());
            if let Some(earlier) = previous.replace(rejected.message_id.clone()) {
                assert_eq!(earlier, rejected.message_id);
            }
            assert!(actor.streams.is_empty());
            assert!(actor.pending_open.is_none() && actor.pending_open_queue.is_empty());
        }
        actor
            .handle_control(ControlMessage::Open(http_open(2, good * 1024)))
            .await
            .expect("sibling");
        let stream = actor.streams.get(&2).expect("valid HTTP OPEN admitted");
        assert_eq!(
            stream.active_http_receive_window(),
            Some((good * 1024) as usize)
        );
        assert!(matches!(
            drain_control_messages(&mut control).as_slice(),
            [
                ControlMessage::Opened(_),
                ControlMessage::AuthorizationChallenge(_)
            ]
        ));
    }
}

/// M4-71 through the real admission path: an `http-forward/1` OPEN
/// admitted by `handle_control` carries the backstop, not the
/// single-request timeout, as its operation deadline.  Deleting the
/// assignment of the backstop in `try_admit_open` leaves the 50 ms
/// timeout on the stream, and this fails.
#[tokio::test]
async fn an_admitted_http_open_takes_the_backstop_as_its_operation_deadline() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    actor.config.limits.operation_timeout_ms = 50;
    register_http_test_export(&mut actor);
    let open = http_open(1, 1024);
    actor
        .handle_control(ControlMessage::Open(open))
        .await
        .expect("the OPEN is admitted");
    let stream = actor.streams.get(&1).expect("the http stream was admitted");
    let remaining = stream.auth.operation_deadline.remaining(Instant::now());
    assert!(
        remaining >= tunnel_http_bridge::BridgeConfig::default().discard_bound(),
        "the admitted stream's operation deadline is the backstop, not the 50 ms timeout: {remaining:?}"
    );
}

/// A filesystem stream's authorization refresh must actually be sent.
///
/// `refresh_authorizations` selects `FS_STREAM_OPERATION` alongside
/// `echo_stream` and `HTTP_FORWARD_OPERATION`, builds the challenge, and
/// then re-validates the stream before queueing it.  When that second
/// match omitted the filesystem operation the challenge was built and
/// silently dropped every tick, so a filesystem session could never renew
/// its grant and expired at its admission deadline while it was still in
/// use.  This is the regression test for docs/tasks.md row **M4-22**.
#[tokio::test]
async fn filesystem_stream_authorization_refresh_is_queued() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let operation_deadline =
        DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
            .expect("test operation deadline");
    let mut stream = test_stream();
    stream.operation = FS_STREAM_OPERATION.to_owned();
    stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    stream.auth.operation_deadline = operation_deadline;
    actor.streams.insert(1, stream);

    actor
        .refresh_authorizations()
        .await
        .expect("refreshing a filesystem stream must not fail");

    let mut challenged = BTreeSet::new();
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        if let ControlMessage::AuthorizationChallenge(challenge) =
            decode_control(text.as_bytes()).expect("queued challenge should decode")
        {
            challenged.insert(challenge.stream_id);
        }
    }
    assert!(
        challenged.contains(&1),
        "a filesystem stream's refresh challenge must reach the control queue, \
         otherwise the session expires at its admission deadline and cannot renew"
    );
    assert!(
        actor
            .streams
            .get(&1)
            .expect("the filesystem stream remains established")
            .auth
            .refresh_in_flight(),
        "the filesystem stream must be marked in flight once its challenge queued"
    );
}

/// Task row M4-50, measured on hosted x86_64 Linux with an instrumented
/// connector: a consumer read released receive credit while a retained
/// recovery had no data socket, the credit was deferred onto the
/// recovery stand-in, and flushing it met the stand-in's closed sender --
/// a `data writer` transport error that ended a healthy session (gate 11,
/// 10 of 10 hosted runs). The stand-in has no socket to fail; its debts
/// must wait, on the timer's flush too.
#[tokio::test]
async fn credit_released_during_recovery_waits_on_the_stand_in() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
    actor.streams.insert(1, stream);
    // The data socket failed: the stand-in replaces the active carrier.
    drop(std::mem::replace(
        &mut actor.active,
        recovery_placeholder(BTreeMap::new()),
    ));
    let key = actor.active.key.clone();
    assert!(is_recovery_placeholder(&key));
    actor
        .defer_window_update(&key, 1, 64)
        .expect("the debt is recorded");
    actor
        .flush_pending_carrier_controls_for_key(&key)
        .expect("a flush to the stand-in is not a transport failure");
    actor
        .flush_pending_carrier_controls()
        .expect("nor is the timer's flush of every carrier");
    assert_eq!(
        actor.active.pending_controls[&1].window_limit,
        Some(1_088),
        "the debt waits on the stand-in"
    );
}

/// Task row M4-50, the other half: when recovery activates, the stand-in's
/// debts move to the successor and the cumulative credit is reissued
/// there. Before this the stand-in was dropped with its debts, so credit
/// released mid-recovery never reached the relay.
#[tokio::test]
async fn the_recovery_successor_inherits_and_reissues_the_stand_ins_credit() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
    actor.streams.insert(1, stream);
    let mut debts = BTreeMap::new();
    let mut debt = PendingCarrierControl::default();
    debt.record_window(1_024, 64).expect("bounded");
    debts.insert(1, debt);
    drop(std::mem::replace(
        &mut actor.active,
        recovery_placeholder(debts),
    ));

    let (successor_tx, mut successor_rx) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    let successor = Carrier {
        writer_failure_announced: Default::default(),
        key: CarrierKey::new(2, "recovery-successor"),
        local_addr: None,
        tx: successor_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    };
    let stand_in = actor.install_recovery_successor(successor);
    assert!(is_recovery_placeholder(&stand_in.key));
    actor
        .reissue_active_receive_controls()
        .expect("the successor accepts the reissued credit");
    let mut window = None;
    while let Ok(command) = successor_rx.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            let decoded = Frame::decode(&frame.bytes).expect("frame decodes");
            if decoded.kind == FrameKind::WindowUpdate {
                window = Some(decoded.window);
            }
        }
    }
    assert_eq!(
        window,
        Some(1_024 + 64),
        "the credit released during recovery reaches the relay on the successor"
    );
}

/// The deferred half of the same rule: a filesystem refresh that hit
/// bounded control-queue pressure must still be sent once a slot frees.
/// `flush_pending_authorization_refresh` re-validates the operation the
/// same way, and omitted the filesystem operation for the same reason.
/// Also docs/tasks.md row **M4-22**.
#[tokio::test]
async fn deferred_filesystem_authorization_refresh_is_flushed() {
    let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
    let operation_deadline =
        DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
            .expect("test operation deadline");
    let mut stream = test_stream();
    stream.operation = FS_STREAM_OPERATION.to_owned();
    stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    stream.auth.operation_deadline = operation_deadline;
    actor.streams.insert(1, stream);

    let auth_deadline =
        DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(5))
            .expect("test auth deadline");
    let challenge = AuthorizationChallenge::new(
        message_id(),
        actor.session.session_id.clone(),
        actor.session.epoch,
        1,
        "challenge".to_owned(),
        "nonce".to_owned(),
        "echo".to_owned(),
        "permission".to_owned(),
        1,
    );
    actor.pending_authorization_refresh = Some(
        actor
            .prepare_authorization_refresh(challenge, auth_deadline)
            .unwrap(),
    );

    actor
        .flush_pending_authorization_refresh(Instant::now(), SystemTime::now())
        .await
        .expect("flushing a deferred filesystem refresh must not fail");

    let mut challenged = BTreeSet::new();
    while let Ok(item) = control_receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        if let ControlMessage::AuthorizationChallenge(challenge) =
            decode_control(text.as_bytes()).expect("queued challenge should decode")
        {
            challenged.insert(challenge.stream_id);
        }
    }
    assert!(
        challenged.contains(&1),
        "a deferred filesystem refresh must be queued once control capacity frees"
    );
    assert!(
        actor.pending_authorization_refresh.is_none(),
        "the deferred filesystem refresh must not be left pending forever"
    );
}

#[tokio::test]
async fn saturated_carrier_keeps_critical_slots_and_cancellation_responsive() {
    let (sender, mut receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    for _ in 0..(M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES) {
        sender
            .try_send(CarrierCommand::Barrier)
            .expect("bulk queue should accept its non-reserved capacity");
    }
    assert_eq!(sender.capacity(), M2_CARRIER_RESERVED_FRAMES);

    let mut pending = PendingCarrierControl::default();
    for acknowledged in 0..1_024 {
        pending.record_ack(acknowledged);
        pending
            .record_window(0, 1)
            .expect("bounded test counter cannot overflow");
    }
    assert_eq!(pending.acknowledged, Some(1_023));
    assert_eq!(pending.window_limit, Some(1_024));

    // Critical control messages can still make progress from the reserved
    // part of the fixed carrier queue while bulk work remains saturated.
    for _ in 0..M2_CARRIER_RESERVED_FRAMES {
        sender
            .try_send(CarrierCommand::Barrier)
            .expect("reserved carrier slot should accept control traffic");
    }
    assert_eq!(sender.capacity(), 0);
    assert!(
        sender.try_send(CarrierCommand::Barrier).is_err(),
        "the fixed queue must remain bounded"
    );

    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert!(cancellation.is_cancelled());

    drop(sender);
    while receiver.recv().await.is_some() {}
}

/// Task row E1-28: a WebSocket Ping on a data socket is answered by the
/// WebSocket layer, once.  The actor queues nothing for it -- a Pong of
/// its own was a second one on the wire -- so a Ping costs no carrier
/// slot, even with only the reserved slots left.
#[tokio::test]
async fn a_data_socket_ping_queues_nothing_on_the_carrier() {
    let (mut actor, key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let ping = |payload: Vec<u8>| CarrierEvent::Message {
        key: key.clone(),
        message: Message::Ping(payload.into()).into(),
    };
    actor
        .handle_carrier_event(ping(vec![1]))
        .await
        .expect("a data-socket Ping is accepted");
    assert_eq!(
        actor.active.tx.capacity(),
        M2_CARRIER_QUEUE_FRAMES,
        "no Pong was queued for the writer"
    );

    for _ in 0..(M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES) {
        actor
            .active
            .tx
            .try_send(CarrierCommand::Barrier)
            .expect("bulk queue should accept its non-reserved capacity");
    }
    actor
        .handle_carrier_event(ping(vec![2]))
        .await
        .expect("a Ping on a saturated carrier is accepted");
    assert_eq!(
        actor.active.tx.capacity(),
        M2_CARRIER_RESERVED_FRAMES,
        "the reserved slots are untouched"
    );

    drop(actor);
    let mut queued = 0;
    while let Some(command) = receiver.recv().await {
        assert!(matches!(command, CarrierCommand::Barrier));
        queued += 1;
    }
    assert_eq!(queued, M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES);
}

#[test]
fn carrier_events_share_immutable_identity_and_fit_the_existing_queue_slots() {
    let key = CarrierKey::new(7, "first");
    let copy = key.clone();
    assert!(Arc::ptr_eq(&key.0, &copy.0));
    assert_eq!(copy, CarrierKey::new(7, "first"));
    assert_ne!(copy, CarrierKey::new(8, "first"));
    assert_ne!(copy, CarrierKey::new(7, "replacement"));
    // The previous boxed event already had to hold a rotation attempt
    // and its failure flag. Inlining the message must not grow the queue.
    #[cfg(target_pointer_width = "64")]
    assert!(size_of::<ActorEvent>() <= size_of::<RotationAttemptIdentity>() + size_of::<usize>());
}

#[tokio::test]
async fn prepared_binary_event_reaches_sequence_state_without_actor_decode() {
    let (mut actor, key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    let len = tunnel_protocol::MAX_PAYLOAD_LEN;
    stream.sequence = StreamState::new(1, len as u64).unwrap();
    actor.streams.insert(1, stream);
    let frame = Frame::data(
        actor.session.epoch,
        key.generation,
        1,
        1,
        0,
        vec![0xa5; len],
    );
    let message = Message::Binary(frame.encode().unwrap().into());
    actor
        .handle_carrier_event(CarrierEvent::Message {
            key,
            message: message.into(),
        })
        .await
        .expect("prepared frame should be admitted");
    let stream = actor
        .streams
        .get(&1)
        .expect("prepared frame stream should remain retained");
    assert_eq!(
        stream
            .sequence
            .direction(Direction::RelayToConnector)
            .recv_contiguous(),
        1
    );
    assert!(matches!(
        stream.pending.front(),
        Some(BufferedInput::Data(_))
    ));
}

#[tokio::test]
async fn prepared_binary_error_keeps_carrier_and_rotation_checks_first() {
    let (mut actor, key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let stale_key = CarrierKey::new(key.generation, "stale");
    let malformed = |key| CarrierEvent::Message {
        key,
        message: Message::Binary(Default::default()).into(),
    };
    actor
        .handle_carrier_event(malformed(stale_key))
        .await
        .expect("stale malformed data must remain ignored");
    let (_, candidate, _candidate_receiver) = c274_prepare_rotation(&mut actor, "prepared").await;
    actor
        .handle_carrier_message(candidate.clone(), Message::Ping(Default::default()))
        .await
        .unwrap();
    assert!(matches!(
        actor.handle_carrier_event(malformed(candidate)).await,
        Err(ClientError::Protocol(reason)) if reason == "candidate emitted payload before ROTATE_COMMIT"
    ));
    let expected = Frame::decode(&[]).unwrap_err().to_string();
    assert!(matches!(
        actor.handle_carrier_event(malformed(key)).await,
        Err(ClientError::Protocol(reason)) if reason == expected
    ));
}

/// A relay FIN can arrive after the connector has already reset a stream
/// whose authorization was invalidated: the invalidation travels on the
/// control socket while the FIN travels on the data carrier.  That FIN
/// must not be retained as adapter input debt.  An invalidated stream can
/// never be confirmed, so nothing would ever drain it, and the owner's
/// STREAM_FORGET proof rejects a stream still holding undrained input,
/// which fails the whole session with a protocol error.
#[tokio::test]
async fn invalidated_stream_retains_no_undrainable_input_debt() {
    let (mut actor, key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
    actor.streams.insert(7, stream);
    actor
        .expire_stream(7)
        .await
        .expect("an invalidated stream resets");
    assert!(actor.streams[&7].auth.invalidated());
    actor
        .handle_frame(key.clone(), Frame::fin(1, 1, 7, 1, 0))
        .await
        .expect("a late relay FIN is accepted");
    let stream = &actor.streams[&7];
    assert!(
        stream.pending.is_empty() && stream.pending_bytes == 0,
        "an invalidated stream must not retain input nothing can drain"
    );

    drop(actor);
    while receiver.recv().await.is_some() {}

    // Cancellation after a confirmation preserves the historical
    // confirmation bit. Late traffic is still sequenced and ACKed,
    // but it must never enter the queue behind a stalled sibling.
    for canary in [None, Some("!".to_owned())] {
        cancelled_echo_forget_with_stalled_sibling(canary).await;
    }
}

async fn cancelled_echo_forget_with_stalled_sibling(canary: Option<String>) {
    let (mut actor, key, mut receiver, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_frames = 1;
    actor.config.limits.max_streams = 2;
    actor.config.limits.grant_timeout_ms = 5000;
    actor.config.validate().unwrap();
    let mut stream = output_progress::confirmed_stream(7);
    stream.device_canary = canary.map(String::into_boxed_str);
    actor.streams.insert(7, stream);
    let mut other = output_progress::confirmed_stream(8);
    other.sequence = StreamState::with_credits(8, 0, 65_536).unwrap();
    actor.streams.insert(8, other);
    let sibling = record(b"sibling");
    actor
        .emit_or_defer(PendingOutput {
            stream_id: 8,
            kind: FrameKind::Data,
            payload: sibling.clone(),
            reset_reason: None,
        })
        .await
        .unwrap();
    assert_eq!(actor.pending_outputs.len(), 1);
    assert!(actor.next_pending_output().is_none());
    actor
        .handle_cancel(Cancel::new(
            "cancel-confirmed",
            "session",
            1,
            7,
            "operation",
        ))
        .await
        .unwrap();
    assert!(actor.streams[&7].auth.invalidated());
    assert!(actor.streams[&7].auth.confirmed());
    let mut relay = StreamState::new(7, 65_536).unwrap();
    let input = Direction::RelayToConnector;
    let output = Direction::ConnectorToRelay;
    let frames = output_progress::drain_frames(&mut receiver);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, FrameKind::Reset);
    relay.receive_frame(output, &frames[0]).unwrap();
    relay.mark_delivered(output, 1).unwrap();
    for frame in [
        Frame::data(1, 1, 7, 1, 1, record(b"late")),
        Frame::fin(1, 1, 7, 2, 1),
    ] {
        relay.send_frame(input, &frame).unwrap();
        actor.handle_frame(key.clone(), frame).await.unwrap();
    }
    actor.flush_pending_carrier_controls_for_key(&key).unwrap();
    for frame in output_progress::drain_frames(&mut receiver) {
        assert!(matches!(
            frame.kind,
            FrameKind::Ack | FrameKind::WindowUpdate
        ));
        relay.receive_frame(output, &frame).unwrap();
    }
    let final_state =
        ResumeDirectionState::from_sequence_snapshot(7, relay.snapshot().direction(input)).unwrap();
    assert_eq!((final_state.last_emitted, final_state.peer_acked), (2, 2));
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-after-cancel".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: 7,
        operation_id: "operation".to_owned(),
        direction: input,
        final_state,
    };
    actor
        .handle_stream_forget(forget)
        .expect("late input cannot obstruct a valid owner proof");
    assert_eq!(actor.streams[&7].pending_bytes, 0);
    assert!(actor.streams[&7].pending.is_empty());
    assert!(matches!(receiver.try_recv(), Ok(CarrierCommand::Barrier)));
    actor.handle_barrier_complete(&key).unwrap();
    assert!(!actor.streams.contains_key(&7));
    assert!(!actor.pending_forgets.contains_key(&7));
    assert_eq!(actor.aggregate_retained_bytes(), sibling.len());
    actor
        .handle_frame(
            key.clone(),
            Frame::window_update(1, 1, 8, sibling.len() as u64),
        )
        .await
        .unwrap();
    actor.progress_pending_outputs().await.unwrap();
    assert_eq!(
        output_progress::drain_frames(&mut receiver),
        [Frame::data(1, 1, 8, 1, 0, sibling)]
    );
    actor
        .handle_frame(key, Frame::ack(1, 1, 8, 1))
        .await
        .unwrap();
    assert_eq!(actor.aggregate_retained_bytes(), 0);
}

/// What the connector did with one stream whose refresh challenge the
/// relay refused.
struct RefusedRefresh {
    /// The FIN and RESET frames the connector put on the carrier.
    terminals: Vec<FrameKind>,
    /// `auth_expired_streams`.
    lapses: u64,
    input_fin: bool,
    awaiting_close: bool,
    /// The reason code of each RESET in `terminals`.
    reset_reasons: Vec<u16>,
    /// DATA frames the connector put on the carrier: answers to records
    /// it dispatched.
    dispatched: usize,
}

/// Drive stream 7, confirmed and then refreshing, through `before` (relay
/// frames taken while the challenge is outstanding), the invalidation
/// with `reason`, `after` (relay frames taken once it is refused), and
/// optionally the refused challenge's deadline.
async fn refused_refresh(
    before: Vec<Frame>,
    reason: &str,
    after: Vec<Frame>,
    deadline_passes: bool,
) -> RefusedRefresh {
    let (mut actor, key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    stream.auth.transition(AuthEvent::Refresh).expect("refresh");
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    actor.streams.insert(7, stream);
    for frame in before {
        actor
            .handle_frame(key.clone(), frame)
            .await
            .expect("the relay frame is buffered behind the refresh");
    }
    let session_id = actor.session.session_id.clone();
    let epoch = actor.session.epoch;
    // Twice: a repeated answer must change nothing.
    for message_id in ["invalidation", "invalidation-again"] {
        actor
            .handle_authorization_invalidated(AuthorizationInvalidated::new(
                message_id,
                session_id.clone(),
                epoch,
                7,
                "challenge",
                1,
                reason,
            ))
            .await
            .expect("the invalidation is handled");
    }
    for frame in after {
        actor
            .handle_frame(key.clone(), frame)
            .await
            .expect("the relay frame is taken after the refusal");
    }
    if deadline_passes {
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("a past instant");
        actor.streams.get_mut(&7).expect("stream").auth.deadline = DualDeadline::new(
            past,
            SystemTime::now() - Duration::from_secs(1),
            Duration::from_millis(1),
        )
        .expect("an expired deadline");
        actor
            .refresh_authorizations()
            .await
            .expect("the deadline pass");
    }
    let mut terminals = Vec::new();
    let mut reset_reasons = Vec::new();
    let mut dispatched = 0;
    while let Ok(command) = receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            let frame = Frame::decode(&frame.bytes).expect("frame decodes");
            if matches!(frame.kind, FrameKind::Fin | FrameKind::Reset) {
                terminals.push(frame.kind);
            }
            if let Ok(Some(reason)) = frame.reset_reason() {
                reset_reasons.push(reason);
            }
            if frame.kind == FrameKind::Data {
                dispatched += 1;
            }
        }
    }
    let stream = &actor.streams[&7];
    assert!(
        stream.auth.invalidated(),
        "a refused refresh can never be confirmed"
    );
    assert!(
        stream.pending.is_empty() && stream.pending_bytes == 0,
        "nothing undrainable is retained"
    );
    let outcome = RefusedRefresh {
        terminals,
        lapses: actor.auth_expired_streams,
        input_fin: stream.input.fin(),
        awaiting_close: stream.peer_close_awaited,
        reset_reasons,
        dispatched,
    };
    drop(actor);
    while receiver.recv().await.is_some() {}
    outcome
}

/// A refresh refused on its merits is an authorization lapse whichever
/// socket is read first (the E1-28 rule; review of the combined E1-27
/// and E1-31 tree).  Since task row E1-27 the relay answers a refresh
/// for a stream it closed cleanly on its merits, so a consumer that
/// closes inside the refresh round trip while its grant is revoked gets
/// the refusal an open stream would: "authorization changed", "grant
/// unavailable", "authorization expired".  The relay's FIN travels on
/// the data socket and that refusal on control.  With the FIN read first
/// the connector answered it with a clean FIN and counted nothing; with
/// the refusal read first it reset the stream and counted a lapse.  The
/// authorization really did end while the stream existed, so both orders
/// are RESET `AUTHORIZATION_EXPIRED` and one counted lapse, with only a
/// FIN held and with records and the FIN held, and no held record is
/// ever dispatched.  `stream closed` keeps its own handling: a clean FIN
/// and no lapse when nothing was withheld.
#[tokio::test]
async fn a_refresh_refused_on_its_merits_is_a_lapse_in_either_socket_order() {
    let fin = || Frame::fin(1, 1, 7, 1, 0);
    let fin_after_record = || Frame::fin(1, 1, 7, 2, 0);
    let mut wrong = Vec::new();
    for reason in [
        "authorization changed",
        "grant unavailable",
        "authorization expired",
        STREAM_CLOSED,
    ] {
        for (held, frames) in [
            ("FIN", vec![fin()]),
            ("record + FIN", vec![one_record(), fin_after_record()]),
        ] {
            for fin_first in [true, false] {
                let case = format!("{reason:?}, {held} held, fin_first={fin_first}");
                let (before, after) = if fin_first {
                    (frames.clone(), Vec::new())
                } else {
                    (Vec::new(), frames.clone())
                };
                let outcome = refused_refresh(before, reason, after, false).await;
                let clean_close = reason == STREAM_CLOSED && held == "FIN";
                let expected = if clean_close {
                    (vec![FrameKind::Fin], Vec::new(), 0, true)
                } else {
                    (
                        vec![FrameKind::Reset],
                        vec![tunnel_protocol::reset_reason::AUTHORIZATION_EXPIRED],
                        1,
                        false,
                    )
                };
                let got = (
                    outcome.terminals.clone(),
                    outcome.reset_reasons.clone(),
                    outcome.lapses,
                    outcome.input_fin,
                );
                if got != expected || outcome.dispatched != 0 || outcome.awaiting_close {
                    wrong.push(format!(
                        "{case}: (terminals, reasons, lapses, input_fin)={got:?} \
                         expected {expected:?}; dispatched={} awaiting={}",
                        outcome.dispatched, outcome.awaiting_close
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

const STREAM_CLOSED: &str = tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED;

fn one_record() -> Frame {
    Frame::data(1, 1, 7, 1, 0, vec![0, 0, 0, 1, 0x2a])
}

/// Task row E1-13 (the intermittent missing device FIN): the consumer
/// closes a long-lived stream while the connector's periodic refresh
/// challenge is outstanding.  The relay's FIN is buffered behind that
/// challenge and the relay, whose stream is already terminal, answers
/// the challenge with an invalidation.  The connector must finish the
/// stream with its own FIN, as it does outside the refresh window, and
/// must not report a clean close as an authorization lapse.  The FIN
/// travels on the data socket and the invalidation on the control
/// socket, so both orders are driven.
#[tokio::test]
async fn e1_13_a_clean_close_during_a_refresh_is_answered_with_fin() {
    let fin = || Frame::fin(1, 1, 7, 1, 0);
    for (order, before, after) in [
        ("the FIN first", vec![fin()], Vec::new()),
        ("the invalidation first", Vec::new(), vec![fin()]),
    ] {
        let outcome = refused_refresh(before, STREAM_CLOSED, after, false).await;
        assert_eq!(outcome.terminals, [FrameKind::Fin], "{order}");
        assert!(outcome.input_fin, "{order}: the relay's FIN was taken");
        assert!(!outcome.awaiting_close, "{order}");
        assert_eq!(
            outcome.lapses, 0,
            "{order}: a clean close is not an authorization lapse"
        );
    }
    // Only `stream closed` is answered this way.  A refusal on the
    // merits is a lapse even with the FIN in hand; see
    // `a_refresh_refused_on_its_merits_is_a_lapse_in_either_socket_order`.
    let outcome = refused_refresh(vec![fin()], "authorization changed", Vec::new(), false).await;
    assert_eq!(outcome.terminals, [FrameKind::Reset]);
    assert_eq!(outcome.lapses, 1);
}

/// While the relay's terminal frame is still on its way the connector
/// sends no terminal of its own, and it waits no longer than the refused
/// challenge's deadline before resetting as it did before.
#[tokio::test]
async fn e1_13_the_wait_for_the_relay_terminal_is_bounded_by_the_challenge_deadline() {
    let waiting = refused_refresh(Vec::new(), STREAM_CLOSED, Vec::new(), false).await;
    assert!(waiting.terminals.is_empty(), "{:?}", waiting.terminals);
    assert!(waiting.awaiting_close);
    assert_eq!(waiting.lapses, 0);

    let overdue = refused_refresh(Vec::new(), STREAM_CLOSED, Vec::new(), true).await;
    assert_eq!(overdue.terminals, [FrameKind::Reset]);
    assert!(!overdue.awaiting_close);
    assert_eq!(overdue.lapses, 1);
}

/// The controls: a record the refused refresh withheld was never
/// dispatched, so the stream is still reset -- a FIN there would report a
/// dropped record as a completed exchange -- in either order; and any
/// other refusal with no relay FIN in hand is still an immediate reset
/// and an authorization lapse.
#[tokio::test]
async fn e1_13_a_refused_refresh_with_withheld_input_or_a_real_refusal_still_resets() {
    let fin_after_record = || Frame::fin(1, 1, 7, 2, 0);
    for (case, before, reason, after) in [
        (
            "a record and the FIN buffered",
            vec![one_record(), fin_after_record()],
            STREAM_CLOSED,
            Vec::new(),
        ),
        (
            "a record and the FIN after the refusal",
            Vec::new(),
            STREAM_CLOSED,
            vec![one_record(), fin_after_record()],
        ),
        (
            "a real refusal",
            Vec::new(),
            "authorization changed",
            vec![Frame::fin(1, 1, 7, 1, 0)],
        ),
    ] {
        let outcome = refused_refresh(before, reason, after, false).await;
        assert_eq!(outcome.terminals, [FrameKind::Reset], "{case}");
        assert!(!outcome.input_fin, "{case}");
        assert!(!outcome.awaiting_close, "{case}");
        assert_eq!(outcome.lapses, 1, "{case}");
    }
}

/// A confirmation can be too late even when the original challenge and
/// operation are live. Exercise each clock alone, including the case
/// where there is no buffered DATA to trigger another deadline check.
#[tokio::test]
async fn elapsed_confirmation_cannot_authorize_even_without_held_data() {
    for refresh in [false, true] {
        for (held_data, held_fin) in [(false, false), (false, true), (true, false), (true, true)] {
            for (monotonic_age, wall_age) in [(2, 0), (0, 2), (2, 2)] {
                let (mut actor, key, mut receiver, _control) =
                    test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
                let mut stream = test_stream();
                if refresh {
                    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
                    stream.auth.transition(AuthEvent::Refresh).expect("refresh");
                }
                let challenge = DualDeadline::new(
                    Instant::now() - Duration::from_secs(monotonic_age),
                    SystemTime::now() - Duration::from_secs(wall_age),
                    Duration::from_secs(60),
                )
                .expect("live challenge");
                stream.auth.deadline = challenge;
                stream.auth.operation_deadline = challenge;
                actor.streams.insert(1, stream);
                if held_data {
                    actor
                        .handle_frame(
                            key.clone(),
                            Frame::data(1, 1, 1, 1, 0, vec![0, 0, 0, 1, 42]),
                        )
                        .await
                        .expect("record held behind challenge");
                    assert_eq!(actor.streams[&1].pending_bytes, 5);
                }
                if held_fin {
                    actor
                        .handle_frame(key, Frame::fin(1, 1, 1, 1 + u64::from(held_data), 0))
                        .await
                        .expect("FIN held behind challenge");
                }
                assert_eq!(
                    actor.streams[&1].pending.len(),
                    usize::from(held_data) + usize::from(held_fin)
                );
                assert!(!challenge.expired());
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
                    .expect("stale confirmation resets only this stream");
                let stream = &actor.streams[&1];
                assert!(stream.auth.invalidated());
                assert!(!stream.auth.confirmed());
                assert!(!stream.input.fin());
                assert!(stream.pending.is_empty());
                assert_eq!(stream.pending_bytes, 0);
                assert_eq!(actor.auth_expired_streams, 1);
                let terminals: Vec<_> = drain_carrier_frames(&mut receiver)
                    .into_iter()
                    .filter(|frame| {
                        matches!(
                            frame.kind,
                            FrameKind::Data | FrameKind::Fin | FrameKind::Reset
                        )
                    })
                    .collect();
                assert_eq!(terminals.len(), 1);
                assert_eq!(
                    terminals[0].reset_reason().expect("reset framing"),
                    Some(tunnel_protocol::reset_reason::AUTHORIZATION_STALE)
                );
            }
        }
    }
}

/// Task row E1-27, the connector's half.  Records and the relay's FIN are
/// held behind a refresh challenge.  The relay now answers that challenge
/// on its merits even though its own stream is terminal, so a still-valid
/// authorization is confirmed: the held records are dispatched in the
/// order they arrived, under that real confirmation, and the stream then
/// ends with a FIN.  (The refusal the relay used to give for the same
/// frames resets the stream with nothing dispatched: see
/// `e1_13_a_refused_refresh_with_withheld_input_or_a_real_refusal_still_resets`,
/// which is unchanged.  A reason string never unlocks dispatch.)
#[tokio::test]
async fn e1_27_records_and_a_fin_held_behind_a_refresh_are_dispatched_in_order_when_confirmed() {
    let (mut actor, key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    stream.auth.transition(AuthEvent::Refresh).expect("refresh");
    let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
        .expect("test deadline");
    stream.auth.deadline = long;
    stream.auth.operation_deadline = long;
    actor.streams.insert(7, stream);
    for frame in [
        Frame::data(1, 1, 7, 1, 0, vec![0, 0, 0, 1, 0x2a]),
        Frame::data(1, 1, 7, 2, 0, vec![0, 0, 0, 1, 0x2b]),
        Frame::fin(1, 1, 7, 3, 0),
    ] {
        actor
            .handle_frame(key.clone(), frame)
            .await
            .expect("the relay frame is buffered behind the refresh");
    }
    let held = |receiver: &mut mpsc::Receiver<CarrierCommand>| {
        let mut frames = Vec::new();
        while let Ok(command) = receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                let frame = Frame::decode(&frame.bytes).expect("frame decodes");
                if matches!(
                    frame.kind,
                    FrameKind::Data | FrameKind::Fin | FrameKind::Reset
                ) {
                    frames.push((frame.kind, frame.sequence, frame.payload));
                }
            }
        }
        frames
    };
    assert!(
        held(&mut receiver).is_empty(),
        "nothing is dispatched or answered before the challenge is"
    );
    assert_eq!(actor.streams[&7].pending.len(), 3, "all three are held");

    let session_id = actor.session.session_id.clone();
    let epoch = actor.session.epoch;
    actor
        .handle_authorization_confirmed(AuthorizationConfirmed::new(
            "confirmation",
            "challenge-message",
            session_id,
            epoch,
            7,
            "challenge",
            "nonce",
            "permission",
            1,
            2_000,
        ))
        .await
        .expect("the confirmation is handled");

    let frames = held(&mut receiver);
    let kinds: Vec<(FrameKind, u64)> = frames
        .iter()
        .map(|(kind, sequence, _)| (*kind, *sequence))
        .collect();
    assert_eq!(
        kinds,
        [
            (FrameKind::Data, 1),
            (FrameKind::Data, 2),
            (FrameKind::Fin, 3)
        ],
        "both records are answered in order, then the FIN"
    );
    assert_eq!(frames[0].2.last(), Some(&0x2a), "the first record first");
    assert_eq!(frames[1].2.last(), Some(&0x2b), "the second record second");
    let stream = &actor.streams[&7];
    assert!(stream.input.fin(), "the relay's FIN was taken");
    assert!(stream.pending.is_empty() && stream.pending_bytes == 0);
    assert_eq!(actor.auth_expired_streams, 0, "nothing lapsed");

    drop(actor);
    while receiver.recv().await.is_some() {}
}

/// Task row E1-28: the relay itself RESETs a stream while a refresh is
/// outstanding, and answers the challenge `stream closed`.  The RESET
/// travels on the data socket and the answer on the control socket.  With
/// the answer read first the connector waited for the terminal frame and
/// counted nothing; with the RESET read first the same answer counted an
/// authorization lapse.  Nothing lapsed in either: the relay ended the
/// stream and no record was withheld.  Both orders are driven, and both
/// put the same single RESET on the carrier.
#[tokio::test]
async fn e1_28_a_relay_reset_during_a_refresh_is_no_lapse_in_either_order() {
    let reset = || Frame::reset(1, 1, 7, 1, 0, tunnel_protocol::reset_reason::CANCELLED);
    for (order, before, after) in [
        ("the RESET first", vec![reset()], Vec::new()),
        ("the refusal first", Vec::new(), vec![reset()]),
    ] {
        let outcome = refused_refresh(before, STREAM_CLOSED, after, false).await;
        assert_eq!(
            outcome.lapses, 0,
            "{order}: the relay ending the stream is not an authorization lapse"
        );
        assert_eq!(outcome.terminals, [FrameKind::Reset], "{order}");
        assert!(!outcome.input_fin, "{order}");
        assert!(!outcome.awaiting_close, "{order}");
    }
}

/// The other half of the rule, in every order the two sockets allow: a
/// record withheld behind the refused refresh was never dispatched, so
/// the refusal is a lapse whether the relay's RESET discarded the record
/// before the answer was read, arrived after it, or both frames followed
/// it; and a refusal for any reason other than `stream closed` is a
/// lapse wherever the RESET falls.
#[tokio::test]
async fn e1_28_a_withheld_record_or_a_real_refusal_is_a_lapse_in_every_order() {
    let reset_after_record =
        || Frame::reset(1, 1, 7, 2, 0, tunnel_protocol::reset_reason::CANCELLED);
    let reset = || Frame::reset(1, 1, 7, 1, 0, tunnel_protocol::reset_reason::CANCELLED);
    for (case, before, reason, after) in [
        (
            "the record and the RESET first",
            vec![one_record(), reset_after_record()],
            STREAM_CLOSED,
            Vec::new(),
        ),
        (
            "the record, the refusal, the RESET",
            vec![one_record()],
            STREAM_CLOSED,
            vec![reset_after_record()],
        ),
        (
            "the refusal first",
            Vec::new(),
            STREAM_CLOSED,
            vec![one_record(), reset_after_record()],
        ),
        (
            "a real refusal after the RESET",
            vec![reset()],
            "authorization changed",
            Vec::new(),
        ),
        (
            "a real refusal before the RESET",
            Vec::new(),
            "authorization changed",
            vec![reset()],
        ),
    ] {
        let outcome = refused_refresh(before, reason, after, false).await;
        assert_eq!(outcome.lapses, 1, "{case}");
        assert_eq!(outcome.terminals, [FrameKind::Reset], "{case}");
        assert!(!outcome.awaiting_close, "{case}");
    }
}

/// Task row M6-C296 (the cause of the M6-C256 hosted failure): the relay
/// can reset a stream whose first challenge is still outstanding, and
/// send STREAM_FORGET as soon as the RESET is acknowledged, before or
/// without the invalidation that answers the challenge.  Input buffered
/// for the confirmation must not survive that RESET as adapter input debt.
#[tokio::test]
async fn m6c296_a_relay_reset_before_confirmation_discards_buffered_input() {
    let (mut actor, key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
    actor.streams.insert(7, stream);
    assert!(!actor.streams[&7].auth.confirmed());
    assert!(!actor.streams[&7].auth.invalidated());
    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 7, 1, 0, vec![0x2a]))
        .await
        .expect("relay data is buffered for the confirmation");
    assert_eq!(
        (
            actor.streams[&7].pending.len(),
            actor.streams[&7].pending_bytes
        ),
        (1, 1),
        "the control: unconfirmed input is buffered until the RESET"
    );
    actor
        .handle_frame(
            key.clone(),
            Frame::reset(1, 1, 7, 2, 0, tunnel_protocol::reset_reason::CANCELLED),
        )
        .await
        .expect("the relay RESET is accepted");
    let stream = &actor.streams[&7];
    assert!(stream.input.reset());
    assert!(
        stream.pending.is_empty() && stream.pending_bytes == 0,
        "input buffered for a confirmation is discarded by the relay's RESET"
    );

    drop(actor);
    while receiver.recv().await.is_some() {}
}

/// Task row M6-C159 (the mechanism behind M6-C149): the connector's ACK
/// of the relay's terminal is sent at once, not coalesced until the
/// 100 ms deadline tick.  Both FORGET proofs wait for it, so deferring it
/// held every finished echo's OPEN journal entry for up to a tick and
/// capped one device near 565 echoes per second (measured locally and on
/// hosted Linux; about 1,140 per second at 64 workers with no refusal once
/// it is sent at once, measured locally).  A non-terminal frame's ACK is
/// still coalesced.
#[tokio::test]
async fn m6c159_the_ack_of_a_relay_terminal_is_sent_at_once() {
    let (mut actor, key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    actor.streams.insert(7, stream);
    let queued_acks = |receiver: &mut mpsc::Receiver<CarrierCommand>| {
        let mut acks = Vec::new();
        while let Ok(command) = receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                let decoded = Frame::decode(&frame.bytes).expect("frame decodes");
                if decoded.kind == FrameKind::Ack {
                    acks.push(decoded.ack);
                }
            }
        }
        acks
    };

    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 7, 1, 0, vec![0x2a]))
        .await
        .expect("relay data is accepted");
    assert!(
        queued_acks(&mut receiver).is_empty(),
        "a data frame's ACK is still coalesced for the tick"
    );
    actor
        .handle_frame(key.clone(), Frame::fin(1, 1, 7, 2, 0))
        .await
        .expect("the relay FIN is accepted");
    assert_eq!(
        queued_acks(&mut receiver),
        vec![2],
        "the terminal's cumulative ACK is on the carrier without waiting for a tick"
    );
}

#[tokio::test]
async fn output_progress_wait_returns_partial_and_complete_reservations() {
    use futures_util::FutureExt as _;
    let slots = M2_CARRIER_RESERVED_FRAMES + 1;
    let (actor, _, mut receiver, _control) = test_actor_with_carrier(slots);
    let writer = &actor.active;
    let held = writer.tx.try_reserve().expect("one busy slot");

    // A control or deadline branch can win after the capacity wait
    // acquired only the reserved feedback slots. Cancellation gives
    // those slots back before that branch handles its message.
    assert!(writer.wait_for_capacity(slots).now_or_never().is_none());
    assert_eq!(writer.tx.capacity(), M2_CARRIER_RESERVED_FRAMES);

    let mut waiting = std::pin::pin!(writer.wait_for_capacity(slots));
    assert!(waiting.as_mut().now_or_never().is_none());
    drop(held);
    assert!(waiting.as_mut().now_or_never().is_some());
    assert_eq!(writer.tx.capacity(), slots);
    assert_eq!(actor.data_budget.current(), 0);
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn output_progress_wait_on_closed_carrier_leaves_loss_to_the_ordered_event() {
    use futures_util::FutureExt as _;
    let (actor, _, receiver, _control) = test_actor_with_carrier(1);
    let writer = &actor.active;
    let held = writer.tx.try_reserve().expect("busy terminal slot");
    let mut waiting = std::pin::pin!(writer.wait_for_capacity(1));
    assert!(waiting.as_mut().now_or_never().is_none());
    drop(receiver);
    assert!(waiting.as_mut().now_or_never().is_some());
    drop(held);
    assert!(writer.tx.is_closed());
    assert_eq!(actor.data_budget.current(), 0);
    assert!(actor.recovery.is_none());
}

#[tokio::test(start_paused = true)]
async fn writer_progress_keeps_coalesced_ack_behind_its_retained_prefix() {
    let (mut actor, key, mut rx, _control) =
        test_actor_with_carrier(M2_CARRIER_RESERVED_FRAMES + 1);
    let mut stream = test_stream();
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    actor.streams.insert(1, stream);
    let tx = actor.active.tx.clone();
    let held = tx.try_reserve().expect("keep bulk writer full");
    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 1, 1, 0, record(b"echo")))
        .await
        .expect("defer echo DATA");
    assert_eq!(actor.pending_outputs.len(), 1);
    assert!(!actor.active.pending_controls[&1].retry_on_capacity);
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Slots(M2_CARRIER_RESERVED_FRAMES + 1)
    );
    assert!(rx.try_recv().is_err());

    // The maintenance path can also try, and fail, to post feedback
    // before this stream's pending DATA has been sequenced.
    let rest = tx.try_reserve_many(M2_CARRIER_RESERVED_FRAMES).unwrap();
    actor.flush_pending_carrier_controls_for_key(&key).unwrap();
    assert!(actor.active.pending_controls[&1].retry_on_capacity);
    drop(rest);
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Slots(M2_CARRIER_RESERVED_FRAMES + 1)
    );
    assert!(rx.try_recv().is_err());
    drop(held);
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Slots(1)
    );
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    let mut frames = Vec::new();
    while let Ok(CarrierCommand::Frame(frame)) = rx.try_recv() {
        frames.push(Frame::decode(&frame.bytes).unwrap().kind);
    }
    assert_eq!(
        frames,
        [FrameKind::Data, FrameKind::Ack, FrameKind::WindowUpdate]
    );
    assert!(actor.active.pending_controls.is_empty());
}

#[tokio::test]
async fn saturated_carrier_preserves_data_fifo_and_reserved_feedback() {
    let (mut actor, key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    for _ in 0..(M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES) {
        actor
            .active
            .tx
            .try_send(CarrierCommand::Barrier)
            .expect("bulk carrier queue should accept its non-reserved capacity");
    }

    let mut stream = test_stream();
    stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    actor.streams.insert(7, stream);
    let first = record(b"first");
    let second = record(b"second");

    // Exercise the authenticated inbound path rather than appending
    // PendingOutput values directly. The full carrier leaves only reserved
    // capacity, so both DATA responses and the terminal FIN are retained
    // in the same-stream FIFO while ACK/WINDOW feedback is coalesced.
    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 7, 1, 0, first.clone()))
        .await
        .expect("first DATA should defer under carrier pressure");
    actor
        .handle_frame(key.clone(), Frame::data(1, 1, 7, 2, 0, second.clone()))
        .await
        .expect("second DATA should defer behind the first");
    actor
        .handle_frame(key.clone(), Frame::fin(1, 1, 7, 3, 0))
        .await
        .expect("FIN should defer behind both DATA records");

    assert_eq!(actor.pending_outputs.len(), 3);
    assert_eq!(
        actor
            .pending_outputs
            .iter()
            .map(|output| output.kind)
            .collect::<Vec<_>>(),
        vec![FrameKind::Data, FrameKind::Data, FrameKind::Fin]
    );
    let pending_control = actor
        .active
        .pending_controls
        .get(&7)
        .expect("inbound DATA/FIN should retain feedback for the full carrier");
    assert_eq!(pending_control.acknowledged, Some(3));
    assert_eq!(
        pending_control.window_limit,
        Some(1_024 + (first.len() + second.len()) as u64)
    );

    while receiver.try_recv().is_ok() {}
    actor
        .flush_pending_outputs()
        .await
        .expect("drained carrier should flush the retained FIFO");
    actor
        .flush_pending_carrier_controls()
        .expect("reserved ACK/WINDOW feedback should flush after the FIFO");
    assert!(actor.pending_outputs.is_empty());
    assert!(actor.active.pending_controls.is_empty());

    let mut frames = Vec::new();
    while let Ok(command) = receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            frames.push(Frame::decode(&frame.bytes).expect("deferred frame should decode"));
        }
    }
    // No ACK of its own: the first retained DATA acknowledges all three.
    assert_eq!(frames.len(), 4);
    assert_eq!(frames[0].kind, FrameKind::Data);
    assert_eq!(frames[1].kind, FrameKind::Data);
    assert_eq!(frames[2].kind, FrameKind::Fin);
    assert_eq!(frames[0].sequence, 1);
    assert_eq!(frames[1].sequence, 2);
    assert_eq!(frames[2].sequence, 3);
    assert_eq!(frames[0].payload, first);
    assert_eq!(frames[1].payload, second);
    assert!(frames[..3].iter().all(|frame| frame.ack == 3));
    assert_eq!(frames[3].kind, FrameKind::WindowUpdate);
    assert_eq!(
        frames[3].window,
        1_024 + first.len() as u64 + second.len() as u64
    );
}

#[test]
fn retained_same_stream_outputs_cannot_be_overtaken_by_terminal_frame() {
    let mut pending = PendingOutputs::default();
    pending.push_back(PendingOutput {
        stream_id: 7,
        kind: FrameKind::Data,
        payload: vec![1],
        reset_reason: None,
    });
    assert!(has_pending_output_for_stream(&pending, 7));
    assert!(!has_pending_output_for_stream(&pending, 8));

    pending.push_back(PendingOutput {
        stream_id: 7,
        kind: FrameKind::Data,
        payload: vec![2],
        reset_reason: None,
    });
    pending.push_back(PendingOutput {
        stream_id: 7,
        kind: FrameKind::Fin,
        payload: Vec::new(),
        reset_reason: None,
    });
    assert_eq!(
        pending.iter().map(|output| output.kind).collect::<Vec<_>>(),
        vec![FrameKind::Data, FrameKind::Data, FrameKind::Fin]
    );
}

#[tokio::test]
async fn housekeeping_frames_do_not_generate_ack_feedback() {
    let (mut actor, key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, test_stream());
    actor
        .handle_frame(key.clone(), Frame::ack(1, 1, 1, 0))
        .await
        .expect("ACK is accepted without feedback");
    actor
        .handle_frame(key, Frame::window_update(1, 1, 1, 2_048))
        .await
        .expect("WINDOW_UPDATE is accepted without feedback");
    assert!(actor.active.pending_controls.is_empty());
}

#[test]
fn minimum_queue_budget_retains_bulk_and_critical_capacity() {
    let minimum = 256 * 1024;
    let reserved = critical_reserved_bytes(minimum);
    assert_eq!(reserved, minimum / 4);
    let maximum_record = Frame::data(1, 1, 1, 1, 0, vec![0x5a; MAX_PAYLOAD_LEN])
        .encode()
        .expect("maximum record frame fits protocol bound");
    assert!(
        minimum - reserved >= maximum_record.len().saturating_mul(2),
        "minimum budget must retain a record and its bounded carrier copy"
    );
    assert_eq!(
        critical_reserved_bytes(8 * 1024 * 1024),
        M2_CARRIER_RESERVED_BYTES
    );
}

#[test]
fn m2_hello_requests_bounded_http_credits_on_small_exits() {
    for (queue_kib, ceiling_kib) in [
        (256, 8),
        (511, 8),
        (512, 16),
        (1024, 32),
        (2048, 64),
        (4095, 64),
        (4096, 128),
        (8192, 128),
    ] {
        let mut config = SessionConfig::default();
        config.limits.max_queue_bytes = queue_kib * 1024;
        let ControlMessage::Hello(hello) = m2_hello(&config) else {
            panic!("expected HELLO");
        };
        let limits: Vec<_> = tunnel_protocol::HTTP_WINDOW_CAPS
            .into_iter()
            .filter_map(|(name, limit)| {
                hello
                    .features
                    .iter()
                    .any(|value| value == name)
                    .then_some(limit)
            })
            .collect();
        if ceiling_kib == 128 {
            assert!(limits.is_empty());
        } else {
            assert_eq!(limits, [ceiling_kib * 1024]);
        }
    }
}

#[test]
fn m2_hello_advertises_idle_data_park() {
    let ControlMessage::Hello(hello) = m2_hello(&SessionConfig::default()) else {
        panic!("expected HELLO");
    };
    assert!(
        hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_FEATURE)
    );
    assert!(
        hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::IDLE_DATA_PARK_LAZY_FEATURE)
    );
}

#[test]
fn m2_hello_advertises_owner_fencing_and_http_window_splitting() {
    let ControlMessage::Hello(hello) = m2_hello(&SessionConfig::default()) else {
        panic!("M2 hello must be HELLO");
    };
    assert!(
        hello
            .features
            .iter()
            .any(|feature| feature == OWNER_FENCING_FEATURE)
    );
    assert!(
        hello
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE)
    );
}

#[test]
fn m2_hello_advertises_only_an_explicit_positive_http_window() {
    let mut config = SessionConfig::default();
    let ControlMessage::Hello(standard) = m2_hello(&config) else {
        panic!("M2 hello must be HELLO");
    };
    for mode in [
        tunnel_protocol::HttpWindow::KiB512,
        tunnel_protocol::HttpWindow::MiB1,
    ] {
        if let Some(feature) = mode.feature() {
            assert!(!standard.features.iter().any(|value| value == feature));
        }
    }

    config.limits.http_window_kib = tunnel_protocol::HttpWindow::KiB512;
    let ControlMessage::Hello(explicit) = m2_hello(&config) else {
        panic!("M2 hello must be HELLO");
    };
    assert!(
        explicit
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::HttpWindow::KiB512.feature().unwrap())
    );
    assert!(
        explicit
            .features
            .iter()
            .all(|feature| feature != tunnel_protocol::HttpWindow::MiB1.feature().unwrap())
    );
}

#[test]
fn m2_hello_advertises_large_pool_only_with_an_extended_window() {
    let mut config = SessionConfig::default();
    config.limits.http_window_large_pool = true;
    let ControlMessage::Hello(standard) = m2_hello(&config) else {
        panic!("M2 hello must be HELLO");
    };
    assert!(
        !standard
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE)
    );

    config.limits.http_window_kib = tunnel_protocol::HttpWindow::MiB1;
    let ControlMessage::Hello(expanded) = m2_hello(&config) else {
        panic!("M2 hello must be HELLO");
    };
    assert!(
        expanded
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE)
    );

    config.limits.http_window_large_pool = false;
    let ControlMessage::Hello(legacy_pool) = m2_hello(&config) else {
        panic!("M2 hello must be HELLO");
    };
    assert!(
        !legacy_pool
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE)
    );
}

#[test]
fn accepted_http_window_falls_back_but_rejects_invalid_or_larger_welcome() {
    let mut config = SessionConfig::default();
    config.limits.http_window_kib = tunnel_protocol::HttpWindow::KiB512;
    let legacy = owner_fence_welcome();
    assert_eq!(
        accepted_http_window(&config, &legacy).expect("legacy fallback"),
        tunnel_protocol::HttpWindow::Standard
    );

    let mut selected = owner_fence_welcome();
    selected.supported_features = vec![
        tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned(),
        tunnel_protocol::HttpWindow::KiB512
            .feature()
            .unwrap()
            .to_owned(),
    ];
    assert_eq!(
        accepted_http_window(&config, &selected).expect("selected profile"),
        tunnel_protocol::HttpWindow::KiB512
    );

    let mut above_local = selected.clone();
    above_local.supported_features = vec![
        tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned(),
        tunnel_protocol::HttpWindow::MiB1
            .feature()
            .unwrap()
            .to_owned(),
    ];
    assert!(accepted_http_window(&config, &above_local).is_err());

    let mut invalid = selected;
    invalid.supported_features = vec![
        tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned(),
        "http-window-max-2048k-v2".to_owned(),
    ];
    assert!(accepted_http_window(&config, &invalid).is_err());
}

#[test]
fn http_open_256_needs_one_of_each_capability_and_both_local_budgets() {
    use tunnel_protocol::{HttpWindow, ROTATION_ROSTER_256_FEATURE, http_open};
    let mut config = SessionConfig::default();
    let mut welcome = owner_fence_welcome();
    let features = [
        http_open::FEATURE,
        http_open::PROFILE_256_FEATURE,
        ROTATION_ROSTER_256_FEATURE,
    ];
    welcome.supported_features = features.map(str::to_owned).to_vec();
    assert!(!accepted_small_256(
        &config,
        &welcome,
        HttpWindow::MiB1,
        true
    ));
    config.limits.http_open_profile = crate::config::HttpOpenProfile::Small256;
    assert!(accepted_small_256(
        &config,
        &welcome,
        HttpWindow::MiB1,
        true
    ));
    assert!(!accepted_small_256(
        &config,
        &welcome,
        HttpWindow::KiB512,
        true
    ));
    assert!(!accepted_small_256(
        &config,
        &welcome,
        HttpWindow::MiB1,
        false
    ));
    for feature in features {
        welcome.supported_features.push(feature.into());
        assert!(!accepted_small_256(
            &config,
            &welcome,
            HttpWindow::MiB1,
            true
        ));
        welcome.supported_features.retain(|name| name != feature);
        assert!(!accepted_small_256(
            &config,
            &welcome,
            HttpWindow::MiB1,
            true
        ));
        welcome.supported_features.push(feature.into());
    }
}

#[test]
fn small_256_extensions_need_one_selection_inside_their_profile() {
    let feature = tunnel_protocol::http_open::UPLOAD_FEATURE.to_owned();
    let accepted = |small_256, welcome: &tunnel_protocol::Welcome| {
        accepted_small_256_extension(
            small_256,
            welcome,
            tunnel_protocol::http_open::UPLOAD_FEATURE,
        )
    };
    let mut welcome = owner_fence_welcome();
    assert!(!accepted(true, &welcome).unwrap());
    welcome.supported_features.push(feature.clone());
    assert!(accepted(true, &welcome).unwrap());
    assert!(accepted(false, &welcome).is_err());
    welcome.supported_features.push(feature);
    assert!(accepted(true, &welcome).is_err());
}

#[test]
fn http_terminal_ack_requires_one_explicit_offer_and_its_parents() {
    use tunnel_protocol::http_open::{RECLAIM_FEATURE, TERMINAL_ACK_FEATURE};
    let mut config = SessionConfig::default();
    let ControlMessage::Hello(standard) = m2_hello(&config) else {
        panic!("expected HELLO");
    };
    assert!(!standard.features.iter().any(|f| f == TERMINAL_ACK_FEATURE));
    config.limits.http_open_profile = crate::config::HttpOpenProfile::Small256;
    let ControlMessage::Hello(large) = m2_hello(&config) else {
        panic!("expected HELLO");
    };
    assert!(tunnel_protocol::http_open::advertised_once(
        &large.features,
        TERMINAL_ACK_FEATURE
    ));

    let mut welcome = owner_fence_welcome();
    let ack = TERMINAL_ACK_FEATURE.to_owned();
    let reclaim = RECLAIM_FEATURE.to_owned();
    for (profile, features, expected) in [
        (false, vec![], Some((false, false))),
        (true, vec![], Some((false, false))),
        (true, vec![reclaim.clone()], Some((true, false))),
        (true, vec![reclaim.clone(), ack.clone()], Some((true, true))),
        (true, vec![ack.clone()], None),
        (false, vec![reclaim.clone(), ack.clone()], None),
        (true, vec![reclaim, ack.clone(), ack], None),
    ] {
        welcome.supported_features = features;
        assert_eq!(
            accepted_http_retirement(profile, &welcome).ok(),
            expected,
            "profile={profile}, features={:?}",
            welcome.supported_features
        );
    }
}

#[test]
fn http_reclaim_is_off_legacy_and_requires_exact_small_256_selection() {
    let ControlMessage::Hello(standard) = m2_hello(&SessionConfig::default()) else {
        panic!("M2 hello must be HELLO");
    };
    assert!(
        !standard
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::http_open::RECLAIM_FEATURE)
    );

    let mut config = SessionConfig::default();
    config.limits.http_open_profile = crate::config::HttpOpenProfile::Small256;
    let ControlMessage::Hello(small) = m2_hello(&config) else {
        panic!("M2 hello must be HELLO");
    };
    assert!(
        small
            .features
            .iter()
            .any(|feature| feature == tunnel_protocol::http_open::RECLAIM_FEATURE)
    );

    let mut welcome = owner_fence_welcome();
    welcome.supported_features = [
        tunnel_protocol::http_open::FEATURE,
        tunnel_protocol::http_open::PROFILE_256_FEATURE,
        tunnel_protocol::ROTATION_ROSTER_256_FEATURE,
        tunnel_protocol::http_open::RECLAIM_FEATURE,
    ]
    .map(str::to_owned)
    .to_vec();
    let negotiated = |welcome: &tunnel_protocol::Welcome| {
        let large = accepted_small_256(&config, welcome, tunnel_protocol::HttpWindow::MiB1, true);
        accepted_http_reclaim(large, welcome)
    };
    assert!(negotiated(&welcome).expect("complete small-256 reclaim selection"));
    assert!(accepted_http_reclaim(false, &welcome).is_err());
    let feature = welcome.supported_features.pop().unwrap();
    assert!(!negotiated(&welcome).expect("legacy small-256 session"));
    welcome
        .supported_features
        .extend([feature.clone(), feature]);
    assert!(negotiated(&welcome).is_err());
    welcome.supported_features.pop();
    welcome
        .supported_features
        .retain(|feature| feature != tunnel_protocol::http_open::PROFILE_256_FEATURE);
    assert!(negotiated(&welcome).is_err());
}

#[test]
fn accepted_http_window_large_pool_requires_matching_welcome_capability() {
    let mut config = SessionConfig::default();
    config.limits.http_window_kib = tunnel_protocol::HttpWindow::MiB1;
    config.limits.http_window_large_pool = true;

    let mut selected = owner_fence_welcome();
    selected.supported_features = vec![
        tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned(),
        tunnel_protocol::HttpWindow::MiB1
            .feature()
            .unwrap()
            .to_owned(),
        tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE.to_owned(),
    ];
    assert!(accepted_http_window_large_pool(
        &config,
        &selected,
        tunnel_protocol::HttpWindow::MiB1,
    ));

    selected
        .supported_features
        .retain(|feature| feature != tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE);
    assert!(!accepted_http_window_large_pool(
        &config,
        &selected,
        tunnel_protocol::HttpWindow::MiB1,
    ));

    config.limits.http_window_large_pool = false;
    selected
        .supported_features
        .push(tunnel_protocol::HTTP_WINDOW_LARGE_POOL_FEATURE.to_owned());
    assert!(!accepted_http_window_large_pool(
        &config,
        &selected,
        tunnel_protocol::HttpWindow::MiB1,
    ));
}

#[test]
fn elevated_http_admission_counts_only_live_receive_window_excess() {
    let (mut actor, ..) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.http_window = tunnel_protocol::HttpWindow::KiB512;

    for stream_id in 1..=32 {
        actor.streams.insert(
            stream_id,
            http_stream_awaiting_response(stream_id, 512 * 1024),
        );
    }

    let mut elevated = test_open(100);
    elevated.initial_send_window = 512 * 1024;
    elevated.initial_receive_window = 512 * 1024;
    assert!(
        !actor.http_open_within_window_policy(&elevated),
        "the 12 MiB excess reservation is full"
    );

    let mut standard = test_open(101);
    standard.initial_send_window = 128 * 1024;
    standard.initial_receive_window = 128 * 1024;
    assert!(
        actor.http_open_within_window_policy(&standard),
        "a standard fallback sibling is not charged to elevated capacity"
    );

    actor
        .streams
        .get_mut(&1)
        .expect("first HTTP stream")
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("terminal stream");
    assert!(
        actor.http_open_within_window_policy(&elevated),
        "a terminal stream retained behind its barrier is not active"
    );

    // A FIN on the response direction does not free the initial
    // receive window if request DATA can still arrive. A quarter of the
    // pool lets a few such calls off, here ten of 512 KiB.
    for stream_id in 33..=43 {
        assert!(actor.http_open_within_window_policy(&elevated));
        let mut early = http_stream_awaiting_response(stream_id, 512 * 1024);
        early.sequence = StreamState::new(stream_id, 512 * 1024).expect("upload open");
        early
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("early reply");
        actor.streams.insert(stream_id, early);
    }
    assert!(!actor.http_open_within_window_policy(&elevated));
    for stream_id in 33..=43 {
        actor.streams.remove(&stream_id);
    }

    let mut filesystem = http_stream_awaiting_response(200, 1024 * 1024);
    filesystem.operation = FS_STREAM_OPERATION.to_owned();
    actor.streams.insert(200, filesystem);
    assert!(
        actor.http_open_within_window_policy(&elevated),
        "filesystem windows do not consume elevated HTTP admission"
    );

    let mut oversized = test_open(201);
    oversized.initial_send_window = 1024 * 1024;
    oversized.initial_receive_window = 1024 * 1024;
    assert!(!actor.http_open_within_window_policy(&oversized));
}

#[test]
fn elevated_http_admission_uses_the_selected_large_pool() {
    for large_pool in [false, true] {
        let (mut actor, ..) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.http_window = tunnel_protocol::HttpWindow::MiB1;
        actor.http_window_large_pool = large_pool;
        for stream_id in 1..=20 {
            actor.streams.insert(
                stream_id,
                http_stream_awaiting_response(stream_id, 1024 * 1024),
            );
        }

        let candidate = http_open(100, 1024 * 1024);
        assert_eq!(
            actor.http_open_within_window_policy(&candidate),
            large_pool,
            "the exit admission pool must match the negotiated relay pool"
        );
    }
}

#[test]
fn small_256_http_admission_uses_a_256_slot_response_pool() {
    for profile_256 in [false, true] {
        let (mut actor, ..) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.http_window = tunnel_protocol::HttpWindow::MiB1;
        actor.http_window_large_pool = true;
        actor.http_open_256_enabled = profile_256;
        for stream_id in 1..=255 {
            actor.streams.insert(
                stream_id,
                http_stream_awaiting_response(stream_id, 64 * 1024),
            );
        }

        let candidate = http_open(256, 64 * 1024);
        assert_eq!(
            actor.http_open_within_window_policy(&candidate),
            profile_256,
            "only the negotiated small-256 profile may use all 256 floor slots"
        );
    }
}

/// The relay had the last place and the last window for the next call. The
/// exit had not read the end of the ones before.
#[test]
fn calls_that_only_wait_for_the_end_of_their_request_keep_no_place_from_the_next() {
    let (mut actor, ..) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.http_window = tunnel_protocol::HttpWindow::MiB1;
    actor.http_window_large_pool = true;
    actor.http_open_256_enabled = true;
    let window = 84 * 1024;
    let answer = |actor: &mut M2Actor, stream_id| {
        let stream = actor.streams.get_mut(&stream_id).expect("stream");
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("answered");
    };
    for stream_id in 1..=256 {
        let mut stream = http_stream_awaiting_response(stream_id, window);
        stream.sequence = StreamState::new(stream_id, window).expect("request open");
        actor.streams.insert(stream_id, stream);
    }
    let next = http_open(1_000, window);
    assert!(!actor.http_open_within_window_policy(&next));
    // Each answered call makes room for one more, up to a quarter.
    for stream_id in 1..=64 {
        answer(&mut actor, stream_id);
        assert!(actor.http_open_within_window_policy(&next), "{stream_id}");
        let sibling = 1_000 + stream_id;
        actor
            .streams
            .insert(sibling, http_stream_awaiting_response(sibling, window));
    }
    answer(&mut actor, 65);
    assert!(!actor.http_open_within_window_policy(&next));
    // The end of one request frees its share.
    let end = Frame::reset(1, 1, 1, 1, 0, tunnel_protocol::reset_reason::CANCELLED);
    let stream = actor.streams.get_mut(&1).expect("stream");
    stream
        .sequence
        .receive_frame(Direction::RelayToConnector, &end)
        .expect("the end of the request");
    assert!(actor.http_open_within_window_policy(&next));
}

#[test]
fn asymmetric_http_fallback_counts_early_reply_until_the_request_reset_is_ordered() {
    let (mut actor, ..) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.http_window = tunnel_protocol::HttpWindow::MiB1;
    for stream_id in 1..=63 {
        actor.streams.insert(
            stream_id,
            http_stream_awaiting_response(stream_id, 128 * 1024),
        );
    }
    for (send, receive) in [(16 * 1024, 128 * 1024), (128 * 1024, 16 * 1024)] {
        let mut fallback = test_open(64);
        fallback.initial_send_window = send;
        fallback.initial_receive_window = receive;
        assert!(actor.http_open_within_window_policy(&fallback));
        let mut early = http_stream_awaiting_response(64, receive);
        early.sequence = StreamState::with_credits(64, send, receive).expect("request open");
        early
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("early reply");
        let incoming = Direction::RelayToConnector;
        let reset = Frame::reset(1, 1, 64, 2, 0, tunnel_protocol::reset_reason::CANCELLED);
        early
            .sequence
            .receive_frame(incoming, &reset)
            .expect("buffer reset");
        assert_eq!(early.active_http_receive_window(), Some(receive as usize));
        actor.streams.insert(64, early);
        // One call in this state is let off, but not one for each place.
        let mut sibling = test_open(65);
        sibling.initial_send_window = 128 * 1024;
        sibling.initial_receive_window = 128 * 1024;
        assert!(actor.http_open_within_window_policy(&sibling));
        let mut more = Vec::new();
        for stream_id in 100..140 {
            let mut early = http_stream_awaiting_response(stream_id, receive);
            early.sequence =
                StreamState::with_credits(stream_id, send, receive).expect("request open");
            early
                .output
                .transition(OutputEvent::FinSequenced)
                .expect("early reply");
            actor.streams.insert(stream_id, early);
            more.push(stream_id);
        }
        assert!(!actor.http_open_within_window_policy(&sibling));
        for stream_id in more {
            actor.streams.remove(&stream_id);
        }
        let stream = actor.streams.get_mut(&64).expect("early reply");
        stream
            .sequence
            .receive_frame(incoming, &Frame::data(1, 1, 64, 1, 0, vec![9; 512]))
            .expect("ordered prefix promotes the reset");
        assert_eq!(stream.active_http_receive_window(), None);
        assert!(actor.http_open_within_window_policy(&sibling));
        actor.streams.remove(&64);
    }
}

#[test]
fn owner_fence_context_rejects_stale_welcome_identity() {
    let welcome = owner_fence_welcome();
    let fence = OwnerFence::new(
        "fence",
        "session",
        7,
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "nonce",
        20_000,
    );
    assert!(validate_owner_fence_context(&fence, &welcome, TEST_OWNER_ID).is_err());
}

#[test]
fn owner_fence_gate_blocks_admission_until_acknowledgement() {
    let welcome = owner_fence_welcome();
    let fence = OwnerFence::new(
        "fence",
        welcome.session_id.clone(),
        welcome.epoch,
        TEST_OWNER_ID,
        "nonce",
        20_000,
    );
    validate_owner_fence_context(&fence, &welcome, TEST_OWNER_ID).expect("fence context");
    let mut state = OwnerFenceState::new(welcome.session_id.clone()).expect("state");
    let acknowledgement = state.accept_fence(&fence, "ack", 100).expect("fence");
    assert!(state.authorize(TEST_OWNER_ID, welcome.epoch, 101).is_err());
    state
        .acknowledgement_sent(&acknowledgement, 102)
        .expect("acknowledgement");
    state
        .authorize(TEST_OWNER_ID, welcome.epoch, 20_000)
        .expect("latched owner remains authorized");
}

#[test]
fn owner_fence_late_ack_is_rejected_without_data_admission() {
    let welcome = owner_fence_welcome();
    let fence = OwnerFence::new(
        "fence",
        welcome.session_id.clone(),
        welcome.epoch,
        TEST_OWNER_ID,
        "nonce",
        1,
    );
    let mut state = OwnerFenceState::new(welcome.session_id.clone()).expect("state");
    let acknowledgement = state.accept_fence(&fence, "ack", 100).expect("fence");
    assert!(state.acknowledgement_sent(&acknowledgement, 101).is_err());
    assert!(state.authorize(TEST_OWNER_ID, welcome.epoch, 102).is_err());
}
